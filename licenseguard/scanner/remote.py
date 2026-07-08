"""
Remote SSH scanning: connects to a live server (directly, or via a bastion
two-hop) and enumerates what's actually running — Docker containers (scanned
via the same syft-backed scan_docker_image used for local Docker scans),
system packages (dpkg/rpm), and any package.json manifests found outside
node_modules. Runs entirely read-only commands over the SSH session; nothing
is ever written to the remote host.
"""

import json
import logging
import stat
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

import paramiko

from licenseguard.errors import LicenseGuardError
from licenseguard.core.license_normalize import normalize
from licenseguard.core.sbom import SBOM, Package
from licenseguard.scanner.docker_image import scan_docker_image

logger = logging.getLogger(__name__)


@dataclass
class SSHEndpoint:
    host: str
    username: str
    port: int = 22
    key_path: str | None = None
    password: str | None = None


def parse_ssh_target(value: str) -> tuple[str, str]:
    """Splits a "user@host" CLI argument into (username, host). Raises
    ValueError (not a CLI-specific exception — this module has no Typer/Rich
    dependency) if there's no "@"; the CLI layer maps that to a clean exit."""
    if "@" not in value:
        raise ValueError(f"must be in the form user@host, got: {value!r}")
    user, _, host = value.partition("@")
    return user, host


def check_key_permissions(key_path: str) -> None:
    mode = Path(key_path).stat().st_mode
    if mode & (stat.S_IRWXG | stat.S_IRWXO):
        raise LicenseGuardError(
            f"Key file {key_path} has permissions {oct(mode)[-3:]}. Refusing to "
            f"use it. Run: chmod 400 {key_path}"
        )


def _connect(endpoint: SSHEndpoint) -> paramiko.SSHClient:
    if endpoint.key_path:
        check_key_permissions(endpoint.key_path)

    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    try:
        client.connect(
            endpoint.host,
            port=endpoint.port,
            username=endpoint.username,
            key_filename=endpoint.key_path,
            password=endpoint.password,
            timeout=15,
        )
    except paramiko.AuthenticationException as exc:
        raise LicenseGuardError(
            f"Permission denied connecting to {endpoint.username}@{endpoint.host}. "
            "Check your key path/permissions or password."
        ) from exc
    except (TimeoutError, OSError) as exc:
        raise LicenseGuardError(
            f"Could not reach {endpoint.host}:{endpoint.port} — {exc}"
        ) from exc
    return client


def _connect_via_bastion(bastion: SSHEndpoint, target: SSHEndpoint) -> paramiko.SSHClient:
    try:
        bastion_client = _connect(bastion)
    except LicenseGuardError as exc:
        raise LicenseGuardError(f"Could not connect to bastion at {bastion.host}: {exc}") from exc

    try:
        transport = bastion_client.get_transport()
        sock = transport.open_channel(
            "direct-tcpip", (target.host, target.port), ("127.0.0.1", 0)
        )
    except Exception as exc:
        raise LicenseGuardError(
            f"Connected to bastion at {bastion.host}, but could not reach "
            f"{target.host}:{target.port} — check security group / firewall rules."
        ) from exc

    if target.key_path:
        check_key_permissions(target.key_path)

    target_client = paramiko.SSHClient()
    target_client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    try:
        target_client.connect(
            target.host,
            port=target.port,
            username=target.username,
            key_filename=target.key_path,
            password=target.password,
            sock=sock,
            timeout=15,
        )
    except paramiko.AuthenticationException as exc:
        raise LicenseGuardError(
            f"Connected to bastion at {bastion.host}, but permission was denied "
            f"connecting to {target.username}@{target.host}."
        ) from exc
    except Exception as exc:
        raise LicenseGuardError(
            f"Connected to bastion at {bastion.host}, but could not reach "
            f"{target.host}:{target.port} — {exc}"
        ) from exc

    return target_client


def _run(client: paramiko.SSHClient, command: str) -> str:
    _stdin, stdout, _stderr = client.exec_command(command, timeout=30)
    return stdout.read().decode(errors="replace")


def _run_with_stderr(client: paramiko.SSHClient, command: str) -> tuple[str, str]:
    _stdin, stdout, stderr = client.exec_command(command, timeout=30)
    return stdout.read().decode(errors="replace"), stderr.read().decode(errors="replace")


def _detect_os(client: paramiko.SSHClient) -> str:
    output = _run(client, "cat /etc/os-release 2>/dev/null")
    for line in output.splitlines():
        if line.startswith("PRETTY_NAME="):
            return line.split("=", 1)[1].strip('"')
    return "unknown OS"


class DockerSkipped(Exception):
    """Raised internally when Docker containers exist but couldn't be inspected."""

    def __init__(self, reason: str):
        self.reason = reason
        super().__init__(reason)


def _docker_images(client: paramiko.SSHClient, username: str) -> list[str]:
    stdout, stderr = _run_with_stderr(client, "docker ps -q")

    if "command not found" in stderr or "not found" in stderr and "docker" in stderr:
        return []

    if "permission denied" in stderr.lower():
        raise DockerSkipped(
            f"Docker introspection skipped: user '{username}' lacks permission to "
            "access the Docker socket (permission denied). Findings may be "
            "INCOMPLETE — containers running on this host were not inspected. "
            f"Add '{username}' to the 'docker' group (or re-run with a user that "
            "has Docker access) and re-scan."
        )

    if not stdout.strip():
        return []

    output = _run(
        client,
        "docker inspect $(docker ps -q) --format '{{.Config.Image}}' 2>/dev/null",
    )
    return sorted({line.strip() for line in output.splitlines() if line.strip()})


def _system_packages(client: paramiko.SSHClient) -> list[Package]:
    # dpkg -l / rpm -qa / a bare package.json dependency list give no license
    # info at all, unlike the manifest-based scanners — normalize(None)
    # rather than hardcoding a literal "unknown" string keeps this on the
    # same NO-LICENSE-FOUND path (with its context-driven severity) as every
    # other "we have zero license info" case in the codebase.
    deb_output = _run(client, "dpkg -l --no-pager 2>/dev/null | awk '$1==\"ii\"{print $2, $3}'")
    packages = []
    if deb_output.strip():
        for line in deb_output.splitlines():
            parts = line.split(maxsplit=1)
            if len(parts) == 2:
                name, version = parts
                packages.append(
                    Package(
                        name=name,
                        version=version,
                        raw_license=None,
                        license_id=normalize(None),
                        ecosystem="os",
                        source="dpkg",
                    )
                )
        return packages

    rpm_output = _run(client, "rpm -qa --qf '%{NAME} %{VERSION}\\n' 2>/dev/null")
    for line in rpm_output.splitlines():
        parts = line.split(maxsplit=1)
        if len(parts) == 2:
            name, version = parts
            packages.append(
                Package(
                    name=name,
                    version=version,
                    raw_license=None,
                    license_id=normalize(None),
                    ecosystem="os",
                    source="rpm",
                )
            )
    return packages


def _remote_package_json_files(client: paramiko.SSHClient) -> list[Package]:
    find_output = _run(
        client,
        "find /home /opt /srv /var/www -name package.json -not -path '*/node_modules/*' "
        "2>/dev/null | head -20",
    )
    packages = []
    for path in [p.strip() for p in find_output.splitlines() if p.strip()]:
        content = _run(client, f"cat '{path}' 2>/dev/null")
        try:
            data = json.loads(content)
        except json.JSONDecodeError:
            continue

        deps = {}
        deps.update(data.get("dependencies", {}))
        deps.update(data.get("devDependencies", {}))

        own_license = data.get("license")
        if data.get("name"):
            packages.append(
                Package(
                    name=data["name"],
                    version=data.get("version"),
                    raw_license=own_license,
                    license_id=normalize(own_license),
                    ecosystem="npm",
                    source=path,
                )
            )
        for dep_name, dep_version in deps.items():
            packages.append(
                Package(
                    name=dep_name,
                    version=str(dep_version),
                    raw_license=None,
                    license_id=normalize(None),
                    ecosystem="npm",
                    source=path,
                )
            )
    return packages


def scan_ssh(
    host: str,
    username: str,
    port: int = 22,
    key_path: str | None = None,
    password: str | None = None,
    bastion_host: str | None = None,
    bastion_username: str | None = None,
    bastion_port: int = 22,
    bastion_key_path: str | None = None,
    bastion_password: str | None = None,
    target_key_path: str | None = None,
) -> SBOM:
    target = SSHEndpoint(
        host=host,
        username=username,
        port=port,
        key_path=target_key_path or key_path,
        password=password,
    )

    if bastion_host:
        bastion = SSHEndpoint(
            host=bastion_host,
            username=bastion_username or username,
            port=bastion_port,
            key_path=key_path,
            password=bastion_password,
        )
        client = _connect_via_bastion(bastion, target)
        scan_target = f"{username}@{host} (via bastion {bastion.username}@{bastion_host})"
    else:
        client = _connect(target)
        scan_target = f"{username}@{host}"

    warnings: list[str] = []
    try:
        os_name = _detect_os(client)
        logger.info("Connected to %s (%s)", scan_target, os_name)

        packages: list[Package] = list(_system_packages(client))
        packages.extend(_remote_package_json_files(client))

        try:
            image_refs = _docker_images(client, username)
        except DockerSkipped as exc:
            warnings.append(exc.reason)
            image_refs = []

        for image_ref in image_refs:
            try:
                docker_sbom = scan_docker_image(image_ref)
            except LicenseGuardError as exc:
                warnings.append(f"Could not scan container image {image_ref}: {exc}")
                continue
            packages.extend(docker_sbom.packages)
    finally:
        client.close()

    return SBOM(
        packages=packages,
        scan_target=scan_target,
        scanned_at=datetime.now(timezone.utc),
        scanner="ssh+syft",
        warnings=warnings,
    )
