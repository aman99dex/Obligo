"""
Remote SSH scanning: connects to a live server (directly, or via a bastion
two-hop) and enumerates what's actually running — Docker containers, system
packages (dpkg/rpm), and any package.json manifests found outside
node_modules. Runs entirely read-only commands over the SSH session; nothing
is ever written to the remote host.

Container-image caveat: the SSH session only ENUMERATES images; the actual
scan pulls each image ref with the LOCAL syft (scan_docker_image). Images
that exist only in the remote Docker daemon, or in registries this machine
can't reach, are reported as explicit per-image "NOT scanned" warnings on
the SBOM rather than scanned remotely.
"""

from __future__ import annotations

import json
import logging
import shlex
import stat
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

try:
    import paramiko
except ImportError:  # pragma: no cover - exercised only on [ssh]-less installs
    paramiko = None  # type: ignore[assignment]

from obligo.core.license_normalize import UNRECOGNIZED_LICENSE, normalize
from obligo.core.sbom import SBOM, Package
from obligo.errors import ObligoError
from obligo.scanner.docker_image import scan_docker_image
from obligo.scanner.registry import npm_license_field

logger = logging.getLogger(__name__)


@dataclass
class SSHEndpoint:
    host: str
    username: str
    port: int = 22
    key_path: str | None = None
    password: str | None = None
    # Opt-in escape hatch only: silently trusting whatever key the server
    # presents (the old AutoAddPolicy default) lets a MITM on the network
    # path harvest the SSH password or hijack the session.
    accept_unknown_hostkeys: bool = False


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
        raise ObligoError(
            f"Key file {key_path} has permissions {oct(mode)[-3:]}. Refusing to "
            f"use it. Run: chmod 400 {key_path}"
        )


def _require_paramiko() -> None:
    # paramiko lives in the [ssh] extra: its cffi/cryptography native chain
    # is a real install burden on the minimal environments the rest of the
    # tool runs in, and only this scanner needs it.
    if paramiko is None:
        raise ObligoError(
            "SSH scanning requires paramiko, which is not installed. "
            "Install it with: pip install 'obligo[ssh]'"
        )


def _prepare_client(endpoint: SSHEndpoint) -> paramiko.SSHClient:
    """Host-key verification against system + user known_hosts by default.
    Unknown keys are rejected (MITM protection) unless the endpoint
    explicitly opted into accept_unknown_hostkeys."""
    client = paramiko.SSHClient()
    client.load_system_host_keys()
    user_known_hosts = Path.home() / ".ssh" / "known_hosts"
    if user_known_hosts.exists():
        client.load_host_keys(str(user_known_hosts))
    if endpoint.accept_unknown_hostkeys:
        client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    else:
        client.set_missing_host_key_policy(paramiko.RejectPolicy())
    return client


def _unknown_hostkey_error(endpoint: SSHEndpoint, exc: Exception) -> ObligoError:
    return ObligoError(
        f"Host key verification failed for {endpoint.host}: {exc}. Add the host "
        f"to your known_hosts first (e.g. `ssh-keyscan -p {endpoint.port} "
        f"{endpoint.host} >> ~/.ssh/known_hosts` after verifying the fingerprint "
        "out-of-band), or re-run with --insecure-accept-hostkeys to trust it "
        "blindly (vulnerable to MITM)."
    )


def _connect(endpoint: SSHEndpoint) -> paramiko.SSHClient:
    if endpoint.key_path:
        check_key_permissions(endpoint.key_path)

    client = _prepare_client(endpoint)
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
        raise ObligoError(
            f"Permission denied connecting to {endpoint.username}@{endpoint.host}. "
            "Check your key path/permissions or password."
        ) from exc
    except paramiko.SSHException as exc:
        if "not found in known_hosts" in str(exc):
            raise _unknown_hostkey_error(endpoint, exc) from exc
        raise ObligoError(
            f"SSH error connecting to {endpoint.host}:{endpoint.port} — {exc}"
        ) from exc
    except (TimeoutError, OSError) as exc:
        raise ObligoError(f"Could not reach {endpoint.host}:{endpoint.port} — {exc}") from exc
    return client


def _connect_via_bastion(bastion: SSHEndpoint, target: SSHEndpoint) -> paramiko.SSHClient:
    try:
        bastion_client = _connect(bastion)
    except ObligoError as exc:
        raise ObligoError(f"Could not connect to bastion at {bastion.host}: {exc}") from exc

    try:
        transport = bastion_client.get_transport()
        sock = transport.open_channel("direct-tcpip", (target.host, target.port), ("127.0.0.1", 0))
    except Exception as exc:
        raise ObligoError(
            f"Connected to bastion at {bastion.host}, but could not reach "
            f"{target.host}:{target.port} — check security group / firewall rules."
        ) from exc

    if target.key_path:
        check_key_permissions(target.key_path)

    target_client = _prepare_client(target)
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
        raise ObligoError(
            f"Connected to bastion at {bastion.host}, but permission was denied "
            f"connecting to {target.username}@{target.host}."
        ) from exc
    except paramiko.SSHException as exc:
        if "not found in known_hosts" in str(exc):
            raise _unknown_hostkey_error(target, exc) from exc
        raise ObligoError(
            f"Connected to bastion at {bastion.host}, but could not reach "
            f"{target.host}:{target.port} — {exc}"
        ) from exc
    except Exception as exc:
        raise ObligoError(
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

    if "command not found" in stderr or ("not found" in stderr and "docker" in stderr):
        return []

    if "permission denied" in stderr.lower():
        raise DockerSkipped(
            f"Docker introspection skipped: user '{username}' lacks permission to "
            "access the Docker socket (permission denied). Findings may be "
            "INCOMPLETE — containers running on this host were not inspected. "
            f"Add '{username}' to the 'docker' group (or re-run with a user that "
            "has Docker access) and re-scan."
        )

    if stderr.strip() and not stdout.strip():
        raise DockerSkipped(
            f"Docker containers were NOT inspected, `docker ps` failed: {stderr.strip()[:200]}"
        )
    if not stdout.strip():
        return []

    output = _run(
        client,
        "docker inspect $(docker ps -q) --format '{{.Config.Image}}' 2>/dev/null",
    )
    return sorted({line.strip() for line in output.splitlines() if line.strip()})


def _system_packages(client: paramiko.SSHClient) -> list[Package]:
    # dpkg records no licence. That is unknown, not "the author declared
    # none": reporting Debian's bash as all-rights-reserved would be wrong.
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
                        license_id=UNRECOGNIZED_LICENSE,
                        ecosystem="os",
                        source="dpkg",
                    )
                )
        return packages

    rpm_output = _run(client, "rpm -qa --qf '%{NAME} %{VERSION} %{LICENSE}\\n' 2>/dev/null")
    for line in rpm_output.splitlines():
        parts = line.split(maxsplit=2)
        if len(parts) == 3:
            name, version, raw_license = parts
            packages.append(
                Package(
                    name=name,
                    version=version,
                    raw_license=raw_license,
                    license_id=normalize(raw_license),
                    ecosystem="os",
                    source="rpm",
                )
            )
    return packages


_MAX_MANIFESTS = 20


def _remote_package_json_files(client: paramiko.SSHClient, warnings: list[str]) -> list[Package]:
    find_output = _run(
        client,
        "find /home /opt /srv /var/www -name package.json -not -path '*/node_modules/*' "
        f"2>/dev/null | head -{_MAX_MANIFESTS + 1}",
    )
    packages = []
    paths = [p.strip() for p in find_output.splitlines() if p.strip()]
    if len(paths) > _MAX_MANIFESTS:
        warnings.append(f"More than {_MAX_MANIFESTS} package.json files, the rest was NOT scanned")
    for path in paths[:_MAX_MANIFESTS]:
        # shlex.quote, not naive f-string quoting: a filename on a
        # compromised/untrusted remote host containing a single quote would
        # otherwise inject a command into this SSH shell.
        content = _run(client, f"cat {shlex.quote(path)} 2>/dev/null")
        try:
            data = json.loads(content)
            deps = {**(data.get("dependencies") or {}), **(data.get("devDependencies") or {})}
        except (ValueError, AttributeError, TypeError, RecursionError):
            warnings.append(f"{path} could not be read, its dependencies were NOT scanned")
            continue

        own_license = npm_license_field(data)
        if data.get("name"):
            packages.append(
                Package(
                    name=str(data["name"]),
                    version=str(data["version"]) if data.get("version") else None,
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
                    license_id=UNRECOGNIZED_LICENSE,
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
    accept_unknown_hostkeys: bool = False,
) -> SBOM:
    _require_paramiko()
    target = SSHEndpoint(
        host=host,
        username=username,
        port=port,
        key_path=target_key_path or key_path,
        password=password,
        accept_unknown_hostkeys=accept_unknown_hostkeys,
    )

    if bastion_host:
        bastion = SSHEndpoint(
            host=bastion_host,
            username=bastion_username or username,
            port=bastion_port,
            key_path=key_path,
            password=bastion_password,
            accept_unknown_hostkeys=accept_unknown_hostkeys,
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
        if not packages:
            warnings.append(f"{scan_target}: neither dpkg nor rpm listed any system package")
        packages.extend(_remote_package_json_files(client, warnings))

        try:
            image_refs = _docker_images(client, username)
        except DockerSkipped as exc:
            warnings.append(exc.reason)
            image_refs = []

        for image_ref in image_refs:
            # Images are scanned by pulling them with the LOCAL syft, not on
            # the remote host — an image that exists only in the remote
            # Docker daemon (locally built, never pushed) or in a registry
            # this machine can't reach is unreachable, and must be reported
            # as a loud per-image gap, not a silently smaller package list.
            try:
                docker_sbom = scan_docker_image(image_ref)
            except ObligoError as exc:
                warnings.append(
                    f"Container image {image_ref} (running on {scan_target}) was "
                    f"NOT scanned: {exc} — remote images are pulled and scanned "
                    "with the local syft, so this machine needs registry access "
                    "to the image. Findings for this host are INCOMPLETE."
                )
                continue
            packages.extend(docker_sbom.packages)
            warnings += [f"{image_ref}: {warning}" for warning in docker_sbom.warnings]
    finally:
        client.close()

    return SBOM(
        packages=packages,
        scan_target=scan_target,
        scanned_at=datetime.now(timezone.utc),
        scanner="ssh+syft",
        warnings=warnings,
    )
