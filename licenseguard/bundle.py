"""
Air-gapped bundle creation. Packages what can genuinely run offline: the
licenseguard source + rules DB, and the syft binary (which needs no
vulnerability database for license-only scanning — see the research doc's
Trivy/Grype air-gap failure modes for why syft is the right offline choice).

ScanCode Toolkit is deliberately NOT vendored here: its dependency tree is
large enough that bundling a working install is a project of its own. The
manifest.txt records this gap explicitly rather than silently shipping a
partial bundle — if the air-gapped target needs the ScanCode secondary pass,
`pip download scancode-toolkit -d wheels/` must be run separately and its
output copied into the bundle's wheels/ directory before transfer.
"""

import io
import shutil
import subprocess
import tarfile
from pathlib import Path

from licenseguard.errors import LicenseGuardError

_PACKAGE_ROOT = Path(__file__).parent
_PROJECT_ROOT = _PACKAGE_ROOT.parent


def _exclude_pycache(tarinfo: tarfile.TarInfo) -> tarfile.TarInfo | None:
    if "__pycache__" in tarinfo.name or tarinfo.name.endswith(".pyc"):
        return None
    return tarinfo


def create_bundle(output_path: Path, include_syft: bool = True) -> list[str]:
    """Builds a tar.gz bundle for air-gapped deployment. Returns a list of
    manifest lines describing what was included / what was skipped."""
    manifest: list[str] = []

    with tarfile.open(output_path, "w:gz") as tar:
        tar.add(_PACKAGE_ROOT, arcname="licenseguard/licenseguard", filter=_exclude_pycache)
        manifest.append("licenseguard/licenseguard/ — CLI source + rules DB")

        pyproject = _PROJECT_ROOT / "pyproject.toml"
        if pyproject.exists():
            tar.add(pyproject, arcname="licenseguard/pyproject.toml")
            manifest.append("licenseguard/pyproject.toml")

        if include_syft:
            syft_path = shutil.which("syft")
            if syft_path:
                # Homebrew installs syft as a symlink into ../Cellar/... — resolve
                # to the real binary so the bundle is self-contained, not a
                # dangling symlink once extracted elsewhere.
                real_syft_path = Path(syft_path).resolve()
                tar.add(real_syft_path, arcname="licenseguard/bin/syft")
                manifest.append(f"licenseguard/bin/syft (resolved from {syft_path})")
            else:
                manifest.append(
                    "SKIPPED: syft not found on PATH — install it (brew install "
                    "syft) before bundling, or the bundle will have no Docker "
                    "scanning capability"
                )

        manifest.append(
            "SKIPPED: scancode-toolkit — too many transitive dependencies to "
            "vendor here. Run `pip download scancode-toolkit -d wheels/` "
            "separately and copy wheels/ into the bundle if the target needs "
            "the --deep vendored-license pass."
        )
        manifest.append(
            "SKIPPED: vulnerability databases — not needed for license-only "
            "scanning (this tool does not do CVE scanning)."
        )

        manifest_bytes = "\n".join(manifest).encode()
        info = tarfile.TarInfo(name="licenseguard/MANIFEST.txt")
        info.size = len(manifest_bytes)
        tar.addfile(info, io.BytesIO(manifest_bytes))

    return manifest


_SYFT_SCHEMES = ("docker:", "registry:", "oci-dir:", "podman:")


def local_image_ref(image_ref: str) -> str:
    """Prefixes an image reference so syft only consults the local Docker
    daemon instead of pulling from a registry — used by --offline."""
    if image_ref.startswith(_SYFT_SCHEMES):
        return image_ref
    return f"docker:{image_ref}"


def check_local_image_exists(image_ref: str) -> None:
    if shutil.which("docker") is None:
        raise LicenseGuardError(
            "--offline requires the image to already be pulled locally via "
            "Docker, but the `docker` CLI was not found on PATH."
        )
    result = subprocess.run(
        ["docker", "image", "inspect", image_ref],
        capture_output=True,
        text=True,
    )
    if result.returncode != 0:
        raise LicenseGuardError(
            f"--offline: image {image_ref} is not present in the local Docker "
            f"daemon (`docker pull {image_ref}` first, while online, then "
            "re-run with --offline)."
        )
