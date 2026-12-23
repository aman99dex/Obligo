"""A scanned project must not make Obligo touch anything outside it. Asking
Windows about //host/share is enough to send the user's credentials there."""

import io
import os
from pathlib import Path

import pytest

from obligo.errors import ObligoError
from obligo.paths import inside
from obligo.policy import load_policy
from obligo.scanner.codebase import scan_codebase

SHARE = "//attacker.invalid/share"
OUTSIDE = [
    f"{SHARE}/x",
    r"\\attacker.invalid\share\x",
    r"\\?\UNC\attacker.invalid\share\x",
    r"\\?\C:\Windows\win.ini",
    r"\\.\pipe\x",
    "/etc/passwd",
    r"\Windows\win.ini",
    r"C:\Windows\win.ini",
    "C:win.ini",
    "../outside.txt",
    "a/../../outside.txt",
    r"..\outside.txt",
]


@pytest.fixture
def touched(monkeypatch):
    """Every path handed to the operating system, as text."""
    seen = []

    def spy(module, name):
        real = getattr(module, name)

        def wrapper(path, *args, **kwargs):
            if not isinstance(path, int):
                seen.append(os.fspath(path))
            return real(path, *args, **kwargs)

        monkeypatch.setattr(module, name, wrapper)

    for name in ("stat", "lstat", "open", "scandir", "listdir"):
        spy(os, name)
    spy(io, "open")
    if os.name == "nt":
        import ntpath

        spy(ntpath, "_getfinalpathname")
    return seen


def _attacker(touched):
    return [p for p in touched if p.startswith((SHARE, "\\\\attacker", "\\\\?\\UNC"))]


def _link(link: Path, target: str, directory: bool = False) -> None:
    try:
        link.symlink_to(target, target_is_directory=directory)
    except OSError:
        pytest.skip("this account may not create symlinks")


@pytest.mark.parametrize("value", OUTSIDE)
def test_a_path_out_of_the_project_is_refused_before_it_is_touched(tmp_path, touched, value):
    root = tmp_path / "p"
    root.mkdir()
    touched.clear()
    assert inside(root, root, value) is None
    assert not [p for p in touched if "attacker" in p or "outside.txt" in p or "win.ini" in p]


def test_paths_inside(tmp_path):
    (tmp_path / "a").mkdir()
    real = Path(os.path.realpath(tmp_path))
    assert inside(tmp_path, tmp_path / "a", "../b/./c.txt") == real / "b" / "c.txt"
    assert inside(tmp_path, tmp_path / "a", r"..\b.txt") == real / "b.txt"
    assert inside(tmp_path, tmp_path) == real


def test_links_are_followed_only_inside(tmp_path, touched):
    root = tmp_path / "p"
    (root / "real" / "deep").mkdir(parents=True)
    _link(root / "good", "real/deep", directory=True)
    _link(root / "absolute", str(root / "real"), directory=True)
    _link(root / "out", "../elsewhere", directory=True)
    _link(root / "share", SHARE, directory=True)
    _link(root / "loop", "loop")
    real = Path(os.path.realpath(root))
    touched.clear()
    assert inside(root, root, "good/x") == real / "real" / "deep" / "x"
    assert inside(root, root, "absolute/x") == real / "real" / "x"
    # ".." is taken from where the link leads, as the system does.
    assert inside(root, root, "good/../y") == real / "real" / "y"
    for name in ("out", "share", "loop"):
        assert inside(root, root, f"{name}/x") is None
    assert not _attacker(touched)


@pytest.mark.skipif(os.name != "nt", reason="junctions exist on Windows only")
def test_junctions_count_as_links(tmp_path):
    import _winapi

    root, target = tmp_path / "p", tmp_path / "elsewhere"
    root.mkdir()
    target.mkdir()
    _winapi.CreateJunction(str(target), str(root / "j"))
    (target / "requirements.txt").write_text("leaked==1\n")
    assert inside(root, root, "j/x") is None
    assert scan_codebase(root, online=False).packages == []


@pytest.mark.parametrize("target", [f"{SHARE}/x", r"\\attacker.invalid\share\x"])
def test_files_naming_a_share_do_not_contact_it(tmp_path, touched, target):
    (tmp_path / "requirements.txt").write_text(f"-r {target}\n-c {target}\n-f {target}\nflask==1\n")
    (tmp_path / "pom.xml").write_text(
        "<project><artifactId>y</artifactId><parent><groupId>g</groupId><artifactId>p</artifactId>"
        f"<version>1</version><relativePath>{target}</relativePath></parent></project>"
    )
    sbom = scan_codebase(tmp_path, online=False)
    assert [p.name for p in sbom.packages] == ["flask"]
    assert any("outside the scanned directory" in w for w in sbom.warnings)
    assert not [p for p in touched if "attacker" in p]


def test_links_in_a_project_do_not_lead_out(tmp_path, touched):
    root = tmp_path / "p"
    (root / "web").mkdir(parents=True)
    for name in ("requirements.txt", "compose.yaml", ".npmrc", "web/Directory.Build.props"):
        _link(root / name, f"{SHARE}/{name}")
    _link(root / "src", f"{SHARE}/src", directory=True)
    _link(root / ".venv", f"{SHARE}/venv", directory=True)
    (root / "web" / "a.csproj").write_text(
        '<Project><ItemGroup><PackageReference Include="X" Version="1.0"/></ItemGroup></Project>'
    )
    touched.clear()
    sbom = scan_codebase(root, online=False)
    assert [p.name for p in sbom.packages] == ["X"]
    assert any("requirements.txt is a link out" in w for w in sbom.warnings)
    assert not _attacker(touched)


def test_links_inside_the_project_still_work(tmp_path):
    (tmp_path / "shared").mkdir()
    (tmp_path / "shared" / "base.txt").write_text("a==1\n")
    _link(tmp_path / "requirements.txt", "shared/base.txt")
    assert [p.name for p in scan_codebase(tmp_path, online=False).packages] == ["a"]


@pytest.mark.parametrize("rules_dir", [f"{SHARE}/rules", "../rules", "/etc/rules"])
def test_a_policy_found_in_the_project_cannot_point_out_of_it(tmp_path, touched, rules_dir):
    policy = tmp_path / ".obligo.yaml"
    policy.write_text(f"rules_dir: {rules_dir}\n")
    with pytest.raises(ObligoError, match="outside this directory"):
        load_policy(policy, trusted=False)
    assert not [p for p in touched if "attacker" in p]
    assert load_policy(policy).rules_dir  # named with --policy: the user's choice
