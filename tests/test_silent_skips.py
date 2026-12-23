"""Input that used to disappear without a trace, and names that must not leave
the machine. Everything here once produced a clean report or a leaked name."""

import json

import pytest

from obligo.scanner import codebase
from obligo.scanner.codebase import scan_codebase


@pytest.fixture
def scan(tmp_path, monkeypatch):
    """scan(files) -> (packages by name, warnings, names sent to a registry)"""

    def run(files):
        asked = []

        def registry(wanted):
            asked.extend(name for _, name, _ in wanted)
            return {}, set()

        monkeypatch.setattr(codebase, "resolve_licenses", registry)
        root = tmp_path / "repo"
        for name, content in files.items():
            path = root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            if not isinstance(content, (str, bytes)):
                content = json.dumps(content)
            path.write_bytes(content if isinstance(content, bytes) else content.encode())
        sbom = scan_codebase(root)
        return {p.name: p for p in sbom.packages}, sbom.warnings, asked

    return run


def test_requirements_includes_are_followed(scan):
    packages, warnings, _ = scan(
        {
            "requirements.txt": "-r requirements/base.txt\n-c constraints.txt\nflask\n",
            "requirements/base.txt": "-r ../requirements.txt\nPyMuPDF==1.24.0 \\\n    --hash=sha256:ab\n",
            "constraints.txt": "flask==3.0.0\nnever-installed==1.0\n",
        }
    )
    assert {n: p.version for n, p in packages.items()} == {"PyMuPDF": "1.24.0", "flask": "3.0.0"}
    assert warnings == []


def test_requirements_never_leave_the_scanned_directory(scan, tmp_path):
    (tmp_path / "secret.txt").write_text("outside==1.0\n")
    packages, warnings, _ = scan(
        {"requirements.txt": "-r ../secret.txt\n--requirement=gone.txt\n-r https://e.com/r.txt\n"}
    )
    assert packages == {}
    assert [w.rsplit(": ", 1)[1] for w in warnings] == [
        "../secret.txt is outside the scanned directory and was NOT read",
        "gone.txt does not exist",
        "https://e.com/r.txt is outside the scanned directory and was NOT read",
    ]


def test_requirements_from_git_urls_and_files_are_reported(scan):
    packages, warnings, asked = scan(
        {
            "requirements.txt": "git+https://github.com/x/gpl.git@v1\n"
            "foo @ https://e.com/foo-1.2.whl\n-e git+ssh://git@github.com/x/y#egg=named\n"
            "./vendored/bar-2.0-py3-none-any.whl\n-e .\n./local-directory\nhello world\n"
        }
    )
    assert {n: p.version for n, p in packages.items()} == {
        "gpl": None, "foo": None, "named": None, "bar": "2.0",
    }  # fmt: skip
    assert asked == []
    assert any("1 line(s) not understood" in w and "hello world" in w for w in warnings)


@pytest.mark.parametrize("encoding", ["utf-16", "utf-8-sig", "utf-32"])
def test_requirements_written_by_powershell(scan, encoding):
    packages, _, _ = scan({"requirements.txt": "PyMuPDF==1.24.0\r\n".encode(encoding)})
    assert packages["PyMuPDF"].version == "1.24.0"


def test_unreadable_encoding_is_a_warning(scan):
    _, warnings, _ = scan({"requirements.txt": "a==1\n".encode("utf-16-le")})
    assert any("NOT scanned" in w for w in warnings)


@pytest.mark.parametrize(
    ("name", "dev"),
    [
        ("requirements-docker.txt", False),
        ("requirements-latest.txt", False),
        ("requirements-dev.txt", True),
        ("dev-requirements.txt", True),
        ("requirements/test.txt", True),
        ("requirements/production.txt", False),
    ],
)
def test_which_requirements_files_are_development_only(scan, name, dev):
    packages, _, _ = scan({name: "PyMuPDF==1.24.0\n"})
    assert packages["PyMuPDF"].dev is dev


def test_npm_dev_optional_is_shipped(scan):
    entry = {"version": "1.0.0", "license": "GPL-3.0", "devOptional": True}
    lock = {"lockfileVersion": 3, "packages": {"": {}, "node_modules/g": entry}}
    assert scan({"package-lock.json": lock})[0]["g"].dev is False


def test_other_parsers_report_what_they_cannot_read(scan):
    packages, warnings, _ = scan(
        {
            "Pipfile.lock": {"default": {"g": {"git": "https://x/y", "ref": "abc"}}},
            "yarn.lock": '"broken@^1":\n  resolved "https://registry.yarnpkg.com/x"\n',
            "go.mod": "module m\nrequire (\n\tgithub.com/a/b master\n)\n",
            "Gemfile.lock": "PLUGIN SOURCE\n  specs:\n    plug (1.0)\n    strange line\n",
            "gradle.lockfile": "empty=\ngarbage=compileClasspath\n",
            "a/App.fsproj": '<Project><ItemGroup><PackageReference Include="F" Version="1.0.0"/>'
            "</ItemGroup></Project>",
            "a/Directory.Build.props": '<Project><ItemGroup><PackageReference Include="P" '
            'Version="2.0.0"/></ItemGroup></Project>',
        }
    )
    assert set(packages) == {"g", "plug", "F", "P"}
    for file in ("yarn.lock", "go.mod", "Gemfile.lock", "gradle.lockfile"):
        assert any(file in w and "1 line(s) not understood" in w for w in warnings), file


def test_pnpm_tarball_and_git_packages(scan):
    lock = """
lockfileVersion: '9.0'
packages:
  gpl@file:gpl-1.0.0.tgz:
    resolution: {tarball: 'file:gpl-1.0.0.tgz'}
    version: 1.0.0
  mine@file:packages/mine:
    resolution: {directory: packages/mine, type: directory}
  forked@https://codeload.github.com/a/forked/tar.gz/abc:
    resolution: {tarball: 'https://codeload.github.com/a/forked/tar.gz/abc'}
    version: 2.0.0
"""
    packages, _, asked = scan({"pnpm-lock.yaml": lock})
    assert {n: p.version for n, p in packages.items()} == {"gpl": "1.0.0", "forked": "2.0.0"}
    assert asked == []


NUGET_LOCK = {
    "dependencies": {
        "net8.0": {
            "Acme.Secret": {"type": "Direct", "resolved": "1.0.0"},
            "Newtonsoft.Json": {"type": "Direct", "resolved": "13.0.3"},
        }
    }
}
NUGET_SOURCES = (
    "<configuration><packageSources><add key='corp' value='https://nuget.corp/'/>"
    "<add key='nuget.org' value='https://api.nuget.org/v3/index.json'/></packageSources>"
)
PNPM = "packages:\n  /@acme/secret@1.0.0: {}\n  /lodash@4.17.21: {}\n"
YARN_BERRY = '__metadata:\n  version: 8\n\n"secret@npm:^1":\n  version: 1.0.0\n  resolution: "secret@npm:1.0.0"\n'


@pytest.mark.parametrize(
    ("files", "expected"),
    [
        ({"uv.lock": '[[package]]\nname="secret"\nversion="1"\nsource={git="https://g/x"}\n'}, []),
        (
            {"uv.lock": '[[package]]\nname="s"\nversion="1"\nsource={registry="https://pypi.org.corp/simple"}\n'},
            [],
        ),
        ({"pdm.lock": '[[package]]\nname="secret"\nversion="1"\ngit="https://g/x"\n'}, []),
        (
            {
                "pdm.lock": '[[package]]\nname="secret"\nversion="1"\n',
                "pyproject.toml": '[[tool.pdm.source]]\nurl="https://pypi.corp/simple"\nname="c"\n',
            },
            [],
        ),
        (
            {
                "Pipfile.lock": {
                    "_meta": {
                        "sources": [
                            {"name": "corp", "url": "https://pypi.corp/simple"},
                            {"name": "pypi", "url": "https://pypi.org/simple"},
                        ]
                    },
                    "default": {
                        "secret": {"version": "==1.0", "index": "corp"},
                        "unclear": {"version": "==1.0"},
                        "flask": {"version": "==3.0", "index": "pypi"},
                    },
                }
            },
            ["flask"],
        ),
        ({"requirements.txt": "--index-url https://pypi.corp/simple\nsecret==1.0\n"}, []),
        ({"requirements.txt": "--extra-index-url=https://pypi.corp/simple\nsecret==1.0\n"}, []),
        ({"requirements.txt": "--extra-index-url https://download.pytorch.org/whl/cpu\ntorch==2.0\n"}, ["torch"]),
        ({"requirements.txt": "-i https://pypi.tuna.tsinghua.edu.cn/simple\nflask==3\n"}, ["flask"]),
        # A folder of wheels in the checkout: what is in it is not public.
        (
            {"requirements.txt": "flask==3\nacme_secret==1.0\nother-lib==1\n", "wheels/other-lib-1.tar.gz": "",
             "requirements-dev.txt": "-f ./wheels\n", "wheels/acme_secret-1.0-py3-none-any.whl": ""},
            ["flask"],
        ),
        # A folder that is not there may hold anything.
        ({"requirements.txt": "-f ./wheels\nsecret==1.0\n"}, []),
        ({"requirements.txt": "-f ${WHEELS}\nsecret==1.0\n"}, []),
        ({"requirements.txt": "secret==1.0\n", "requirements-corp.txt": "-i https://pypi.corp/\n"}, []),
        ({"requirements.txt": "secret==1.0\n", "pip.conf": "[global]\nindex-url = https://p.corp/\n"}, []),
        ({"packages.lock.json": NUGET_LOCK, "nuget.config": NUGET_SOURCES + "</configuration>"}, []),
        (
            {
                "packages.lock.json": NUGET_LOCK,
                "nuget.config": NUGET_SOURCES + "<packageSourceMapping>"
                "<packageSource key='nuget.org'><package pattern='*'/></packageSource>"
                "<packageSource key='corp'><package pattern='Acme.*'/></packageSource>"
                "</packageSourceMapping></configuration>",
            },
            ["Newtonsoft.Json"],
        ),
        ({"pnpm-lock.yaml": PNPM, ".npmrc": "@acme:registry=https://npm.corp/\n"}, ["lodash"]),
        ({"pnpm-lock.yaml": PNPM, ".npmrc": "registry=${CORP}\n"}, []),
        ({"yarn.lock": YARN_BERRY, ".yarnrc.yml": 'npmRegistryServer: "https://npm.corp"\n'}, []),
        ({"yarn.lock": YARN_BERRY}, ["secret"]),
        (
            {"Gemfile.lock": "GEM\n  remote: https://gems.corp/\n  remote: https://rubygems.org/\n"
             "  specs:\n    secret (1.0)\n"},
            [],
        ),
    ],
)  # fmt: skip
def test_only_public_names_are_looked_up(scan, files, expected):
    packages, _, asked = scan(files)
    assert packages
    assert asked == expected


def test_goprivate_is_honoured(scan, monkeypatch):
    monkeypatch.setenv("GOPRIVATE", "github.com/acme,*.corp.example")
    lines = "github.com/acme/x v1.0.0\n\tgit.corp.example/y v1.0.0\n\tgithub.com/a/b v1.0.0\n"
    _, _, asked = scan({"go.mod": f"module m\nrequire (\n\t{lines})\n"})
    assert asked == ["github.com/a/b"]


def test_version_that_is_a_number_and_absurd_nesting(scan):
    entry = {"version": 1, "license": "GPL-3.0"}
    lock = {"lockfileVersion": 3, "packages": {"": {}, "node_modules/g": entry}}
    packages, warnings, _ = scan({"package-lock.json": lock, "x/package-lock.json": "[" * 200_000})
    assert packages["g"].version == "1"
    assert any("NOT scanned" in w for w in warnings)


def test_user_can_declare_a_mirror_public(scan, monkeypatch):
    files = {"requirements.txt": "-i https://mirror.corp/simple\nflask==3\n"}
    assert scan(files)[2] == []
    monkeypatch.setenv("OBLIGO_PUBLIC_HOSTS", "other.corp,mirror.corp")
    assert scan(files)[2] == ["flask"]
