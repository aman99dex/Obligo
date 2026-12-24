"""What happens when a registry answers badly: nothing wrong may be cached, and
nothing may go missing without a warning."""

import http.client
import json
from datetime import datetime

import pytest

from obligo.core.sbom import SBOM
from obligo.scanner import maven, process_list, registry, remote
from obligo.scanner.codebase import scan_codebase
from obligo.scanner.registry import LookupFailed

POM = b"<project><groupId>g</groupId><artifactId>a</artifactId><version>1.0</version>%s</project>"
MIT_POM = POM % b"<licenses><license><name>MIT</name></license></licenses>"


@pytest.fixture(autouse=True)
def _isolated_caches(tmp_path, monkeypatch):
    monkeypatch.setattr(registry, "_CACHE_PATH", tmp_path / "cache" / "licenses.json")
    monkeypatch.setattr(maven, "_POM_CACHE", tmp_path / "cache" / "pom")
    maven._published.cache_clear()
    yield
    maven._published.cache_clear()


def test_vague_answer_during_an_outage_is_not_cached(monkeypatch):
    key = ("npm", "a", "1")
    outage = True

    def fetch(url):
        if "registry.npmjs" in url:
            return b'{"license": "SEE LICENSE IN LICENSE.md", "dist": {}}'
        if outage:
            raise LookupFailed("deps.dev 503")
        return b'{"licenses": ["GPL-3.0"]}'

    monkeypatch.setattr(registry, "fetch", fetch)
    assert registry.resolve_licenses({key}) == ({}, {key})
    outage = False
    assert registry.resolve_licenses({key}) == ({key: "GPL-3.0"}, set())


@pytest.mark.parametrize("bad", [b"<html>login</html>", b"<project><groupId>g</gro"])
def test_a_page_that_is_not_a_pom_is_a_failure_and_is_not_cached(monkeypatch, bad):
    monkeypatch.setattr(maven, "fetch", lambda url: bad)
    with pytest.raises(LookupFailed):
        maven.maven_license("g:a", "1.0")
    monkeypatch.setattr(maven, "fetch", lambda url: MIT_POM)
    assert maven.maven_license("g:a", "1.0") == "MIT"


def test_a_damaged_pom_in_the_cache_is_fetched_again(monkeypatch):
    monkeypatch.setattr(maven, "fetch", lambda url: MIT_POM)
    maven.maven_license("g:a", "1.0")
    (cached,) = maven._POM_CACHE.rglob("*.pom")  # and no temporary file is left
    cached.write_bytes(MIT_POM[:40])
    maven._published.cache_clear()
    assert maven.maven_license("g:a", "1.0") == "MIT"


def test_a_connection_cut_halfway_is_a_failed_lookup(monkeypatch):
    class Cut:
        def __enter__(self):
            return self

        def __exit__(self, *_):
            pass

        def read(self, *_):
            raise http.client.IncompleteRead(b"{")

    monkeypatch.setattr(registry.urllib.request, "urlopen", lambda *_, **__: Cut())
    with pytest.raises(LookupFailed):
        registry.fetch("https://registry.npmjs.org/a")


@pytest.mark.parametrize("answer", [b"[" * 100_000, b"\xff\xfe\xfa", b"<html>"])
def test_unreadable_json_is_a_failed_lookup(monkeypatch, answer):
    monkeypatch.setattr(registry, "fetch", lambda url: answer)
    with pytest.raises(LookupFailed):
        registry.fetch_json("https://registry.npmjs.org/a")


def test_maven_dependency_missing_from_central_is_a_warning(tmp_path, monkeypatch):
    (tmp_path / "pom.xml").write_bytes(
        POM % b"<dependencies><dependency><groupId>io.confluent</groupId><artifactId>avro</artifactId>"
        b"<version>7.5.0</version></dependency></dependencies>"
    )  # fmt: skip
    monkeypatch.setattr(maven, "fetch", lambda url: None)
    monkeypatch.setattr(registry, "fetch", lambda url: None)
    sbom = scan_codebase(tmp_path)
    assert [p.name for p in sbom.packages] == ["io.confluent:avro"]
    assert any("io.confluent:avro:7.5.0" in w and "NOT scanned" in w for w in sbom.warnings)


def test_maven_offline_says_that_transitive_dependencies_are_missing(tmp_path):
    (tmp_path / "pom.xml").write_bytes(
        POM % b"<dependencies><dependency><groupId>x</groupId><artifactId>y</artifactId>"
        b"<version>1</version></dependency></dependencies>"
    )  # fmt: skip
    sbom = scan_codebase(tmp_path, online=False)
    assert any("transitive" in w for w in sbom.warnings)


def _fake_kubectl(monkeypatch, images):
    pods = {"items": [{"spec": {"containers": [{"image": i} for i in images]}}]}

    class Done:
        returncode, stdout, stderr = 0, json.dumps(pods), ""

    monkeypatch.setattr(process_list.shutil, "which", lambda _: "kubectl")
    monkeypatch.setattr(process_list.subprocess, "run", lambda *_, **__: Done)


def test_no_pods_is_a_warning_so_strict_can_fail(monkeypatch):
    _fake_kubectl(monkeypatch, [])
    assert any("nothing was scanned" in w for w in process_list.scan_k8s().warnings)


def test_warnings_of_each_image_reach_the_cluster_scan(monkeypatch):
    _fake_kubectl(monkeypatch, ["app:1"])
    monkeypatch.setattr(
        process_list,
        "scan_docker_image",
        lambda image, **_: SBOM(
            scan_target=image, scanned_at=datetime.now(), scanner="t", warnings=["no registry"]
        ),
    )
    assert process_list.scan_k8s().warnings == ["app:1: no registry"]


def test_unreadable_remote_manifest_is_a_warning(monkeypatch):
    answers = {"find ": "/srv/a/package.json\n", "cat ": "{not json"}
    monkeypatch.setattr(
        remote, "_run", lambda client, cmd: next(v for k, v in answers.items() if cmd.startswith(k))
    )
    warnings = []
    assert remote._remote_package_json_files(None, warnings) == []
    assert "/srv/a/package.json" in warnings[0]


def test_docker_failure_on_a_host_is_reported(monkeypatch):
    monkeypatch.setattr(
        remote, "_run_with_stderr", lambda *_: ("", "Cannot connect to the Docker daemon")
    )
    with pytest.raises(remote.DockerSkipped, match="NOT inspected"):
        remote._docker_images(None, "u")
