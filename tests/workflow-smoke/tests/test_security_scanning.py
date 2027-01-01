import hashlib
import importlib
import io
import json
from pathlib import Path
from tarfile import TarFile, TarInfo
from zipfile import ZipFile

import pytest

ROOT = Path(__file__).resolve().parents[3]
SCRIPTS = ROOT / ".github/scripts/security_scanning"
SCANNERS = (
    "python-package",
    "docker-image",
    "git-secrets",
    "static-code",
    "actions-security",
    "iac",
)


@pytest.fixture
def security(monkeypatch):
    monkeypatch.syspath_prepend(str(SCRIPTS))
    return [importlib.import_module(name) for name in ("reports", "scan", "publish")]


def test_workflows_have_parallel_opt_in_scans_and_main_only_publish():
    scan = (ROOT / ".github/workflows/security-scan.yml").read_text()
    publisher = (ROOT / ".github/workflows/publish-security-reports.yml").read_text()
    assert "needs:" not in scan
    for scanner in SCANNERS:
        assert (
            f"      scan-{scanner}:\n        type: boolean\n        default: false"
            in scan
        )
        assert f"      {scanner}-report-id:" in scan
    assert "security-events: write" not in scan
    assert "github.event_name == 'push' && github.ref == 'refs/heads/main'" in publisher
    assert "security-events: write" in publisher


def package_item(**changes):
    return {
        "VulnerabilityID": "CVE-2026-1234",
        "PkgName": "example",
        "InstalledVersion": "1.0",
        "FixedVersion": "1.1",
        "Severity": "HIGH",
    } | changes


def test_vulnerability_requires_high_or_critical_and_a_fixed_version(security):
    _, scan, _ = security
    document = {
        "Results": [
            {
                "Type": "pip",
                "Vulnerabilities": [
                    package_item(),
                    package_item(Severity="MEDIUM"),
                    package_item(Severity="CRITICAL", FixedVersion=""),
                ],
            }
        ]
    }
    findings = list(scan.package_findings(document, "python wheel", "pyproject.toml"))
    assert len(findings) == 1
    assert findings[0]["package_id"] == "pkg:pypi/example"
    assert findings[0]["fixed_versions"] == ["1.1"]


def test_package_identity_ignores_platform_arch_but_retains_distribution(security):
    _, scan, _ = security
    findings = []
    for arch, distro in (
        ("amd64", "debian-12"),
        ("arm64", "debian-12"),
        ("amd64", "debian-13"),
    ):
        item = package_item(
            PkgIdentifier={
                "PURL": f"pkg:deb/debian/example@1.0?arch={arch}&distro={distro}"
            }
        )
        document = {"Results": [{"Type": "debian", "Vulnerabilities": [item]}]}
        findings.extend(scan.package_findings(document, f"linux/{arch}", "Dockerfile"))
    assert findings[0]["package_id"] == findings[1]["package_id"]
    assert findings[0]["package_id"] != findings[2]["package_id"]


def test_secret_report_contains_only_allowlisted_metadata(security):
    _, scan, _ = security
    raw = [
        {
            "RuleID": "test-rule",
            "Commit": "a" * 40,
            "File": "deleted.txt",
            "StartLine": 2,
            "StartColumn": 5,
            "Match": "sensitive sentinel",
            "Secret": "sensitive sentinel",
            "Message": "sensitive sentinel",
        }
    ]
    (finding,) = scan.secret_findings(raw)
    assert "sensitive sentinel" not in json.dumps(finding)
    assert finding["severity"] == "unscored"
    assert finding["locations"] == [{"path": "deleted.txt", "line": 2, "column": 5}]


def test_zizmor_preserves_original_severity_and_drops_source_text(security):
    _, scan, _ = security
    raw = [
        {
            "ident": "test-rule",
            "determinations": {"severity": level},
            "locations": [
                {
                    "symbolic": {
                        "key": {
                            "Local": {"verbatim_path": "./.github/workflows/ci.yml"}
                        }
                    },
                    "concrete": {
                        "location": {"start_point": {"row": 0, "column": 2}},
                        "feature": "source sentinel",
                    },
                }
            ],
        }
        for level in ("Low", "Informational")
    ]
    findings = list(scan.zizmor_findings(raw))
    assert [item["severity"] for item in findings] == ["low", "informational"]
    assert findings[0]["locations"] == [
        {"path": ".github/workflows/ci.yml", "line": 1, "column": 3}
    ]
    assert "source sentinel" not in json.dumps(findings)


@pytest.mark.parametrize(
    ("scanner", "severity", "expected"),
    [
        ("static-code", "informational", False),
        ("iac", "high", True),
        ("git-secrets", "unscored", True),
        ("actions-security", "unscored", False),
    ],
)
def test_pr_blocking_policy(security, scanner, severity, expected):
    reports, _, _ = security
    assert (
        reports.blocks_pull_request(
            {"scanner": scanner, "findings": [{"severity": severity}]}
        )
        is expected
    )


def test_matching_package_findings_keep_every_target_and_distinct_versions(
    security, tmp_path
):
    _, scan, publish = security
    src = tmp_path / "project"
    src.mkdir()
    (src / "pyproject.toml").touch()
    (src / "Dockerfile").touch()
    python = list(
        scan.package_findings(
            {"Results": [{"Type": "pip", "Vulnerabilities": [package_item()]}]},
            "python wheel",
            "pyproject.toml",
        )
    )
    docker = list(
        scan.package_findings(
            {
                "Results": [
                    {
                        "Type": "python-pkg",
                        "Vulnerabilities": [
                            package_item(),
                            package_item(InstalledVersion="1.0.1"),
                        ],
                    }
                ]
            },
            "linux/arm64",
            "Dockerfile",
        )
    )
    sarif = publish.merge_reports(
        [
            {"scanner": "python-package", "findings": python},
            {"scanner": "docker-image", "findings": docker},
        ],
        src,
    )
    (package_run,) = sarif["runs"]
    assert len(package_run["results"]) == 2
    assert any(
        "python wheel" in result["message"]["text"]
        and "linux/arm64" in result["message"]["text"]
        for result in package_run["results"]
    )


def test_oci_enumerates_platforms_and_skips_attestations(security, tmp_path):
    _, scan, _ = security
    archive = tmp_path / "image.tar"
    descriptors = [
        {"digest": f"sha256:{index:064x}", "platform": {"os": os, "architecture": arch}}
        for index, (os, arch) in enumerate(
            (("linux", "amd64"), ("linux", "arm64"), ("unknown", "unknown"))
        )
    ]
    index_type = "application/vnd.oci.image.index.v1+json"
    nested = json.dumps({"manifests": descriptors}).encode()
    digest = hashlib.sha256(nested).hexdigest()
    payload = json.dumps(
        {"manifests": [{"mediaType": index_type, "digest": f"sha256:{digest}"}]}
    ).encode()
    with TarFile(archive, "w") as tar:
        member = TarInfo("index.json")
        member.size = len(payload)
        tar.addfile(member, io.BytesIO(payload))
        member = TarInfo(f"blobs/sha256/{digest}")
        member.size = len(nested)
        tar.addfile(member, io.BytesIO(nested))
    assert list(scan.oci_platforms(archive)) == ["linux/amd64", "linux/arm64"]


def test_python_metadata_compares_built_archives_and_uses_built_version(
    security, tmp_path
):
    _, scan, _ = security
    import tarfile

    metadata = b"Name: example\nVersion: 3.0\nRequires-Dist: runtime>=1\n"
    with ZipFile(tmp_path / "example.whl", "w") as wheel:
        wheel.writestr("example-3.0.dist-info/METADATA", metadata)
    with tarfile.open(tmp_path / "example.tar.gz", "w:gz") as sdist:
        member = TarInfo("example-3.0/PKG-INFO")
        member.size = len(metadata)
        sdist.addfile(member, io.BytesIO(metadata))
    built = scan.python_metadata(tmp_path)
    assert built["Version"] == "3.0"
    assert built.get_all("Requires-Dist") == ["runtime>=1"]


def test_publisher_rejects_foreign_or_missing_reports(security, tmp_path):
    _, _, publish = security
    with pytest.raises(ValueError, match="missing"):
        publish.load_reports(tmp_path, ["iac"], "repo/example", "100", "commit")
    path = tmp_path / "iac"
    path.mkdir()
    (path / "report.json").write_text(
        json.dumps(
            {
                "schema_version": 1,
                "scanner": "iac",
                "repository": "other/example",
                "run_id": "100",
                "sha": "commit",
                "status": "completed",
                "findings": [],
            }
        )
    )
    with pytest.raises(ValueError, match="identity"):
        publish.load_reports(tmp_path, ["iac"], "repo/example", "100", "commit")


def test_clean_scanner_emits_stable_empty_sarif_run(security, tmp_path):
    _, _, publish = security
    sarif = publish.merge_reports([{"scanner": "iac", "findings": []}], tmp_path)
    (run,) = sarif["runs"]
    assert run["automationDetails"]["id"] == "shared-security/iac/"
    assert run["results"] == []


def test_python_sbom_preserves_transitive_dependencies_and_checks_built_metadata(
    security, tmp_path, monkeypatch
):
    from email import message_from_bytes

    _, scan, _ = security
    inventory = {
        "metadata": {
            "component": {"name": "example", "bom-ref": "example@1", "version": "1"}
        },
        "components": [
            {"name": "runtime", "version": "2"},
            {"name": "transitive", "version": "8"},
        ],
    }
    monkeypatch.setattr(
        scan, "run", lambda *_args, **_kwargs: json.dumps(inventory).encode()
    )
    built = message_from_bytes(
        b"Name: example\nVersion: 3\nRequires-Dist: runtime>=2\n"
    )
    bom = json.loads(scan.python_sbom(tmp_path, built, tmp_path).read_text())
    assert bom["components"][-1]["purl"] == "pkg:pypi/example@3"
    assert bom["components"][-1]["bom-ref"] != bom["metadata"]["component"]["bom-ref"]
    assert {component["name"] for component in bom["components"]} == {
        "example",
        "runtime",
        "transitive",
    }
    built["Requires-Dist"] = 'missing; python_version >= "3.12"'
    with pytest.raises(ValueError, match="runtime requirements"):
        scan.python_sbom(tmp_path, built, tmp_path)


def test_oci_single_image_platform_comes_from_its_config(security, tmp_path):
    _, scan, _ = security
    archive = tmp_path / "image.tar"
    config = b'{"os":"linux","architecture":"arm64"}'
    config_digest = hashlib.sha256(config).hexdigest()
    manifest = json.dumps({"config": {"digest": f"sha256:{config_digest}"}}).encode()
    manifest_digest = hashlib.sha256(manifest).hexdigest()
    index = json.dumps(
        {"manifests": [{"digest": f"sha256:{manifest_digest}"}]}
    ).encode()
    with TarFile(archive, "w") as tar:
        for name, payload in (
            ("index.json", index),
            (f"blobs/sha256/{manifest_digest}", manifest),
            (f"blobs/sha256/{config_digest}", config),
        ):
            entry = TarInfo(name)
            entry.size = len(payload)
            tar.addfile(entry, io.BytesIO(payload))
    assert scan.oci_platforms(archive) == {"linux/arm64": f"sha256:{manifest_digest}"}


def test_oci_layout_retains_only_selected_runnable_manifests(security, tmp_path):
    _, scan, _ = security
    paths = {"oci-layout": b'{"imageLayoutVersion":"1.0.0"}'}

    def blob(value):
        payload = json.dumps(value).encode()
        digest = hashlib.sha256(payload).hexdigest()
        paths[f"blobs/sha256/{digest}"] = payload
        return {"digest": f"sha256:{digest}", "size": len(payload)}

    config = blob({"os": "linux", "architecture": "arm64"})
    layer = blob({"fixture": "layer bytes"})
    image = blob({"schemaVersion": 2, "config": config, "layers": [layer]})
    paths["index.json"] = json.dumps({"manifests": [image]}).encode()
    paths["unrelated"] = b"Do not extract"
    archive = tmp_path / "fixture.tar"
    with TarFile(archive, "w") as tar:
        for filename, payload in paths.items():
            member = TarInfo(filename)
            member.size = len(payload)
            tar.addfile(member, io.BytesIO(payload))
    layout = tmp_path / "layout"
    platforms = scan.prepare_oci_layout(archive, layout)
    assert platforms == {"linux/arm64": image["digest"]}
    assert not (layout / "unrelated").exists()
    assert (
        json.loads((layout / "index.json").read_text())["manifests"][0]["digest"]
        == image["digest"]
    )
    assert (
        layout / ("blobs/" + layer["digest"].replace(":", "/"))
    ).read_bytes() == b'{"fixture": "layer bytes"}'


def test_package_alert_has_native_rule_help_and_linked_locations(security, tmp_path):
    _, scan, publish = security
    for filename in ("Dockerfile", "pyproject.toml"):
        (tmp_path / filename).touch()
    advisory = "https://example.org/advisories/example"
    docker = scan.package_findings(
        {"Results": [{"Type": "pip", "Vulnerabilities": [package_item()]}]},
        "linux/arm64",
        "Dockerfile",
    )
    python = scan.package_findings(
        {
            "Results": [
                {
                    "Type": "pip",
                    "Vulnerabilities": [
                        package_item(
                            Title="Example dependency issue",
                            Description="The affected package mishandles input.",
                            PrimaryURL=advisory,
                            CweIDs=["CWE-20"],
                        )
                    ],
                }
            ]
        },
        "python wheel",
        "pyproject.toml",
    )
    (run,) = publish.merge_reports(
        [
            {"scanner": "docker-image", "findings": list(docker)},
            {"scanner": "python-package", "findings": list(python)},
        ],
        tmp_path,
    )["runs"]
    (rule,) = run["tool"]["driver"]["rules"]
    (result,) = run["results"]
    assert "Example dependency issue" in rule["shortDescription"]["text"]
    assert advisory in rule["help"]["markdown"]
    assert "CWE-20" in rule["properties"]["tags"]
    assert "python wheel" in rule["help"]["markdown"]
    assert "1.1" in rule["help"]["markdown"]
    assert result["ruleIndex"] == 0
    assert "[pyproject.toml](1)" in result["message"]["markdown"]
    assert result["relatedLocations"][0]["id"] == 1
    assert "primaryLocationLineHash" in result["partialFingerprints"]


def test_source_alert_uses_native_line_fingerprint_and_drops_match_text(
    security, tmp_path
):
    _, scan, publish = security
    (tmp_path / "module.py").write_text("value = 1\n")
    details = {
        "check_id": "python.rule",
        "path": "module.py",
        "start": {"line": 1, "col": 1},
        "extra": {
            "severity": "ERROR",
            "message": "match sentinel",
            "metadata": {
                "shortlink": "https://semgrep.dev/r/python-rule",
                "cwe": ["CWE-20: Improper Input Validation"],
                "confidence": "HIGH",
            },
        },
    }
    (run,) = publish.merge_reports(
        [
            {
                "scanner": "static-code",
                "findings": list(scan.semgrep_findings({"results": [details]})),
            },
        ],
        tmp_path,
    )["runs"]
    (result,) = run["results"]
    (rule,) = run["tool"]["driver"]["rules"]
    assert "match sentinel" not in json.dumps(run)
    assert "partialFingerprints" not in result
    assert result["locations"][0]["physicalLocation"]["region"]["startLine"] == 1
    assert "https://semgrep.dev/r/python-rule" in rule["help"]["markdown"]
    assert "CWE-20" in rule["properties"]["tags"]
