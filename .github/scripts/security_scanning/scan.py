"""Run the pinned scanners and save normalized reports without source snippets."""

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
from email import message_from_binary_file
from pathlib import Path
from zipfile import ZipFile

from reports import (
    BLOCKING_SEVERITIES,
    SCANNERS,
    blocks_pull_request,
    location,
    save_report,
    severity,
)


def run(
    command: list[str],
    *,
    cwd: Path,
    accepted: tuple[int, ...] = (0,),
    env: dict | None = None,
) -> bytes:
    # Scanner stderr can include source or Git patch text. Keep it off the Actions log.
    result = subprocess.run(command, cwd=cwd, env=env, capture_output=True, check=False)
    if result.returncode not in accepted:
        raise ValueError(f"{command[0]} failed with exit code {result.returncode}")
    return result.stdout


def trivy(command: list[str], cwd: Path) -> dict:
    return json.loads(
        run(
            [
                "trivy",
                *command,
                "--format",
                "json",
                "--exit-code",
                "0",
                "--config",
                "/dev/null",
                "--ignorefile",
                "/dev/null",
            ],
            cwd=cwd,
        )
    )


def python_metadata(directory: Path):
    (wheel_path,) = directory.glob("*.whl")
    (sdist_path,) = directory.glob("*.tar.gz")
    with ZipFile(wheel_path) as archive:
        (entry,) = (
            name for name in archive.namelist() if name.endswith(".dist-info/METADATA")
        )
        with archive.open(entry) as metadata:
            wheel = message_from_binary_file(metadata)
    with tarfile.open(sdist_path) as archive:
        (entry,) = (
            member
            for member in archive
            if member.isfile()
            and member.name.count("/") == 1
            and member.name.endswith("/PKG-INFO")
        )
        with archive.extractfile(entry) as metadata:
            sdist = message_from_binary_file(metadata)
    for key in ("Name", "Version"):
        if not wheel[key] or wheel[key] != sdist[key]:
            raise ValueError(f"Built wheel and source distribution disagree on {key}")
    dynamic = {field.lower() for field in sdist.get_all("Dynamic", [])}
    metadata_version = tuple(
        int(part) for part in sdist.get("Metadata-Version", "2.2").split(".")
    )
    if (
        metadata_version >= (2, 2)
        and "requires-dist" not in dynamic
        and sorted(wheel.get_all("Requires-Dist", []))
        != sorted(sdist.get_all("Requires-Dist", []))
    ):
        raise ValueError(
            "Built wheel and source distribution disagree on runtime requirements"
        )
    return wheel


def python_sbom(project: Path, built, scratch: Path) -> Path:
    from packaging.requirements import Requirement
    from packaging.utils import canonicalize_name

    sbom = json.loads(
        run(
            [
                "uv",
                "export",
                "--frozen",
                "--no-default-groups",
                "--format",
                "cyclonedx1.5",
            ],
            cwd=project,
        )
    )
    root = sbom["metadata"]["component"]
    package = canonicalize_name(built["Name"])
    if canonicalize_name(root["name"]) != package:
        raise ValueError("Built wheel does not match the locked project's name")
    locked = {}
    for component in sbom["components"]:
        locked.setdefault(canonicalize_name(component["name"]), []).append(
            component["version"]
        )
    for value in built.get_all("Requires-Dist", []):
        requirement = Requirement(value)
        marker = str(requirement.marker or "")
        if re.search(r'\bextra\s*==\s*["\']', marker) and not re.search(
            r"\bor\b", marker
        ):
            continue
        if not any(
            requirement.specifier.contains(version, prereleases=True)
            for version in locked.get(canonicalize_name(requirement.name), [])
        ):
            raise ValueError(
                "Built wheel runtime requirements disagree with the lockfile"
            )
    root["version"] = built["Version"]
    root["purl"] = f"pkg:pypi/{package}@{built['Version']}"
    sbom["components"].append(root | {"bom-ref": f"built:{root['purl']}"})
    destination = scratch / "python.cdx.json"
    destination.write_text(json.dumps(sbom), encoding="utf-8")
    return destination


def package_findings(document: dict, target: str, anchor: str):
    for group in document.get("Results", []):
        for item in group.get("Vulnerabilities") or []:
            rating = severity(item["Severity"])
            fixes = [
                part.strip()
                for part in item.get("FixedVersion", "").split(",")
                if part.strip()
            ]
            if rating not in BLOCKING_SEVERITIES or not fixes:
                continue
            advisory = item["VulnerabilityID"]
            package = item["PkgName"]
            package_type = group["Type"]
            purl = (item.get("PkgIdentifier") or {}).get("PURL")
            if package_type in {"pip", "pipenv", "poetry", "python-pkg", "uv", "pypi"}:
                package_id = "pkg:pypi/" + re.sub(r"[-_.]+", "-", package).lower()
            elif purl:
                base, _, suffix = purl.partition("?")
                qualifiers = sorted(
                    part
                    for part in suffix.split("&")
                    if part and not part.startswith("arch=")
                )
                package_id = base.split("@", 1)[0]
                if qualifiers:
                    package_id += "?" + "&".join(qualifiers)
            else:
                package_id = f"{package_type}:{package}"
            yield {
                "rule_id": advisory,
                "advisory_id": advisory,
                "package_id": package_id,
                "installed_version": item["InstalledVersion"],
                "fixed_versions": fixes,
                "severity": rating,
                "message": f"{advisory} affects {package} {item['InstalledVersion']}.",
                "locations": [location(anchor)],
                "targets": [target],
                "rule": {
                    "title": item.get("Title"),
                    "description": item.get("Description"),
                    "reference": item.get("PrimaryURL"),
                    "cwes": item.get("CweIDs"),
                },
            }


def oci_blob(image: tarfile.TarFile, digest: str) -> dict:
    if not re.fullmatch(r"sha256:[0-9a-f]{64}", digest):
        raise ValueError("OCI descriptor has an invalid digest")
    member = image.getmember("blobs/" + digest.replace(":", "/"))
    if not member.isfile():
        raise ValueError("OCI descriptor is not stored as a file")
    with image.extractfile(member) as blob:
        contents = blob.read()
    if f"sha256:{hashlib.sha256(contents).hexdigest()}" != digest:
        raise ValueError("OCI blob digest does not match its descriptor")
    return json.loads(contents)


def oci_manifests(image: tarfile.TarFile, descriptors: list[dict]):
    for entry in descriptors:
        if (
            entry.get("annotations", {}).get("vnd.docker.reference.type")
            == "attestation-manifest"
        ):
            continue
        parts = entry.get("platform") or {}
        if parts.get("os") == "unknown" and parts.get("architecture") == "unknown":
            continue
        media_type = entry.get("mediaType", "")
        if media_type in {
            "application/vnd.oci.image.index.v1+json",
            "application/vnd.docker.distribution.manifest.list.v2+json",
        }:
            yield from oci_manifests(
                image, oci_blob(image, entry["digest"])["manifests"]
            )
            continue
        if not parts:
            manifest = oci_blob(image, entry["digest"])
            parts = oci_blob(image, manifest["config"]["digest"])
        yield parts, entry["digest"]


def oci_platforms(archive: Path) -> dict[str, str]:
    with tarfile.open(archive) as image, image.extractfile("index.json") as index:
        platforms = {}
        for parts, digest in oci_manifests(image, json.load(index)["manifests"]):
            platform = "/".join(
                parts[name]
                for name in ("os", "architecture", "variant")
                if parts.get(name)
            )
            if (
                not parts.get("os")
                or not parts.get("architecture")
                or platform in platforms
            ):
                raise ValueError(
                    "OCI index has missing or ambiguous runnable platform metadata"
                )
            platforms[platform] = digest
    if not platforms:
        raise ValueError("OCI archive has no runnable platform manifests")
    return platforms


def prepare_oci_layout(archive: Path, layout: Path) -> dict[str, str]:
    platforms = oci_platforms(archive)
    blobs = layout / "blobs" / "sha256"
    blobs.mkdir(parents=True)
    manifests = []
    with tarfile.open(archive) as image:
        for digest in platforms.values():
            manifest = oci_blob(image, digest)
            manifests.append(
                {
                    "digest": digest,
                    "mediaType": manifest.get(
                        "mediaType", "application/vnd.oci.image.manifest.v1+json"
                    ),
                    "size": image.getmember("blobs/" + digest.replace(":", "/")).size,
                }
            )
            required = [
                digest,
                manifest["config"]["digest"],
                *(layer["digest"] for layer in manifest["layers"]),
            ]
            for identifier in required:
                if not re.fullmatch(r"sha256:[0-9a-f]{64}", identifier):
                    raise ValueError("OCI descriptor has an invalid digest")
                target = blobs / identifier.removeprefix("sha256:")
                if target.exists():
                    continue
                member = image.getmember("blobs/" + identifier.replace(":", "/"))
                if not member.isfile():
                    raise ValueError("OCI descriptor is not stored as a file")
                with image.extractfile(member) as contents, target.open("wb") as output:
                    shutil.copyfileobj(contents, output)
    (layout / "oci-layout").write_text(
        '{"imageLayoutVersion":"1.0.0"}', encoding="utf-8"
    )
    (layout / "index.json").write_text(
        json.dumps({"schemaVersion": 2, "manifests": manifests}), encoding="utf-8"
    )
    return platforms


def image_findings(archive: Path, anchor: str, scratch: Path):
    layout = scratch / "image"
    for platform, digest in prepare_oci_layout(archive, layout).items():
        document = trivy(
            [
                "image",
                "--scanners",
                "vuln",
                "--severity",
                "HIGH,CRITICAL",
                "--ignore-unfixed",
                "--input",
                f"{layout}@{digest}",
            ],
            scratch,
        )
        yield from package_findings(document, platform, anchor)


def secret_findings(raw: list[dict]):
    for item in raw:
        if not re.fullmatch(r"[0-9a-f]{40,64}", item["Commit"]):
            raise ValueError("Gitleaks report is missing a valid commit")
        yield {
            "rule_id": item["RuleID"],
            "severity": "unscored",
            "message": "Potential credential in Git history. Review and rotate if valid.",
            "locations": [
                location(item["File"], item["StartLine"], item["StartColumn"])
            ],
            "commit": item["Commit"],
            "rule": {
                "title": "Potential credential in Git history",
                "remediation": "If the credential is real, revoke or rotate it and review its use.",
                "reference": "https://github.com/gitleaks/gitleaks#git",
            },
        }


def semgrep_findings(raw: dict):
    if raw.get("errors"):
        raise ValueError("Semgrep reported incomplete analysis")
    for item in raw["results"]:
        metadata = item["extra"].get("metadata", {})
        yield {
            "rule_id": item["check_id"],
            "severity": severity(item["extra"]["severity"]),
            "message": f"Semgrep security rule {item['check_id']} matched.",
            "locations": [
                location(item["path"], item["start"]["line"], item["start"]["col"])
            ],
            "rule": {
                "reference": metadata.get("shortlink") or metadata.get("source"),
                "cwes": metadata.get("cwe"),
                "precision": metadata.get("confidence"),
            },
        }


def zizmor_findings(raw: list[dict]):
    for item in raw:
        locations = []
        for entry in item["locations"]:
            path = entry["symbolic"]["key"]["Local"]["verbatim_path"]
            start = entry["concrete"]["location"]["start_point"]
            locations.append(location(path, start["row"] + 1, start["column"] + 1))
        yield {
            "rule_id": item["ident"],
            "severity": severity(item["determinations"]["severity"]),
            "message": item.get("desc")
            or f"GitHub Actions security rule {item['ident']} matched.",
            "locations": locations,
            "rule": {"description": item.get("desc"), "reference": item.get("url")},
        }


def iac_findings(raw: dict):
    for group in raw.get("Results", []):
        for item in group.get("Misconfigurations") or []:
            rating = severity(item["Severity"])
            if item.get("Status") != "FAIL" or rating not in BLOCKING_SEVERITIES:
                continue
            yield {
                "rule_id": item["ID"],
                "severity": rating,
                "message": item["Title"],
                "rule": {
                    "description": item.get("Description"),
                    "remediation": item.get("Resolution"),
                    "reference": item.get("PrimaryURL"),
                },
                "locations": [
                    location(
                        group["Target"],
                        item.get("CauseMetadata", {}).get("StartLine", 0),
                    )
                ],
            }


def scan(args, scratch: Path) -> list[dict]:
    source = args.source.resolve()
    project = (source / args.project).resolve()
    if not project.is_relative_to(source):
        raise ValueError("The project directory must be within the caller checkout")
    if args.scanner == "python-package":
        built = python_metadata(args.input)
        sbom = python_sbom(project, built, scratch)
        result = trivy(
            ["sbom", "--severity", "HIGH,CRITICAL", "--ignore-unfixed", str(sbom)],
            scratch,
        )
        anchor = (project / "pyproject.toml").relative_to(source).as_posix()
        return list(
            package_findings(
                result,
                f"Python wheel and source distribution ({built['Name']})",
                anchor,
            )
        )
    if args.scanner == "docker-image":
        anchor = (project / "Dockerfile").relative_to(source).as_posix()
        return list(image_findings(args.input / "image.tar", anchor, scratch))
    if args.scanner == "git-secrets":
        raw = scratch / "gitleaks.json"
        run(
            [
                "gitleaks",
                "git",
                "--redact=100",
                "--exit-code=10",
                "--report-format=json",
                "--report-path",
                str(raw),
                "--config",
                str(Path(__file__).with_name("gitleaks.toml")),
                "--log-opts=--diff-merges=first-parent HEAD",
                ".",
            ],
            cwd=source,
            accepted=(0, 10),
        )
        return list(secret_findings(json.loads(raw.read_text(encoding="utf-8")) or []))
    if args.scanner == "static-code":
        document = run(
            [
                "uvx",
                "--no-config",
                "--from",
                "semgrep==1.190.0",
                "semgrep",
                "scan",
                "--config",
                str(args.rules),
                "--json",
                "--metrics=off",
                "--disable-version-check",
                "--strict",
                ".",
            ],
            cwd=source,
            env=os.environ
            | {
                "SEMGREP_LOG_FILE": str(scratch / "semgrep.log"),
                "SEMGREP_SETTINGS_FILE": str(scratch / "semgrep-settings.yml"),
            },
        )
        return list(semgrep_findings(json.loads(document)))
    if args.scanner == "actions-security":
        document = run(
            [
                "uvx",
                "--no-config",
                "--from",
                "zizmor==1.34.0",
                "zizmor",
                "--offline",
                "--no-config",
                "--no-exit-codes",
                "--persona=auditor",
                "--format=json-v1",
                "--strict-collection",
                ".",
            ],
            cwd=source,
        )
        return list(zizmor_findings(json.loads(document)))
    raw = trivy(["config", "--severity", "HIGH,CRITICAL", "."], source)
    return list(iac_findings(raw))


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("scanner", choices=(*SCANNERS, "gate"))
    parser.add_argument("output", type=Path)
    parser.add_argument("--source", type=Path)
    parser.add_argument("--input", type=Path)
    parser.add_argument("--project", default=".")
    parser.add_argument("--rules", type=Path)
    parser.add_argument("--allow-docker-skip", action="store_true")
    args = parser.parse_args()
    if args.scanner == "gate":
        if blocks_pull_request(json.loads(args.output.read_text(encoding="utf-8"))):
            sys.exit("Security findings exceed the configured PR threshold")
        return
    if args.scanner == "docker-image" and args.allow_docker_skip:
        save_report(
            args.output,
            args.scanner,
            [],
            "Docker Hardened Images credentials are unavailable for this PR.",
        )
        return
    with tempfile.TemporaryDirectory() as temporary:
        findings = scan(args, Path(temporary))
    save_report(args.output, args.scanner, findings)


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError, KeyError, TypeError) as error:
        # Avoid printing malformed data from scanners or repository content.
        if type(error) is ValueError:
            sys.exit(str(error))
        sys.exit(f"Could not produce a security report ({type(error).__name__})")
