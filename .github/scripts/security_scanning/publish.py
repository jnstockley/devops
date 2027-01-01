"""Validate same-run security reports and write the caller's consolidated SARIF."""

import argparse
import hashlib
import html
import json
import os
import re
import subprocess
import sys
from pathlib import Path
from urllib.parse import quote, urlsplit

from reports import SCANNERS, SEVERITIES, location

PACKAGE_SCANNERS = {"python-package", "docker-image"}
SCORES = {"critical": "9.8", "high": "8.0", "medium": "5.0", "low": "2.0"}
SARIF_LEVEL = {
    "critical": "error",
    "high": "error",
    "medium": "warning",
    "low": "note",
    "informational": "note",
    "unscored": "warning",
}


def load_reports(
    directory: Path, scanners: list[str], repo: str, run_id: str, sha: str
) -> list[dict]:
    if len(set(scanners)) != len(scanners) or set(scanners).difference(SCANNERS):
        raise ValueError("Invalid enabled scanner list")
    reports = []
    for scanner in scanners:
        path = directory / scanner / "report.json"
        if not path.is_file():
            raise ValueError(f"The {scanner} report is missing")
        report = json.loads(path.read_text(encoding="utf-8"))
        expected = (1, scanner, repo, run_id, sha)
        actual = tuple(
            report.get(key)
            for key in ("schema_version", "scanner", "repository", "run_id", "sha")
        )
        if actual != expected:
            raise ValueError(f"The {scanner} report has a mismatched identity")
        if report.get("status") != "completed" or not isinstance(
            report.get("findings"), list
        ):
            raise ValueError(f"The {scanner} report is incomplete")
        for finding in report["findings"]:
            if finding["severity"] not in SEVERITIES or not finding["locations"]:
                raise ValueError(f"The {scanner} report has an invalid finding")
            for item in finding["locations"]:
                location(item["path"], item.get("line", 0), item.get("column", 0))
        reports.append(report)
    return reports


def fingerprint(value) -> str:
    serialized = json.dumps(value, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(serialized.encode()).hexdigest()


def combine_packages(findings: list[dict]) -> dict[tuple, dict]:
    merged = {}
    for finding in findings:
        key = (
            finding["advisory_id"],
            finding["package_id"],
            finding["installed_version"],
        )
        if key not in merged:
            merged[key] = finding | {
                "targets": set(),
                "fixed_versions": set(),
                "target_fixes": {},
                "locations": [],
                "rule": {},
            }
        entry = merged[key]
        entry["targets"].update(finding["targets"])
        entry["fixed_versions"].update(finding["fixed_versions"])
        for target in finding["targets"]:
            entry["target_fixes"].setdefault(target, set()).update(
                finding["fixed_versions"]
            )
        for name, value in finding.get("rule", {}).items():
            if value:
                entry["rule"].setdefault(name, value)
        for item in finding["locations"]:
            if item not in entry["locations"]:
                entry["locations"].append(item)
        if finding["severity"] == "critical":
            entry["severity"] = "critical"
    return merged


def sarif_location(
    item: dict, source: Path, fallback: str | None, *, historical: bool
) -> dict:
    path = item["path"]
    candidate = source / path
    real_file = candidate.is_file() and candidate.resolve().is_relative_to(source)
    physical = {
        "artifactLocation": {
            "uri": quote(path if real_file or not fallback else fallback),
            "uriBaseId": "%SRCROOT%",
        }
    }
    if real_file and not historical and item.get("line"):
        physical["region"] = {"startLine": item["line"]}
        if item.get("column"):
            physical["region"]["startColumn"] = item["column"]
    return {"physicalLocation": physical}


def markdown_text(value: str) -> str:
    return re.sub(r"([\\`*_{}\[\]()#!|])", r"\\\1", html.escape(value, quote=False))


def reference_url(value: str | None) -> str | None:
    if not isinstance(value, str) or not value or re.search(r"[\s<>\x00-\x1f]", value):
        return None
    try:
        parts = urlsplit(value)
        if (
            parts.scheme == "https"
            and parts.hostname
            and not parts.username
            and not parts.password
        ):
            return value
    except ValueError:
        pass
    return None


def package_details(finding: dict) -> str:
    targets = ", ".join(sorted(finding["targets"]))
    fixed = ", ".join(sorted(finding["fixed_versions"]))
    return f"Affected targets: {targets}. Fixed versions: {fixed}."


def sarif_rule(rule_id: str, category: str, finding: dict) -> dict:
    metadata = finding.get("rule", {})
    rating = finding["severity"]
    title = metadata.get("title") or finding["message"]
    description = metadata.get("description") or title
    cwes = metadata.get("cwes") or []
    if isinstance(cwes, str):
        cwes = [cwes]
    tags = ["security", "vulnerability" if category == "packages" else category, rating]
    cwe_tags = {
        match[0]
        for entry in cwes
        if isinstance(entry, str) and (match := re.match(r"CWE-\d+\b", entry))
    }
    properties = {"tags": tags + sorted(cwe_tags)[:7]}
    if score := SCORES.get(rating):
        properties["security-severity"] = score
    precision = (metadata.get("precision") or "").lower()
    if precision in {"low", "medium", "high", "very-high"}:
        properties["precision"] = precision

    details = [description]
    if remediation := metadata.get("remediation"):
        details.append(remediation)
    markdown = [markdown_text(detail) for detail in details]
    if category == "packages":
        details.append(
            f"Installed version: {finding['installed_version']}. {package_details(finding)}"
        )
        rows = [
            "| Affected target | Installed version | Fixed versions |",
            "| --- | --- | --- |",
        ]
        for target, fixes in sorted(finding["target_fixes"].items()):
            cells = (target, finding["installed_version"], ", ".join(sorted(fixes)))
            rows.append("| " + " | ".join(markdown_text(cell) for cell in cells) + " |")
        markdown.append("\n".join(rows))
    reference = reference_url(metadata.get("reference"))
    if reference:
        markdown.append(f"[View advisory or rule documentation](<{reference}>)")
        details.append(reference)
    rule = {
        "id": rule_id,
        "name": finding["rule_id"][:255],
        "shortDescription": {"text": title[:1024]},
        "fullDescription": {"text": description[:1024]},
        "help": {"text": "\n\n".join(details), "markdown": "\n\n".join(markdown)},
        "properties": properties,
    }
    if reference:
        rule["helpUri"] = reference
    return rule


def sarif_run(category: str, entries: dict, source: Path, fallback: str | None) -> dict:
    rules = {}
    results = []
    for key, finding in sorted(entries.items()):
        rating = finding["severity"]
        rule_id = finding["rule_id"]
        if category == "packages":
            rule_id = f"{rule_id}/{fingerprint(key)[:16]}"
        if rule_id not in rules:
            rules[rule_id] = (len(rules), sarif_rule(rule_id, category, finding))
        rule_index, _ = rules[rule_id]
        message = finding["message"]
        historical = "commit" in finding
        if historical:
            original = finding["locations"][0]
            message += f" Historical location: {original['path']}:{original.get('line', 1)} at {finding['commit']}."
        if category == "packages":
            message += f" {package_details(finding)}"
        positions = [
            sarif_location(item, source, fallback, historical=historical)
            for item in finding["locations"]
        ]
        related = []
        links = []
        for index, (original, entry) in enumerate(
            zip(finding["locations"][1:], positions[1:]), 1
        ):
            if entry == positions[0] or entry["physicalLocation"]["artifactLocation"][
                "uri"
            ] != quote(original["path"]):
                continue
            label = original["path"]
            if original.get("line") and not historical:
                label += f":{original['line']}"
            links.append(f"- [{markdown_text(label)}]({index})")
            related.append(entry | {"id": index, "message": {"text": label}})
        result = {
            "ruleId": rule_id,
            "ruleIndex": rule_index,
            "level": SARIF_LEVEL[rating],
            "message": {"text": message},
            "locations": positions[:1],
        }
        if related:
            result["relatedLocations"] = related
            result["message"]["markdown"] = "\n\n".join(
                [markdown_text(message), "\n".join(links)]
            )
        # The upload action computes a source-content fingerprint for line-based alerts.
        if "region" not in positions[0]["physicalLocation"]:
            result["partialFingerprints"] = {
                "primaryLocationLineHash": fingerprint(key)
            }
        results.append(result)
    return {
        "automationDetails": {"id": f"shared-security/{category}/"},
        "originalUriBaseIds": {"%SRCROOT%": {"uri": source.as_uri() + "/"}},
        "tool": {
            "driver": {
                "name": f"Shared Security ({category})",
                "rules": [rule for _, rule in rules.values()],
            }
        },
        "results": results,
    }


def merge_reports(reports: list[dict], source: Path) -> dict:
    source = source.resolve()
    git = subprocess.run(
        ["git", "ls-files", "-z"], cwd=source, check=False, capture_output=True
    )
    tracked = (
        git.stdout.decode(errors="replace").split("\0") if git.returncode == 0 else []
    )
    fallback = next(
        (path for path in tracked if path and (source / path).is_file()), None
    )
    packages = []
    include_packages = False
    runs = []
    for report in sorted(reports, key=lambda item: item["scanner"]):
        scanner = report["scanner"]
        if scanner in PACKAGE_SCANNERS:
            include_packages = True
            packages.extend(report["findings"])
            continue
        entries = {}
        for finding in report["findings"]:
            positions = fingerprint(finding["locations"])
            key = (finding["rule_id"], finding.get("commit", ""), positions)
            entries.setdefault(key, finding)
        runs.append(sarif_run(scanner, entries, source, fallback))
    if include_packages:
        runs.append(sarif_run("packages", combine_packages(packages), source, fallback))
    return {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": runs,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("reports", type=Path)
    parser.add_argument("source", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    reports = load_reports(
        args.reports,
        json.loads(os.environ["ENABLED_SCANS"]),
        os.environ["GITHUB_REPOSITORY"],
        os.environ["GITHUB_RUN_ID"],
        os.environ["GITHUB_SHA"],
    )
    sarif = merge_reports(reports, args.source)
    args.output.write_text(json.dumps(sarif, indent=2) + "\n", encoding="utf-8")
    if summary := os.environ.get("GITHUB_STEP_SUMMARY"):
        count = sum(len(run["results"]) for run in sarif["runs"])
        with Path(summary).open("a", encoding="utf-8") as stream:
            print(
                f"### Security report\n\n{count} unique findings across {len(reports)} completed scans.",
                file=stream,
            )


if __name__ == "__main__":
    try:
        main()
    except (ValueError, KeyError, TypeError, OSError) as error:
        sys.exit(f"Could not consolidate security reports: {error}")
