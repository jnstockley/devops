"""Common format for transferring scanner results between jobs."""

import json
import os
from pathlib import Path, PurePosixPath

SCANNERS = (
    "python-package",
    "docker-image",
    "git-secrets",
    "static-code",
    "actions-security",
    "iac",
)
SEVERITIES = {"critical", "high", "medium", "low", "informational", "unscored"}
BLOCKING_SEVERITIES = {"critical", "high"}


def severity(value: str) -> str:
    value = value.lower()
    aliases = {
        "error": "high",
        "warning": "medium",
        "info": "low",
        "moderate": "medium",
        "unknown": "unscored",
        "note": "informational",
    }
    value = aliases.get(value, value)
    return value if value in SEVERITIES else "unscored"


def location(path: str, line: int = 0, column: int = 0) -> dict:
    relative = PurePosixPath(path)
    if relative.is_absolute() or not relative.parts or ".." in relative.parts:
        raise ValueError("Expected a repository-relative scanner location")
    result = {"path": relative.as_posix()}
    if line > 0:
        result["line"] = line
        if column > 0:
            result["column"] = column
    return result


def blocks_pull_request(report: dict) -> bool:
    return any(
        report["scanner"] == "git-secrets" or finding["severity"] in BLOCKING_SEVERITIES
        for finding in report["findings"]
    )


def save_report(
    path: Path, scanner: str, findings: list[dict], skip_reason: str = ""
) -> None:
    report = {
        "schema_version": 1,
        "scanner": scanner,
        "repository": os.environ["GITHUB_REPOSITORY"],
        "run_id": os.environ["GITHUB_RUN_ID"],
        "sha": os.environ["GITHUB_SHA"],
        "status": "skipped" if skip_reason else "completed",
        "findings": findings,
    }
    if skip_reason:
        report["skip_reason"] = skip_reason
    path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    if summary := os.environ.get("GITHUB_STEP_SUMMARY"):
        with Path(summary).open("a", encoding="utf-8") as stream:
            print(f"### {scanner}", file=stream)
            if skip_reason:
                print(f"\nSkipped — {skip_reason}", file=stream)
            else:
                print(
                    f"\n{len(findings)} findings. See the scanner report artifact.",
                    file=stream,
                )
                for level in sorted(SEVERITIES):
                    count = sum(finding["severity"] == level for finding in findings)
                    if count:
                        print(f"- {level.capitalize()} — {count}", file=stream)
