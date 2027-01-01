# Shared Security Scanning Implementation Plan

> **For agentic workers:** Use `superpowers:executing-plans` or `superpowers:subagent-driven-development` to implement this plan task by task. Check off steps as they are verified.

**Goal** — Run all enabled security scanners as a parallel group and publish a deduplicated report to the calling repository's Code Scanning on pushes to `main`.

**Architecture** — Call a read-only reusable workflow once after any required CI build artifacts become available. Each scanner writes its own report. A separate reusable workflow contains the single main-push job that verifies, deduplicates, and uploads those reports.

**Tech stack** — GitHub Actions, Python 3.12, SARIF 2.1.0, Trivy, Gitleaks, Semgrep CE, and zizmor.

**Spec** — [Shared security scanning design](../specs/2026-12-31-shared-security-scanning-design.md)

## Implementation status

The workflows and examples are implemented on the `shared-security-scanning` branch. Local verification passed with 36 tests, the Python fixture build, Ruff, actionlint, yamllint, scanner smoke runs, and SARIF schema validation. The security tests live together in [test_security_scanning.py](../../../tests/workflow-smoke/tests/test_security_scanning.py). The [caller guide](../../security-scanning.md) is the reference for using the workflows and reading the native GitHub alerts.

The remaining verification is a live GitHub Actions run in a Code Scanning-enabled repository. See the hosted checks in Task 4.

## Global constraints

- Keep the existing CI build and publishing interfaces. Reuse same-run artifact IDs, verify digests, and scan the built distributions and all runnable OCI platforms as data.
- Default all six scanner switches and `block-on-findings` to `false`. Use the reporting and PR blocking policies in the spec. PR checks apply their policy after saving their individual reports.
- Only a push to `refs/heads/main` can run the final job. Grant `security-events: write` to that job through its caller. Keep scanner jobs read-only and use `pull_request`, including for eligible fork PRs.
- Pin third-party Actions to full commit SHAs with version comments and pin scanner binaries and rule versions. Load shared scripts and rule configuration from a checkout of `job.workflow_repository` at `job.workflow_sha` in a separate directory. Disable checkout credential persistence. [Reusable workflow identity](https://docs.github.com/en/actions/reference/workflows-and-actions/contexts#example-usage-of-job-context-workflow-identity)

## Review focus

- A main-branch analysis can only replace the prior analysis when every enabled scanner completed and its report was validated. An explicitly skipped fork or Dependabot build must appear as lost coverage on the PR check.
- Re-running a failed job can produce reports from different attempts of the same run. Fetch by the successful jobs' artifact IDs and validate the run and revision rather than searching by filename.
- Same advisory and package with two different installed versions are two findings. Same tuple across platforms or the Python and Docker artifacts is one finding with every affected target.
- A deleted secret must leave a safe historical reference and must never appear as a credential or snippet in a persisted report. Verify GitHub's handling of history-only locations separately from the local SARIF tests.
- Finding exit codes and scanner failures must stay distinguishable. A PR can be report-only and still fail for missing coverage due to an unexpected error.

## Task 1 — Create the scan workflow and report contract

**Files** — Create `.github/workflows/security-scan.yml`, `.github/scripts/security_scanning/reports.py`, and `tests/workflow-smoke/tests/test_security_scanning.py`.

**Interfaces** — `security-scan.yml` accepts the six boolean inputs from the spec, `block-on-findings`, `project-directory` (default `.`), `python-artifact-id` and `docker-artifact-id` (strings, default empty), and `docker-artifact-skipped` (boolean, default `false`, permitted only on PRs for an explicitly restricted Docker build). Expose `enabled-scans` as a JSON array of the enabled scanner names and the respective immutable upload outputs as `python-package-report-id`, `docker-image-report-id`, `git-secrets-report-id`, `static-code-report-id`, `actions-security-report-id`, and `iac-report-id`. The small job that returns `enabled-scans` has no dependencies on the scanner jobs and is independent of them.

Each uploaded `report.json` is a normalized object with `schema_version: 1`, `scanner`, `repository`, `run_id`, `sha`, `status` (`completed` or `skipped`), `skip_reason` when skipped, and `findings`. Each finding has `rule_id`, `severity`, `message`, and repository-relative `locations`. Package findings add `advisory_id`, `package_id`, `installed_version`, `fixed_versions`, and `targets`. Secret findings carry `commit` and a redacted occurrence identity. Use a dedicated value for unscored findings and preserve informational severity separately.

- [x] Verify opt-in inputs, parallel scanner jobs, and the main-only publisher guard with `test_workflows_have_parallel_opt_in_scans_and_main_only_publish`.
- [x] Define the reusable workflow and report contract. Give every enabled scanner a stable check name. Download build artifacts by ID on artifact jobs and publish reports with explicit missing-file errors. Wire the caller example to wait for CI when artifact scans are configured. Let eligible scans run if unrelated CI checks fail and report any missing required artifact as a scan failure. A source-only call needs no CI dependency.
- [x] Pin and wire the scanner jobs from Task 2 before running the workflow entry-point checks. Verify the tests pass and the report IDs come from the scanner jobs that produced them.

## Task 2 — Implement scanners and PR check policy

**Files** — Modify `.github/workflows/security-scan.yml` and `.github/scripts/security_scanning/reports.py`. Create `.github/scripts/security_scanning/scan.py`, the shipped `.github/scripts/security_scanning/gitleaks.toml`, and the pinned Semgrep rules checkout, and `tests/workflow-smoke/tests/test_security_scanning.py`.

**Interfaces** — `scan.py` takes a scanner name and destination `report.json`, with `--source` for the caller checkout and `--input` for build artifacts. It writes validated report data after successful scanning or an explicitly allowed skip. The separate gate command reads the report and is only invoked for `pull_request` with `block-on-findings: true` after artifact upload. `reports.py` exposes `blocks_pull_request(report: dict) -> bool`.

- [x] Add fixture coverage for fixed-version and severity filtering, built Python metadata and transitive dependencies, nested and single-image OCI layouts, Gitleaks redaction, zizmor severity preservation, and the PR gate.
- [x] Add Trivy package adapters. Read the built wheel metadata and sdist metadata without extracting unchecked paths or executing artifacts. Audit the matching locked runtime dependency inventory, excluding default groups and optional extras, and include the root artifact identity. Audit each runnable OCI manifest by its digest in a temporary OCI layout, skipping attestations. Require a usable fixed version in addition to High or Critical severity. Add a fixture with a transitive dependency and one with a distinct package finding per architecture.
- [x] Add Gitleaks, Semgrep CE, zizmor, and Trivy config adapters. Scan Gitleaks history on the exact source revision with a full clone and store only allowlisted fields. Keep any raw scanner output in temporary storage and exclude snippets and raw credential fields from artifacts and logs. Preserve all severities from the enabled rules for Gitleaks, Semgrep, and zizmor. Filter IaC to High and Critical. Keep tool failures distinct from findings; enable the optional PR gate only after reports and job summaries are saved.
- [x] Run `uv run --project tests/workflow-smoke --no-sync pytest tests/workflow-smoke/tests/test_security_scanning.py -q` and verify all fixtures pass.

## Task 3 — Add the main-only final job

**Files** — Create `.github/workflows/publish-security-reports.yml`, `.github/scripts/security_scanning/publish.py`, and `tests/workflow-smoke/tests/test_security_scanning.py`.

**Interfaces** — The publisher takes `scan-result` from the caller's scan dependency, `enabled-scans`, and the six named report IDs from Task 1. `publish.py` exposes `merge_reports(reports: list[dict], source: Path) -> dict` returning a SARIF 2.1.0 log after validated report ingestion. The single publish job saves `security.sarif` to runner storage and as a workflow artifact before submitting it to the calling repository.

- [x] Verify the main-only guard, rejection of foreign or missing reports, package deduplication across targets, separate installed versions, and stable empty SARIF runs.
- [x] Guard both the caller job and the reusable publisher job on `push` to `refs/heads/main` and use the caller's scan dependency as the completion barrier. Use `!cancelled()` in the caller condition so a failed scan still reaches the final job, which fails with a coverage error and makes no upload. A successful all-off run exits without an upload. For successful scans, validate exactly one completed report for each enabled scanner against its immutable ID, repository, run, and commit. Reject incomplete coverage and schema failures before uploading.
- [x] Merge package findings by the advisory ID reported by Trivy, normalized package identity, and installed version. Preserve all targets and fixed versions, and keep other findings distinct by stable scanner rule and occurrence identity. Emit stable categories and fingerprints and use repository-relative anchors. Preserve original historical commit and path metadata where a historical location cannot be shown in the current tree. Save a clean SARIF run for successfully scanned categories with zero findings.
- [x] Use a full-SHA-pinned SARIF upload action with the caller checkout as its source path. Validate the workflow and run `uv run --project tests/workflow-smoke --no-sync pytest tests/workflow-smoke/tests/test_security_scanning.py -q`.

## Task 4 — Integrate release detection and document caller setup

**Files** — Update the README, project map, workflow, publishing, and maintenance guides. Modify `.github/scripts/release-workflows.py`, and `tests/workflow-smoke/tests/test_release_workflows.py`. Create `docs/security-scanning.md` with full caller examples. Extend `.github/workflows/workflow-smoke.yml` only if needed to cover the new read-only test entry point.

- [x] Add `test_release_tracks_security_workflows_and_shipped_helpers` to verify detection includes both reusable workflow paths and the shipped scanner helper directory. Run the release test file and confirm it fails for the missing release paths, then register the paths and verify the test passes.
- [x] Document a source-only PR/main example and a full example that runs CI first, passes the artifact IDs to one scan workflow call, and calls the publisher only on main pushes after the scan group. Include the optional required-check setup, DHI-restricted PR behavior, report retention, private repository Code Scanning requirements, and the effect of enabling or disabling scanners. Show `contents: read` for scan jobs and `security-events: write` for the publisher.
- [x] From the repository root, sync the smoke fixture with Python 3.12 and the pinned uv release. Run Ruff lint and formatting checks, the full smoke pytest suite with branch coverage, the fixture build, the pinned `actionlint` with the existing `concurrency.queue` exception, and strict `yamllint`. Verify relative documentation links and run `git diff --check`.
- [ ] In a Code Scanning-enabled test repository, check an opened PR, an updated PR, and a push to `main` with fixture findings. Check the Docker Hardened Images skip on eligible restricted PRs. Confirm that the publisher runs only on the push and that GitHub accepts historical-only and package findings in the caller. Push the fix for a fixture finding and check that the next analysis clears the alert.
