# Shared security scanning

Call [the scan workflow](../.github/workflows/security-scan.yml) on pull requests targeting `main` and pushes to `main`. All enabled scans are eligible to run in parallel. When the caller requests build scanning, it waits for the CI job and passes the same-run artifact IDs for the wheel, source distribution, and OCI archive.

Each scan writes a job summary and saves `report.json` in a `security-<scanner>-<run-attempt>` artifact. The [publisher](../.github/workflows/publish-security-reports.yml) runs after the scan group on pushes to `main`. It saves `security.sarif` in a `security-consolidated-<run-attempt>` artifact and uploads it to Code Scanning in the calling repository. The publisher uses `security-events: write` and grants `actions: read` for private repository compatibility. Private and internal repositories also need GitHub Code Security enabled. [GitHub SARIF upload](https://docs.github.com/en/code-security/how-tos/find-and-fix-code-vulnerabilities/integrate-with-existing-tools/upload-sarif-file)

## Enable scanners

Every scanner defaults to `false`. Individual and consolidated reports have seven days of artifact retention, subject to repository policy.

| Input | Coverage | Reported findings |
| --- | --- | --- |
| `scan-python-package` | Trivy checks the built wheel and source distribution metadata and base runtime dependencies from `uv.lock`, including transitive dependencies. | High and Critical with a known fixed version. |
| `scan-docker-image` | Trivy scans OS and application packages in each runnable platform of the built OCI archive. | High and Critical with a known fixed version. |
| `scan-git-secrets` | Gitleaks scans history reachable from the checked-out revision and writes redacted occurrence metadata. | All findings from the shipped rules. |
| `scan-static-code` | Semgrep CE scans with the pinned Python language security rules. | All levels from those rules. |
| `scan-actions-security` | zizmor checks workflows and composite actions with its offline audits. | All severity levels, including informational findings. |
| `scan-iac` | Trivy scans supported infrastructure files such as Dockerfiles, Kubernetes manifests, Helm charts, and Terraform-compatible configuration. | High and Critical misconfigurations. |

| Additional input | Default | When to set it |
| --- | --- | --- |
| `project-directory` | `.` | Match the CI project directory when build artifacts come from a subdirectory. Source, history, Actions, and IaC scans start at the repository root. |
| `python-artifact-id` | Empty | Pass `needs.ci.outputs.python-artifact-id` when `scan-python-package` is enabled. The artifact must contain one wheel and one source distribution for the same project. |
| `docker-artifact-id` | Empty | Pass `needs.ci.outputs.docker-artifact-id` when `scan-docker-image` is enabled. The artifact must contain `image.tar`. |
| `docker-artifact-skipped` | `false` | Set for a restricted fork or Dependabot PR when Docker Hardened Images authentication prevents the build. The scanner records skipped coverage if the artifact ID is empty. |
| `block-on-findings` | `false` | Enable the PR finding threshold described below. |

PR findings are report-only by default. Set `block-on-findings: true` to fail a PR scanner check after it saves its report when it finds a High or Critical issue or any potential secret. The policy includes existing findings in scanned code and history. Require the desired scanner checks in the `main` ruleset to make GitHub enforce the gate. Unexpected scanner errors or missing required build artifacts fail the check regardless of the findings setting. [Required status checks](https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/managing-rulesets/available-rules-for-rulesets#require-status-checks-to-pass-before-merging)

The publisher expects the scan call's result, `enabled-scans` JSON array, and each enabled scanner's `*-report-id` from the same run and revision. It stops on a failed scan or an incomplete report set. When every scanner is disabled, the run produces no SARIF upload.

Package findings with the same reported advisory ID, package identity, and installed version become one alert with all affected artifacts and image platforms. Different package versions and different advisory IDs remain distinct. Findings from the other scanners are deduplicated by rule and occurrence. Historical secret entries include the original commit and location, with credential values and source excerpts redacted.

## Read alerts in GitHub

Open **Security → Code scanning** in the calling repository after a successful push to `main`. Use severity and rule tags to filter the alert list. Alert details include rule descriptions, remediation, advisory or rule documentation, and CWE tags where the scanner provides them. For package alerts, the rule help shows affected artifacts or platforms alongside installed and fixed versions. When an alert has multiple source locations, its message links to the related locations GitHub can open. [GitHub SARIF alert fields](https://docs.github.com/en/code-security/reference/code-scanning/sarif-files/sarif-support)

Line-based findings use the upload action's source fingerprinting so GitHub can track them as lines move. Package and historical findings use the report's own stable fingerprints. Artifact-level locations point to a repository file such as `pyproject.toml` or `Dockerfile`. For pull requests, use the individual checks and report artifacts. GitHub's inline Code Scanning annotations require an analysis uploaded for the pull request. [GitHub alert tracking and source locations](https://docs.github.com/en/code-security/reference/code-scanning/sarif-files/sarif-support#source-file-locations)

## Example caller

Save this workflow in the consuming repository. Replace all instances of `SHARED_WORKFLOW_SHA` with the same full commit SHA or exact immutable workflow release tag. This example enables all six scans. The optional PR gate stays in report-only mode.

```yaml
---
name: Build and security scan

"on":
  pull_request:
    branches: [main]
    types: [opened, synchronize, reopened]
  push:
    branches: [main]

permissions:
  contents: read

jobs:
  ci:
    # yamllint disable-line rule:line-length
    uses: jnstockley/devops/.github/workflows/ci-cd.yml@SHARED_WORKFLOW_SHA

  scan:
    needs: ci
    if: ${{ !cancelled() }}
    # yamllint disable-line rule:line-length
    uses: jnstockley/devops/.github/workflows/security-scan.yml@SHARED_WORKFLOW_SHA
    with:
      scan-python-package: true
      scan-docker-image: true
      scan-git-secrets: true
      scan-static-code: true
      scan-actions-security: true
      scan-iac: true
      python-artifact-id: ${{ needs.ci.outputs.python-artifact-id }}
      docker-artifact-id: ${{ needs.ci.outputs.docker-artifact-id }}

  publish:
    needs: scan
    if: ${{ !cancelled() && github.event_name == 'push' && github.ref == 'refs/heads/main' }}
    permissions:
      actions: read
      contents: read
      security-events: write
    # yamllint disable-line rule:line-length
    uses: jnstockley/devops/.github/workflows/publish-security-reports.yml@SHARED_WORKFLOW_SHA
    with:
      scan-result: ${{ needs.scan.result }}
      enabled-scans: ${{ needs.scan.outputs.enabled-scans || '[]' }}
      python-package-report-id: ${{ needs.scan.outputs.python-package-report-id }}
      docker-image-report-id: ${{ needs.scan.outputs.docker-image-report-id }}
      git-secrets-report-id: ${{ needs.scan.outputs.git-secrets-report-id }}
      static-code-report-id: ${{ needs.scan.outputs.static-code-report-id }}
      actions-security-report-id: ${{ needs.scan.outputs.actions-security-report-id }}
      iac-report-id: ${{ needs.scan.outputs.iac-report-id }}
```

### Docker Hardened Images

Set `docker-hardened-images: true` on `ci` and map the DHI secrets as shown in the [CI guide](workflows.md#configure-ci). On the `scan` call, set `docker-artifact-skipped` using the same restriction as CI. If DHI is conditional in your caller, include that same condition here.

```yaml
docker-artifact-skipped: >-
  ${{ github.event_name == 'pull_request' &&
      (github.event.pull_request.head.repo.full_name != github.repository ||
       github.actor == 'dependabot[bot]') }}
```

### Source-only scanning

Use this caller when only source scanners are needed. This example enables Git history and static analysis. Add the other source scanner inputs and their matching report IDs to enable Actions or IaC scanning.

```yaml
---
name: Source security scan

"on":
  pull_request:
    branches: [main]
    types: [opened, synchronize, reopened]
  push:
    branches: [main]

permissions:
  contents: read

jobs:
  scan:
    # yamllint disable-line rule:line-length
    uses: jnstockley/devops/.github/workflows/security-scan.yml@SHARED_WORKFLOW_SHA
    with:
      scan-git-secrets: true
      scan-static-code: true

  publish:
    needs: scan
    if: ${{ !cancelled() && github.event_name == 'push' && github.ref == 'refs/heads/main' }}
    permissions:
      actions: read
      contents: read
      security-events: write
    # yamllint disable-line rule:line-length
    uses: jnstockley/devops/.github/workflows/publish-security-reports.yml@SHARED_WORKFLOW_SHA
    with:
      scan-result: ${{ needs.scan.result }}
      enabled-scans: ${{ needs.scan.outputs.enabled-scans || '[]' }}
      git-secrets-report-id: ${{ needs.scan.outputs.git-secrets-report-id }}
      static-code-report-id: ${{ needs.scan.outputs.static-code-report-id }}
```
