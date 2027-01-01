# Maintain this repository

## Set up GitHub

1. Push the initial files to `main` and make sure `main` is the default branch. Create the PR labels `major`, `minor`, and `patch` if they are missing.
2. Open a labeled test PR and confirm **Workflow smoke checks** and **Release label** appear and pass. Import [`main-smoke-check.json`](../.github/rulesets/main-smoke-check.json) under **Settings → Rulesets → New ruleset → Import a ruleset**. The ruleset requires a PR, both checks, and a branch that is up to date with `main`. [Import a GitHub ruleset](https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/managing-rulesets/managing-rulesets-for-a-repository#importing-a-ruleset)
3. Install the [Mend Renovate GitHub App](https://github.com/apps/renovate) for this repository after the ruleset is active. For local checks and contribution conventions, see [`AGENTS.md`](../AGENTS.md).

The read-only [smoke workflow](../.github/workflows/workflow-smoke.yml) runs on PRs, including Renovate PRs. It checks workflow syntax, runs lint and tests, installs the built wheel, checks the source archive, and verifies the AMD64 and ARM64 manifests and their digest after an OCI copy. Tests exercise the Docker publisher and release script with test doubles. [Security scan tests](../tests/workflow-smoke/tests/test_security_scanning.py) cover the workflow guards, report normalization, OCI layouts, filtering, redaction, and SARIF consolidation. Authenticated publishing and integrations require separate verification.

The read-only [Renovate validation workflow](../.github/workflows/validate-renovate.yml) runs Biome and the Renovate config validator on the shared presets, including the combined Docker preset and its two components. See the [Renovate guide](../renovate/README.md#validate-changes) for the local commands.

## Verify security scanning releases

Use the [caller examples](security-scanning.md#example-caller) in a Code Scanning-enabled test repository when validating a security workflow release. Check that opening and updating a PR targeting `main` saves individual reports. Check that a push to `main` runs the publisher after all enabled scans and associates the SARIF results with the pushed commit. After removing a fixture finding, repeat the main-branch scan to verify the alert clears. The local suite verifies SARIF generation and report handling without contacting Code Scanning.

## Renovate policy for this repository

[`renovate.json`](../renovate.json) waits for a verifiable dependency release timestamp at least seven days old. Eligible minor, patch, and digest PRs can automerge when both required checks pass on an up-to-date branch. Renovate proposes patches separately so a `0.x` minor update awaiting review does not hold back an eligible patch.

A dependency’s major updates, minor updates while on `0.x`, and same-tag GitHub Action digest changes require a manual merge. An upstream tag can move after its original release timestamp, so that timestamp cannot establish the age of a new action SHA. The smoke fixture also uses a seven-day cutoff for uv dependency resolution.

Renovate applies `dependencies`, `renovate`, and `renovate::<updateType>` labels where applicable, along with `github_actions` or `python` for those categories. Vulnerability alerts get `renovate::security`. Minor, patch, and digest dependency PRs receive the workflow release label `patch`. Add a release label manually to PRs without one.

## Release a workflow version

Enable **Settings → General → Releases → Enable release immutability**. The workflow files ship in the tagged commit, and GitHub locks that tag when the release is published. [GitHub immutable releases](https://docs.github.com/en/code-security/concepts/supply-chain-security/immutable-releases)

For the first release, go to **Actions → Release workflows → Run workflow**, select `main`, and enter an exact version such as `v1.0.0`. Use that same option whenever you want to select the new version yourself.

Every PR to `main` needs at least one release label. These examples start from `v1.1.1`.

| Label | Use for | Next version |
| --- | --- | --- |
| `major` | Changes that break callers | `v2.0.0` |
| `minor` | Backward-compatible features | `v1.2.0` |
| `patch` | Fixes, compatible dependency updates, and internal work | `v1.1.2` |

After the first release, a push to `main` checks for changes to reusable workflows and their shipped security scanning helpers since the latest stable release. The [release script](../.github/scripts/release-workflows.py) uses the labels that were present when those PRs merged. If several changes are pending, it applies one bump using the highest label. Internal-only changes, such as the smoke fixture or documentation, produce no release.

If GitHub has yet to return the merged PR or its timeline, rerun the failed job or dispatch **Release workflows** with the tag blank. If a reusable workflow change reached `main` without a labeled PR, enter an exact newer tag to release it manually. To review release notes first, create a GitHub release draft from the intended commit on `main` and publish it when ready.
