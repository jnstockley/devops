# Repository instructions

This repository provides reusable GitHub Actions workflows and shareable Renovate presets. Start with the guide for the area you are changing.

## Project map

- [Workflow guide](docs/workflows.md) and [publishing guide](docs/publishing.md) cover the reusable CI and Docker publishing workflows in `.github/workflows/`.
- [Security scanning guide](docs/security-scanning.md) covers the reusable scan and Code Scanning publisher workflows. Shared scan and report helpers live in `.github/scripts/security_scanning/`.
- [Renovate guide](renovate/README.md) covers shared consumer policy in `renovate/`. The root [`renovate.json`](renovate.json) controls updates for this repository.
- [Maintenance guide](docs/maintaining.md) covers branch checks, local Renovate policy, and releases. The [release script](.github/scripts/release-workflows.py) handles reusable workflow versioning.
- `tests/workflow-smoke/` is the Python and OCI smoke fixture. Regression tests for the fixture, publishing, security scanning, and releases live in `tests/workflow-smoke/tests/`.

## Compatibility and style

- Treat reusable workflow inputs, secrets, outputs, and preset paths as caller-facing interfaces. Update the relevant workflow, publishing, security scanning, or Renovate guide when changing consumer-facing behavior.
- Use two-space indentation in YAML, four spaces in Python, and lowercase kebab-case for workflow filenames and inputs. Pin third-party GitHub Actions to full commit SHAs and retain the version comments.
- Keep [PR smoke checks](.github/workflows/workflow-smoke.yml) and [preset validation](.github/workflows/validate-renovate.yml) read-only. Use test doubles for GitHub and registry calls that would publish.
- Name smoke test files `test_*.py` and test functions `test_*`. The fixture reports branch coverage without a minimum threshold.

## Validation

Run the checks relevant to the change from the repository root. For the smoke fixture, use Python 3.12 and match the uv version pinned in [`ci-cd.yml`](.github/workflows/ci-cd.yml) when reproducing hosted CI.

```bash
uv sync --project tests/workflow-smoke --locked --python 3.12
uv run --project tests/workflow-smoke --no-sync ruff check .
uv run --project tests/workflow-smoke --no-sync ruff format --check .
(
    cd tests/workflow-smoke
    uv run --no-sync python -m pytest -ra --strict-config --strict-markers --cov=src --cov-branch
    uv build --no-sources
)
```

For workflow changes, match the actionlint version in [`workflow-smoke.yml`](.github/workflows/workflow-smoke.yml). The current pin needs the narrow exception for GitHub's `concurrency.queue` field.

```bash
actionlint -ignore 'unexpected key "queue" for "concurrency" section' .github/workflows/*.yml
yamllint --strict .github/workflows .yamllint.yml tests/workflow-smoke/check-yaml.yml
```

For shared Renovate changes, run the [JSON lint, formatting, and Renovate checks](renovate/README.md#validate-changes). Pass the root `renovate.json` explicitly to Renovate's validator when changing this repository's own policy.

For documentation changes, verify links and examples against the files they describe.

## Pull requests

Use short, imperative commit subjects. Describe caller impact and checks run in the PR. The [`main` ruleset](.github/rulesets/main-smoke-check.json) requires an up-to-date branch and passing **Workflow smoke checks** and **Release label** checks. Apply at least one of `major`, `minor`, or `patch` using the [release instructions](docs/maintaining.md#release-a-workflow-version).
