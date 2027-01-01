# Shared GitHub Actions workflows

Use these workflows to lint and test a Python project, build a wheel and source distribution, and build a multi-platform Docker image. Lint, test, and build run in parallel. Publishing is optional and runs after CI succeeds.

| Workflow | Use it to |
| --- | --- |
| [`ci-cd.yml`](../.github/workflows/ci-cd.yml) | Run Python CI and produce Python and OCI artifacts. |
| [`publish-docker.yml`](../.github/workflows/publish-docker.yml) | Publish the OCI artifact to GHCR, Docker Hub, or both. |
| [`security-scan.yml`](../.github/workflows/security-scan.yml) | Run opt-in security scans for source, Git history, workflows, infrastructure, and build artifacts. |
| [`publish-security-reports.yml`](../.github/workflows/publish-security-reports.yml) | Publish a consolidated report to the calling repository's Code Scanning on pushes to `main`. |

## Start with CI

1. In the consuming repository, commit a `pyproject.toml` and `uv.lock` with Ruff, pytest, and pytest-cov in the default dependency groups. For Python packaging, the project must support setting its version via `uv version`. For Docker builds, include a `Dockerfile`.
2. Save the example below as `.github/workflows/ci-cd.yml`. Replace `SHARED_WORKFLOW_SHA` with the full commit SHA of a published workflow version, or use an exact immutable release tag.
3. Open a pull request and check the lint, test, and build jobs. Download the build artifacts from that workflow run. When you’re ready to publish, use the [publishing guide](publishing.md).

```yaml
---
name: Python CI

"on":
  pull_request:
  push:
    branches: [main]

permissions:
  contents: read

jobs:
  ci:
    uses: jnstockley/devops/.github/workflows/ci-cd.yml@SHARED_WORKFLOW_SHA
```

The public shared repository supports public and private consuming repositories across owners. The consumer’s GitHub Actions policy must allow the shared workflow and the actions it calls. [GitHub reusable workflow access](https://docs.github.com/en/actions/reference/workflows-and-actions/reusing-workflow-configurations#access-to-reusable-workflows)

## Configure CI

Add inputs under `jobs.ci.with`. For a package-only build, set `build-docker: false`. For an image-only build, set `build-python: false`. Both options keep Python lint and tests enabled.

| Input | Default | What it controls |
| --- | --- | --- |
| `project-directory` | `.` | Path from the caller repository root to the project. Tests and packaging run here. |
| `python-version` | Version discovery | An explicit version selects the interpreter for uv even when the project has a different `.python-version`. |
| `lint-command` | Ruff, ShellCheck, shfmt, and yamllint | The default runs from the checkout root. A replacement command starts in `project-directory`. |
| `test-command` | pytest with branch coverage | Uses pytest discovery, strict config and markers, and coverage for `src`. Writes `coverage.xml` and `junit.xml` in the project directory. |
| `test-env` | `{}` | JSON object mapping environment variable names to strings for the test command. |
| `build-python` | `true` | Build and upload a wheel and source distribution. |
| `build-docker` | `true` | Build and upload an OCI archive. |
| `artifact-retention-days` | `7` | Retention for both build artifacts, subject to the caller repository’s limit. |
| `dockerfile` | `Dockerfile` | Dockerfile path relative to the project directory. The build context is the project directory. |
| `docker-platforms` | `linux/amd64,linux/arm64` | Comma-separated build platforms. |
| `docker-hardened-images` | `false` | Sign in to `dhi.io` to pull base images. |

Ruff checks lint and formatting with Git ignore filtering disabled. ShellCheck and shfmt check tracked shell files, including supported extensionless scripts with a shebang. Yamllint checks tracked YAML files. Dockerfiles can use the `VERSION` build argument.

Map optional secrets explicitly under `jobs.ci.secrets`. Use `codecov-token` to upload coverage when the test command produces `coverage.xml`. For Docker Hardened Images, set `docker-hardened-images: true` and map `dhi-username` and a pull-only `dhi-token`. Fork and Dependabot PRs skip the Docker build when DHI authentication is enabled. Lint, tests, and any enabled Python build still run.

The workflow exposes `python-artifact-id`, `docker-artifact-id`, and `docker-version-tag` through `needs.ci.outputs`. Check the relevant artifact ID before publishing so disabled or skipped builds also skip deployment.

### Set test environment variables

Use `test-env` for ordinary values and `test-secret-env` for secrets. Both accept
JSON objects with string values. The test command receives both maps, and a
secret takes precedence when the same name appears in both. Use `toJSON` when
building a map from existing GitHub secrets so quotation marks and newlines in
the values are escaped. Keep credentials in the secret map so the test step
can mask their values.

```yaml
jobs:
  ci:
    uses: jnstockley/devops/.github/workflows/ci-cd.yml@SHARED_WORKFLOW_SHA
    with:
      test-env: '{"DATABASE_URL":"sqlite:///test.db","LOG_LEVEL":"debug"}'
    secrets:
      test-secret-env: >-
        ${{ format('{{"API_KEY":{0}}}', toJSON(secrets.API_KEY || '')) }}
```

## Publish artifacts

Use the [publishing guide](publishing.md) to publish wheels and source distributions to PyPI or images to GHCR or Docker Hub. Publishing reuses the artifacts from the caller's CI job.

## Scan source and build artifacts

Use the [security scanning guide](security-scanning.md) to enable individual scanners. The build scanners consume `python-artifact-id` and `docker-artifact-id` from the same CI run. The guide also shows a source-only caller with no CI dependency.
