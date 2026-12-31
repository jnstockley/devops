# Shared GitHub Actions workflows

Use these workflows to lint and test a Python project, build a wheel and source distribution, and build a multi-platform Docker image. Lint, test, and build run in parallel. Publishing is optional and runs after CI succeeds.

| Workflow | Use it to |
| --- | --- |
| [`ci-cd.yml`](../.github/workflows/ci-cd.yml) | Run Python CI and produce Python and OCI artifacts. |
| [`publish-docker.yml`](../.github/workflows/publish-docker.yml) | Publish the OCI artifact to GHCR, Docker Hub, or both. |
| [PyPI and Docker publishing guide](publishing.md) | Add publishing to the consuming repository, including PyPI Trusted Publishing. |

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
| `build-python` | `true` | Build and upload a wheel and source distribution. |
| `build-docker` | `true` | Build and upload an OCI archive. |
| `artifact-retention-days` | `7` | Retention for both build artifacts, subject to the caller repository’s limit. |
| `dockerfile` | `Dockerfile` | Dockerfile path relative to the project directory. The build context is the project directory. |
| `docker-platforms` | `linux/amd64,linux/arm64` | Comma-separated build platforms. |
| `docker-hardened-images` | `false` | Sign in to `dhi.io` to pull base images. |

Ruff checks lint and formatting with Git ignore filtering disabled. ShellCheck and shfmt check tracked shell files, including supported extensionless scripts with a shebang. Yamllint checks tracked YAML files. Dockerfiles can use the `VERSION` build argument.

Map optional secrets explicitly under `jobs.ci.secrets`. Use `codecov-token` to upload coverage when the test command produces `coverage.xml`. For Docker Hardened Images, set `docker-hardened-images: true` and map `dhi-username` and a pull-only `dhi-token`. Fork and Dependabot PRs skip the Docker build when DHI authentication is enabled. Lint, tests, and any enabled Python build still run.

The workflow exposes `python-artifact-id`, `docker-artifact-id`, and `docker-version-tag` through `needs.ci.outputs`. Check the relevant artifact ID before publishing so disabled or skipped builds also skip deployment.

## Publish artifacts

Use the [publishing guide](publishing.md) to publish wheels and source distributions to PyPI or images to GHCR or Docker Hub. Publishing reuses the artifacts from the caller's CI job.
