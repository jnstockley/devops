# DevOps

Shared GitHub Actions workflows and Renovate presets for repositories that use Python, containers, or automated dependency updates.

## Shared GitHub Actions workflows

Use [CI](.github/workflows/ci-cd.yml) to lint and test Python projects, build Python distributions, and build multi-platform container images. Use [Docker publishing](.github/workflows/publish-docker.yml) to publish a built image to GHCR, Docker Hub, or both.

- [Workflow guide](docs/workflows.md) covers setup, inputs, secrets, and build outputs.
- [Publishing guide](docs/publishing.md) covers publishing to PyPI, GHCR, and Docker Hub from a consuming repository.
- [Security scanning guide](docs/security-scanning.md) covers six opt-in scanners, pull request reports, and publishing deduplicated findings to GitHub Code Scanning from `main`.

## Shared Renovate presets

Start with the shared base, then add policies for GitHub Actions, Python, Docker, Home Assistant integrations, or OpenTofu. The [combined Docker preset](renovate/README.md#docker) covers both Dockerfiles and Compose. Each is also available as a separate preset. Automerge is a separate opt-in. The [Renovate preset guide](renovate/README.md) shows how to import these presets and override their settings in a consuming repository.

Edit the [root Renovate config](renovate.json) to change how Renovate runs in this repository. Edit the files under [`renovate/`](renovate/) to change the shared presets.

## Maintain this repository

The [maintenance guide](docs/maintaining.md) covers GitHub setup, repository checks, and the local Renovate policy. See [AGENTS.md](AGENTS.md) for contribution conventions and local validation commands.

### Release a workflow version

The [release instructions](docs/maintaining.md#release-a-workflow-version) cover release labels, automatic version bumps, and manual releases.
