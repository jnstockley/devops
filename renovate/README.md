# Shared Renovate presets

Add the presets you want to `extends` in the consuming repository's root `renovate.json`. Start with the base preset, then add the policies that fit the repository. Give your self-hosted Renovate runner access to both the consuming repository and this preset repository.

## Import presets

Set a non-empty `assignees` list in the consuming repository's root `renovate.json`. Use GitHub usernames with access to that repository. Renovate treats the list as optional and defaults to no assignees. [Renovate assignee settings](https://docs.renovatebot.com/configuration-options/#assignees)

This example uses the base, GitHub Actions, Python, and combined Docker presets. Replace `your-github-username` with a repository maintainer's username.

```json
{
  "$schema": "https://docs.renovatebot.com/renovate-schema.json",
  "extends": [
    "github>jnstockley/devops//renovate/default",
    "github>jnstockley/devops//renovate/actions",
    "github>jnstockley/devops//renovate/python",
    "github>jnstockley/devops//renovate/docker"
  ],
  "assignees": [
    "your-github-username"
  ]
}
```

The `//` introduces a file path in `jnstockley/devops`, and Renovate adds the `.json` extension. The examples follow the default branch. To control when policy updates reach a consumer, append an existing release tag to each reference, for example `github>jnstockley/devops//renovate/default#v1.2.3` once that tag contains the preset. Preset-only changes land on the default branch. A pinned consumer receives them when it moves to a tag that contains those changes. [Renovate preset reference syntax](https://docs.renovatebot.com/config-presets/#github)

These imports configure update policy. Renovate still discovers dependencies through its usual managers. If the consuming repository uses an explicit `enabledManagers` list, include any managers it needs, including `custom.regex` for annotated workflow versions or `.opentofu-version`. [Renovate managers](https://docs.renovatebot.com/modules/manager/)

## Base

Import `github>jnstockley/devops//renovate/default`. [Preset file](default.json)

- Uses Renovate's recommended settings and abandonment reporting. Enables config migration PRs, defaults to manual merges, and caps ordinary open Renovate PRs at five.
- Adds dependency, Renovate, update-type, and applicable Docker labels. Vulnerability alerts get a security label and use manual merges without the normal release cooldown.
- Waits seven days for version updates with release timestamps from GitHub tags and releases, npm, PyPI, and the Terraform provider and module datasources. For Docker Hub, the base recognizes both unqualified names and explicit Docker Hub hosts. Timestamped tag updates wait seven days, with a three-day override for Compose services. Updates without timestamps can still be proposed.
- Separates minor and patch updates and groups GitHub Action minor and patch releases and matching pytest, pytest plugin, and Ruff updates.
- Schedules enabled lockfile maintenance for the first day of each month.

## GitHub Actions

Import `github>jnstockley/devops//renovate/actions`. [Preset file](actions.json)

Pins GitHub Actions and reusable workflows to full commit SHAs and uses three-part release versions in comments when possible. It also labels GitHub Actions updates and tracks `_VERSION` variables with Renovate annotations in workflow YAML. Add an annotation immediately above the variable declaration to opt that value in.

```yaml
env:
  # renovate: datasource=github-releases depName=gohugoio/hugo
  HUGO_VERSION: '0.155.0'
```

## Python

Import `github>jnstockley/devops//renovate/python`. [Preset file](python.json)

Labels Python dependency updates and enables PEP 621 lockfile maintenance for existing `uv.lock` and `pdm.lock` files. The maintenance schedule comes from the base. Normal dependency PRs can update their lockfile as part of the same change. [Renovate PEP 621 support](https://docs.renovatebot.com/modules/manager/pep621/)

Set the same seven-day cooldown in the consuming project's Python dependency manager so it also applies when the resolver selects transitive dependencies or refreshes the lockfile. For uv, add this to the project's `pyproject.toml`. [uv dependency cooldowns](https://docs.astral.sh/uv/concepts/resolution/#dependency-cooldowns)

```toml
[tool.uv]
exclude-newer = "7 days"
```

For other managers, use the equivalent option supported by the version that resolves dependencies in CI. PDM supports `strategy.exclude-newer` with `7d`, Poetry 2.4+ supports `solver.min-release-age` with `7`, and pip 26.1+ supports `--uploaded-prior-to=P7D`. Check that your package indexes supply upload timestamps and that the option applies during Renovate's lockfile refresh. [PDM locking](https://pdm-project.org/latest/usage/lockfile/#exclude-packages-newer-than-specific-date) · [Poetry settings](https://python-poetry.org/docs/configuration/#solvermin-release-age) · [pip cooldowns](https://pip.pypa.io/en/stable/user_guide/#filtering-by-upload-time)

## Docker

Import `github>jnstockley/devops//renovate/docker` to pin images in both Dockerfiles and Docker Compose to digests. This preset imports the two component presets below. Use the combined import once, or choose a component when you need only one. A tag pinned on the combined import also pins both component presets to that tag. The base preset supplies Docker labels and Docker Hub cooldowns. [Combined preset](docker.json) · [Renovate relative preset references](https://docs.renovatebot.com/config-presets/#relative-preset-references)

### Dockerfile images

Import `github>jnstockley/devops//renovate/docker/images`. [Preset file](docker/images.json)

Pins images detected by Renovate's Dockerfile manager to immutable digests. Use this for repositories that build with a Dockerfile.

### Docker Compose containers

Import `github>jnstockley/devops//renovate/docker/containers`. [Preset file](docker/containers.json)

Pins images in Compose service declarations to immutable digests.

## Home Assistant integrations

Import `github>jnstockley/devops//renovate/home-assistant`. [Preset file](home-assistant.json)

Enables the Home Assistant manifest manager and labels its updates. Use it for custom integrations that declare Python dependencies in the `requirements` field of `manifest.json`. Add the Python preset for separate Python project dependencies or the Dockerfile preset for add-on image dependencies. [Renovate manifest support](https://docs.renovatebot.com/modules/manager/homeassistant-manifest/)

## OpenTofu

Import `github>jnstockley/devops//renovate/opentofu`. [Preset file](opentofu.json)

Tracks the CLI version in `.opentofu-version` and looks up `required_version` constraints in `.tofu` files against OpenTofu releases. If an OpenTofu project keeps its constraints in `.tf` files, add a repository-level rule matching `terraform`, `required_version`, and the project's file paths, then set `overridePackageName` to `opentofu/opentofu`. [Renovate package name overrides](https://docs.renovatebot.com/configuration-options/#packagerulesoverridepackagename)

Provider lookups honor explicit source registries and matching lockfile entries. For providers without either, Renovate tries `registry.opentofu.org` first and falls back to `registry.terraform.io` when the first lookup finds no result. Module lookups use a single default, `registry.opentofu.org`. Specify a hostname in a module source to select another registry. [Renovate registry settings](https://docs.renovatebot.com/configuration-options/#registryurls)

The Terraform manager refreshes existing `.terraform.lock.hcl` files on the base schedule using the registries recorded in the lockfile. It also updates matching provider entries in dependency PRs. In mixed Terraform and OpenTofu repositories, use explicit source hostnames or local path-scoped rules for dependencies without locks. [Renovate Terraform manager](https://docs.renovatebot.com/modules/manager/terraform/)

## Automerge

Import `github>jnstockley/devops//renovate/automerge` after the other presets if you want Renovate to merge eligible PRs after checks pass. [Preset file](automerge.json)

Enables automerge for minor, patch, and digest/SHA updates that have a release timestamp. Updates without a timestamp require manual review across all datasources. Major updates, initial pins, scheduled lockfile maintenance, and the base's vulnerability alerts also require manual review. Use required CI checks on each target branch before opting in. [Renovate automerge behavior](https://docs.renovatebot.com/key-concepts/automerge/)

**Same Docker tag, new digest.** For example, `redis:8.0.0@sha256:aaa…` can change to `redis:8.0.0@sha256:bbb…` in a Dockerfile or Compose file. Renovate usually leaves the timestamp blank for this kind of digest update, so the PR needs a manual merge. [Digest release timestamps](https://docs.renovatebot.com/key-concepts/minimum-release-age/#digest-updates)

## Override settings in a consuming repository

Make changes in the consuming repository's root `renovate.json`. Renovate resolves `extends` in order, then applies the repository's own options. Scalar options such as `prConcurrentLimit` can be set directly. Mergeable options such as `addLabels` and `packageRules` accumulate. When multiple package rules match, use a local rule to override the shared rule's conflicting setting. [Renovate configuration precedence](https://docs.renovatebot.com/config-overview/#config-precedence)

This example sets a two-PR limit, schedules Python lockfile maintenance weekly, and keeps Compose updates manual while using the automerge preset for eligible updates elsewhere.

```json
{
  "$schema": "https://docs.renovatebot.com/renovate-schema.json",
  "extends": [
    "github>jnstockley/devops//renovate/default",
    "github>jnstockley/devops//renovate/python",
    "github>jnstockley/devops//renovate/docker",
    "github>jnstockley/devops//renovate/automerge"
  ],
  "assignees": [
    "your-github-username"
  ],
  "prConcurrentLimit": 2,
  "pep621": {
    "lockFileMaintenance": {
      "schedule": ["* 0-3 * * 1"]
    }
  },
  "packageRules": [
    {
      "matchManagers": ["docker-compose"],
      "automerge": false
    }
  ]
}
```

- To drop an optional policy, remove its entry from `extends`. For example, omitting the automerge preset leaves the base's manual-merge policy in effect.
- To opt out of an inherited package rule for specific dependencies, match them in a local rule and set the option directly. For example, set `pinDigests: false` for a Compose image that must retain only its tag, or set both `groupName` and `groupSlug` to `null` to remove grouping for a dependency.
- To override a cooldown defined by a package rule, add a matching local rule with your own `minimumReleaseAge`. Set it to `null` to clear the cooldown for those matches.
- Use `ignorePresets` to skip a named nested preset. For example, `"ignorePresets": ["group:monorepos"]` skips that built-in preset. The two grouping rules defined directly in this repository's base preset are controlled through local package rules. [Renovate ignorePresets](https://docs.renovatebot.com/configuration-options/#ignorepresets)

## Validate changes

The [Validate Renovate presets workflow](../.github/workflows/validate-renovate.yml) runs in this repository on PRs and pushes to `main` that touch the presets or their validation files. It can also be run manually. Biome checks syntax, duplicate keys, and two-space formatting, and Renovate validates each file with `--strict --no-global`. Both checks cover `.json` and `.jsonc` presets, including nested files.

Both extensions allow `//` and `/* ... */` comments. Biome rejects trailing commas. Existing `.json` imports can keep their paths when you add comments. Include the extension when importing a `.jsonc` preset, for example `github>jnstockley/devops//renovate/example.jsonc`. [Renovate preset formats](https://docs.renovatebot.com/config-presets/#github)

Run the same checks from the repository root with npm and the Renovate CLI installed. Match the Renovate version pinned in the validation workflow.

```sh
find renovate -type f \( -name '*.json' -o -name '*.jsonc' \) \
  -exec npm exec --yes --ignore-scripts --package=@biomejs/biome@2.6.12 -- \
    biome ci --config-path=.github/biome-renovate.json {} +

find renovate -type f \( -name '*.json' -o -name '*.jsonc' \) \
  -exec renovate-config-validator --strict --no-global {} +
```

To check a consuming repository's configuration, run `renovate-config-validator --strict --no-global renovate.json` from that repository's root. [Renovate config validation](https://docs.renovatebot.com/config-validation/)
