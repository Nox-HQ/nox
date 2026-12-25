# Plugin Marketplace

Nox plugins live as independent binaries published to GitHub Releases.
The marketplace is a single JSON index file that nox consumes — no
SaaS, no auth, no registry server. Operators add the index URL once;
the index is just a static file in a git repo.

## Default registry

The first nox CLI invocation auto-adds the official registry source:

```
name: official
url:  https://raw.githubusercontent.com/nox-hq/registry/main/index.json
```

Operators don't need to run `nox registry add` for the official set.
List or remove with `nox registry list` / `nox registry remove official`.

## How an operator installs a plugin

### Project-level manifest (recommended)

Declare required plugins in `.nox.yaml` the same way you'd list deps
in `package.json` or `Gemfile`. Anyone cloning the project gets the
right plugins automatically; first `nox scan` resolves+installs the
list.

```yaml
# .nox.yaml
plugins:
  required:
    - nox/reachability@>=0.5
    - nox/ai-eval
    - nox/taint-analysis
  registries:
    # Used only by `nox install --project-registries`, for that install.
    # `nox scan` never uses them, and they are never saved; add a
    # registry you trust with `nox registry add`.
    - acme=https://registry.acme.internal/nox/index.json
  # Optional: opt out of scan-time auto-install. Default true.
  # auto_install: false
```

Manual install / refresh:

```bash
nox install         # reads .nox.yaml, resolves+installs all required plugins
```

Auto-install on scan: every `nox scan` checks the manifest and
installs missing entries silently. Operators bypass with
`nox scan --no-auto-install` or by setting `auto_install: false`.

### Working with plugins directly (no manifest)

These commands address a plugin by name and do not consult `.nox.yaml`.
Installing a plugin does not by itself make it participate in `nox scan` — it
has to be listed under `plugins.required` for that, so that a scan's results do
not depend on what happens to be installed on the machine. `nox plugin list`
reports which installed plugins are active in the current directory.

```bash
nox plugin search ai
nox plugin info nox/ai-eval
nox plugin install nox/ai-eval
nox plugin call ai-eval ai_eval endpoint=http://localhost:8080/chat
```

## How a plugin author publishes

Every plugin is its own GitHub repo. The recommended layout:

```
nox-plugin-<name>/
  plugin.yaml        # name, version, track, tools
  main.go            # plugin entrypoint (uses sdk)
  Makefile           # build target produces the platform binary
  .github/workflows/ # release workflow → GitHub Releases
```

### Per-plugin release workflow

A typical release pipeline:

1. Tag the plugin repo: `git tag v0.2.0 && git push --tags`.
2. CI builds binaries for `linux/amd64`, `linux/arm64`, `darwin/amd64`,
   `darwin/arm64`, and `windows/amd64`. Use GoReleaser or a hand-rolled
   matrix; either works as long as artifacts land at predictable URLs.
3. CI publishes a GitHub Release tagged `v0.2.0` with each binary
   archived as `nox-plugin-<name>_<version>_<os>_<arch>.tar.gz` (Windows:
   `.zip`).
4. CI generates a registry index entry and opens a PR against the
   official registry repo (or the operator's private registry).

### Generating the index entry

The `nox plugin entry` subcommand produces a valid JSON entry from
`plugin.yaml` plus the version + repo slug:

```bash
cd path/to/nox-plugin-foo
nox plugin entry --version 0.2.0 --output entry.json
```

The output is a single `PluginEntry`. For a plugin's **first** release, open
a PR against [`nox-hq/registry`](https://github.com/nox-hq/registry) adding it
to `index.json`'s `plugins` array, with the description, track and maintainers
written by hand, and `minimum_nox_version` if the plugin depends on a policy or
SDK change. Nothing can infer those, so the registry's reconcile job fails,
deliberately, while a released plugin has no entry.

After that, releases need no manual step. The registry's daily workflow adds
every published version, taking each archive's digest and size from the
release's own `checksums.txt`, and it omits any artifact it cannot verify rather
than writing a placeholder.

### Private registries

For internal-only plugins, operators host their own `index.json` and
register it as an additional source:

```bash
nox registry add https://registry.acme.internal/nox/index.json --name acme
```

Multiple registries are merged; the first match wins. Conflicts are
operator-resolvable with `nox registry remove`.

## No bundled plugins

The nox release archive contains the `nox` binary only. Every plugin,
reachability included, is installed from the registry:

```sh
nox plugin install nox/reachability
```

or declared under `plugins.required` in `.nox.yaml`, which the scan
auto-installs.

Reachability used to ship inside the archive and register itself on first
run. That was removed because a plugin shipped in every release is neither
optional nor built in, and it paid the costs of both: a process boundary and
a sandbox policy for code as trusted as nox itself, plus release coupling and
a separate "bundled" trust level with failure modes of its own. Two were
live — a record pointing into the package manager's install prefix went stale
on every upgrade, and the release pre-hook compiled the plugin once for the
release runner, so the macOS and Windows archives shipped a Linux x86-64
binary that could not execute at all.

An install carrying an old bundled record has it removed on first run, with a
notice explaining how to reinstall the plugin.

## Trust model

Every registry entry includes:

- `digest` (SHA-256) — required for install. nox verifies before exec.
- `signature` + `signer_key_pem` — Ed25519 signature over the
  artifact body, paired with the public key that produced it (legacy
  in-tool path; optional once Cosign keyless signing is in place).
- `cosign_bundle_url` + `cosign_cert_identity_regexp` +
  `cosign_oidc_issuer` — Sigstore keyless attestation produced by the
  plugin's GitHub Actions release pipeline. nox fetches the bundle
  and shells out to the local `cosign` binary. The identity is pinned
  in nox, not taken from the index: only the `release.yml` workflow of
  the plugin's own repository (`nox/<name>` is published by
  `nox-hq/nox-plugin-<name>`), issued by GitHub Actions, is checked, and a
  passing verify promotes the artifact to `TrustCommunity`, satisfying
  the default policy without operator-managed keyrings.

An Ed25519 signature raises trust only when its key is in the
operator's keyring (`TrustVerified`). A key that arrives in the index
entry beside the signature leaves the artifact unverified. The keyring
is `$NOX_HOME/trust/keyring.json` (`~/.nox/trust/keyring.json` when
`NOX_HOME` is unset):

```json
{"keys": [{"name": "acme", "fingerprint": "<sha256 of the raw public key, hex>", "public_key_pem": "-----BEGIN ED25519 PUBLIC KEY-----\n...\n-----END ED25519 PUBLIC KEY-----\n"}]}
```

A keyring that exists but cannot be read refuses installs and updates.

Three trust policies, chosen by the operator per invocation with flags
(`--trust-policy`, `--require-signature`, `--require-verified`,
`--allow-unverified`) or with the `NOX_PLUGIN_TRUST_POLICY` environment
variable. `plugins.trust_policy` in a project's `.nox.yaml` is not
applied. The policy is enforced before an artifact is unpacked or made
executable:

| Policy | Accepts | Use case |
|---|---|---|
| `permissive` | any digest match (no signature required) | bootstrap, air-gapped sideload |
| `default` (current default) | digest + Cosign keyless from the plugin's own `nox-hq` release workflow, **or** an Ed25519 signature from a keyring key | every plugin in the official registry meets this bar today |
| `enterprise` | digest + signature from a key in the local keyring | hardened orgs requiring operator-managed keys |

The default policy was ramped from `permissive` to `default` once
every official plugin (`reachability`, `taint-analysis`, `k8s-runtime`,
`red-team`, `grc` at ≥ v0.6.5) shipped Cosign-signed checksum bundles.
Installing a plugin from the official registry today satisfies the
default policy with no extra flags. Installing from a third-party
registry or a private bootstrap fork that hasn't signed yet requires
either `--allow-unverified` (or `--trust-policy permissive`) or
adding its signer key to the local keyring.

CLI overrides:

```bash
nox plugin install nox/ai-eval --require-signature   # default policy
nox plugin install nox/ai-eval --require-verified    # enterprise policy
nox plugin install nox/ai-eval --allow-unverified    # downgrade to permissive
nox plugin install nox/ai-eval --trust-policy permissive
```

When the resolved policy is anything other than `permissive` and the
fetched artifact fails verification, install aborts with an error
listing every violation. Operators bypass either by relaxing the
policy or by adding the signer key to their local keyring.

Out-of-band verification of any release archive:

```bash
cosign verify-blob \
  --certificate-identity-regexp '(?i)^https://github\.com/nox-hq/nox-plugin-NAME/\.github/workflows/release\.yml@refs/tags/' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --bundle checksums.txt.sig.bundle \
  --new-bundle-format \
  checksums.txt
```

The Cosign signature ties the archive to the workflow run that
produced it via OIDC; the (optional) in-tool Ed25519 signature ties
the artifact bytes to a signer key stamped in the registry index.
Both verify the same supply-chain claim from different angles.

## Stages of marketplace maturity

| Stage | What works |
|---|---|
| 1. Index-as-JSON (today) | Add registry, search, info, install via direct download |
| 2. Signed installs (next) | Cosign keyless verification on every install |
| 3. Auto-update channel | `nox plugin update --all` polls the index for new versions |
| 4. Dependency graph | Plugins declare deps on other plugins; resolver |
| 5. Private hosting recipes | Documented S3 / Artifactory / Cloud Storage hosting |

Stages 2-5 are tracked individually; the index format is forward-
compatible with all of them (signature + dependency fields exist
already, just not enforced).

## One-click install via `nox://` deep links

Marketplace pages and docs can link to `nox://install?plugin=NAME`.
A click runs `nox uri nox://install?plugin=NAME` against the local
binary, which dispatches to `nox plugin install`. Operators register
the OS-level URL handler once:

```bash
nox uri register             # writes the OS-specific handler
nox uri register --dry-run   # preview without applying
nox uri unregister           # linux only; reverse manually elsewhere
```

Supported on macOS (generates a minimal .app bundle), Linux (.desktop
file in $XDG_DATA_HOME/applications), and Windows (HKCU registry
import). The URI parser allows the install action only and applies
the same plugin-name / version-constraint allowlist the MCP
plugin_install tool uses, so a hostile link can't smuggle shell
metacharacters into the install command.

## Public marketplace site

The marketplace is [nox-hq.dev/plugins](https://nox-hq.dev/plugins). Its
catalogue lives in the site repository (`src/data/plugins.ts`); summaries and
grouping are written by hand, and versions and deprecations are kept in step
with `index.json` by a daily sync that opens a PR and fails on drift only a
human can resolve, such as a newly deprecated plugin still shown as current.

