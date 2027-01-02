# Nox Usage Guide

Complete reference for the Nox CLI, configuration, and integrations.

## Table of Contents

- [Commands](#commands)
  - [scan](#scan)
  - [show](#show)
  - [explain](#explain)
  - [badge](#badge)
  - [baseline](#baseline)
  - [diff](#diff)
  - [watch](#watch)
  - [annotate](#annotate)
  - [completion](#completion)
  - [serve](#serve)
  - [registry](#registry)
  - [plugin](#plugin)
  - [version](#version)
- [Configuration](#configuration)
  - [.nox.yaml](#noxyaml)
  - [Exclude Patterns](#exclude-patterns)
  - [Rule Overrides](#rule-overrides)
  - [Output Defaults](#output-defaults)
  - [Policy Settings](#policy-settings)
  - [Explain Defaults](#explain-defaults)
- [Inline Suppressions](#inline-suppressions)
- [Output Formats](#output-formats)
  - [findings.json](#findingsjson)
  - [results.sarif](#resultssarif)
  - [SBOM](#sbom)
  - [AI Inventory](#ai-inventory)
- [CI/CD Integration](#cicd-integration)
  - [GitHub Actions](#github-actions)
  - [GitLab CI](#gitlab-ci)
  - [Generic CI](#generic-ci)
- [MCP Server](#mcp-server)
  - [Tools](#tools)
  - [Resources](#resources)
  - [Claude Desktop](#claude-desktop)
- [Plugin Management](#plugin-management)
  - [Registries](#registries)
  - [Installing Plugins](#installing-plugins)
  - [Invoking Plugin Tools](#invoking-plugin-tools)
  - [Scaffolding a Plugin](#scaffolding-a-plugin)
- [Exit Codes](#exit-codes)

---

## Commands

### scan

Scan a directory for security issues.

```
nox scan <path> [flags]
```

**Flags:**

| Flag | Default | Description |
|------|---------|-------------|
| `--format` | `json` | Output formats: `json`, `sarif`, `cdx`, `spdx`, `all` (comma-separated) |
| `--output` | `.nox/reports` | Output directory for report files. The default directory carries its own `.gitignore`, so reports stay out of git; a directory you name is left as it is. `--output -` streams one report on stdout instead (see below) |
| `--quiet`, `-q` | `false` | Suppress all output except errors |
| `--verbose`, `-v` | `false` | Enable verbose output |
| `--only` | all scopes | Scan only these scopes, comma-separated (see [Scopes](#scopes)) |
| `--skip` | none | Scan every scope except these |

**Examples:**

```bash
# Basic scan, writes findings.json to .nox/reports/ (which git ignores)
nox scan .

# Generate SARIF for GitHub Code Scanning
nox scan . --format sarif --output results/

# Generate all formats into a reports directory
nox scan /path/to/project --format all --output /path/to/reports

# Stream one report on stdout, no files written
nox scan . --format sarif --output - --offline > results.sarif

# Quiet mode for CI (exit code only)
nox scan . -q

# Verbose mode for debugging
nox scan . -v

# Scan a single file (fast pre-commit hooks, editor integrations)
nox scan path/to/app.py

# Scan only git-tracked files (exclude untracked scratch/build files)
nox scan . --tracked-only

# Zero-network guarantee — records "offline": true in findings.json meta
nox scan . --offline

# Order findings by priority (severity, then reachability) instead of rule/path
nox scan . --sort priority

# Only secrets, as a drop-in for a secrets scanner
nox scan . --only secrets

# Everything except dependency lookups
nox scan . --skip deps

# Byte-identical reports: pin every timestamp (Unix seconds)
SOURCE_DATE_EPOCH=1700000000 nox scan . --offline --format all
```

**Streaming a report with `--output -`.** `--output -` writes exactly one report to
stdout, for consumers that read a scanner over a pipe. Choose a single
`--format` of `json` (findings.json), `sarif`, `cdx` or `spdx`; zero or several
formats (`json,sarif`, `all`) and `html` are a usage error (exit 2, nothing
written). stdout carries only the report: every other line the scan prints
(progress, `[results]`, notes, the assessment) goes to stderr. No files are
written, including `ai.inventory.json` and the `.nox/reports` directory. Exit
codes are unchanged (0 clean, 1 findings, `--fail-on-degraded` applied after the
report is written); if the scan fails before a report exists, stdout is empty.
`output.directory: "-"` in `.nox.yaml` does the same.

#### Reproducible output

Reports carry the time they were written (`generated_at` in `findings.json`,
the SBOM creation timestamps, the HTML report). Set `SOURCE_DATE_EPOCH` to a
Unix time in seconds and every one of them uses it instead, so two scans of the
same tree write byte-identical `findings.json`, `results.sarif`,
`sbom.cdx.json`, `sbom.spdx.json`, `ai.inventory.json` and `report.html`. An
unparseable value is ignored. The other input a scan reads from outside the tree
is vulnerability data; `--offline` removes it, so a run with both is a pure
function of the files. `nox scan --help` lists the variable under Environment.

#### Scopes

A full scan covers every concern in one pass. `--only` and `--skip` (or
`scan.scopes` / `scan.skip_scopes` in `.nox.yaml`; the flags win) narrow it:

| Scope | What runs | Rule IDs |
|-------|-----------|----------|
| `secrets` | secret detection | `SEC-*` |
| `code` | taint flow, agent flow, CVE variants, weak crypto, hardening, template output, memory safety, prototype pollution, error disclosure, sensitive data in logs, secrets in responses, resource exhaustion, missing audit trail, file upload | `TAINT-*`, `AGENTFLOW-*`, `VARIANT-*`, `CRYPTO-*`, `HARDEN-*`, `XSS-*`, `MEMSAFE-*`, `PROTO-*`, `ERRLEAK-*`, `LOGLEAK-*`, `RESPLEAK-*`, `DOS-*`, `AUDIT-*`, `UPLOAD-*` |
| `deps` | lockfiles, vulnerability lookups (NOX Intelligence, verified against OSV.dev), licences, SBOM | `VULN-*`, `CONT-*`, `LIC-*` |
| `iac` | infrastructure-as-code and file permissions | `IAC-*`, `PERM-*` |
| `ai` | AI and MCP rules, the AI inventory | `AI-*`, `MCP-*` |
| `data` | sensitive data in code | `DATA-*` |
| `supply-chain` | slopsquatting and provenance | `SLOP-*`, `PROV-*` |

A scope that is left out does not run at all. Its analyzers are not run,
and the stages that only serve it are skipped too: vulnerability lookups, SBOM
and AI inventory. So a scoped scan costs what its scopes cost, not a full scan
with findings hidden. A scoped scan's findings are exactly the full scan's
findings for those scopes.

A scoped scan always says what it left out, because no findings for a scope
it did not run is not an all-clear:

- `findings.json` carries `meta.scope` (`scanned`, `not_scanned`, `plugins_run`);
- SARIF carries one `nox/scope/not-scanned` notification per scope left out;
- the summary line prints `[scope] scanned: …; not scanned: …`;
- `--format cdx`/`spdx` without the `deps` scope is an error rather than an
  empty SBOM, and `--format all` skips the SBOM with a note.

Plugins run in full scans only: a plugin declares no scope. Custom rules
(`--rules`) always run. Unknown scope names are an error. A `nox:ignore`
waiver for a rule outside the scan's scopes is not reported as unused,
because that rule was not run.

The scan pipeline:

1. Loads `.nox.yaml` from the target directory (if present)
2. Discovers artifacts by walking the directory tree
3. Respects `.gitignore` patterns and `.nox.yaml` exclude patterns
4. Runs the analyzers of the selected scopes (all by default): secrets, code, dependencies, IaC, AI security, data, supply chain
5. Applies rule disabling and severity overrides from config
6. Deduplicates findings by fingerprint
7. Sorts deterministically for reproducible output
8. Applies inline suppressions (`nox:ignore` comments)
9. Applies baseline matching (marks known findings)
10. Evaluates policy (determines pass/fail based on thresholds)
11. Writes reports in the requested formats

### show

Inspect findings interactively with a terminal UI or as structured JSON.

```
nox show [path] [flags]
```

**Flags:**

| Flag | Default | Description |
|------|---------|-------------|
| `--severity` | (all) | Filter by severity: `critical,high,medium,low,info` (comma-separated) |
| `--rule` | (all) | Filter by rule pattern (e.g., `AI-*`, `SEC-001`) |
| `--file` | (all) | Filter by file pattern (e.g., `src/`) |
| `--input` | (none) | Path to `findings.json` to inspect (skips scan) |
| `--json` | `false` | Output JSON instead of TUI |
| `--context` | `5` | Number of source context lines |

**Examples:**

```bash
# Interactive TUI (default)
nox show .

# Inspect an existing findings file
nox show --input findings.json

# Filter critical findings as JSON (pipe-friendly)
nox show --severity critical --json | jq '.[] | .Rule.Remediation'

# Filter by rule pattern
nox show --rule "AI-*" --json

# Show findings for specific files
nox show --file "config.*" --context 10
```

**TUI Key Bindings:**

| Key | Action |
|-----|--------|
| `↑`/`↓` or `j`/`k` | Navigate list |
| `enter` | Open detail view |
| `esc` | Back to list |
| `/` | Search (fuzzy over file path, rule ID, message) |
| `s` | Cycle severity filter |
| `n`/`p` | Next/previous finding (in detail view) |
| `q` | Quit |

The detail view shows:
- Source context with the matching line highlighted
- CWE identifier
- Remediation guidance
- Reference links
- Related findings (same file or same rule)

When stdout is not a TTY or `--json` is passed, the command outputs enriched JSON with source context and rule metadata for each finding.

### explain

Explain findings using an LLM. Requires an OpenAI-compatible API.

```
nox explain <path> [flags]
```

**Flags:**

| Flag | Default | Description |
|------|---------|-------------|
| `--model` | `gpt-4o` | LLM model name |
| `--base-url` | (none) | Custom OpenAI-compatible API base URL |
| `--batch-size` | `10` | Findings per LLM request |
| `--output` | `explanations.json` | Output file path |
| `--plugin-dir` | (none) | Directory containing plugin binaries for enrichment |
| `--enrich` | (none) | Comma-separated list of read-only plugin tools to invoke |

**Environment Variables:**

| Variable | Required | Description |
|----------|----------|-------------|
| `OPENAI_API_KEY` | Yes (unless `--base-url` set) | API key for the LLM provider |

**Examples:**

```bash
# Explain findings using GPT-4o
export OPENAI_API_KEY=sk-...
nox explain .

# Use a local LLM endpoint
nox explain . --base-url http://localhost:8080/v1

# Enrich explanations with plugin context
nox explain . --plugin-dir ./plugins --enrich sast.get_context

# Control batch size for large finding sets
nox explain . --batch-size 5 --output detailed-explanations.json
```

The explain command:

1. Runs a full scan of the target directory
2. Batches findings and sends them to the LLM
3. Generates per-finding explanations with remediation guidance
4. Produces an executive summary
5. Reports token usage

The explain module is optional and never affects scan results.

### badge

Generate an SVG status badge showing scan results.

```
nox badge [path] [flags]
```

**Flags:**

| Flag | Default | Description |
|------|---------|-------------|
| `--input` | (none) | Path to `findings.json` (default: run scan) |
| `--output` | `.github/nox-badge.svg` | Output SVG file path |
| `--label` | `nox` | Badge label text |

**Examples:**

```bash
# Scan and generate badge
nox badge .

# Generate badge from existing findings
nox badge --input findings.json

# Custom label and output path
nox badge . --label "security" --output docs/badge.svg
```

The badge color reflects the highest severity level found:

| Severity | Color |
|----------|-------|
| Clean (0 findings) | Green |
| Info only | Gray |
| Low only | Yellow-green |
| Medium | Yellow |
| High | Orange |
| Critical | Red |

The badge text shows the count at the highest severity (e.g., `3 critical · 12 total`) or `clean` if no findings were detected.

**Use in CI to auto-update the badge:**

```yaml
- name: Update security badge
  run: nox badge . --output .github/nox-badge.svg

- name: Commit badge
  run: |
    git add .github/nox-badge.svg
    git diff --staged --quiet || git commit -m "chore: update nox badge [skip ci]"
    git push
```

Then reference it in your README:

```markdown
![Nox](.github/nox-badge.svg)
```

### baseline

Manage finding baselines for tracking known issues that should not block CI.

```
nox baseline <write|update|show> [path] [flags]
```

**Subcommands:**

```bash
# One-command adoption: record existing debt + print the gate-the-change policy
nox baseline init

# Write a baseline from all current findings
nox baseline write .

# Write to a custom path
nox baseline write . --output custom-baseline.json

# Merge new findings into existing baseline and prune stale entries
nox baseline update .

# Show baseline statistics
nox baseline show .
```

The baseline file is stored at `.nox/baseline.json` by default. When a finding matches a baseline entry (by fingerprint), it is marked as `baselined` and may be excluded from CI failure depending on the policy `baseline_mode` setting.

**One entry accepts one finding.** Two genuinely distinct findings can share a
fingerprint: the v2 digest is `sha256(rule_id, path, message)`, and a rule whose
message is a static description — most IaC rules — produces the same digest for
every occurrence in a file. Four workflow steps with `continue-on-error` are
four real findings and one fingerprint.

So entries are *consumed*, one per finding. If you accept one of those four,
the other three are still reported, and a fifth added next month is reported
too. Accept them all with `nox baseline write`, `nox baseline add` or
`nox baseline update`, which record one entry per occurrence. `add` and
`update` count the way a scan does: an occurrence an existing entry already
covers gets no second entry, so re-running either command does not grow the
file. `nox baseline add --fingerprint fp,fp` runs no scan, so a fingerprint
repeated in the list is the count: it tops the file up to that many entries and
never removes any.

This does not cost you the thing the v2 fingerprint was designed for: a
baselined finding that moves up or down its file — an import shift, a `gofmt`,
a comment added above — still matches, because the line is not part of the
digest.

> **Upgrading:** if your baseline has fewer entries than there are findings
> sharing a fingerprint, the surplus findings will start appearing. They were
> being suppressed without anyone having accepted them. Re-run
> `nox baseline update .` to accept the ones you want and prune the rest.

**Baseline file format:**

```json
{
  "schema_version": "1.0.0",
  "entries": [
    {
      "fingerprint": "a1b2c3...",
      "rule_id": "SEC-001",
      "file_path": "config.env",
      "severity": "high",
      "reason": "accepted risk",
      "created_at": "2026-02-10T00:00:00Z",
      "expires_at": "2026-06-01T00:00:00Z"
    }
  ]
}
```

### diff

Say what a range of commits changed in the project's security state: what is
new, what is no longer present, what got worse, which agents gained or lost a
tool or capability, and which routes became authorization leads.

```
nox diff [path] [flags]
```

The tree at the merge-base of `--base` and `--head`, and the tree at `--head`,
are each read from git's object database into a temporary directory and scanned
the same way; the two are compared by `core/change`. Nothing is checked out and
uncommitted changes are not part of either side. Exit 1 means the head made
findings worse (a new finding or a raised severity). Resolved items, leads and
agent changes are listed but do not fail the command.

**Flags:**

| Flag | Default | Description |
|------|---------|-------------|
| `--base` | `main` | Base ref for comparison |
| `--head` | `HEAD` | Head ref for comparison |
| `--json` | `false` | Output as JSON: `findings` (new, the old shape), `changed_files`, `base`, `head`, `change` (the full delta) |
| `--offline` | `false` | No network in either scan (no dependency advisory lookups) |
| `--no-osv` | `false` | Skip the OSV.dev lookup in both scans |
| `--verbose` | `false` | List every line instead of the first five per section |

**What counts as the same thing in both states:**

| Kind | Identity |
|------|----------|
| Dependency advisory | manifest + ecosystem + package + advisory id (any alias). Not the version, so an upgrade that leaves a package still affected is neither resolved nor new |
| Any other finding | rule + file + message (the line-independent fingerprint), so a finding that only moved is neither new nor resolved |
| Authorization lead | route + file |
| Agent capability | agent + server + tool + capability |
| AI component | type + name |

A finding that was baselined, suppressed or cleared by VEX between the refs is
listed as waived, never as resolved. A comparison that cannot be made (an
earlier run that did not record leads or the AI inventory, an incomplete or
differently scoped run) is stated under "Not compared / caution".

**Examples:**

```bash
# What did this branch change versus main?
nox diff --base main

# JSON for CI
nox diff --base main --json

# Compare specific refs
nox diff --base v1.0.0 --head feature-branch
```

`nox scan --previous <findings.json>` makes the same comparison against an
earlier run instead of a ref, and leads the assessment with it. The
`ai.inventory.json` beside that file is compared too when present. The MCP
`scan` tool takes `previous` for the same purpose and otherwise compares with
the last scan of the same path in the session; its result and the `diff` tool's
carry the delta as a structured `change`.

`findings.json` records authorization leads under `leads` and `lead_checks`,
never among `findings`. `lead_checks` is present whenever the check had routes
to read, even with no leads, so a later run can tell "looked, none" from "an
older nox". An earlier file without it cannot be compared for leads, and the
comparison says so.

`findings.json` also records the deployment resources it read from infrastructure
as code under `infrastructure` (`version`, and `resources`: `kind`, `name`,
`namespace`, `file`, `class`, `line`, `end_line` and a `properties` map). A
hardened resource has no finding, so findings alone cannot say that one stopped
being hardened; the inventory can. The change summary lists, per resource, the
properties that got weaker or stronger since the earlier state under
"Infrastructure assumptions weakened" and "... strengthened", and `nox model
--previous` shows the same for deployment elements. These are context, not
findings: they reach no gate, exit code or SARIF output. An earlier file without
`infrastructure` cannot be compared, and the comparison says so.

### watch

Watch for file changes and re-scan automatically. Useful during development.

```
nox watch [path] [flags]
```

**Flags:**

| Flag | Default | Description |
|------|---------|-------------|
| `--debounce` | `500ms` | Debounce interval for file changes |

**Examples:**

```bash
# Watch the current directory
nox watch .

# Custom debounce interval
nox watch . --debounce 1s
```

Press `Ctrl+C` to stop. The terminal is cleared between scans.

### annotate

Post inline review comments on a GitHub pull request with finding details.

```
nox annotate [flags]
```

**Flags:**

| Flag | Default | Description |
|------|---------|-------------|
| `--input` | `.nox/reports/findings.json` | Path to findings.json (`./findings.json` from an older scan is still read) |
| `--pr` | (auto) | PR number (auto-detected from `GITHUB_REF`) |
| `--repo` | (auto) | Repository owner/name (auto-detected from `GITHUB_REPOSITORY`) |
| `--summary` | `false` | Also post a comment counting every finding in the report by severity |
| `--max-comments` | `0` | Post at most this many inline comments, most severe first (`0`: no limit) |
| `--min-severity` | — | Post inline comments only at or above this severity |

**Examples:**

```bash
# Auto-detect PR context in CI
nox annotate --input nox-results/findings.json

# Explicit PR and repo
nox annotate --input findings.json --pr 42 --repo myorg/myrepo

# Also post a comment counting every finding by severity, and post at most
# 25 inline comments at low or above, most severe first (the Action's
# pr-comment input)
nox annotate --input findings.json --summary --max-comments 25 --min-severity low
```

Requires the `gh` CLI to be installed and authenticated. Each finding is posted as an inline comment with severity badge, rule ID, and message.

### completion

Generate shell completion scripts.

```
nox completion <bash|zsh|fish|powershell>
```

**Setup:**

```bash
# Bash (add to ~/.bashrc)
eval "$(nox completion bash)"

# Zsh (add to ~/.zshrc or use fpath)
nox completion zsh > "${fpath[1]}/_nox"

# Fish
nox completion fish | source

# PowerShell
nox completion powershell | Out-String | Invoke-Expression
```

### lsp

Run the nox Language Server on stdio (JSON-RPC 2.0). Editors connect to it to
surface findings as inline diagnostics — squiggles, hover, the Problems panel —
on open and save. Deterministic and offline: it runs the local `nox` binary; no
code leaves the machine.

```bash
# Spoken by the editor extension over stdio; not run by hand.
nox lsp
```

The VS Code extension in [`editors/vscode`](../editors/vscode) is a thin client
over it (`npm install && npm run compile`, then F5 in the Extension Development
Host). A JetBrains plugin is the same shape against the same server.

### mcp

Baseline an MCP server's tool manifest and detect drift (a rug-pull: a server
that shows a benign manifest at review time, then serves a changed or malicious
one later). Drift is emitted as findings, flowing into `findings.json` /
`results.sarif` and gating CI like any scan.

```bash
nox mcp pin                        # approve the MCP server definitions in this repo (commit .nox/mcp-pins.json)
nox mcp baseline -- nox serve      # capture .nox/mcp-baseline.json (commit it)
nox mcp drift    -- nox serve      # re-capture and report drift (exit 1 on drift)
nox mcp show                       # print the stored baseline
```

`nox mcp pin` is the offline half: it writes `.nox/mcp-pins.json`, a hash of each
server definition in the repo's MCP configs. `nox scan` reports **MCP-015** for a
changed or unpinned server on every run until you re-pin, and reports a missing
pin file instead of staying silent. A scan never writes the file.

The baseline is local, sorted JSON — diff it, commit it, review drift in PRs.
**Security:** these commands launch the server as a subprocess; never run an
untrusted MCP server un-sandboxed. See
[mcp-drift-baseline.md](./mcp-drift-baseline.md) for the full model, rule/severity
mapping, and sandbox guidance.

### fix

Answers "can you fix these?" for a prior scan's `findings.json`: it plans the
changes, applies the ones you allow, and then runs the checks again to see
whether they worked.

```bash
nox fix plan                      # what nox can fix, what needs you; writes nothing
nox fix apply                     # apply the safe set, re-run the checks, report
nox fix apply --include-major     # ...and major-version upgrades
nox fix apply --include-review    # ...and every change that needs review
nox fix verify                    # re-run the checks after a change you made by hand
```

`plan` lists every issue the assessment showed, with the assessment's numbers,
in one of three classes:

- **Safe to apply**: a published dependency fix on the same major version, a
  GitHub Action pin, a configuration change that cannot alter what is deployed
  (`continue-on-error: true` to `false`).
- **Needs your review**: a major-version upgrade, or a one-line settings change
  that alters how a deployed system behaves (`privileged: true` to `false`, a
  Terraform `storage_encrypted`, an `ADD` to `COPY`). The item says what could
  break.
- **Needs information, or cannot be fixed automatically**: a vulnerable package
  with no fixed version, an upgrade nox cannot drive, a code finding with no
  deterministic fixer (prompt injection, SQL injection, ...), or an
  authorization hint that only a two-account test settles. The item says
  exactly what is needed.

A fix for an npm package you do not list yourself, which a parent's range
keeps below the fixed version, is a **held upgrade**: npm moves it only when
that parent moves. Online, `plan` reads the parent's release history from the npm registry and
names the first release that lets it move, following the tree the way npm
re-resolves it (express 4.21.2 holds qs both itself and through body-parser,
and only express 4.22.3 frees both copies):

```text
Upgrade express 4.21.2 -> 4.22.3, the first release of express that lets it
move; it also frees body-parser and path-to-regexp: npm install --ignore-scripts
--package-lock-only --save-exact express@4.22.3. Or force the version with an
entry in package.json: "overrides": { "qs": "6.16.1" }
```

Held upgrades under one parent are answered together, so one upgrade is named
for all of them, and `--format json` lists it in `parent_upgrades`. A
`[network]` line names every package whose history was read; `--offline`
reads none and gives the generic advice. A later major version is named only
when no release on the installed one frees the package.

`apply --include-review` makes a named parent upgrade: once, however many
items it frees. Each item then reads the lockfile back, and one whose package
npm still left below its fix is reported as not applied, with the
`overrides` entry that forces it. A held upgrade with no parent release named
(offline, or no release frees it) is never applied.

`apply` changes nothing outside the safe set unless you pass `--include-major`
or `--include-review`. It then re-runs the checks that produced the targeted
findings (the dependency check for upgrades, the infrastructure check for
patched configuration) and reports, per change:

- **Verified fixed**: the check ran to completion and no longer reports the
  finding. This is the only status that claims success.
- **Still present**: the change was made and the finding is still reported
  (for example, an upgrade to a version the advisory still affects).
- **New finding introduced**: the re-run reports a finding on the package or
  files the change touched that the original scan did not.
- **Could not verify**: the check could not run again (`--offline` cannot
  look up dependency vulnerabilities; a failed lookup is the same), so nothing
  is claimed.
- **Not applied**: the change could not be made, with the reason.

The exit code is 0 only when every attempted change is verified fixed.
`--format json` writes one JSON document for CI and agents; `--no-verify`
skips the re-run (the changes are then unverified, and the output says so).
The MCP `fix_plan` tool and the LSP show the same plan. They plan and explain;
applying stays a command a person runs.

The flag-driven forms below are unchanged; a bare `nox fix` still applies
dependency upgrades at once.

```bash
# Dependency upgrades for VULN findings (applies unless --dry-run)
nox fix

# SHA-pin GitHub Actions `uses:` refs (needs GITHUB_TOKEN)
nox fix --actions

# Deterministic patches for mechanical IaC misconfigs — preview only by default
nox fix --content

# ...apply them
nox fix --content --write
```

The `version` input of nox's own action goes with its pin, because it decides which nox
is installed. For any other action, the output names a `version` or `*-version` input that
stays at its value; check whether the two belong together.

`--content` rewrites the flagged line to its one unambiguous secure value
(Kubernetes hardening flips, Terraform encryption/HTTPS/ACL, Dockerfile
`ADD`→`COPY`, …). It is template-free and uses no LLM — rules that need a value
choice (a UID, a pinned digest, an allowlist, a rotated secret) are never
touched. It previews the diff and applies nothing without `--write`.

#### What `fix` does not remediate

`fix` covers dependencies, Action pins and mechanical configuration. It does
**not** fix SAST findings — taint flows (`TAINT-*`) and the code-level `SEC-*`
rules are reported and left alone.

That is deliberate rather than unfinished. A taint finding says user input
reaches a dangerous sink; removing it means choosing the right sanitiser for
that specific sink, which depends on what the code is meant to do. The failure
mode is not a broken build — it is inserting something the taint engine
recognises as a sanitiser that does not actually sanitise, so the finding
disappears while the vulnerability stays. nox would then be marking its own
homework, and a green scan would mean less than it does now.

The same logic is why a hardcoded secret is not auto-fixed. Moving the literal
into an environment variable silences the rule, but the credential is already in
the git history and is compromised the moment it is committed; the fix that
matters is rotating it at the provider.

nox will not do that for you, and the reason is worth stating rather than
implying. Revoking a credential means calling the provider's API with *another*
credential — usually one more privileged than the key that leaked. A scanner
that could revoke your AWS keys is a scanner holding AWS admin credentials, and
that makes it the highest-value target in your organisation: compromising it
would be strictly worse than the leak it was defending against. It also
contradicts what nox is — read-only by default, no required external services.

The one system that does close this loop is GitHub's secret scanning partner
program, and it manages it by being the host rather than by being more capable:
AWS, Stripe, npm and others have onboarded an endpoint that GitHub reports
matches to, and they revoke on their side. That is an ecosystem relationship,
not a feature — there is nothing for a scanner to implement. If you want
automatic revocation, enable GitHub secret scanning alongside nox; the two do
not overlap on this point.

#### `nox verify-secrets`: is the credential still live?

What nox *can* do is ask the issuer whether a detected credential still works,
using the leaked credential itself — which needs no privilege beyond what is
already public.

```bash
nox scan . -format json -output out
nox verify-secrets --input out/findings.json
```

```
  SEC-003  config/app.js:1   LIVE   authenticates against the GitHub API (ghp_…)

checked 1 credential(s); 1 still authenticate
```

That distinction is the difference between a backlog item and an incident. "This
looks like a GitHub token" can wait; "this is a working token" cannot, because
the credential is already public and removing the file does not invalidate it.
Exit status is 1 when anything still authenticates, so a pipeline can act on it
without parsing output.

Two properties are deliberate and enforced by tests:

- **The endpoints are compiled in.** Verification sends a live credential to a
  third party, which is defensible only because that party is the issuer. If the
  endpoint were configurable, this command would be a way to exfiltrate every
  secret in a repository — point it at a host you control and they are delivered
  to you. No flag, config key or environment variable redirects them.
- **The secret never appears in output.** Reports show a provider prefix and an
  ellipsis. The point is to report that a credential works, not to reproduce it
  somewhere new.

Anything other than a clear yes or no — rate limiting, an outage — reports
`unknown`. Calling a live credential `revoked` because the issuer was briefly
unreachable would be worse than not checking at all.

Currently covers GitHub tokens (`SEC-003`, `SEC-213`, `SEC-435`, `SEC-495`,
`SEC-496`). AWS is absent on purpose: verifying an AWS key requires SigV4
request signing and the paired secret access key, which is a different shape of
work rather than another entry in a table.

So: a clean `fix` run means the remediable classes were handled. It is not a
statement that the SAST findings were.

#### `--outdated`: currency, not security

By default `fix` upgrades a dependency only when a `VULN-001` finding names a
`fixed_in` version. It acts on evidence of a vulnerability, not on the passage
of time — so a dependency that is merely old is never touched.

That is the right default, but it leaves a gap if `fix` is the only thing
maintaining your dependencies: outdated-but-not-vulnerable packages drift
indefinitely. `--outdated` is the opt-in currency pass.

```bash
nox fix --outdated --dry-run     # what is behind, and by how much
nox fix --outdated               # apply, then `go mod tidy`
nox fix --outdated --include-major
```

It is a separate flag on purpose. A security fix is something you want applied
without argument; routine version churn is a choice with its own risk of
breaking a build. Kept together, you could no longer tell from the fact that
`fix` changed something whether there had been a vulnerability at all — so
currency upgrades are reported as `OUTDATED`, never as `VULN-001`.

Scope and guarantees:

- **Seven ecosystems:** Go, npm, PyPI, Cargo, RubyGems, Composer and NuGet. Go
  resolves through `go list -m -u -json all`, which already understands replace
  directives, retractions and the module graph. The rest query their own
  registry directly, so planning needs no toolchain — only *applying* an upgrade
  shells out to `npm` / `pip` / `cargo` / `bundle` / `composer` / `dotnet`.
  Maven and Gradle are parsed by the scanner but have no currency resolver:
  `maven-metadata.xml` has no single "latest stable" and Gradle has no canonical
  upgrade command, so they are reported as unresolved rather than guessed at.
- **Base images too.** In each configured directory, the `FROM` lines of
  `Dockerfile`, `Containerfile`, `Dockerfile.*` and `*.Dockerfile` are checked
  against their registry over the OCI distribution API (Docker Hub, gcr.io,
  ghcr.io, any conforming registry; anonymous token auth included). A digest
  pin is refreshed when its tag was rebuilt, and a numeric tag moves to the
  newest tag of the same shape — `1.27-alpine` to `1.28-alpine`, never to
  `1.28.1-alpine`, `1.28-bookworm` or a prerelease; a new major is held. Stage
  references, `scratch` and `${ARG}` images are skipped, and only the `FROM`
  reference is rewritten.
- **Latest STABLE, never a prerelease.** Every registry expresses this
  differently and most of them invite the wrong answer: npm publishes channels
  under `dist-tags` where only `latest` is stable; crates.io reports
  `max_version` (including prereleases) beside `max_stable_version`; Packagist
  returns newest-first but mixes in `dev-<branch>` aliases; and NuGet returns an
  *ascending* list with prereleases interleaved, so its last element is often a
  beta. A package with no stable release yields no suggestion at all.
- **Direct dependencies only.** Indirect ones belong to the lockfile resolver —
  bumping them writes explicit requirements for packages you do not import.
  Directness comes from the *manifest* (`go.mod`, `package.json`, `Cargo.toml`,
  `requirements.txt`, `Gemfile`, `composer.json`, `*.csproj`); the resolved current version comes from the lockfile,
  because a manifest range like `^4.18.0` is not a version. A range with no
  lockfile entry is skipped rather than assigned a version it does not have.
- **Never downgrades.** A replace directive or retracted version can make
  `go list` report an "update" that is not newer; those are dropped.
- **Major bumps held** unless `--include-major`, and counted so you can see
  something is waiting.
- **Anything unchecked is reported, not assumed current.** An unreachable or
  rate-limiting registry, a manifest that exists but cannot be parsed, and a
  directory with no supported manifest at all each produce a `degraded:` line —
  and the "all dependencies are current" message is suppressed whenever one
  appears. There is a real difference between "checked seven ecosystems and
  everything is current" and "found nothing to check", and only one of them is
  good news. Same contract as scan degradations.
- **Never upgrades into a known advisory.** Newer is not safer: grpc 1.84.0 was
  the newest stable release and affected by GO-2026-6443, which 1.83.2 is
  patched against. Every target is looked up against OSV before it is shown or
  applied; an affected one is `held:` with the advisory named. If the lookup
  cannot complete, nothing is applied and the command exits non-zero.
- **Reaches the network.** This is the one thing that cannot be answered
  offline. It runs only behind this flag, never as part of a scan, so nox's
  offline-first scanning guarantee is unaffected.

Which directories, and what to hold back, come from `.nox.yaml`:

```yaml
fix:
  outdated:
    # Project directories to keep current. Default: the root alone.
    # A list, not a walk — examples/ and testdata/ often hold manifests that
    # are old or vulnerable on purpose.
    directories:
      - "."
      - "editors/vscode"
    # The largest bump a package may take (patch or minor), and why.
    # The reason is printed whenever the hold stops an upgrade.
    hold:
      - package: "@types/vscode"
        allow: patch
        reason: "tracks engines.vscode; vsce refuses to package past it"
```

Entries may not be absolute or leave the repository, a hold with no reason or
an unknown `allow` is an error, and each upgrade runs in the directory whose
manifest it came from.

`--outdated` is a *mode*, not a modifier: like `--content`, it returns before
the dependency and Action passes run. `nox fix --outdated --actions` therefore
does the currency pass **only** and silently skips Action pins. To do both, run
two commands:

```bash
nox fix --actions --input findings.json --root .
nox fix --outdated --root .
```

### advisories

Decide what to do about a dependency advisory that was disclosed after the code
was merged: report it, prepare a fix, or carry the fix as far as your policy
allows.

```bash
nox install-ci      # writes .github/workflows/nox.yml: PR scan + scheduled advisory watch
nox advisories --input findings.json --previous last-run/findings.json
```

The policy is the `advisories` block in `.nox.yaml` and defaults to `report`.
Undetermined relevance is never read as "not affected". Full semantics, the
decision table and how "new" is determined are in
[advisory-policy.md](./advisory-policy.md).

### variants

Report first-party code that reproduces the root-cause pattern of a known CVE —
variants a version-based SCA can't see because there's no vulnerable dependency,
just the same insecure shape written locally. Deterministic and offline.

```bash
# Scan the current tree for every known CVE variant
nox variants .

# Only Log4Shell-style variants
nox variants CVE-2021-44228 .

# List the built-in signatures without scanning
nox variants --list
```

Ships signatures for Log4Shell (CVE-2021-44228), PyYAML full-loader
(CVE-2020-14343), tar `extractall` without a filter (CVE-2007-4559), Zip Slip
(CVE-2018-1002200), Jinja SSTI (CVE-2019-10906), and `child_process` shell
interpolation (CVE-2021-21315). The same `VARIANT-*` findings also appear in a
normal `nox scan`. Exit code is `1` when variants are found, `0` when clean.

### serve

Start an MCP (Model Context Protocol) server on stdio.

```
nox serve [flags]
```

**Flags:**

| Flag | Default | Description |
|------|---------|-------------|
| `--allowed-paths` | the working directory | Comma-separated workspace roots the server may scan |
| `--plugins` | off | Host the installed plugins and add the `plugin.list` and `plugin.call_tool` tools |

The server confines itself to its own working directory unless you widen it.
That matters because the caller is usually an agent: without a boundary, a
prompt-injected one can ask the server to scan `$HOME` or `/etc` and read back
the findings, which is the excessive-agency defect nox itself reports. MCP client
configs already launch the server with `cwd` set to the project, so the default
is normally the answer you wanted.

**Example:**

```bash
# Confined to the working directory — no flag needed
nox serve

# Serve several checkouts from one server
nox serve --allowed-paths /path/one,/path/two

# Opt out of confinement entirely (visible in the process table)
nox serve --allowed-paths /
```

Paths are resolved through symlinks before the check, so a symlink inside an
allowed root that points outside it is refused.

`--plugins` makes the installed plugins callable by the agent. It is off by
default because a plugin call starts the plugin's process on the agent's
behalf. Each plugin passes the checks a scan applies before running one: its
binary exists and matches the digest recorded at install, and its track's
safety profile is enforced, with the `plugin_policy` in the first allowed
root's `.nox.yaml` applied only when the operator sets
`NOX_TRUST_PROJECT_PLUGIN_POLICY=1` (without it, that block can only drop
track profiles). That variable trusts the `plugin_policy` of every root the
server is pointed at, so set it only when every one of them is your own. A plugin that fails a check is named on stderr and the
others are still hosted. `plugin.call_tool` runs a plugin against a root under
the allowed ones (the first allowed root when none is given, and the same root
in `workspace_root` and `input.workspace_root`) and is rate-limited like
`scan`.

```bash
nox serve --plugins
```

See [MCP Server](#mcp-server) for details on available tools and resources.

### registry

Manage plugin registry sources.

```
nox registry <subcommand> [args]
```

**Subcommands:**

```bash
# Add a registry
nox registry add https://registry.nox.dev/index.json
nox registry add https://example.com/plugins/index.json --name my-registry

# List configured registries
nox registry list

# Remove a registry
nox registry remove my-registry
```

### plugin

Manage and invoke plugins.

```
nox plugin <subcommand> [args]
```

**Subcommands:**

```bash
# Search for plugins
nox plugin search sast
nox plugin search --track ai-security vulnerability

# Show plugin details
nox plugin info nox/sast

# Install a plugin (latest version)
nox plugin install nox/sast

# Install a specific version
nox plugin install nox/sast@1.2.0

# Update all installed plugins
nox plugin update

# Update a specific plugin
nox plugin update nox/sast

# List installed plugins
nox plugin list

# Remove a plugin
nox plugin remove nox/sast

# Invoke a plugin tool
nox plugin call nox/sast scan workspace_root=/path/to/project

# Invoke with JSON input
nox plugin call nox/sast scan --input config.json

# Scaffold a new plugin project
nox plugin init --name my-scanner --track core-analysis
nox plugin init --name my-checker --track ai-security --risk-class passive --output ./plugins
```

---

### version

```bash
nox version          # the version, and whether a newer release is out
nox version --json   # the same for other programs
```

`nox version` and `nox doctor` add one line on stderr when a newer release is out, and say when a
release in between fixes a security problem:

```
nox 1.79.0 is out, you have 1.77.0; a release in between fixes a security problem
```

nox only tells. It never downloads or installs anything.

- **What is asked:** two public addresses of nox's repository on `api.github.com`, the latest
  release and the published security advisories. The requests carry nothing about you, your machine
  or your project, and only version numbers are taken from the answers.
- **When:** at most once a day, and only when a person runs one of these two commands at a terminal.
  Never in CI or a git hook, and never from a scan, the MCP server or any other command. The answer
  is kept in `release-check.json` in `~/.nox` (or `NOX_HOME`).
- **If it does not work:** without a network, or when the answer is slow or unreadable, nox says
  nothing and the command works as before. A development build or a prerelease is not compared.
- **In JSON:** the field `update_check` has the `status` `update_available`, `up_to_date` or
  `not_checked`.

To switch it off, set `NOX_UPDATE_CHECK=off`, or put this in `~/.nox/config.yaml`. A repository
cannot change it:

```yaml
update_check: false
```

## Configuration

### .nox.yaml

Place a `.nox.yaml` file in your project root to configure scan behavior. This is separate from `.gitignore` — you may want to scan files that are tracked by git but excluded from security scanning (e.g., test fixtures, vendored code).

```yaml
# .nox.yaml — Nox project configuration

scan:
  # Paths to exclude from scanning (gitignore-style patterns)
  exclude:
    - "vendor/"
    - "testdata/"
    - "dist/"
    - "*.test.js"
    - "node_modules/"

  rules:
    # Disable specific rules entirely
    disable:
      - "AI-008"      # Unpinned model refs are acceptable in this project
      - "IAC-002"      # We use floating base image tags intentionally

    # Turn on opt-in rules, which do not run otherwise. `nox rules` tags them
    # `opt-in`. TAINT-011 is untrusted request data stored in the server-side
    # session (CWE-501, low severity). It is correct by definition and common
    # in ordinary login code, so it is off unless named here. AUTHZ-001 is a
    # possible IDOR in an Express, Fastify, Flask or FastAPI route:
    # authenticated, a record looked up by a caller-supplied id, and no
    # visible check that it belongs to the caller
    # (CWE-639, medium severity, low confidence). It cannot tell a resource
    # shared by design from an owned one, so without this line those routes
    # are not findings: the assessment lists them under "Additional
    # verification recommended" as a two-account test, and no machine output,
    # exit code or gate sees them. Named here, each is a finding. Its body
    # analysis covers Express, Fastify, Flask and FastAPI. AUTHN-001 is the
    # same arrangement, over Express, Fastify, Flask, FastAPI, Next.js, NestJS, Django, Spring, JAX-RS, Go (net/http, Gin, Echo, Chi and gorilla/mux), actix-web, ASP.NET Core (controllers, minimal APIs, Razor Pages), Rails and Laravel
    # routes, for a route with no visible authentication (an
    # administrative or account route, or any DELETE, PUT or PATCH, with no
    # auth middleware, decorator, dependency or check on the caller): a lead
    # by default, a finding when named here (CWE-306). WEBHOOK-001, a Stripe,
    # GitHub or Slack webhook payload accepted without signature
    # verification, is not opt-in: it reports by default. Nor are AUTHN-002, a
    # login, OTP or token-consuming reset route with no rate limit, throttle or
    # lockout visible on the route, its router, the application or the handler
    # (CWE-307; Spring Security formLogin/httpBasic count as login routes),
    # AUTHN-003, a registration, forgot-password or code-issuing route with no
    # throttle (CWE-770), and AUTHN-004, a POST authenticated by the session
    # cookie in a Flask or Express application with no CSRF protection
    # (CWE-352), and AUTHN-006, a function that writes a user's new password
    # hash and does not end that user's other sessions or tokens (CWE-613;
    # JavaScript/TypeScript, Python, Go, C#, PHP, Ruby, Kotlin and Java), and AUTHZ-002, a role-like value read from
    # a header, cookie or query string and compared with a literal to grant access
    # (CWE-807). A limit enforced in a gateway is not visible to
    # either; waive with that reason. SEC-951, the generic "credential-named key with a
    # random-looking value" rule, runs by default at medium severity and low
    # confidence; `disable` above switches it off.
    # AUTHZ-001 (record loaded by a caller-supplied id with no visible
    # ownership check) reports findings by default; naming it in `disable`
    # keeps those routes as assessment leads instead.
    # TAINT-013 (request text in a log line) leaves out debug and trace level;
    # naming it here reports those lines too.
    enable: []   # e.g. [TAINT-011, AUTHN-001]

    # Override severity for specific rules
    severity_override:
      SEC-005: low     # Downgrade generic API key detection
      IAC-003: info    # ADD vs COPY is informational here

# Default output settings (CLI flags override these)
output:
  format: json         # json, sarif, cdx, spdx, all
  directory: .          # Output directory

# Policy settings for CI pass/fail behavior
policy:
  fail_on: high          # Only fail on high+ severity
  warn_on: medium        # Warn on medium findings
  baseline_mode: warn    # warn | strict | off
  baseline_path: ""      # Default: .nox/baseline.json

# Default explain settings (CLI flags override these)
explain:
  api_key_env: OPENAI_API_KEY   # Env var name to read API key from
  model: gpt-4o                 # LLM model name
  base_url: ""                  # Custom OpenAI-compatible endpoint
  timeout: 2m                   # Per-request timeout
  batch_size: 10                # Findings per LLM request
  output: explanations.json     # Output file path
  enrich: ""                    # Comma-separated enrichment tools
  plugin_dir: ""                # Plugin binary directory
```

If `.nox.yaml` does not exist, nox runs with default settings (no exclusions, all rules enabled, JSON output).

### Exclude Patterns

Exclude patterns follow gitignore syntax:

| Pattern | Effect |
|---------|--------|
| `vendor/` | Exclude the `vendor` directory and all contents |
| `*.test.js` | Exclude all `.test.js` files anywhere |
| `dist/` | Exclude the `dist` directory |
| `testdata/` | Exclude test data directories |

The walk applies `scan.exclude` to tracked and untracked files. Git ignore rules apply only to untracked files.

**Nested repositories and worktrees.** The parent's `.gitignore` keeps applying beneath a directory it ignores:

- A linked worktree (`git worktree add`, `.git` is a file pointing into `.git/worktrees/`) under an ignored directory such as `.claude/worktrees/<name>/` is not scanned, even if the parent's index names it.
- A nested clone (`.git` is a directory) under an ignored directory is not scanned, because its files are not in the parent's index. The `.git` directory itself is never scanned.
- A submodule the parent tracks is still scanned, as git-tracked files are.
- Neither is skipped when it sits in a directory that is *not* ignored; ignore it, or add it to `scan.exclude`, to leave it out.

### Exclude Artifact Types

Skip entire artifact categories from scanning:

```yaml
scan:
  exclude_artifact_types:
    - artifact_types:
        - lockfile    # Skip all lockfile dependency scanning
        - container   # Skip container file scanning
      paths: []      # Optional: limit to specific paths
```

### Analyzer Rules

Disable specific rules for specific paths:

```yaml
scan:
  analyzer_rules:
    - analyzer: deps
      rules:
        - "VULN-001"     # Known vulnerability
        - "VULN-002"     # Typosquatting
      paths:
        - "**/node_modules/**"
        - "**/test/**"
      action: disable   # "disable" or "skip_analyzer"
```

This is useful for reducing noise from dependencies in `node_modules/` or test fixtures.

### Vulnerability source (NOX Intelligence, verified against OSV.dev)

Dependency scanning asks **NOX Intelligence** for advisories by default and
verifies every answer against a reference database (OSV.dev unless
`scan.osv.base_url` names a mirror). A record the service withholds is restored
from the reference and reported as a degradation, so the service can add
findings and can never remove one. What a lookup transmits is what an OSV
lookup transmits — `(ecosystem, package, version)` per dependency — and nothing
else. See [docs/intelligence.md](intelligence.md).

```yaml
scan:
  intelligence:
    disabled: false           # true: ask the reference database directly, never the service
    endpoint: ""              # self-hosted service; empty resolves NOX_INTEL_ENDPOINT, then the public service
    verify_against_osv: true  # default; set false only for a service you operate and audit yourself
    contribute: false         # opt-in: send redacted observations back after a `nox scan`
  osv:
    base_url: ""              # OSV-compatible reference (default https://api.osv.dev)
    disabled: false           # true: no vulnerability lookups at all (same as --no-osv)
```

Resolution order for the endpoint is `disabled` > `scan.intelligence.endpoint`
> `NOX_INTEL_ENDPOINT` > the compiled-in public service. `--offline` turns off
every lookup regardless. Contribution is a separate decision from querying and
is off until `scan.intelligence.contribute: true` is set AND this machine has
accepted the terms (`nox intel consent accept`; `nox intel forget` erases); only `nox scan`
contributes (never `diff`, `bench` or `intel preview`), and
`nox intel preview <path>` shows exactly what would be sent.

For estate-wide blast radius (a paid capability), `nox intel components` and
`nox intel evidence` describe a service and bind `nox attack` runs to a
candidate. They print what they would send and upload only with `--upload`.
See [Blast radius across the estate](intelligence.md#blast-radius-across-the-estate).

### Base images

A Dockerfile's `FROM` line names software nox does not otherwise see. nox
reads what a **digest-pinned** base image has installed and checks it like any
other dependency:

```yaml
scan:
  images:
    enabled: false  # on by default; false turns image reading off
    cache_dir: ""   # default ~/.nox/cache/oci, blobs by digest
```

Only an image advisory with a fix released gates a build. One the image's
distribution or upstream has not fixed yet is recorded at `info`, with its
real severity in `original_severity` and the reason in the message: there is
nothing to install, and failing CI on it would only teach people to turn the
check off. An advisory the distribution rates unimportant (Debian) or
negligible (Ubuntu) is recorded at `info` the same way. A scan that makes no
lookups (`--offline`, `scan.osv.disabled`) reads images from the cache only
and downloads nothing.

A container runs on its host's kernel. Where an image has only the kernel's
header files (`golang:bookworm` has `linux-libc-dev`, which a C compiler needs
and Debian builds from the source package `linux`), the advisories for that
source are recorded at `info` too, whether or not a fix is released, with
`severity_source: kernel_headers_only`, the packages in `severity_reason` and
the real severity in `original_severity`. Header packages are
`linux-libc-dev`, `linux-libc-dev-*-cross`, `linux-headers` (Alpine),
`linux-headers-*` and `linux-kbuild-*`. The severity stays when anything else
of a kernel source is installed (`linux-image-*`, `linux-modules-*`,
`linux-perf`, `bpftool`, or a package nox does not know), when nox cannot name
the installed packages (rpm), when a pin moved the package, and when a `RUN`
step in any stage installs a `linux-*` package that is not headers or installs
something nox cannot name (a variable, a `.deb` file, `dpkg -i`, `xargs`, an
install inside `sh -c`). nox does not resolve dependencies: a package with
another name that pulls a kernel in is not seen, nor is one a script installs
or `COPY` brings. The fingerprint does not change.

In a multi-stage build only the final stage ships. An image named by an
earlier `FROM` counts as shipped when the final stage is built on its stage,
or copies system files out of it (`COPY --from` of `/`, or a path under
`/usr`, `/lib`, `/bin`, `/etc`, `/var` or `/opt`). Advisories for any other
stage's image — a toolchain image that only hands over a binary — are
recorded at `info`, with `severity_source: build_stage_only`, the stage in
`image_stage`, and the real severity in `original_severity`. A `FROM` or
`COPY --from` naming a variable counts every stage as shipped. If you publish
an intermediate stage with `docker build --target`, read that stage's
findings at `original_severity`: the target is not in the Dockerfile, so nox
cannot see it. Why: `docs/adr/0004-build-stage-image-advisories-are-info.md`.

What ships is the image the Dockerfile builds, and its `RUN` steps can change
the base image's packages. A pinned install names the version the built image
has, because apt installs exactly that version or fails the build. So
`apt-get install [--only-upgrade] libexpat1=2.5.0-1+deb12u6`, in the stage
whose `FROM` names the image, replaces the base image's libexpat1. Its source
package (expat, the name Debian's advisories use) is then checked at that
version. A finding against it points at the pin's line, carries
`version_source: dockerfile_pin`, `pinned_package` and `base_image_version`,
and its remedy is to raise the pin. Only the named binary moves: an installed
libexpat1-dev keeps expat's old version, and with it the old advisories. The
shell form, the exec form, heredocs and `RUN --mount=…` are read; a stage built
`FROM` another stage is not followed.

A pin counts only where apt's failure fails the build. That means the pin is
in an `&&` chain in the step's last list, or, once errexit is on (`SHELL` with
`-e`, `set -e`, or `bash -e <<EOF`), last in its list. It must not be in a
pipeline, a `( )` or `{ }` group, an `if` or a loop, behind `!` or `&`, or in a
list with `||`. `apt-get install x=v || true`, `apt-get install x=v; rm -rf …`
under a plain `sh -c`, and a heredoc that ends in `echo done` all build
successfully whether or not the install did. So is a pin after anything earlier in the same `RUN` that
can end the step before the pin runs, or hand the step to code nox doesn't
read:

- `exit`, `exec`, `trap`, `return` or `logout`, including inside an `if`
  branch or a function body (`f() { … }` or `function f { … }`).
  `if [ "$TARGETARCH" = arm64 ]; then exit 0; fi; apt-get install …` skips
  the pin on arm64. These don't count inside a subshell (`( … )`, `$( … )`,
  backticks), which they end instead of the step.
- `eval`, `source`/`.` and `kill`, anywhere: the first two run code nox
  doesn't read, and `kill $$` ends the step even from a subshell.
- a command whose name is computed (`$x`, `${CMD}`, `$(echo exit)`).
- a function or alias named `apt-get`, `apt` or `dpkg`, which replaces the
  package manager.

Sourcing `/etc/os-release` or `/usr/lib/os-release` only sets variables, so
it doesn't count, unless something earlier in the build stage could have
written it: a `COPY` or `ADD` whose destination covers it, a redirection to
it, or any command with an argument that could name it or a directory above
it (`/`, `/etc`, `/usr`, `/usr/lib`), as a word, a `key=value` value
(`of=`, `--output=`), a short option's attached value (`-O/etc/os-release`,
`-C/`) or a path inside a word (an interpreter's `open()`). So does any
command that runs code nox doesn't read: an interpreter (`sh`, `bash`,
`python`, `perl`, `ruby`, `node`, `php`) given a script, a module or stdin
rather than `-c`/`-e` code; a program named by its path (`./install.sh`,
`/tmp/x`, `/usr/local/bin/app`); or a build tool that runs the project's
own code (`make`, `pip install`, `npm`/`pnpm` `install`/`ci`/`run`/`exec`,
`yarn`, `npx`). `env` is read through to the command it runs. So does
installing a package file directly (`dpkg -i x.deb`,
`apt-get install ./x.deb`), which can carry any file. A system binary
(`/bin`, `/sbin`, `/usr/bin`, `/usr/sbin`) run by its path is the image's
own and doesn't count, unless something earlier in the stage could have
replaced it (a `COPY` into `/usr/bin`, `cp … /usr/bin/x`). A program run
by its bare name (`foo`) counts when the stage wrote a file of that name,
wrote into a directory on PATH where it would be found (the default
`/usr/local/sbin`, `/usr/local/bin`, `/usr/sbin`, `/usr/bin`, `/sbin`,
`/bin`, plus any an `ENV PATH=`, a `PATH=` prefix, `env PATH=` or
`export PATH=` adds), or set PATH to something nox can't resolve (another
variable, a relative entry). The shell's own builtins (`echo`, `test`,
`cd`, …) run without a PATH lookup, but which names are builtins depends
on the shell: Debian's `/bin/sh` is dash, which looks up `declare`,
`typeset`, `let`, `source` and `builtin` on PATH, so those count as
programs unless a `SHELL ["/bin/bash", …]` instruction makes bash the RUN
shell. Packages installed by name (`apt-get install
curl`) are the distribution's and don't count as replacing a binary.

A command is read through the wrappers that run it (`sudo`, `nice`,
`nohup`, `timeout`, `stdbuf`, `xargs`, `exec`, `time`, `setsid`,
`ionice`, `env`, `command`), and the script a shell or `su` is given with
`-c` is read like the RUN step itself; `su` without `-c` runs a shell nox
doesn't read. The RUN shell runs the whole step, so the exemption also ends
when it may not be the image's own: a `SHELL` outside the system
directories, or `/bin/sh` (and the dash it links to), a `SHELL`'s program
or the `bash` an `env` finds, written earlier in the stage. Paths under
`/bin`, `/sbin` and `/lib` are the same files as under `/usr` on a
merged-`/usr` image, and are read that way.

A link from one system binary to another (`ln -sf /bin/bash /bin/sh`, or
`ln -sf bash /bin/sh`) doesn't replace the link: the program it leaves is
still the image's own, unless the stage replaced the link's source, before
or after the link was made. Any other `ln` (a source outside the system
directories, a glob or variable, several sources, `-t`) is read as writing
every path it names. A removal (`rm`, `unlink`) of a path that such a
link then recreates (`rm /bin/sh && ln -s /bin/bash /bin/sh`) is judged by
the link; a removal nothing recreates, or of a directory above it, still
ends the exemption.

Limits of this rule. It errs toward ending the exemption, which only makes
a pin whose own step sources os-release a step nox can't see; it never
clears a finding. So `pip install` (which can run a source distribution's
setup code) and `npm`/`pnpm`/`yarn` (lifecycle scripts) end it even when
the packages run nothing. Other build tools that run project code
(`cargo build`, `mvn`, `gradle`, `go generate`, `bundle install`) are not
recognised: a pin after one of them followed by `. /etc/os-release` keeps
the exemption. Writes nox can't see (from the base image or an earlier
stage, other than through `COPY --from` into this one) are not
considered.
No list of writing commands is complete (`dd`, `curl -o`, `tar -C /`,
`unzip -d /`, `rsync`, …), so any argument counts. Paths resolve against
`WORKDIR` and a literal `cd`; from an unknown directory, a relative word
counts only if it could be part of the path (`etc`, `os-release`, `..`).
Over-reaching here only drops the exemption, so the pin is reported as a
step nox cannot see; it never clears a finding.
Sourcing any other file, another `/etc/*-release` included, counts. nox treats a pin like
those as a step it cannot see, described below. An `apt-get` that installs nothing
(`-s`, `--simulate`, `--dry-run`, `-d`, `--download-only`, `--print-uris`,
`--assume-no`, `-o APT::Get::Simulate=true`) is not an install. A Dockerfile
over 1 MiB is not read.

Steps that change packages without naming versions (`apt-get upgrade`, an
unpinned `apt-get install`, `dpkg -i`, `apk upgrade`, `dnf upgrade`) are not
modelled. What they leave depends on the archive on the day of the build, and
nox gives the same answer for the same inputs. Assuming they fixed whatever
they could would be a silent all-clear for anything the archive did not have
yet. The base image's advisories are still reported, and each finding says
which steps may have changed it (`image_changed_at_lines`). The scan records an
advisory degradation naming those steps. The fingerprint does not include that
note, so existing baselines and VEX statements still match them. To have nox check
the version you ship, pin it. A pin nox cannot apply is recorded the same way:
a package the base image does not have, whose source package dpkg's status
does not name, or a binary whose version does not follow from its source's.

For each `FROM name@sha256:…` nox fetches the manifest and layers by digest
(anonymous pulls only; a registry that wants credentials is reported as not
read), checks every blob against its digest, applies the layers' whiteouts,
and reads only the files that list installed software: `os-release`, Alpine's
apk database, Debian's dpkg status (and distroless `status.d`), the Go
toolchain's `VERSION`, and the build info of Go executables (Go 1.18 and
later), which names the Go release and every module linked. Nothing in the image is executed. The packages are
inventoried at the `FROM` line and reported with the image they came from;
their advisories are not judged by this tree's code, which is not what the
image runs. A tag-only reference is reported as not checked: a tag names no
fixed content, so nox does not resolve it. An offline scan reads the cache
only.

Alpine, Debian and Ubuntu packages are checked against OSV's advisories for
that release, compared in apk's and dpkg's own version order; for Ubuntu the
standard-archive stream (`24.04:LTS`) comes from the image's os-release.
An advisory the distribution rates unimportant (Debian) or negligible
(Ubuntu) is recorded at info. AlmaLinux and Rocky Linux (EL9 and later) are
read from rpm's sqlite database and compared in rpm's version order. Red Hat
and UBI images are not checked: Red Hat publishes advisories per product
repository, and rpm does not record which one a package came from. Nor are
rpm's Berkeley DB (EL8 and earlier) or SUSE.

OpenSSL linked statically into a binary (Node.js bundles its own) is read
from the version text OpenSSL compiles in, and checked against OSV's OpenSSL
advisories with the fixed release derived from the series. The text alone is
not enough: a program built against the system libcrypto carries it too, and
runs whatever the distribution installed. So a binary counts as bundling
OpenSSL only when its dynamic section names neither libcrypto nor libssl; a
libcrypto in the system library directories is the distribution's own,
already checked from its package database. A binary whose libraries cannot
be established, a development build, or an OpenSSL before 3 is reported as
not checked. See
[docs/design/container-image-advisories.md](design/container-image-advisories.md).

### Predictive Slopsquat Feed (SLOP-002)

The SLOP analyzer can consume a versioned, offline **predictive slopsquat
blocklist** — a signed, content-addressed list of package names an LLM is likely
to hallucinate that were verified *unregistered (squattable)* when the feed was
generated. When an imported name matches a high-risk entry, `SLOP-002` fires with
a severity derived from the entry's risk tier.

It is **on by default** when NOX Intelligence is enabled and the scan is online:
nox fetches the signed feed and verifies it under the key built into nox
(`slopfeed-key-v1`). `scan.slop.disabled: true` opts out; a configured
`signature_key_path` overrides the built-in key. The feed is purely additive.

```yaml
scan:
  slop:
    # disabled: true             # opt out of the default NOX Intelligence feed
    feed: bundled                 # ship-in-binary feed; or a path to a feed JSON
    require_signature: false      # reject unsigned/bad-signature feeds
    signature_key_path: keys/slopsquat.pub.pem   # PEM Ed25519 public key
```

Only the out-of-band generator (`cmd/slopfeed`) queries registries; `--offline`
makes no request at all. A malformed, tampered, or digest-mismatched
feed fails closed (predictive dimension off, a visible `slop_feed` degradation
recorded). See [docs/slopsquat-feed.md](slopsquat-feed.md) for the feed format,
trust model, regeneration, and the responsible-disclosure note.

### MCP advisory feed

`scan.mcp_feed` joins the MCP servers a scan finds with NOX Intelligence's
signed feed of public advisories for MCP packages and reports `MCP-026`, "an
advisory affects this MCP server package", for a server whose pinned version an
advisory's own interval contains. It is on by default (online, intelligence
enabled), verified under the key built into nox; `signature_key_path` overrides
it and `scan.mcp_feed.disabled: true` opts out. See
[docs/mcp-advisory-feed.md](mcp-advisory-feed.md).

### SQL queries in Go (SQLI-001)

SQLI-001 has two levels in Go. A query that the lines alone show, such as text in quotes joined
in the call that runs it, is high. One that nox finds only through the syntax of the file, mostly
in backticks or kept with `:=` first, is **medium**: nox doesn't check where the joined text comes
from, so it can be a request or a harmless table name. Medium doesn't mean safe. To stop a build
for these as well, set `fail_on` to `medium`.

If the syntax of a file takes too long to follow, nox reads only its lines, and the scan says so.
That is for files built to be slow: ordinary ones stay far below the limit.

### Conditional Severity

Override severity based on rule patterns and paths:

```yaml
scan:
  conditional_severity:
    - rules:
        - "SEC-005"     # Generic API key
        - "SEC-006"     # Generic password
      paths:
        - "**/config/**"
        - "**/*.config.js"
      severity: low     # Downgrade to low severity
    
    - rules:
        - "VULN-*"      # All vulnerability rules
      paths:
        - "**/node_modules/**"
      severity: info    # Only show as informational
```

### Generated Paths (content-rule noise filter)

The content rule families (`AI-*`, `MCP-*`) are not run against generated and
vendored files — lockfiles, minified bundles, generated type definitions —
because those files are not human-authored and only ever yield false
positives there. This is **on by default** with a sensible built-in set
(`package-lock.json`, `pnpm-lock.yaml`, `*.min.js`, `worker-configuration.d.ts`,
`*.pb.go`, `*_pb2.py`, `*.generated.*`, …).

Dependency scanning is unaffected: the deps analyzer still reads lockfiles
directly, so this never hides a real CVE.

```yaml
scan:
  generated_paths:
    # disabled: true        # turn the filter off entirely
    extend:                  # add to the built-in set
      - "internal/gen/*.go"
      - "*.snap"
    # override: [...]        # replace the built-in set entirely (advanced)
```

Tune precedence: `disabled` wins; otherwise `override` (if set) replaces the
defaults; otherwise the defaults plus `extend` apply.

### Files named on the command line

Set `scan.command_line_files: downgrade` for programs that open paths selected
by the person running them, with that person's permissions.

```yaml
scan:
  command_line_files: downgrade
```

With `downgrade`, the project vouches that whoever names a file on the command
line is entitled to open it. Nox takes that on trust and keeps argv-sourced
TAINT-004 findings at low severity. A finding keeps its usual severity if Nox
traces another catalog source, such as a request, standard input, or the
environment, to the same path. Nox uses the sources and flows it already models,
including cross-file calls it can resolve in the source call graph. A source
outside that model, such as an untracked module global, does not prevent the
downgrade.

The scan summary and JSON report record the project setting. Each adjusted
finding carries the reason, including in `nox explain`. Explicit rule severity
overrides take precedence. The default value is `report`.

Use `report` for programs that run with more rights than the person who starts
them, or that other services start with arguments supplied by their own users.
A web server passing a request parameter to a command-line program is one
example.

### Context-gated severity (non-production downgrade)

A code-pattern finding in test, example, docs, or vendored/generated code is far
less actionable than the same finding in shipping source. Nox applies the
deterministic, path-based analogue of dependency reachability gating: it
**downgrades by one severity level** (critical→high→medium→low→info) any
code-pattern finding whose file sits in a non-production tree.

This is **on by default**. To turn it off:

```yaml
scan:
  context_downgrade: false
```

Scope — non-production paths (case-insensitive, `**` spans any depth):
`**/test/**`, `**/tests/**`, `*_test.*`, `**/testdata/**`, `**/example/**`,
`**/examples/**`, `**/docs/**`, `**/vendor/**`, `**/node_modules/**`,
`**/*.min.js`, `**/dist/**`, `**/build/**`, `**/generated/**`, `**/__mocks__/**`.

Scope — rule families downgraded: the code-pattern families whose actionability
depends on where the code ships — `AI-*`, `MCP-*`, `AGENT-*`, `IAC-*`, `TAINT-*`,
`SLOP-*`, `VARIANT-*`. Deliberately **excluded**:

- `SEC-*` — a secret committed in a test fixture is frequently a real, leaked
  credential; it is graded by the secret, not by the file.
- `VULN-*`, `CONT-*`, `LIC-` — dependency/container/license facts. The risk is a
  property of the package, not of the manifest's location.

Downgraded findings are auditable: the original level is preserved in
`original_severity` and `context: non-production` is recorded in the finding
metadata. An explicit `conditional_severity` override always wins — it runs
first and is never re-downgraded.

### .noxignore

Create a `.noxignore` file (similar to `.gitignore`) for additional exclusions:

```
# Skip lockfiles
package-lock.json
yarn.lock
pnpm-lock.yaml

# Skip test directories
test/
__tests__/
*.test.js
*.spec.js

# Skip node_modules
node_modules/
```

Put `.noxignore` in the folder you scan. Its rules apply to both tracked and
untracked files. A tracked file listed only in `.gitignore` is still scanned.

Use `!` to bring a path back. For example, put `web/` and then `!web/keep.py`
on separate lines to scan just `keep.py` from that folder. A `.noxignore`
exception can also bring back an untracked file listed in `.gitignore`.
It still has to pass `scan.exclude` and `scan.include`.

The terminal, findings JSON, SARIF, HTML and MCP reports say what the walk
left out and which setting left it out. They count files the walk reached and
name folders it skipped without opening. They show up to 20 folder names
across all sources and give the number of remaining folders. Git ignores
are listed together on one line in the text reports. The repository's
`.git/info/exclude` and the user's default global ignore file share the label
"git's own ignore settings." Only exclusions from `.noxignore`, `scan.exclude`
or `scan.include` qualify the headline. Unverified dependencies are still
reported.

When `--changed-since` selects changed paths, the counts and folders cover
those paths. The rules also apply in linked worktrees. A scan that names a single
file still scans that file directly. `--no-respect-gitignore` skips both
ignore files and keeps the scan settings from `.nox.yaml`.

### Rule Overrides

**Disabling rules:** Add rule IDs to `scan.rules.disable`. Disabled rules produce no findings.

**Severity overrides:** Map rule IDs to new severity levels in `scan.rules.severity_override`. Valid severities: `critical`, `high`, `medium`, `low`, `info`.

### Output Defaults

The `output` section sets defaults for `--format` and `--output` flags. CLI flags always take precedence:

```bash
# Uses config defaults (e.g., format: sarif, directory: reports)
nox scan .

# CLI flags override config
nox scan . --format json --output ./custom-dir
```

### Policy Settings

The `policy` section controls CI pass/fail behavior:

```yaml
policy:
  fail_on: high          # Only fail on high+ severity findings
  warn_on: medium        # Warn on medium severity findings
  baseline_mode: warn    # How baselined findings affect results
  baseline_path: ""      # Custom baseline file path (default: .nox/baseline.json)
```

**`fail_on`** — Minimum severity to cause a non-zero exit code. Findings below this threshold do not cause failure. Valid values: `critical`, `high`, `medium`, `low`, `info`. When not set, any finding causes failure.

**`warn_on`** — Minimum severity to produce a warning (printed but does not affect exit code).

**`baseline_mode`** — Controls how baselined findings are handled:

| Mode | Behavior |
|------|----------|
| `warn` | Baselined findings produce warnings but do not count toward failure |
| `strict` | Baselined findings count toward failure (same as new findings) |
| `off` | Baseline not applied |

**Examples:**

```yaml
# Gradual adoption: only fail on critical, warn on everything else
policy:
  fail_on: critical
  warn_on: low
  baseline_mode: warn

# Strict mode: all findings must be addressed
policy:
  fail_on: info
  baseline_mode: strict
```

#### In the artifacts

Every `findings.json` carries a `meta.capabilities` matrix: one row per analysis
capability, what provides it on this installation, and how many subjects it
actually reached a conclusion about in this scan.

```json
{
  "meta": {
    "capabilities": [
      {"capability": "lexical_context", "provided": true,
       "providers": ["core/lexctx"], "answered": 48, "inconclusive": 0},
      {"capability": "call_graph", "provided": false,
       "answered": 0, "inconclusive": 0},
      {"capability": "reachability", "provided": true,
       "providers": ["core/analyzers/deps"], "answered": 0, "inconclusive": 0}
    ]
  }
}
```

Read the three rows above as three different things, because they are:

- `call_graph` is a **limit**. Nothing on this installation can answer it, so
  the scan could not ask. Install a plugin that provides it, or read any finding
  that depends on it as unevaluated.
- `reachability` is a **gap**. It is provided, and this scan put the question to
  nobody. That is not a clean result — it is an unused analysis.
- `lexical_context` answered 48 subjects. `inconclusive` counts the ones it was
  asked about and could not determine, and those are never added to `answered`:
  "ran and could not tell" is not coverage.

`provided` and `answered` are separate on purpose. `provided` is a property of
the **installation** and is knowable without running anything; `answered` is a
property of **this run**. They come apart exactly when something fails at
runtime — `reachability` is provided by every nox build, and on a scan whose
advisory source was unreachable it establishes nothing at all.

`results.sarif` carries the same information as
`invocations[].toolExecutionNotifications`, at level `note`. SARIF has no other
slot for a statement about the run rather than the code, and without it Code
Scanning renders a scan that *could not look* and a scan that *looked and found
nothing* identically — both green.

This is why the matrix is emitted even when everything worked: a report listing
only the capabilities that succeeded is one a reader will take for the complete
set of questions nox asks.

#### What each rule family did with its candidates

A scan that records reasoning (`--evidence-out`, `--emit-hypotheses`, `nox why`,
MCP) carries `meta.stage_accounting`:

```json
{"family": "SEC", "candidates": 52, "promoted": 12, "refuted": 8,
 "withheld": 32, "unresolved": 0}
```

A finding count cannot tell a family that refines from one that does not — both
produce findings. This can:

- **promoted** became a reported finding
- **refuted** was removed by *evidence*: a match inside a comment, a placeholder
  value, a companion found in another file
- **withheld** was removed by *configuration* or deduplication, which says
  nothing about whether the finding was true
- **unresolved** was considered and neither reported nor removed

`refuted` and `withheld` are separate on purpose. Collapsing them would make a
family that only deduplicates look like one that reasons.

The four counts partition `candidates` exactly, so an accounting that does not
add up is a bug rather than a judgement call.

It carries **no timing**. `findings.json` is byte-identical across runs by
contract and a duration is not.

#### Call paths, for Go

A Go finding can carry the chain of calls that reaches it:

```json
{
  "RuleID": "SEC-330",
  "Location": {"FilePath": "core/attack/graph.go", "StartLine": 818},
  "Metadata": {
    "call_path": "cli.main -> cli.run -> cli.runAttack -> core/attack.BuildPlan -> ...",
    "entry_kind": "concrete"
  }
}
```

`entry_kind` says what the path starts at, and the three are different claims:

| kind | means |
|---|---|
| `route` | the handler of an HTTP route the route reader found; `entry_reason` names it. A request starts it |
| `concrete` | `main` or `init`, or a script's top-level code — execution genuinely begins here when the program runs or the file is loaded |
| `test` | the test runner reaches it; real execution, of the test suite |
| `exported` | an outside caller *could* reach it. Not evidence that anybody does |

**It never reports that no path exists.** A syntactic call graph cannot see
interface dispatch, function values, generics, embedding, reflection or
generated code — each is a call it does not have, and each is a place a path
could hide. So a finding with no `call_path` is one nox did not find a route to,
never one it showed unreachable, and nothing here can suppress a finding.

Go is read with its own parser. Every other language the taint engine reads
(Python, JavaScript/TypeScript, Java, Kotlin, C#, Ruby, PHP, Rust, Swift, Dart,
Scala, C/C++, Objective-C, Lua, Perl, PowerShell, shell, Groovy, Elixir) is
read through the functions and calls the taint extractor already records. A
call binds only when it names one function: a bare name defined once in the
file or once in the project, a call on `self`/`this`, or a call qualified by a
module that is a file in the tree. A method on a value of unknown type binds to
nothing. A finding in a file neither reads (a manifest, a config, YAML) reads
`unsupported` for `call_graph` and `entry_point` — nothing could have asked,
as distinct from nobody having asked. A Go project with no `go.mod` is also
`unsupported`: without the module path the cross-package edges cannot be
resolved, and a mostly-disconnected graph's silence would mean nothing.

#### Asking what would settle it: `--emit-hypotheses`

A scan can write the active-testing questions its findings raise:

```bash
nox scan . --emit-hypotheses hypotheses.json
```

Each hypothesis states the subject it is about, the entry point and attacker
input, what would have to hold for it to succeed, what oracle would settle it,
the assumptions it makes without evidence, and — the reason it is a hypothesis
rather than a conclusion — the questions still open about that finding:

```
unknowns:
  - symbol_resolution: does the build actually reference the affected symbol?
  - taint: does untrusted input reach this location?
  - call_graph: is there any call path that reaches this code?
      (nothing on this installation can answer it)
  - reachability: is this code reachable from an entry point?
```

Those are **per finding**, not per scan. A YAML finding and a Go finding in the
same scan carry different open questions, because different analyses applied to
them.

**Nothing is tested.** `nox scan` executes nothing, ever — the guarantee is
structural, not a check: the scan pipeline cannot even import the code that
touches a target. This writes a file. Running it is a separate, explicit act:

```bash
nox attack run --plan hypotheses.json --authorize
```

A finding you have waived — `nox:ignore`, a baseline entry, a VEX statement —
raises no hypothesis, and appears in the plan's `skipped` list saying so.
Actively verifying something you accepted is a deliberate act, not a default.

The flag implies `--evidence-out`'s recording, because a hypothesis carries what
the scan established about its subject and there would otherwise be nothing to
carry.

#### Every finding says whether it was validated

Every finding a scan reports carries an `Exploitability` state, and for a scan
it is always `POTENTIAL`:

```json
{"RuleID": "SEC-003", "Exploitability": "POTENTIAL"}
```

That is not a placeholder. It is the true state of a condition nobody has tried
to exploit — `nox scan` executes nothing, ever — and saying it out loud is the
point. A finding silent about never having been validated reads as a stronger
claim than it is, and silence is what an ordinary scan used to produce.

Only `nox attack`, which executes something under `--authorize`, can move a
finding off `POTENTIAL`. No amount of static analysis reaches `CONFIRMED`, and
nothing reaches `PREVENTED` without a defence actually being observed — "we
attacked it and saw nothing" and "a defence stopped the attack" produce
identical silence, and only the second is a claim.

`EvidenceConfidence` sits beside it and behaves differently on purpose: it is
derived from the recorded evidence, so it appears only when the scan recorded
reasoning (`--evidence-out`, `nox why`, MCP). Empty means **no evidence was
recorded**, never "the evidence was weak" — an empty ledger aggregates to LOW,
and reporting that would claim nox weighed something it never collected.

#### Per finding, not per scan

The matrix above is a run-level summary, and it cannot answer the question
somebody triaging one finding actually asks: was reachability evaluated for
**this** one? "reachability answered 4 subjects" leaves the reader of the other
forty-nine to guess, and the comfortable guess is the wrong one.

So every finding names its own competence profile:

```json
{
  "RuleID": "DATA-001",
  "Location": {"FilePath": "values.yaml"},
  "CompetenceProfile": "c3"
}
```

resolved against `meta.competence_profiles`:

```json
{"id": "c3", "subjects": 5, "gaps": [
  {"capability": "lexical_context", "state": "unsupported",
   "reason": "unsupported — this analysis cannot apply here"},
  {"capability": "constant_evaluation", "state": "unsupported", "reason": "..."},
  {"capability": "taint", "state": "not_evaluated", "reason": "..."}
]}
```

That YAML finding was **not** lexically analysed — nox has no YAML lexer, so it
could not tell a match in a comment from one in a value. A Go finding in the
same scan was, and resolves to a different profile. One scan, different
competence for different findings, which is the fact a run-level matrix
structurally cannot express.

It is an ID rather than an inline list because competence varies by class and
not by finding: measured, 53 findings on the precision suite resolve to 4
distinct profiles, and 62 on nox's own tree to 3. Profile IDs are stable within
a scan and assigned in sorted order, so identical runs number them identically —
but they are **not** stable across scans and must not be stored as if they were.

In `results.sarif` the same information is resolved inline on each result, as
`properties.nox_unevaluated`, because a SARIF consumer has no way to look a nox
profile ID up.

An empty `CompetenceProfile` means the scan recorded no coverage. It does not
mean everything was evaluated.

#### Via MCP

The evidence surface is on the MCP server too, because an agent triaging a scan
needs it more than a person does — a person can read the terminal and notice
what is missing.

| tool | what it answers |
|---|---|
| `analysis_capabilities` | what this installation can establish, and what **this scan** actually established |
| `why` | the eight questions for a finding (fingerprint, prefix, or rule ID) |

`analysis_capabilities` is the one worth calling before summarising a scan. The
MCP surface already carried degradations, which say a check *broke*; nothing
said a question was never *asked*. A capability that is provided but answered
nothing was available and unused — not a clean result.

MCP scans record reasoning so `why` has evidence to answer from. Both tools are
read-only, like the rest of the MCP surface.

#### `nox why` — the eight questions

```sh
nox why .                 # every finding
nox why . SEC-003         # one rule
nox why . 65f66b3f2c17    # one finding, by fingerprint prefix
```

Answers, for each finding: what was observed, why it matters, what supports it,
what argues against it, **what was not evaluated**, the potential impact,
**whether it affects this application**, and what to do.

The two in bold are the ones a scanner usually leaves out. An analysis that
never ran is a gap, not a limit, and silence about it lets a reader assume
everything was looked at — so `nox why` names each capability that reached no
conclusion, and distinguishes "nothing on this installation can establish it"
from "the analysis ran and could not tell" from "nothing asked here", because
your next step differs in each case.

It is deterministic: it reads only what the scan established, so the same
finding always produces the same answers and every sentence traces to a claim, a
capability state, or the rule's own metadata. `nox explain` is the other one —
it asks a language model to write prose, which is useful for different reasons.
Only one of them can be put in front of an auditor.

`--json` emits the structured form.

**How to settle it.** For SQLI-001, TAINT-001, TAINT-002, TAINT-004, TAINT-006, FILEPATH-001 and AI-006
the answer also names the form of the code that nox reads as safe in this language, and the line that
accepts the finding once you have checked it:

```
How to settle it
  Bind the value instead of joining it. nox reads this as safe:
      db.QueryContext(ctx, "SELECT a FROM t WHERE id = $1", v)
  Only if you have checked that the value can do no harm, put this on the line above: // nox:ignore SQLI-001 -- <why it is safe>
```

The repair comes first. A mark repairs nothing, it only says that somebody looked. The code is whole,
and exactly this text is tested: nox is quiet about it. The same advice is in `nox show`, in the SARIF help of the rule, and
in `how_to_settle` of `nox why --json` and the MCP tool `get_finding_detail`.

#### Keeping the evidence: `--evidence-out` and `nox replay`

A scan gathers evidence for and against every candidate it considers, and throws
it away when the scan ends — it lives out-of-band because carrying it inline
costs about 2.4x the size of the findings themselves on a large repository.

`--evidence-out` keeps it:

```sh
nox scan . --evidence-out evidence.json
nox replay evidence.json
```

`nox replay` re-derives every verdict in the artifact from the evidence the
artifact contains, and reports any that come out differently. It reads nothing
else — not your repository, not the rules, not the network — which is what makes
it still answerable months later, when all three have moved on.

```
37 verdict(s) reproduced exactly under adjudicator 1
```

Exit code is `0` when every verdict reproduced, `1` when one did not. A verdict
that differs because nox's adjudicator itself changed is reported as a change
rather than a failure, and still exits `0`:

```
12 verdict(s) replayed under adjudicator 2 against an artifact from 1;
3 differ, which is a change in adjudication rather than a defect
```

The artifact holds the scan's input identity, what each analysis capability
established, every claim with its provenance, the relationships between
subjects, and the adjudicated verdict for each finding. `--json` emits the
replay result for a CI step to read.

Two things it deliberately does not do. It does not re-run the scan, so it
cannot tell you whether your code still has the finding — that is `nox scan`. And
it is not a full historical reconstruction: the rule set, analyzer versions and
advisory data are not snapshotted, so it answers "does this evidence support
this verdict?" rather than "would this scan happen again identically?".

#### Two confidences, and which one filters

A finding carries two confidence values, and they answer different questions:

| Field | Question | Range on a static scan |
|---|---|---|
| `Confidence` | How likely is this a true positive? | `high`, `medium`, `low` |
| `EvidenceConfidence` | What strength of evidence was recorded for it? | `LOW`, `MEDIUM` |

`--min-confidence` filters on the first. It is the analyzer's calibrated
judgement about its own rule, and on nox's precision corpus it is accurate — 37
true positives, no false ones.

`EvidenceConfidence` appears only on scans that recorded reasoning, and it is a
statement about the *ledger*, not about the world. It cannot exceed `MEDIUM` on
a static scan: the evidence model puts `HIGH` at the strength of a controlled
reproduction, a confirming source or a published advisory, and reading code
does not produce those. A finding at `high` confidence with `MEDIUM` evidence
is the ordinary case, not a contradiction — it means the rule is reliable and
nothing has independently corroborated this particular hit.

Do not filter on `EvidenceConfidence` expecting it to behave like
`Confidence`. Requiring `HIGH` would match nothing on any project.

#### Requiring an analysis to have run

`fail_on` gates on what nox found. The two settings below gate on what nox was
able to determine, which is a different question and the one that goes wrong
quietly — a scan whose analysis could not run reports no findings, and no
findings looks exactly like a clean result.

```yaml
policy:
  uncertainty: fail                        # warn (default) | fail | ignore
  require_capabilities: [reachability]     # empty by default
```

**`require_capabilities`** — the analyses this project's triage depends on.
Empty by default, which is every existing repository and changes nothing for
them. Listing one asserts that you rely on that question being answered, and
nox will tell you when it stops being. Run `nox analysis-capabilities` to see
the names and what this installation provides.

A requirement is met only when the capability is provided **and this scan
actually reached a conclusion with it**. Those come apart the moment something
fails at runtime, which is the only moment the setting exists for. Three ways it
can go unmet, worded apart because each needs a different response:

| Message | What happened | What to do |
|---|---|---|
| `not provided by this installation` | Nothing on this build can answer it | Install the plugin that provides it |
| `ran but could not determine anything` | The analysis ran and came back empty | Look at why — a slow or partial source, a timeout |
| `provided, but nothing in this scan put the question` | The capability exists and this scan never used it | Check the scan reached the code you think it did |

**`uncertainty`** — what an unmet requirement does. `fail` exits non-zero;
`warn` prints and does not change the exit code; `ignore` skips the check. A
mistyped value is rejected rather than resolved to the permissive default.

**The default follows the declaration.** With no `require_capabilities` listed
there is nothing to gate on and the mode is immaterial. With one listed, the
default is `fail`: declaring a requirement is itself the deliberate act, and
answering it with a warning nobody gates on is how a project stops finding out
that what it relies on stopped being answered. Set `warn` explicitly to keep the
signal without the gate.

> **Changed in 1.35.0.** This defaulted to `warn` in both cases. §1.5.3 of the
> design specified `fail` becoming the default "only after a release where the
> warning names the flag" — that was 1.32.0, and two releases have shipped
> since. Only projects that already list `require_capabilities` are affected.

Worth knowing what this does *not* cover: `require_capabilities` speaks about
analyses, not about every check completing. For "fail if any part of the scan
did not finish", use `--fail-on-degraded`. A check that crashes on a file needs no
flag: `nox scan` names the check and the file (`analyzer_panic` in
`meta.degradations`), reports everything else and exits 2.

### Explain Defaults

The `explain` section configures defaults for `nox explain`. CLI flags always take precedence.

| Field | Default | Description |
|-------|---------|-------------|
| `api_key_env` | `OPENAI_API_KEY` | Environment variable name to read the API key from |
| `model` | `gpt-4o` | LLM model name |
| `base_url` | (empty) | Custom OpenAI-compatible API endpoint |
| `timeout` | `2m` | Per-request timeout |
| `batch_size` | `10` | Findings per LLM request |
| `output` | `explanations.json` | Output file path |
| `enrich` | (empty) | Comma-separated plugin enrichment tools |
| `plugin_dir` | (empty) | Directory containing plugin binaries |

Use `api_key_env` to configure a different provider without changing code:

```yaml
# Use Anthropic instead of OpenAI
explain:
  api_key_env: ANTHROPIC_API_KEY
  model: claude-sonnet-4-5-20250929
  base_url: https://api.anthropic.com/v1

# Use a local Ollama instance (no API key needed)
explain:
  base_url: http://localhost:11434/v1
  model: llama3
  timeout: 5m
```

The API key itself is **never** stored in `.nox.yaml` — only the name of the environment variable. This prevents accidental commits of secrets.

---

## Inline Suppressions

Suppress specific findings directly in source code using `nox:ignore` comments. This works with any comment style:

```go
// nox:ignore SEC-001 -- false positive in test data
var testKey = "AKIAEXAMPLEFAKEKEY"
```

```python
# nox:ignore SEC-005
api_key = os.environ["API_KEY"]
```

```sql
-- nox:ignore SEC-003 -- test credentials
INSERT INTO users (token) VALUES ('test-token');
```

```html
<!-- nox:ignore AI-001 -->
<div>{{ user_input }}</div>
```

```css
/* nox:ignore IAC-001 */
```

**Syntax:** `<comment-marker> nox:ignore <RULE-ID>[,RULE-ID...] [-- reason] [expires:YYYY-MM-DD]`

**Features:**

| Feature | Syntax | Example |
|---------|--------|---------|
| Single rule | `nox:ignore SEC-001` | Suppress one rule |
| Multiple rules | `nox:ignore SEC-001,SEC-002` | Suppress multiple rules |
| With reason | `nox:ignore SEC-001 -- false positive` | Document why |
| With expiration | `nox:ignore SEC-001 -- expires:2026-06-01` | Auto-expire |
| Trailing comment | `var x = 1 // nox:ignore SEC-001` | Suppress on same line |
| Dedicated comment | `// nox:ignore SEC-001` (line above) | Suppress next line |

**Supported comment styles:** `//` (Go, JS, Java, C, Rust), `#` (Python, Ruby, Shell, YAML), `--` (SQL, Lua), `/*` (CSS, C), `<!--` (HTML, XML).

**Keep a dedicated directive on one line.** A dedicated comment applies to the
**next non-blank line**. If the reason wraps onto a second comment line, the
waiver lands on that continuation comment instead of the code — the finding is
still reported, with nothing to indicate the suppression missed:

```go
// nox:ignore SEC-001 -- this reason wraps onto
// a second line, so the waiver targets THIS comment
var testKey = "AKIAEXAMPLEFAKEKEY" // still reported
```

Write it on a single line, or put it as a trailing comment on the finding's own
line. Consecutive `nox:ignore` comments are fine — stacked directives all apply
to the next line of code.

Suppressed findings are marked with `status: "suppressed"` in the output and do not count toward policy failure.

**Recording a verified "verify intent" finding.** Some rules report a setting
that is fine once someone has checked it: IAC-309 (`cancel-in-progress: true`)
and IAC-245 (a Kustomize patch that removes a field) say "verify intent". A
comment explaining the setting is not read as that record; a waiver with a
reason is, and it keeps the reason next to the setting:

```yaml
concurrency:
  group: ci-${{ github.workflow }}-${{ github.ref }}
  # nox:ignore IAC-309 -- superseded runs of the same ref are safe to cancel
  cancel-in-progress: true
```

The finding stays in the report as `suppressed`, with the reason, and stops
counting toward policy failure. If the setting moves or is removed, nox reports
the waiver as suppressing nothing.

---

## Output Formats

### findings.json

Nox's canonical findings format. Contains all findings with fingerprints, severity, confidence, location, and metadata.

```json
{
  "meta": {
    "schema_version": "1.0.0",
    "generated_at": "2026-02-09T12:00:00Z",
    "tool_name": "nox",
    "tool_version": "0.1.0"
  },
  "findings": [
    {
      "ID": "SEC-001:config.env:5",
      "RuleID": "SEC-001",
      "Severity": "high",
      "Confidence": "high",
      "Location": {
        "FilePath": "config.env",
        "StartLine": 5,
        "EndLine": 5,
        "StartColumn": 10,
        "EndColumn": 30
      },
      "Message": "AWS Access Key ID detected",
      "Fingerprint": "a1b2c3...",
      "Metadata": {
        "cwe": "CWE-798"
      }
    }
  ]
}
```

A finding reported by a rule that absorbed a retired rule ID carries two extra
fields, omitted everywhere else (see [Retired rule IDs](#retired-rule-ids)):

```json
      "RetiredRuleIDs": ["IAC-310"],
      "AliasFingerprints": ["faae53ee..."]
```

`RetiredRuleIDs` are the IDs this finding also answers to, and
`AliasFingerprints` the fingerprints those rules would have produced for it —
what a baseline or VEX document written before the retirement holds.

### results.sarif

SARIF 2.1.0 format, compatible with GitHub Code Scanning. Upload directly:

```bash
nox scan . --format sarif
# Then upload results.sarif to GitHub Code Scanning
```

### SBOM

Software Bill of Materials in two formats:

- **`sbom.cdx.json`** — CycloneDX JSON (primary)
- **`sbom.spdx.json`** — SPDX JSON (secondary)

Generated from dependency lockfile analysis. Lockfiles nox reads:

| Lockfile | Ecosystem |
|----------|-----------|
| `go.mod` (with `go.sum`) | Go |
| `package-lock.json`, `yarn.lock`, `pnpm-lock.yaml` | npm |
| `requirements.txt`, `poetry.lock`, `uv.lock`, `Pipfile.lock` | PyPI |
| `Gemfile.lock` | RubyGems |
| `Cargo.lock` | Cargo |
| `pom.xml` | Maven |
| `build.gradle`, `build.gradle.kts` | Gradle |
| `packages.lock.json` | NuGet |
| `composer.lock` | Packagist |
| `pubspec.lock` | Pub |
| `mix.lock` | Hex |
| `gradle.lockfile` | Gradle (queried as Maven) |
| `Package.resolved` | Swift Package Manager (inventory only, see below) |
| `Podfile.lock` | CocoaPods (inventory only, see below) |
| `conan.lock` | Conan (inventory only, see below) |
| `bom.json` (CycloneDX), `sbom.json` (SPDX) | any |
| compiled Go executables (ELF, Mach-O, PE) | Go, including `stdlib` |

A Go executable is read from the build information the Go toolchain embeds in
it (what `go version -m` prints), with no execution: its modules at the
versions it was built with, the main module when it carries a version, and the
standard library as `stdlib` at the exact Go release, which no `go.mod` states.
Its packages are located at the binary and marked `package_origin: go-binary`.
Applicability for them stays undetermined: build info names modules, not the
packages a binary linked, and the source tree's link set is not the binary's.
A module replaced by a local directory has no recorded version and is reported
as a degradation.

#### `nox sbom`: the SBOM of a built artifact

```bash
nox sbom nox_1.58.0_darwin_arm64.tar.gz -output nox_1.58.0_darwin_arm64.tar.gz.sbom.json
nox sbom nox_1.58.0_darwin_arm64.tar.gz -format cyclonedx -output nox.cdx.json
```

Writes the SBOM of one release archive (`.tar.gz`, `.tgz`, `.tar`, `.zip`) or
single file, as SPDX 2.3 (the default) or CycloneDX 1.5 (`-format cyclonedx`).
The document's subject is the artifact: named after it, with its SHA-256, and
containing every package found inside. In SPDX that is the described package
and its CONTAINS relationships; in CycloneDX it is `metadata.component` (type
`file`, with a SHA-256 hash) and a `dependencies` entry for it, and the serial
number derives from the artifact's digest. It is offline and
dependency-only, so the same artifact yields the same document; set
`SOURCE_DATE_EPOCH` to fix its creation time too. Archive entries that would
land outside the extraction directory, links and special files fail the
artifact rather than being skipped, and extraction is bounded (2 GiB, 100,000
files). nox's own release SBOMs are written this way.

`Package.resolved`, `Podfile.lock` and `conan.lock` are read into the dependency
inventory and the SBOM, but the advisory pipeline has no OSV ecosystem for
Swift, CocoaPods or Conan, so those packages are **not** checked for
vulnerabilities: the scan records a degradation per ecosystem saying so. A
lockfile that cannot be parsed is also a degradation. Pods are read at their
root pod (`Firebase/Core` is `Firebase`); `conan.lock` build requirements are
included.

A `pom.xml` dependency usually has no version of its own. nox takes it, offline,
from what the repository holds: a `${property}` the pom or an ancestor defines,
the `dependencyManagement` of a parent pom in the repository (found by
`relativePath`, default `../pom.xml`, or by coordinates), and BOMs imported from
the repository. Dependencies on the repository's own modules are not
dependencies, and an imported BOM is not a package.

A version managed by a parent or BOM published elsewhere
(`spring-boot-starter-parent`, `quarkus-bom`) needs that file. On an online
scan with NOX Intelligence enabled, nox asks the service for it by coordinates
(`POST /v1/maven/poms`); the service fetches it from Maven Central and returns
the file, and nox resolves the version itself exactly as it would from a file
in the repository, following the fetched file's own parent and imports in
further rounds. Only the coordinates leave the machine, and the scan's
`[network]` lines say how many. Offline, with `scan.intelligence.disabled`, or
for a file Central does not have (a company parent), the version is not
guessed: the scan records one degradation counting those dependencies, naming
where their versions live and why that file could not be read, and they are
**not** checked. Measured on five public Maven projects: unresolved dependencies
went from 25 to 0 (spring-petclinic), 23 to 0 (WebGoat), 354 to 0 (dropwizard)
and 635 to 1 (quarkus-quickstarts, whose last one names a Testcontainers
artifact no BOM manages). Transitive dependencies are not resolved.

A Gradle build file is read for string coordinates after a configuration
(`implementation("g:a:1.0")`, `api 'g:a:1.0'`). A `$name` or `${name}` version
is taken from a literal the file defines (`val`, `var`, `def`, `ext.name`,
`extra["name"]`, an `ext { }` block) or from `gradle.properties` beside it; a
version at `${project.version}` is the build's own artifact and is not a
dependency. A declaration with no version nox can determine (the Spring Boot
plugin's dependency management, a `platform()` BOM, a variable defined in
another project) is not guessed: the scan records one degradation counting
them, naming the Spring Boot plugin version when the plugin is applied, and
they are **not** checked. A `gradle.lockfile` in the build file's directory or
above pins every version and governs it.

Without a lockfile, nox reads the manifest's direct dependencies (exact pins
as written, ranges at their lower bound) and records a degradation saying the
versions came from the manifest: `package.json`, `pyproject.toml`,
`Cargo.toml`, `composer.json`, `Gemfile`, `pubspec.yaml`, `*.csproj` /
`*.fsproj` / `*.vbproj` and `Directory.Packages.props`. A lockfile beside the
manifest always wins.

A manifest nox cannot read at all — `Package.swift`, `mix.exs`, `build.sbt`,
Conan, vcpkg, `Podfile`, `Cartfile`, a Gradle version catalog, rebar3, Stack,
Cabal, Julia, R and Perl — is never reported as "no dependencies": the scan
records a degradation naming the file, and the summary says the dependencies
it declares were not checked.

> **Go:** versions come from `go.mod`, which records what Minimal Version
> Selection actually chose. `go.sum` is not used as the version source — it
> hashes the entire module graph, including versions the build never selects,
> so scanning it directly reports vulnerabilities against code that is never
> compiled. It is consulted only to recover modules that Go 1.17+ module graph
> pruning omits from `go.mod`, and only for entries with a source hash (a
> `/go.mod`-only entry means the module's code was never downloaded).

### AI Inventory

`ai.inventory.json` is written on every scan, next to the other reports. It catalogs:

- MCP server configurations (`mcp.json`)
- Prompt files (`.prompt`, `.prompt.md`)
- Components in `/prompts/` and `/agents/` directories
- Agent frameworks and vector stores used from source
- Models the code calls (`model_provenance`), e.g. `openai.chat.completions.create({model: "gpt-4o"})`

The console count is components plus distinct models:
`[results] 44 findings, 123 dependencies, 1 AI component (1 model: gpt-4o via openai)`.
The same models appear in `sbom.cdx.json` as `machine-learning-model` components.

`checks` lists the AI checks that ran. An inventory with empty `components`
and non-empty `checks` means nox looked and found nothing; empty `checks`
means the AI scope did not run (for example `--skip ai`), so the empty
inventory is not an all-clear.

```json
{
  "schema_version": "2.1.0",
  "components": [
    {
      "name": "mcp.json",
      "type": "mcp_config",
      "path": ".claude/mcp.json",
      "details": {"server": "my-server"}
    },
    {
      "name": "system.prompt",
      "type": "prompt",
      "path": "prompts/system.prompt",
      "details": {}
    }
  ],
  "model_provenance": [
    {
      "name": "gpt-4o",
      "license": "Proprietary (OpenAI)",
      "registry": "openai",
      "path": "src/routes/assistant.js",
      "line": 9,
      "auth_env_var": "OPENAI_API_KEY",
      "pinned": false
    }
  ],
  "checks": ["ai_security_rules", "agent_tool_lattice", "mcp_config", "prompt_and_agent_files", "model_references", "sdk_invocations", "prompt_templates", "tool_permissions", "agent_frameworks"]
}
```

#### What a `.mcp.json` declares about tools

`tool_permission_matrix` lists the tools of each agent and MCP server. For a
server it can't read a restriction from, it says `*`, whether the file grants
everything, names no tools or could not be read. `tool_grant_evidence` tells
these cases apart. It has one entry per server of a `.mcp.json`, the file in
which Claude Code keeps a project's MCP servers, and changes nothing in the
matrix. No other client's configuration is read for it yet.

| `reason` | Meaning |
|---|---|
| `explicit_named_grant` | An option names the tools; they are in `tools` |
| `explicit_broad_grant` | An option grants all tools (`*` or `all`) |
| `unresolved_restriction` | The server was read, but which tools it exposes was not found out. This says neither "all" nor "none" |
| `parse_failure` | The entry, or the whole file, could not be read. Nothing is known about its tools |

```json
"tool_grant_evidence": [
  {
    "provider": "claude_code_project_mcp_json",
    "path": ".mcp.json",
    "line": 3,
    "scope": "server",
    "server": "files",
    "reason": "explicit_named_grant",
    "detail": "tool_argument",
    "flags": ["--tools"],
    "tools": ["list_directory", "read_file"],
    "inferred": true,
    "runtime_enforcement": "not_verified"
  }
]
```

- The options read are `--tools`, `--toolsets`, `--allowed-tools` and
  `--enabled-tools`. Their meaning is taken from their name, not from the
  server, so every such entry has `inferred: true`. Limits set elsewhere, such
  as in `env` or in the client's own permissions, are not read, and the
  server's entry stays unresolved.
- `detail` says why, for example `no_tool_argument`, `unrecognized_tool_argument`
  (`--exclude-tools`), `unresolvable_value` (`--tools=` or `${TOOLS}`) or
  `ambiguous_value` (`--tools a b`).
- `scope: "file"` is about the whole file: it is not valid JSON, its
  `mcpServers` is not an object, or it is larger than 256 KB. After 200 servers
  the rest are only counted, in `omitted_servers`.
- A tool or server name that the secrets rules take for a secret is not repeated
  in the evidence. The grant is then unresolved (`secret_like_value`), or
  `server_omitted` stands in place of the name. A password made of ordinary
  words can't be told from a name.
- The field is absent when no `.mcp.json` with servers was found. Older readers
  can ignore it; `schema_version` is still `2.1.0`.

**What this covers of OWASP's
[Securing Agentic Applications](https://genai.owasp.org/resource/securing-agentic-applications-v2/)
guide.** Only what a checked-in file declares, for these topics:

| Topic | What nox reads | What it doesn't show |
|---|---|---|
| Human approval | `AGENT-002` reports settings that turn the approval step off (`bypassPermissions`, `autoApprove`) | That a person is asked when the setting is absent, or that anyone looks at what they approve |
| What one agent may do | `AGENT-003` reports a tool allowed with any argument (`"Bash(*)"`); `tool_grant_evidence` says which tools a server is asked to expose | Whether the grant is appropriate, what a tool can reach, and permissions set outside the repository |
| Enforcement | Nothing: `runtime_enforcement` is always `not_verified` | Whether the server or the client refuses a tool that was not granted |
| Traceability | Path and line of each declaration | Which tools were called, by whom, and with what result |

An entry is evidence about a file, not a finding and not a statement of
compliance. It raises no severity and does not change the exit code.

Checking enforcement is planned as separate work: it will take recorded allowed
and denied calls for a given scope. The calls that have to appear are set
beforehand, independently of the ones recorded, so that a denial nobody observed
counts as missing and never as passed.

---

## CI/CD Integration

### GitHub Actions

To wire up everything below, including a scheduled watch for newly disclosed
advisories, run `nox install-ci` (see [advisory-policy.md](./advisory-policy.md)).

#### Using the Nox Action (recommended)

The `nox-hq/nox` action downloads a pre-built binary (no Go required) and runs the scan in a single step:

```yaml
name: Security Scan
on: [push, pull_request]

jobs:
  nox:
    runs-on: ubuntu-latest
    permissions:
      security-events: write
    steps:
      - uses: actions/checkout@de0fac2e4500dabe0009e67214ff5f5447ce83dd # v6.0.2

      - name: Run Nox security scan
        uses: nox-hq/nox@2161a915a082b65d3bb65a0d26b37c638f6a71f6 # v1.70.0
        with:
          path: '.'
          format: sarif

      - name: Upload SARIF to GitHub
        uses: github/codeql-action/upload-sarif@1c5b675653bb5c22dbe9b12b556ec555138e09fd # v4.38.1
        if: always()
        with:
          sarif_file: nox-results/results.sarif
```

**Action inputs:**

| Input | Default | Description |
|-------|---------|-------------|
| `path` | `.` | Directory to scan |
| `format` | `sarif` | Output format(s): `json`, `sarif`, `cdx`, `spdx`, `all` |
| `output` | `nox-results` | Output directory for reports |
| `version` | `latest` | Nox version to install (e.g., `0.1.0` or `latest`) |
| `fail-on-findings` | `true` | Fail the step if findings are detected |
| `fail-on-degraded` | `false` | Fail the step if any check could not complete (OSV lookup, plugin, lockfile parse) |
| `annotate` | `true` | Post inline PR annotations for findings |
| `severity-threshold` | — | Report only findings at or above this severity (`critical`, `high`, `medium`, `low`) |
| `min-confidence` | — | Report only findings at or above this confidence (`high`, `medium`, `low`) |
| `vex` | — | Path to an OpenVEX waiver document |
| `changed-since` | — | Scan only files changed since this git ref (e.g. `origin/main`) |
| `offline` | `false` | Guarantee zero network: no API, no token, no telemetry |
| `pr-comment` | `false` | Also post a summary comment counting every finding by severity, and bound the inline comments |
| `max-comments` | `25` | With `pr-comment`, the most inline comments to post, most severe first |
| `min-severity` | `low` | With `pr-comment`, the lowest severity posted inline |
| `sarif-findings` | `auto` | Which findings `results.sarif` holds: `gating` (only those that fail the scan), `all`, or `auto` (`gating` on a pull request, `all` elsewhere) |

GitHub opens a review thread for every finding a pull request uploads. If the
branch requires resolved conversations, each one blocks the merge, also when nox
itself passed. That is why `results.sarif` holds only the findings that fail the
scan on a pull request: those your `policy`, or without one `severity-threshold`, gates on. The
job summary counts the others, and `results.full.sarif` (output
`sarif-full-file`) holds all of them. With neither setting nearly every finding
fails the scan, so little is left out.

Leaving an alert out of a pull request does not close it. GitHub tracks alerts
per branch: one that is open on the default branch stays open there until an
upload from that branch no longer contains it. If an earlier upload on the same
pull request did contain it, GitHub marks it fixed on that pull request only.
This can happen on pull requests that are open when you update the action or
change this setting.

A `pull_request_target` run counts as a branch in `auto`: its upload goes to the
base branch, where leaving alerts out would close them.

If a check crashes on a file, which is a defect in nox, the step always fails with
exit code 2. The reports hold what the others found, and `findings-count` and
the file outputs stay empty, so no later step takes the result for a complete one.

`fail-on-degraded` is worth setting on a gate you actually rely on. Without it,
an OSV outage, a required plugin that failed to install, or a lockfile nox
cannot parse produces a green step that proves nothing — a scan that could not
look is indistinguishable from one that found nothing. The degraded exit
outranks the findings verdict, and reports are written before it, so the job
still uploads its SARIF:

```yaml
      - uses: nox-hq/nox@2161a915a082b65d3bb65a0d26b37c638f6a71f6 # v1.70.0
        with:
          format: sarif
          fail-on-degraded: 'true'
```

**Action outputs:**

| Output | Description |
|--------|-------------|
| `findings-count` | Number of findings detected. Empty if the scan stopped without a report or a check crashed |
| `sarif-file` | Path to `results.sarif`. Empty if this scan did not write it or a check crashed |
| `findings-file` | Path to `findings.json`. Empty if the scan stopped without a report or a check crashed |
| `exit-code` | Raw nox exit code (`0` no findings, `1` findings, `2` error, a check that crashed, or an incomplete check under `fail-on-degraded`) |

A scan that stops with an error has no count, which is not the same as `0`. In an
expression, compare with the text `'0'`: GitHub reads an empty value as equal to the
number `0`. Before the scan starts, the action removes the reports it is asked to write from the output
directory, so none from an earlier run is taken for the result of this one. Reports
of other formats stay. A later step with `if: always()` therefore has to allow for
a missing file.

**Generate all formats and upload as artifact:**

```yaml
      - name: Run Nox security scan
        uses: nox-hq/nox@2161a915a082b65d3bb65a0d26b37c638f6a71f6 # v1.70.0
        with:
          format: all
          output: reports

      - name: Upload SARIF
        uses: github/codeql-action/upload-sarif@1c5b675653bb5c22dbe9b12b556ec555138e09fd # v4.38.1
        if: always()
        with:
          sarif_file: reports/results.sarif

      - name: Upload reports
        uses: actions/upload-artifact@b7c566a772e6b6bfb58ed0dc250532a479d7789f # v6.0.0
        if: always()
        with:
          name: nox-reports
          path: reports/
```

**Allow findings without failing the workflow:**

```yaml
      - name: Run Nox security scan
        uses: nox-hq/nox@2161a915a082b65d3bb65a0d26b37c638f6a71f6 # v1.70.0
        with:
          fail-on-findings: 'false'
```

#### Manual setup

If you need full control, install nox manually:

```yaml
name: Security Scan
on: [push, pull_request]

jobs:
  nox:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@de0fac2e4500dabe0009e67214ff5f5447ce83dd # v6.0.2
      - uses: actions/setup-go@7a3fe6cf4cb3a834922a1244abfce67bcef6a0c5 # v6.2.0
        with:
          go-version: '1.27'

      - name: Install nox
        run: go install github.com/nox-hq/nox/cmd/nox@latest

      - name: Run security scan
        run: nox scan . --format sarif,json --output results/

      - name: Upload SARIF
        uses: github/codeql-action/upload-sarif@1c5b675653bb5c22dbe9b12b556ec555138e09fd # v4.38.1
        if: always()
        with:
          sarif_file: results/results.sarif

      - name: Upload findings artifact
        uses: actions/upload-artifact@b7c566a772e6b6bfb58ed0dc250532a479d7789f # v6.0.0
        if: always()
        with:
          name: nox-findings
          path: results/
```

**Fail on findings** (gate PRs):

```yaml
      - name: Run security scan
        run: nox scan . -q
        # Exit code 1 = findings detected, fails the step
```

### GitLab CI

```yaml
nox-scan:
  stage: security
  image:
    name: ghcr.io/nox-hq/nox:v1.2.0  # pin a release tag, not :latest
    entrypoint: [""]
  variables:
    GIT_DEPTH: "0"  # full history so --changed-since can diff the target branch
  script:
    - |
      ARGS="--format sarif,json --output nox-out --severity-threshold high"
      [ -f vex.json ] && ARGS="$ARGS --vex vex.json --fail-on-unwaived"
      if [ -n "$CI_MERGE_REQUEST_TARGET_BRANCH_NAME" ]; then
        git fetch --depth=50 origin "$CI_MERGE_REQUEST_TARGET_BRANCH_NAME"
        ARGS="$ARGS --changed-since origin/$CI_MERGE_REQUEST_TARGET_BRANCH_NAME"
      fi
      nox scan $ARGS .
  artifacts:
    when: always
    paths:
      - nox-out/results.sarif
      - nox-out/findings.json
```

> **Note:** publish the SARIF as a plain artifact, not via
> `artifacts:reports:sast`. GitLab's SAST report widget expects GitLab's own
> JSON schema, not SARIF, so pointing it at `results.sarif` does not populate
> the MR security widget. Download the artifact or feed the SARIF to a viewer.

A complete, copy-paste-ready version (merge-request-scoped scanning, VEX
waivers, gating) lives in
[`examples/gitlab-ci/`](../examples/gitlab-ci/).

### Generic CI

```bash
# Install
go install github.com/nox-hq/nox/cmd/nox@latest

# Scan (exit code 1 if findings detected)
nox scan . --format all --output results/ -q

# Check exit code
if [ $? -eq 1 ]; then
  echo "Security findings detected"
  exit 1
fi
```

---

## MCP Server

The MCP server allows AI agents to invoke nox safely over stdio.

```bash
# Confined to the working directory by default
nox serve

# Or name the roots explicitly
nox serve --allowed-paths /path/to/project
```

### Tools

| Tool | Description | Input |
|------|-------------|-------|
| `scan` | Scan a directory | `path` (absolute path, must be under an allowed root — the working directory unless `--allowed-paths` widens it); optional `only`, `skip` (lists of [scopes](#scopes)); `previous` (a findings.json from an earlier run, to report what changed) |
| `summary` | Counts for the last scan by severity, confidence and rule family, with dependency and AI-component totals. The place to start | (none) |
| `analysis_capabilities` | What this installation can establish, and what the last scan actually established, per analysis capability. A capability that was available and answered nothing was not asked | (none) |
| `list_findings` | List findings with filters | `severity`, `rule`, `file`, `include_suppressed`, `limit` (default: 50, max: 500), `offset` |
| `get_findings` | Get findings from last scan | `format` (`json` or `sarif`, default: `json`) |
| `get_finding_detail` | Get enriched detail for a finding | `finding_id` (required), `context_lines` (default: 5) |
| `get_finding_by_fingerprint` | Look up one finding by fingerprint and report its status (new, baselined, suppressed, VEX) | `fingerprint` (full, or its first 12 characters) |
| `why` | Explain a finding: what was observed, what supports it, what argues against it, what was not evaluated, the impact and what to do. Derived from the scan, not written by a model | `fingerprint` |
| `fix_plan` | Plan the fixes for the last scan: each issue as safe to apply, needs review or needs information, plus the dependency upgrades. Changes nothing; a person applies it with `nox fix apply` | `path`, `include_major` |
| `advisories` | Decide what to do about the dependency advisories in the last scan, as `nox advisories` does (new vs. a previous run, relevance, what the policy permits). Never opens a pull request or merges | `previous` (findings.json of the last run), `policy` (`report`, `prepare`, `remediate`) |
| `get_sbom` | Get SBOM from last scan (an error if that scan left out `deps`) | `format` (`cdx` or `spdx`, default: `cdx`) |
| `diff` | Scan only the files changed between two git refs | `path`, `base`, `head`, `offline` |
| `rules` | List every rule with its ID, description, severity, CWE and remediation | (none) |
| `baseline_status` | Show baseline statistics | `path` (absolute path to project root) |
| `baseline_add` | Add a finding to the baseline, which stops nox reporting it | `path`, `fingerprint`, `reason`, `confirmed: true` (all required); `owner` |
| `baseline_add_many` | Add several findings to the baseline in one call | `path`, `fingerprints`, `reason`, `confirmed: true` (all required); `owner` |
| `vex_status` | Load a VEX document and summarise its statuses | `path` |
| `protect_status` | Report whether the nox pre-commit hook is installed in a repository | `path` |
| `annotate` | Build a GitHub pull request review payload from the last scan's findings. Builds it; does not post it | (none) |
| `badge` | Render the last scan's security grade as an SVG badge | `label` |
| `dashboard` | Render the last scan as a standalone HTML dashboard | `path` |
| `agent_graph` | Render which tools each detected agent can call | `format` (`mermaid` or `dot`, default: `mermaid`) |
| `data_sensitivity_report` | Summarise the PII and sensitive-data findings (`DATA-*` rules) of the last scan | (none) |
| `threat_model` | Assemble a threat model from a scan in the current MCP session: elements, data flows, trust boundaries and a STRIDE table with the evidence for each entry | `path`, `previous` |
| `compliance_iso27001` | Map the last scan's evidence to ISO/IEC 27001:2022 Annex A controls: what the scan shows, what it cannot show, and the organisational evidence still needed | (none) |
| `attack_plan` | Build exploit hypotheses from a scan in the current MCP session. Offline: contacts no target and executes nothing | `path` |
| `plugin_install` | Install a plugin from a configured registry: fetches the binary, verifies its digest, registers it | `name`, `confirmed: true` (required); `version` |
| `version` | Report the nox version, commit and build date | (none) |

Every tool carries MCP annotations (`readOnlyHint`, `destructiveHint`,
`idempotentHint`, `openWorldHint`), so a client can decide what to ask a person
about without calling it. Almost all are **read-only** and closed-world;
`scan` and `diff` are read-only but open-world (they may look up advisories on
the network). The exceptions: `baseline_add` and
`baseline_add_many` write the baseline file (additive, idempotent, not
destructive), and `plugin_install` fetches and registers code that runs on your
machine (open-world, destructive). Output is truncated at **1 MB**.

The annotations are advice to the client. What the server itself enforces:

- `plugin_install`, `baseline_add` and `baseline_add_many` refuse without
  `confirmed: true`. The MCP host is expected to collect that from a person
  before forwarding the call.
- The two baseline tools also refuse without a `reason`. The entry they write
  records it, the optional `owner`, and `"source": "mcp"`, so a reviewer reading
  `.nox/baseline.json` can tell a suppression an agent asked for from one typed
  at a terminal.
- A tool that fails or refuses returns its message with `isError` set.

Requests are rate-limited in two tiers, so a runaway or steered agent cannot
turn the host into a scanning farm. Every request shares a ceiling of 20 per
second (burst 50). The tools whose cost scales with the workspace — `scan`,
`diff`, `plugin_install` — additionally share 1 per second (burst 3). Reading results back is never charged against the scan budget. A
refused call returns JSON-RPC error `-32003` (rate limited); wait and retry.

### Resources

| URI | MIME Type | Description |
|-----|-----------|-------------|
| `nox://findings` | `application/json` | Findings in JSON format |
| `nox://sarif` | `application/json` | SARIF 2.1.0 |
| `nox://sbom/cdx` | `application/json` | CycloneDX SBOM |
| `nox://sbom/spdx` | `application/json` | SPDX SBOM |
| `nox://ai-inventory` | `application/json` | AI component inventory |
| `nox://rules` | `application/json` | Every rule, with its metadata |
| `nox://dashboard` | `text/html` | HTML dashboard of the last scan |
| `nox://project/{project}/findings` | `application/json` | Findings of one project |
| `nox://project/{project}/sarif` | `application/json` | SARIF 2.1.0 of one project |
| `nox://project/{project}/sbom/cdx` | `application/json` | CycloneDX SBOM of one project |
| `nox://project/{project}/sbom/spdx` | `application/json` | SPDX SBOM of one project |
| `nox://project/{project}/ai-inventory` | `application/json` | AI component inventory of one project |
| `nox://project/{project}/dashboard` | `text/html` | HTML dashboard of one project |

In the per-project URIs, `{project}` is the URL-encoded absolute path of a
directory the server has scanned.

With `--plugins`, two more tools are offered (see [the extension
design](extension.md)):

| Tool | Description | Parameters |
|------|-------------|------------|
| `plugin.list` | The hosted plugins and the tools each provides | — |
| `plugin.call_tool` | Call one plugin tool | `tool` (`<plugin>.<tool>`), `input`, `workspace_root` (under an allowed root; default the first one) |

### Claude Desktop

Add nox to your Claude Desktop MCP configuration:

```json
{
  "mcpServers": {
    "nox": {
      "command": "nox",
      "args": ["serve", "--allowed-paths", "/path/to/your/project"]
    }
  }
}
```

---

## Plugin Management

### Registries

Plugins are distributed through registries — JSON indexes served over HTTPS.

```bash
# Add the official registry
nox registry add https://registry.nox.dev/index.json

# Add a custom registry
nox registry add https://internal.example.com/nox/index.json --name internal

# List registries
nox registry list

# Remove a registry
nox registry remove internal
```

### Installing Plugins

```bash
# Install latest version
nox plugin install nox/sast

# Install specific version
nox plugin install nox/sast@1.2.0

# List installed plugins
nox plugin list

# Update all plugins
nox plugin update

# Update one plugin
nox plugin update nox/sast

# Remove a plugin
nox plugin remove nox/sast
```

### Invoking Plugin Tools

```bash
# Call a plugin tool with key=value arguments
nox plugin call nox/sast scan workspace_root=/path/to/project

# Call with JSON input file
nox plugin call nox/sast scan --input config.json
```

### Scaffolding a Plugin

```bash
nox plugin init --name my-scanner --track core-analysis
```

This generates a complete plugin project:

```
nox-plugin-my-scanner/
  main.go              # Plugin server with example tool
  main_test.go         # Conformance test
  go.mod               # Go module
  Makefile             # Build and test targets
  Dockerfile           # Container build
  README.md            # Documentation
  .github/workflows/
    ci.yml             # CI workflow
    release.yml        # Release workflow
```

**Flags:**

| Flag | Default | Description |
|------|---------|-------------|
| `--name` | (required) | Plugin name (alphanumeric + hyphens) |
| `--track` | (required) | Security track (e.g., `core-analysis`, `ai-security`) |
| `--risk-class` | `passive` | Risk class: `passive`, `active`, or `runtime` |
| `--output` | `.` | Output directory |

See [`docs/plugin-authoring.md`](plugin-authoring.md) for the full SDK guide and [`docs/track-catalog.md`](track-catalog.md) for track descriptions.

---

## Exit Codes

| Code | Meaning |
|------|---------|
| `0` | Scan completed, no findings (or policy pass) |
| `1` | Scan completed, findings detected (or policy fail) |
| `2` | Error (invalid arguments, scan failure, config error) |

When policy is configured via `.nox.yaml`, the exit code reflects the policy evaluation result rather than raw finding count. Findings below the `fail_on` threshold do not cause exit code 1.

Without a policy, any active finding gives exit code 1, with one exception: a
dependency vulnerability (VULN-001) nox decided is **not impacting** (its
`applicability` is `not_impacting`, because the scan established that the
affected package is not linked, or its code not reached, by this build). It
stays in every report at info severity and is written to the CycloneDX SBOM as
a VEX analysis, `state: not_affected` with justification `code_not_present` or
`code_not_reachable`, but it does not fail the scan on its own.

Use exit codes in CI to gate deployments:

```bash
nox scan . -q || exit 1
```

---

## Built-in Rules Reference

Nox ships with **1496 built-in rules** across five analyzer suites: Secrets (938), AI Security (50), IAC (490), Data Protection (12), and Dependencies (6).

### Retired rule IDs

When two rules turn out to report the same condition, one ID is retired and the
other keeps reporting it. Your waivers do not need to be rewritten: a retired ID
stays valid everywhere it was already accepted.

- a `.nox/baseline.json` entry written against the retired ID keeps matching;
- an OpenVEX statement naming it — by ID or by `_nox_fingerprint` — still applies;
- a `# nox:ignore <retired-id>` comment still suppresses;
- `scan.rules.disable: [<retired-id>]` still switches the condition off.

The alias is bounded by the retired rule's own pattern, so it only ever covers
the lines that rule actually matched. It never widens a waiver to a condition
the retired ID never reported.

What does change is the count: one finding per condition instead of two, under
the surviving ID and at that rule's severity. If you gate or report on a retired
ID specifically, switch to the surviving one.

| Retired | Now reported as | Condition |
|---------|-----------------|-----------|
| IAC-237 | IAC-007 | `privileged: true` |
| IAC-283 | IAC-036 | `publicly_accessible = true` |
| IAC-287 | IAC-030 | `automountServiceAccountToken: true` |
| IAC-291 | IAC-026 | `hostPID: true` |
| IAC-292 | IAC-027 | `hostIPC: true` |
| IAC-310 | IAC-018 | `continue-on-error: true` |
| IAC-312 | IAC-017 | deprecated `::set-output` |
| IAC-321 | IAC-042 | `enable_https_traffic_only = false` |
| IAC-333 | IAC-111 | `enable_secure_boot = false` |
| IAC-337 | IAC-116 | `require_ssl = false` |

IAC-065 (CloudFormation ECS task definition) is a partial case: it still reports
`User: 0` / `User: root`, while the `Privileged: true` half it shared with
IAC-007 is now reported by IAC-007 alone.

### Secrets Rules (938 rules)

All secrets rules use the `secrets` tag and CWE-798 (Use of Hard-coded Credentials) unless noted otherwise. Rules with keyword pre-filtering skip expensive regex evaluation on files that lack relevant keywords.

#### Cloud Providers (SEC-001 – SEC-015)

| Rule | Severity | Confidence | Description |
|------|----------|------------|-------------|
| SEC-001 | High | High | AWS Access Key ID (AKIA, ASIA, ABIA, ACCA prefixes) |
| SEC-002 | Critical | High | AWS Secret Access Key |
| SEC-006 | High | High | AWS MWS Key |
| SEC-007 | High | High | GCP API Key |
| SEC-008 | Critical | High | GCP Service Account JSON |
| SEC-009 | High | Medium | Azure AD Client Secret |
| SEC-010 | High | High | DigitalOcean Personal Access Token |
| SEC-011 | High | High | DigitalOcean OAuth Token |
| SEC-012 | High | Medium | Heroku API Key |
| SEC-013 | High | High | Alibaba Cloud Access Key |
| SEC-014 | High | High | IBM Cloud API Key |
| SEC-015 | High | High | Databricks API Token |

#### Source Control (SEC-003, SEC-016 – SEC-022)

| Rule | Severity | Confidence | Description |
|------|----------|------------|-------------|
| SEC-003 | High | High | GitHub Personal Access Token (ghp/ghs/gho) |
| SEC-016 | High | High | GitHub Fine-Grained Personal Access Token |
| SEC-017 | High | High | GitHub App User-to-Server Token |
| SEC-018 | High | High | GitLab Personal Access Token |
| SEC-019 | High | High | GitLab Pipeline Trigger Token |
| SEC-020 | High | High | GitLab Runner Registration Token |
| SEC-021 | High | Medium | Bitbucket Client Secret |
| SEC-022 | High | High | Bitbucket HTTP Access Token |

#### Communication Platforms (SEC-023 – SEC-029)

| Rule | Severity | Confidence | Description |
|------|----------|------------|-------------|
| SEC-023 | High | High | Slack Bot Token |
| SEC-024 | Critical | High | Slack User Token |
| SEC-025 | High | High | Slack Webhook URL |
| SEC-026 | High | Medium | Discord Bot Token |
| SEC-027 | High | High | Discord Webhook URL |
| SEC-028 | High | High | Telegram Bot Token |
| SEC-029 | High | High | Microsoft Teams Webhook URL |

#### Payment Processors (SEC-030 – SEC-038)

| Rule | Severity | Confidence | Description |
|------|----------|------------|-------------|
| SEC-030 | Critical | High | Stripe API Key (sk_test/sk_live/rk_) |
| SEC-031 | High | High | Stripe Webhook Secret |
| SEC-032 | High | High | Square Access Token |
| SEC-033 | High | High | Square OAuth Secret |
| SEC-034 | High | High | Shopify Shared Secret |
| SEC-035 | High | High | Shopify Access Token |
| SEC-036 | High | High | Shopify Custom App Token |
| SEC-037 | High | High | Shopify Private App Token |
| SEC-038 | Critical | High | PayPal Braintree Access Token |

#### AI/ML Providers (SEC-039 – SEC-044)

| Rule | Severity | Confidence | Description |
|------|----------|------------|-------------|
| SEC-039 | High | High | OpenAI API Key |
| SEC-040 | High | High | OpenAI Project API Key |
| SEC-041 | High | High | Anthropic API Key |
| SEC-042 | High | High | HuggingFace Token |
| SEC-043 | High | High | Replicate API Token |
| SEC-044 | High | Medium | Cohere API Key |

#### DevOps & CI/CD (SEC-045 – SEC-056)

| Rule | Severity | Confidence | Description |
|------|----------|------------|-------------|
| SEC-045 | High | High | NPM Access Token |
| SEC-046 | High | High | PyPI Upload Token |
| SEC-047 | High | High | RubyGems API Token |
| SEC-048 | High | Medium | NuGet API Key |
| SEC-049 | High | High | Docker Hub Personal Access Token |
| SEC-050 | High | High | Terraform Cloud/Enterprise API Token |
| SEC-051 | Critical | High | HashiCorp Vault Service Token |
| SEC-052 | Critical | High | HashiCorp Vault Batch Token |
| SEC-053 | High | Medium | Fastly API Key |
| SEC-054 | High | High | Doppler API Token |
| SEC-055 | High | High | Cargo Registry Token |
| SEC-056 | High | High | Grafana Cloud Token |

#### SaaS & APIs (SEC-057 – SEC-072)

| Rule | Severity | Confidence | Description |
|------|----------|------------|-------------|
| SEC-057 | High | High | Twilio API Key |
| SEC-058 | High | High | SendGrid API Key |
| SEC-059 | High | High | Mailchimp API Key |
| SEC-060 | High | Medium | Mailgun API Key |
| SEC-061 | High | Medium | Datadog API Key |
| SEC-062 | High | High | New Relic API Key |
| SEC-063 | High | Medium | PagerDuty API Key |
| SEC-064 | High | Medium | Airtable API Key |
| SEC-065 | High | Medium | Algolia API Key |
| SEC-066 | High | High | Linear API Key |
| SEC-067 | High | High | Postman API Key |
| SEC-068 | High | Medium | Okta API Token |
| SEC-069 | High | Medium | Contentful Delivery Token |
| SEC-070 | High | Medium | Lob API Key |
| SEC-071 | High | High | Supabase API Key |
| SEC-072 | High | Medium | Confluent API Key/Secret |

#### Database & Infrastructure (SEC-073 – SEC-076)

| Rule | Severity | Confidence | Description |
|------|----------|------------|-------------|
| SEC-073 | Critical | Medium | Database Connection String with credentials (MySQL, PostgreSQL, MSSQL, Oracle, MariaDB) |
| SEC-074 | Critical | High | MongoDB SRV Connection String with credentials |
| SEC-075 | High | Medium | Firebase API Key |
| SEC-076 | Critical | High | Redis URL with password |

#### Crypto & Keys (SEC-004, SEC-077 – SEC-079)

| Rule | Severity | Confidence | CWE | Description |
|------|----------|------------|-----|-------------|
| SEC-004 | Critical | High | CWE-321 | Private key header (all PEM types) |
| SEC-077 | Critical | High | CWE-321 | Age secret key |
| SEC-078 | Critical | High | CWE-321 | PGP Private Key Block |
| SEC-079 | Medium | Medium | CWE-321 | PKCS12/PFX file password reference |

#### Generic Patterns (SEC-005, SEC-080 – SEC-086)

| Rule | Severity | Confidence | Description |
|------|----------|------------|-------------|
| SEC-005 | Medium | Medium | Generic API key assignment |
| SEC-080 | Medium | Medium | Generic password assignment |
| SEC-081 | Medium | Medium | Generic secret assignment |
| SEC-082 | Medium | Medium | Bearer token |
| SEC-083 | Medium | Low | Basic auth header |
| SEC-084 | Medium | Medium | JWT token |
| SEC-085 | High | Medium | URL with embedded password |
| SEC-086 | High | Medium | Hardcoded database password |

### AI Security Rules (39 rules)

AI security rules detect risks in LLM-powered applications, aligned with the OWASP Top 10 for LLM Applications. Rules use CWE identifiers specific to each vulnerability class.

#### Prompt Injection (AI-001 – AI-003, AI-010)

| Rule | Severity | Confidence | CWE | Description |
|------|----------|------------|-----|-------------|
| AI-001 | High | Medium | CWE-77 | Prompt injection boundary marker missing or weak |
| AI-002 | High | High | CWE-77 | Direct string concatenation of user input into prompt template |
| AI-003 | Medium | Medium | CWE-77 | RAG context injected without sanitisation boundary |
| AI-010 | High | Medium | CWE-77 | External content concatenated into LLM prompt without sanitisation |

#### Tool / Agent Safety (AI-004, AI-005, AI-011)

| Rule | Severity | Confidence | CWE | Description |
|------|----------|------------|-----|-------------|
| AI-004 | Critical | Medium | CWE-284 | MCP server exposes file system write tool without restrictions |
| AI-005 | High | Medium | CWE-284 | MCP configuration allows all tools without allowlist |
| AI-011 | High | Medium | CWE-269 | AI agent configured with unrestricted tool or capability access |

#### Insecure Logging (AI-006, AI-007)

| Rule | Severity | Confidence | CWE | Description |
|------|----------|------------|-----|-------------|
| AI-006 | Medium | Medium | CWE-532 | Prompt or LLM response logged without redaction |
| AI-007 | High | High | CWE-532 | LLM API key or token logged or printed |

#### Unsafe Output Handling (AI-009, AI-012, AI-015, AI-018)

| Rule | Severity | Confidence | CWE | Description |
|------|----------|------------|-----|-------------|
| AI-009 | Critical | Medium | CWE-94 | LLM output passed to code execution function (eval/exec) |
| AI-012 | High | Medium | CWE-89 | LLM-generated text used directly in database query |
| AI-015 | High | Medium | CWE-79 | LLM output rendered as raw HTML without escaping |
| AI-018 | High | Medium | CWE-22 | LLM output used to construct file system path |

#### Information Disclosure (AI-013, AI-016)

| Rule | Severity | Confidence | CWE | Description |
|------|----------|------------|-----|-------------|
| AI-013 | Medium | Low | CWE-209 | Internal error details or stack traces returned in LLM response |
| AI-016 | Medium | Low | CWE-200 | System prompt or instructions returned to user |

#### Supply Chain (AI-008, AI-014)

| Rule | Severity | Confidence | CWE | Description |
|------|----------|------------|-----|-------------|
| AI-008 | Medium | Low | CWE-829 | Model reference without version pin or hash |
| AI-014 | Medium | Medium | CWE-829 | ML model loaded from insecure HTTP source |

#### Resource Management (AI-017)

| Rule | Severity | Confidence | CWE | Description |
|------|----------|------------|-----|-------------|
| AI-017 | Medium | Medium | CWE-770 | LLM API call with excessively high or unlimited token limit |

### Infrastructure as Code Rules (50 rules)

IaC rules detect security misconfigurations in container definitions, cloud infrastructure, CI/CD pipelines, and orchestration manifests.

#### Dockerfile (IAC-001 – IAC-003, IAC-022 – IAC-025)

| Rule | Severity | Confidence | CWE | Description |
|------|----------|------------|-----|-------------|
| IAC-001 | High | Medium | CWE-250 | Dockerfile runs as root user |
| IAC-002 | Medium | Medium | CWE-829 | Dockerfile uses unpinned base image (latest or no tag) |
| IAC-003 | Low | High | CWE-829 | Dockerfile uses ADD instead of COPY |
| IAC-022 | High | Medium | CWE-798 | Secret value passed as Docker build argument |
| IAC-023 | High | High | CWE-94 | Remote script piped directly to shell (curl/wget pipe) |
| IAC-024 | Medium | Medium | CWE-250 | Dockerfile RUN uses sudo (unnecessary in Docker build) |
| IAC-025 | Medium | High | CWE-732 | Dockerfile COPY/ADD sets world-writable permissions (chmod=777) |

#### Terraform / Cloud (IAC-004 – IAC-006, IAC-036 – IAC-045)

| Rule | Severity | Confidence | CWE | Description |
|------|----------|------------|-----|-------------|
| IAC-004 | High | Medium | CWE-284 | Terraform resource allows public access (0.0.0.0/0) |
| IAC-005 | High | Low | CWE-311 | Terraform resource has encryption disabled |
| IAC-006 | Critical | Medium | CWE-284 | Terraform security group allows SSH access (port 22) |
| IAC-036 | Critical | High | CWE-284 | RDS or database instance is publicly accessible |
| IAC-037 | High | High | CWE-311 | RDS storage encryption disabled |
| IAC-038 | High | High | CWE-778 | CloudTrail multi-region logging disabled |
| IAC-039 | Critical | Medium | CWE-269 | IAM policy with wildcard action (*) |
| IAC-040 | Critical | High | CWE-284 | S3 bucket with public ACL |
| IAC-041 | High | Medium | CWE-319 | Load balancer listener uses HTTP instead of HTTPS |
| IAC-042 | High | High | CWE-319 | Azure storage account allows HTTP traffic |
| IAC-043 | High | Medium | CWE-284 | Cloud firewall rule allows all protocols |
| IAC-044 | Medium | Low | CWE-1188 | Terraform resource uses default VPC |
| IAC-045 | High | Medium | CWE-778 | Cloud resource logging disabled |

#### Kubernetes (IAC-007 – IAC-010, IAC-026 – IAC-035)

| Rule | Severity | Confidence | CWE | Description |
|------|----------|------------|-----|-------------|
| IAC-007 | Critical | High | CWE-250 | Container runs in privileged mode |
| IAC-008 | High | High | CWE-284 | Kubernetes pod uses host network |
| IAC-009 | Critical | High | CWE-250 | Kubernetes pod allows privilege escalation |
| IAC-010 | High | High | CWE-250 | Kubernetes pod running as root (runAsUser: 0) |
| IAC-026 | High | High | CWE-250 | Kubernetes pod uses host PID namespace |
| IAC-027 | High | High | CWE-250 | Kubernetes pod uses host IPC namespace |
| IAC-028 | High | High | CWE-250 | Container adds dangerous Linux capability (SYS_ADMIN, NET_RAW, etc.) |
| IAC-029 | Medium | High | CWE-732 | Container root filesystem is writable |
| IAC-030 | Medium | Medium | CWE-269 | Service account token automatically mounted |
| IAC-031 | Medium | Medium | CWE-829 | Container image uses latest tag in Kubernetes manifest |
| IAC-032 | Critical | Medium | CWE-269 | ClusterRoleBinding references cluster-admin role |
| IAC-033 | Medium | Medium | CWE-284 | Container specifies hostPort binding |
| IAC-034 | Medium | Low | CWE-284 | Service type LoadBalancer exposes service externally |
| IAC-035 | High | High | CWE-250 | Kubernetes pod explicitly allows running as root |

#### GitHub Actions (IAC-011 – IAC-018)

| Rule | Severity | Confidence | CWE | Description |
|------|----------|------------|-----|-------------|
| IAC-011 | Critical | Medium | CWE-94 | Workflow uses pull_request_target trigger |
| IAC-012 | Critical | High | CWE-77 | Workflow uses untrusted event data in expression (script injection) |
| IAC-013 | High | Medium | CWE-829 | GitHub Action or reusable workflow pinned to mutable tag instead of commit SHA |
| IAC-014 | High | High | CWE-269 | GitHub Actions workflow has write-all permissions |
| IAC-015 | High | High | CWE-532 | Secret value printed to GitHub Actions workflow logs |
| IAC-016 | Medium | Medium | CWE-284 | GitHub Actions workflow uses self-hosted runner |
| IAC-017 | Medium | High | CWE-77 | Workflow uses deprecated set-output command |
| IAC-018 | Low | Medium | CWE-755 | Workflow step suppresses failures with continue-on-error |

IAC-013 is medium for a reusable workflow of the repository's own organisation, because only people the organisation already trusts can move that ref. nox takes the organisation from the git remote `origin` on github.com, and the finding says so. The remote is part of the scanned folder, like `.nox.yaml` and `nox:ignore`, so don't rely on this rating for a folder a stranger gives you. In GitHub Actions, the owner Actions reports counts where the two differ.

#### Docker Compose (IAC-019 – IAC-021, IAC-049)

| Rule | Severity | Confidence | CWE | Description |
|------|----------|------------|-----|-------------|
| IAC-019 | Critical | High | CWE-250 | Docker Compose service runs in privileged mode |
| IAC-020 | High | High | CWE-284 | Docker Compose service uses host network mode |
| IAC-021 | Critical | High | CWE-250 | Docker Compose service mounts Docker socket |
| IAC-049 | High | High | CWE-250 | Docker Compose service shares host PID namespace |

#### Helm (IAC-046 – IAC-048)

| Rule | Severity | Confidence | CWE | Description |
|------|----------|------------|-----|-------------|
| IAC-046 | Critical | High | CWE-269 | Tiller (Helm v2) deployment detected |
| IAC-047 | High | Medium | CWE-798 | Default or hardcoded admin password in Helm values |
| IAC-048 | High | Medium | CWE-269 | Helm chart disables RBAC |

#### CI/CD General (IAC-050)

| Rule | Severity | Confidence | CWE | Description |
|------|----------|------------|-----|-------------|
| IAC-050 | Medium | Medium | CWE-693 | CI/CD configuration disables security checks |
