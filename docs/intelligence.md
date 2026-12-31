# NOX Intelligence — what a scan asks, what it sends, and how to turn it off

`nox scan` asks **NOX Intelligence** (`https://intel.klarlabs.de`) which
advisories match each dependency, and verifies every answer against OSV.dev.
This page is the complete account of what that means for the machine running
the scan. If a sentence here is not true of the binary, that is a bug.

## What leaves the machine

| when | what | to whom |
|---|---|---|
| every online scan with a lockfile | `(ecosystem, package, version)` per dependency, as `/v1/querybatch` requests — each query byte-for-byte what OSV.dev has always received. A package OSV pages slowly (the Linux kernel) or that the service answered incompletely goes in a request of its own; a request that timed out, failed with 502/503/504 or lost its connection is sent again (after about 2 s, then 5 s), and an incompletely answered package is asked once more. Nothing else is added | the intelligence service, then the reference database (verification) |
| `scan.intelligence.contribute: true` **only** | redacted observations: per finding, the fields in `nox intel allowlist` — fingerprint, rule id, ecosystem/package/version range, verdict — never a path, a line, a snippet, a secret, or a prompt. With `scan.intelligence.outcomes: true` and the outcome terms accepted, also one outcome report per scan (`nox intel allowlist --outcomes`). A separate `[network]` line counts what was sent | the intelligence service |
| every online scan of a Maven project whose parent POM or imported BOM is not in the repository | `(groupId, artifactId, version)` of each such parent and BOM, as `/v1/maven/poms` requests; the service returns the published `pom.xml` from Maven Central and nox resolves the versions itself. A separate `[network]` line counts them | the intelligence service, which fetches from Maven Central |
| every online scan, when a signed feed is not cached or has expired (24h) | two plain `GET`s of public files: `/v1/feeds/slopsquat` and, when the scan found registry-launched MCP servers, `/v1/feeds/mcp`. Nothing about the project is sent. A separate `[network]` line names each feed URL requested | the intelligence service |
| every online scan of a Dockerfile whose `FROM` names an image by digest, when the image is not already in `~/.nox/cache/oci` | an anonymous pull of that image: its name and digest, to fetch the manifest and the layers. Nothing about the project is sent. A separate `[network]` line names every host asked | not the intelligence service: the image's registry, the token service the registry names and the storage host it redirects to (for Docker Hub, `registry-1.docker.io`, `auth.docker.io` and Docker's CDN) |
| every online scan of a Go module, when the Go module cache does not hold every module the build needs | nox runs `go list -deps` to learn which packages the build links, and the go command fetches the missing modules as `go build` would: module paths and versions from `go.mod`. Only the installed Go runs: a newer one that `go.mod` or `go.work` asks for is neither fetched nor started, and the finding then says `toolchain_too_old`. A separate `[network]` line names where it was allowed to fetch from | not the intelligence service: whatever `GOPROXY` names (`proxy.golang.org`, then the modules' own source hosts, unless your Go environment says otherwise) |
| `nox fix plan` online (and the MCP `fix_plan` tool, when its scan was online), only for a held npm upgrade | the names of the packages that hold it and of their dependencies, as `GET`s of each package's abbreviated release document, to name the release of a listed package that frees it. A separate `[network]` line names every package asked | not the intelligence service: the public npm registry (`registry.npmjs.org`) |
| never | source code, file paths, file contents, prompts, credentials, customer data | — |

A scan that made the lookup says so once, in a `[network]` line after the
results: how many dependencies, where they went, and how to opt out. A scan that
made no lookup (`--offline`, `--no-osv`, no dependencies) prints no such line.
Signed-feed requests, image pulls, Go module fetches and contributions each get a `[network]`
line of their own, and only on a scan that made them: one whose feed cache,
image cache or module cache already held what was needed asked nobody and says
nothing. The feed line names each feed URL requested, so a project with no
dependency, which makes no lookup, still says that it asked for the slopsquat
feed.

`nox intel preview <path>` prints exactly what a contribution from `<path>`
would carry, without sending it. `nox intel allowlist` prints every field an
observation may carry; anything not on that list cannot be sent, by
construction (`core/intel/allowlist.go` fails closed).

Reporter identity is an HMAC of a private salt kept in
`$HOME/.nox/reporter-salt`. The salt never leaves the machine; the service
can count *distinct reporters* without learning who any of them are.

## Why the default is the service, verified

The service answers with the same advisory set OSV.dev does — its mirror is
complete against OSV — plus, over time, what only a network can know: how many
independent reporters saw the same issue, how often a finding is dismissed
across the corpus, and early warning for issues that have not reached the
public pipeline yet. When the service has something to add beyond the
advisory itself, it arrives on the finding as `intel_source`,
`intel_corroboration` (distinct reporters, never observation count) and
`intel_confidence`; a plain mirrored advisory carries none of them, and `nox why`
reads them when present.

What makes a compiled-in default defensible is **verification**: every answer
is checked against the reference database, a record the service withheld is
restored from the reference, and the discrepancy is reported as a degradation
on the scan. A service that starts dropping advisories costs its operator
trust immediately and visibly, and never costs the scan a finding. An
unreachable service degrades to exactly the OSV.dev scan nox always ran, and
says so: the scan carries an `intel_unreachable` degradation naming the
endpoint, distinct from the `intel_suppression` a withheld record raises —
silence is not withholding, and the two are never confused. Only when the
reference is unreachable as well does the scan report an advisory under-report
(`osv_lookup`), the degradation that can hide a finding.

A finding's existence and its severity are looked up separately. When the
follow-up fetch for an advisory's details (severity, summary, affected ranges)
fails, nox retries it twice on a transport error, a 5xx or a 429, and fills it
from the other source (NOX Intelligence or OSV.dev) if that one has it. Only
when neither source can supply the details does the scan raise a blocking
`advisory_detail` degradation naming the advisories. The finding is still
reported, but it kept a default severity, so a severity gate (`fail_on: high`)
may not see it: that degradation can hide a severity, never a finding.

**Which severity counts.** The service and OSV.dev can hold one advisory in
versions of different age. Of the versions that answer in a scan, the one with
the newest `modified` counts, with its severity, summary, affected ranges and
aliases, and an older copy is never cached as a newer one. The reference's
version replaces the service's only when the reference is OSV.dev or is set in
`NOX_OSV_BASE_URL`; one named by `scan.osv.base_url` leaves the service's record
as it is. A stamp more than a day ahead never wins.

A cached advisory counts only for the source it came from. The built-in
addresses of OSV.dev and NOX Intelligence share one space in the cache, and
every other address has its own. Several advisories
that are one vulnerability (a CVE, its GHSA, a distribution's entry) are
reported once, at the most severe of them, then the lowest id. Neither depends
on the order answers arrive. The rule compares what answered: a scan that asks
one source only (verification off, or the service alone reachable) reports the
version that source gave on that request.

An answer the service marks incomplete is not an answer of "none". Each query
result may carry `nox_coverage` (`complete`, `incomplete`, `unsupported`); a
partial one raises an `intel_incomplete` degradation naming the packages and
sets `meta.advisory_lookup` to `incomplete` in `findings.json`, so `nox diff`
does not compare its advisories against a full scan. A plain OSV.dev response
carries no coverage statement and raises nothing: it claims neither
completeness nor its absence.

Each advisory may also carry `nox_priority`: how likely the advisory is to be
weaponised (a public exploit, or exploitation in the wild), by a named rule
(`epss-first-severity-cwe/v1`: EPSS where it is at least 1%, otherwise the
advisory's severity and CWE weighted by how often such advisories were
weaponised). nox records it on the finding (`priority_score`, `priority_rule`,
`priority_band`, `priority_why`, `priority_epss`, `priority_epss_percentile`)
and uses it only to order findings that tie on severity, reachability and
confidence in reports. It never changes a severity, gates a build, or hides a
finding, and it ranks the advisory, not whether your code reaches the
vulnerable function. Offline scans and plain OSV.dev answers carry none.

## The signed feeds, and the key built into nox

Two feeds come from the service, both signed with one Ed25519 key:
the predictive slopsquat feed (`SLOP-002`, [slopsquat-feed.md](slopsquat-feed.md))
and the MCP advisory feed (`MCP-026`, [mcp-advisory-feed.md](mcp-advisory-feed.md)).
They are used by default, with no configuration, because nox carries the public
half of that key:

- **Key id** `slopfeed-key-v1`, fingerprint `sha256:168327fe999925cd025ddeaf1d1cde605dfd0641395cf021da3259c8b451fa08` (SHA-256 of the raw 32-byte key),
  published at `/v1/feeds/slopsquat.pub.pem` and `/v1/feeds/mcp.pub.pem`:

```text
-----BEGIN ED25519 PUBLIC KEY-----
2ByJdNFjJEs1EDZB5C16bmRdMVdT62k3Ydv1GnqIYQs=
-----END ED25519 PUBLIC KEY-----
```

- **Verification is unchanged**: digest recomputed over the canonical entries, then
  the Ed25519 signature (MCP: over the domain-separated canonical bytes). A feed
  that fails either is never used, is never papered over with a cached copy, and
  is a **blocking** degradation (`--fail-on-degraded`).
- **Your own key wins.** `scan.slop.signature_key_path` and
  `scan.mcp_feed.signature_key_path` replace the built-in key for that feed.
  Findings record which key verified them in `metadata.feed_key`:
  `built-in:slopfeed-key-v1` or `project:sha256:...`.
- **Consulted only when the service is**: online and `scan.intelligence` not
  disabled. `--offline`, `--no-osv`, `scan.osv.disabled` make no request (a
  verified cached copy is still read); `scan.intelligence.disabled` makes none and
  asks for none. In each case the scan records a non-blocking degradation that
  says the feed was **not checked** and why, which is not "no advisories".
- **Opt out per feed**: `scan.slop.disabled: true`, `scan.mcp_feed.disabled: true`.
- **Rotation.** If a feed fails signature verification, nox makes one extra
  request for the key the service serves now. If its fingerprint differs from the
  built-in one, the degradation names both fingerprints and says to upgrade nox
  or to review the new key and pin it with `signature_key_path`. nox never starts
  trusting a key because the server served it.

## Turning it off, at every level

```yaml
scan:
  intelligence:
    disabled: true       # ask the reference database (OSV.dev) directly; the service is never contacted
```

```sh
nox scan --offline       # no lookups at all: zero outbound connections (TestScan_OfflineAsksNobody)
nox scan --no-osv        # same, for the vulnerability lookup only
```

The two requests that do not go to an advisory source have switches of their
own, and `--offline` covers both:

```yaml
scan:
  images:
    enabled: false       # read no base image; --offline and --no-osv read cached images only
```

```sh
GOPROXY=off nox scan     # the go command fetches nothing; Go advisories are then
                         # not narrowed to the packages the build links
GOPRIVATE=git.example.com/* nox scan   # those module paths never reach a public proxy
```

Resolution order for the endpoint:

```text
scan.intelligence.disabled  >  scan.intelligence.endpoint  >  NOX_INTEL_ENDPOINT  >  https://intel.klarlabs.de
```

`NOX_INTEL_ENDPOINT` is read by `nox scan` and by every `nox intel`
subcommand, so a pipeline pointed at a self-hosted service has every command
agreeing on which service that is. `scan.osv.base_url` names the reference
database (a self-hosted OSV mirror works; the default is `https://api.osv.dev`).

## Contributing back

Contribution is a separate decision from querying, and it is off until
`scan.intelligence.contribute: true` is set. A lookup already transmits the
dependency list; it would be a lie to say "contribute: false" meant nothing
was sent, so the two are named separately and documented separately.

### Consent, terms and erasure

Setting `scan.intelligence.contribute: true` is not enough. `.nox.yaml` is
project config and may be committed, so it cannot speak for whoever runs the
scan; consent is recorded **per installation**, in `~/.nox/intel-consent.json`
next to the reporter salt (or beside `scan.intelligence.reporter_salt_path`).

| command | does |
|---|---|
| `nox intel consent show` | prints the contribution terms (the single source: `core/intel/terms.go`) |
| `nox intel consent accept` | shows the terms and records acceptance after you type `yes`; `--accept-terms 2026-11` does it non-interactively and must name the current version |
| `nox intel consent status` / `withdraw` | report / remove the acceptance (no network) |
| `nox intel preview <path>` | the terms, your consent status, and the exact observations a scan would send |
| `nox intel forget` | posts your reporter id and deletion key to `/v1/reporters/erase`, prints the counts the service returns (outcome reports included), then withdraws consent (and outcome consent) and discards the reporter salt, so consenting again is a new, unlinkable reporter. Unreachable or refused: it exits non-zero and changes nothing locally |

Observations are contribution schema 2: the allowlisted fields plus
`schema_version`, `consent_version` (the terms version you accepted) and
`deletion_verifier`. The verifier is the SHA-256 of a deletion key, itself an
HMAC of the private salt under a fixed label; the key is sent only to the erase
endpoint, so only this machine can erase its id once the service has bound the
verifier. If the terms version changes, contribution pauses until you accept the
new one, and each scan says so.

Every terms version is published, unchanged, at
`https://nox-hq.dev/terms/<version>` (`/terms/2026-11`, `/terms/outcomes-2026-11`,
`/terms/attack-2026-11`; earlier versions stay at their own address), and each
text names its page. The page shows the text's SHA-256, the value
`core/intel` pins, so you can check that the page is the text the CLI showed
you. The texts name who runs the service at intel.klarlabs.de (Felix Geelhaar,
klarlabs-studio; nox@felixgeelhaar.de), where it is hosted (Hetzner, Germany and
Finland), the legal basis (consent) and your rights. With contribution off, a scan makes no
contribution request and says nothing about it. An observation without a
`consent_version` is never sent.

A contribution that fails, or that is not made because the terms are not
accepted, is recorded as an advisory degradation: it never fails the scan or
`nox ci-gate`. Only `nox scan` contributes — `diff`, `bench` and `intel preview` derive
observations and send nothing.

Why contribute: independence is counted in distinct reporters, not
observations. One organisation scanning itself a thousand times is one source.
Every reporter that joins makes corroboration — and everything derived from
it — possible for everyone else.

### Outcome reports

A finding nox could not decide is ordered by what is known about the advisory,
never about your application. Learning which undecided findings matter needs to
see what happened next (a finding gone after an upgrade) across many projects.
An outcome report is one scan's dependency findings for one project, sent so the
service can learn that (nox-intelligence `docs/design/learning-loop.md`).

It is a third decision, on top of contribution: `scan.intelligence.outcomes:
true`, **and** contribution on with its terms accepted, **and** the separate
outcome terms accepted on this machine (`nox intel consent outcomes show |
accept | status | withdraw`; current version `outcomes-2026-11`, text in
`core/intel/outcome.go`). Any gate that is not met sends nothing, and the scan
says which.

| command | does |
|---|---|
| `nox intel allowlist --outcomes` | every field a report may carry |
| `nox intel preview --outcomes <path>` | the outcome terms and the exact report a scan of `<path>` would send; sends nothing |

The project is named by a **pseudonym**: an HMAC, under the private reporter
salt, of the repository's root commit (the smallest, where histories were
merged). The same repository scanned on this machine always gives the same
pseudonym; another installation gets a different one; it cannot be turned back
into a repository. A shallow clone has no root commit of its own (its apparent
root is the depth boundary, new on every CI run), so it sends nothing and says
so: in CI, check out with full history (`actions/checkout` `fetch-depth: 0`). A
directory outside git sends nothing either.

Per finding, a report carries the ecosystem, package, exact version, advisory
id, the applicability verdict with its reason tokens (`reached`, `stopped_at`,
`because`) and `imported` (`yes`/`no`, from `dependency_imported`). Not the
finding's severity: a not-impacting finding is demoted to info, so its severity
is the verdict again, and the service has the advisory's own. Never file names,
paths, the repository's name or URL, commit hashes, routes or symbol names.

Outcome reports are always anonymous, even with `scan.intelligence.attested`: a
pseudonym joined to an organisation would name whose project it is. The service
keeps one report per project and day, deletes it after its retention window,
and publishes nothing per project. `nox intel forget` deletes them with
everything else and withdraws both consents.

## Operator accounts

`nox intel login`, `register`, `add-operator`, `invite` and `enroll` manage
organisations on the service. None of them are needed to scan or to
contribute anonymously; they exist for organisation-private intelligence and
for operating the service. `--endpoint` on each defaults exactly as above.

## Blast radius across the estate

A scan already answers what a vulnerability reaches *in one repository*, on
data that never leaves. Across an organisation's whole estate, the answer
needs every service at once, which only the service holds. So it asks the
organisation to describe its estate. This is a paid capability
(`blast_radius`, Security plan and above), and the description goes to the
organisation's own private store on the service. It never reaches the shared
corpus or another tenant.

Two commands build that description. Both print it and send nothing unless
`--upload` is given:

```bash
# One service's dependencies, what its own code imports, and the
# capabilities its own code demonstrates.
nox intel components . --service checkout --exposed --data-classes payment

# Bind `nox attack run` traces to a candidate the run exercised.
nox intel evidence attack-result.json --candidate <fingerprint> \
  --component checkout:npm:lodash@4.17.20
```

What each field rests on:

- **The components** come from the scan's dependency inventory. The scan runs
  offline, since an inventory needs packages, not advisories.
- **Reachability** (`vulnerable_path_reachable`) means the service's own code
  imports the package. A candidate is usually an issue nox has never seen, so
  it cannot know the affected symbols. "The service uses this package" is the
  strongest package-level answer, and a missing import is not evidence of
  non-use.
- **Exposure** (`externally_exposed`) is the operator's `--exposed`
  declaration, applied only to packages the service's code imports. Whether a
  service faces the internet is a fact about the deployment, not the source.
- **Capabilities** are derived from sink calls in the service's own code, and
  each derived one cites the call it came from:
  - `exec.Command` gives `shell.execute`, and an HTTP client gives
    `network.egress`.
  - SQL and file sinks give only `database.read` and `filesystem.read`.
    Neither call shows write access, and claiming more than a call shows would
    inflate every assessment.
  - Add the rest with `--capabilities`. `--identities` and `--data-classes`
    are always declared.
  - Test code is excluded throughout.
- **Exploit evidence** is bound to a candidate by `--candidate`, the operator's
  statement. An attack is grounded in your own findings, not in intelligence,
  so nox cannot make that link itself.
  - A run counts as deterministic only if its winning oracle was not a model's
    judgment, and as reproduced only if the determinism gate passed.
  - Only a deterministic, reproduced run can take a component to CONFIRMED on
    the service.

`--upload` replaces the named service's components and leaves every other
service's alone. It needs an organisation token in `NOX_INTEL_TOKEN`; a
`nox intel login` session signs in an operator and is never accepted as one.

## The boundary, in one sentence

The CLI decides *what this means here* (reachability, exposure, blast radius
within one repository) on data that never leaves. The service decides *what
is emerging across the ecosystem* on data that was minimised before it left.
Estate-wide blast radius is the one place an organisation sends a description
of itself, only with `--upload`, and only into its own tenant. See
[design/intelligence-service.md](design/intelligence-service.md) for the
service side and [ADR 0002](adr/0002-intelligence-layer-is-a-separate-service.md)
for why it is a service at all.


## Attested contribution and attack evidence

A reporter id on an anonymous contribution is self-asserted, so the service stores
it and shows it as a triage signal but **never counts it as an independent source**.
Two ways to be counted, both **attributed to your organisation**: the service
authenticates your token and can link the contribution to your organisation, which an
anonymous contribution never allows. That is the price of counting, so both are off by
default. The scan contribution terms (2026-11) describe the anonymous case; attributed scanning is disclosed here and in the attack-evidence terms
(`nox intel consent attack show`), and you opt in to it separately with
`scan.intelligence.attested: true`.

- Scan observations: set `scan.intelligence.attested: true` (with
  `contribute: true` and accepted terms) and export `NOX_INTEL_TOKEN`, an
  organisation token. Observations then go to `/v1/attested/observations`, and your
  organisation counts as one source however many seats or machines it has. With no
  token the scan sends nothing and says so; it does not fall back to a contribution
  that could not count.
- Attack evidence from your CI: `nox attack run|replay ... --contribute --candidate
  <fingerprint>`. Needs `NOX_INTEL_TOKEN` and the separate attack-evidence terms
  (`nox intel consent attack show|accept|withdraw`, or `--accept-attack-terms
  attack-2026-11`). `nox intel allowlist --attack` prints every field. Nothing about
  the target leaves: no URL, host, route, field names, payloads, responses or
  canaries; only the nox-core `RunReport` fields and a one-way digest of the trace.
  Only runs that actually executed against a target with a sound control and no
  unreachable attempts are sent; everything else is listed as skipped, so "never
  reached" is not stored as "prevented". Refusals (consent, token, candidate,
  `--profile safe`) happen before any attack fires. A failed upload never changes the
  attack's exit code.

The service treats a contributed run as **reporter-scoped**: it can raise your own
exposure view and appear as "reported by N attested reporters", and it cannot change
the candidate's confidence for anyone else or make it CONFIRMED. Erase with
`nox intel forget --attested`. Service-side rules: nox-intelligence
`docs/contributions.md`.
