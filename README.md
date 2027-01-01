<p align="center">
  <img src="assets/logo.png" alt="Nox" width="180" />
</p>

<h1 align="center">Nox</h1>

<p align="center">
  <img src="https://github.com/nox-hq/nox/actions/workflows/ci.yml/badge.svg" alt="CI" />
  <img src=".github/nox-badge.svg" alt="Security" />
  <img src=".github/coverage-badge.svg" alt="Coverage" />
  <img src="https://img.shields.io/badge/Go-1.27+-00ADD8?logo=go&logoColor=white" alt="Go" />
  <img src="https://img.shields.io/badge/License-Apache_2.0-blue.svg" alt="License" />
</p>

**The security scanner for AI application developers.** Open source, offline-first, no SaaS.

If you're shipping LLM features — `chat.completions.create`, RAG ingest into a vector DB, agents with tool calls, MCP servers — nox is the static analyzer that knows how those break. Plus the boring stuff: secrets, dep CVEs, IaC, container scans.

**What nox checks in AI applications:**

- **Prompt injection** at the call site (AI-PI-*, OWASP LLM01)
- **Embedding leakage** when secrets / PII land in vector stores (AI-EMBED-*, LLM06)
- **Agent over-privilege** when `file_read` + `http_request` live in the same agent context (AI-AGENT-*, LLM07)
- **Agent-config execution surface** (AGENT-001..006) — the files that steer a coding agent are code: injection directives in `.cursorrules`/`CLAUDE.md`/skills, permission-bypass (`bypassPermissions`, `--dangerously-skip-permissions`), wildcard tool grants (`"Bash(*)"`), exfiltration directives in `.claude/settings.json`, unauthenticated **A2A agent cards** (`agent.json` with an empty/`none` security scheme, ASI07), and **DXT desktop-extension** manifests that interpolate `${user_config.*}` into a server command (ASI02)
- **Slopsquatting / hallucinated packages** (SLOP-001) — source imports of a package that exists in no manifest, no standard library, and no local module: the surface an attacker slopsquats after an LLM invents the name. Deterministic, offline, Python + JS/TS
- **CVE variants in your own code** (`nox variants`, VARIANT-*) — first-party code that reproduces the root cause of a known CVE (Log4Shell, Zip Slip, PyYAML full-loader, tar path traversal, SSTI, shell interpolation) even when no vulnerable dependency is present
- **Unverifiable dependency provenance** (PROV-001/002, OWASP ASI04 / SLSA) — dependencies pulled from a VCS/URL/tarball instead of a signed registry, or a VCS dep pinned to a mutable branch/tag instead of an immutable commit SHA
- **OWASP Top 10 for Agentic Applications (ASI01–ASI10)** mapping on findings, alongside the LLM and MCP Top 10 — traceable from static rule to runtime attack to GRC evidence
- **Full MCP threat coverage** mapped to the OWASP MCP Top 10 — server hardening (MCP-001..008), tool poisoning (MCP-009..014, MCP03), rug-pull / definition drift (MCP-015, MCP04), authn/authz & SSRF (MCP-016..021, MCP07), shadow & cross-server tool shadowing (MCP-022..024, MCP09)
- **Cross-file AI taint** — `request.json` → service hop → `chat.completions.create` across functions and files (TAINT-AI-*)
- **Polyglot AIBOM** — Python ingest + Go service + TS frontend produce one inventory naming every model invocation, auth env var, and endpoint
- **Verified plugin marketplace** — extension scanners (reachability, container, dependency confusion, k8s-runtime, DAST, GRC across 13 frameworks incl. EU AI Act / ISO 42001 / NIST AI RMF) install with one command, signed end-to-end via Sigstore

Built so you can keep your source local, your CI green, and your CISO answered.

> **The MCP scanner that never sees your code.** No token. No telemetry. Deterministic. Run `nox scan --offline` and the scan path makes zero outbound connections — enforced by a test, not a promise (`TestOSVDisabled_NoNetworkEgress`). Online, a scan sends the dependency list (ecosystem, package, version) to the advisory source — [NOX Intelligence](docs/intelligence.md) by default, every answer verified against OSV.dev, or OSV.dev directly with `scan.intelligence.disabled: true`. It also pulls digest-pinned base images named in Dockerfiles from their registries, and lets the go command fetch modules its cache lacks. Each of these prints a `[network]` line naming where it went and how to turn it off; [the full account](docs/intelligence.md#what-leaves-the-machine) lists every request. Source code never leaves; findings leave only if you turn contribution on.

- **Deterministic** -- same inputs produce same outputs, no hidden state
- **Offline-first** -- zero required external services
- **Safe by default** -- never uploads source code, never executes untrusted code, never auto-applies fixes
- **Agent-native** -- safely callable via the Model Context Protocol (MCP)
- **Cosign-signed plugin marketplace** -- every official plugin verifies via Sigstore keyless OIDC; default trust policy refuses unsigned third-party drops

## Quick Demo

Install and scan a project in under a minute:

```bash
# Install
brew install --cask felixgeelhaar/tap/nox
# or with Go: see Installation below

# Scan the current directory
nox scan .

# Output, abridged (the numbers are from one real project):
# nox 1.65.0 — scanning .
# [results] 108 findings, 694 dependencies, 3 AI components
# [network] ...one line for each kind of request the scan made
#
# Nox Security Assessment
#
# 12 issues need attention (21 findings).
#   1. ...each with its rule, location, severity and confidence
#
# Checks completed: secrets, application code, dependencies (694 packages), ...
# Not checked: ...whatever the scan could not look at, and why
# Next steps: ...
# [done]
```

The exit code is the verdict: `0` nothing found, `1` findings, `2` the scan
could not run.

Nox writes `findings.json` to `.nox/reports/` under the current directory. The
directory ignores itself (nox puts a `.gitignore` in it), so reports never show
up in `git status`. Commands that read a report, such as `nox fix plan` and
`nox annotate`, look there first. To generate all output formats somewhere
else:

```bash
nox scan . --format all --output reports/
```

This produces:

```
reports/
  findings.json        # Nox canonical findings
  results.sarif        # SARIF 2.1.0 (GitHub Code Scanning)
  sbom.cdx.json        # CycloneDX SBOM with vulnerability enrichment
  sbom.spdx.json       # SPDX SBOM with security references
  report.html          # Standalone HTML report
  ai.inventory.json    # AI component and model inventory (always written)
```

### Use in CI (GitHub Action)

```yaml
# .github/workflows/security.yml
- uses: nox-hq/nox@2161a915a082b65d3bb65a0d26b37c638f6a71f6 # v1.70.0
  with:
    path: '.'
    format: sarif
    annotate: 'true'    # Post inline PR comments (default: true)
- uses: github/codeql-action/upload-sarif@33119e582d3ab4ed79c2610af108cb08ff983917 # v3
  if: always()
  with:
    sarif_file: nox-results/results.sarif
```

### Use with AI Agents (MCP)

```bash
nox serve --allowed-paths /path/to/project
```

This starts an MCP server on stdio. Every tool is read-only except three, and
those refuse without explicit confirmation. See [MCP Server](#mcp-server) for
the tools and resources.

### Use in your editor (LSP)

`nox lsp` runs a Language Server over stdio, publishing findings as inline
diagnostics — squiggles, hover, the Problems panel — on open and save.
Deterministic and offline: it runs the local `nox` binary, no code leaves your
machine. Thin clients over it ship for **VS Code**
([`editors/vscode`](editors/vscode)) and **JetBrains** IDEs
([`editors/jetbrains`](editors/jetbrains) — IntelliJ IDEA Ultimate, GoLand,
PyCharm Professional, WebStorm, …; LSP4IJ for the Community editions).

```bash
nox lsp    # spoken by the editor extension; not run by hand
```

## Installation

### Homebrew (macOS/Linux)

```bash
brew install --cask felixgeelhaar/tap/nox
```

### Go

```bash
go install github.com/nox-hq/nox/cmd/nox@latest
```

With `GOBIN` set, the binary is there instead of `$(go env GOPATH)/bin`. A build
installed this way reports its release (`nox version`) but not its commit, so
`nox install-ci` asks for the commit with `--nox-ref`; the Homebrew and release
binaries know theirs.

### Build from Source

```bash
git clone https://github.com/nox-hq/nox.git
cd nox
make build
./nox scan .
```

## What Nox Detects

Nox ships with **1564 built-in rules** across five analyzer suites:

### Secrets (884 rules)

Detects hardcoded secrets, API keys, tokens, and credentials across **25+ categories**:

| Category | Rules | Examples |
|----------|-------|---------|
| Cloud Providers | SEC-001 -- SEC-015 | AWS, GCP, Azure, DigitalOcean, Heroku, Alibaba, IBM, Databricks |
| Source Control | SEC-003, SEC-016 -- SEC-022 | GitHub PAT/fine-grained/app tokens, GitLab, Bitbucket |
| Communication | SEC-023 -- SEC-029 | Slack, Discord, Telegram, Microsoft Teams |
| Payment | SEC-030 -- SEC-038 | Stripe, Square, Shopify, PayPal/Braintree |
| AI/ML Providers | SEC-039 -- SEC-044 | OpenAI, Anthropic, HuggingFace, Replicate, Cohere |
| DevOps & CI/CD | SEC-045 -- SEC-056 | NPM, PyPI, Docker Hub, Terraform, Vault, Grafana |
| SaaS & APIs | SEC-057 -- SEC-072 | Twilio, SendGrid, Datadog, PagerDuty, Linear, Okta |
| Database & Infra | SEC-073 -- SEC-076 | Connection strings (Postgres, MongoDB, Redis), Firebase |
| Crypto & Keys | SEC-004, SEC-077 -- SEC-079 | PEM private keys, Age, PGP, PKCS12 |
| Generic Patterns | SEC-005, SEC-080 -- SEC-086 | Passwords, secrets, Bearer/Basic auth, JWT, URLs with credentials |

**Secret detection features:**
- **Shannon entropy analysis** for high-entropy strings (API keys, tokens) with configurable thresholds
- **Context-aware detection** -- lowers entropy threshold when secret-suggestive keywords (`password`, `secret`, `token`, `key`, etc.) appear on the same line
- **False-positive hardening** -- automatically filters git SHAs, version strings, file paths, camelCase identifiers, hex checksums, and other non-secret patterns
- **File-pattern scoping** -- entropy rules only scan source-like files (not lockfiles, checksums, or vendored code)
- **Configurable via `.nox.yaml`** -- override entropy thresholds per rule (see [Entropy Configuration](#entropy-configuration))
- Git history scanning to find secrets in past commits
- Custom rules via YAML definition files (`--rules path/to/rules/`)

### AI Security (55 rules)

Detects AI/ML application security risks aligned with the **OWASP LLM Top 10**:

| Category | Rules | OWASP LLM | Examples |
|----------|-------|-----------|---------|
| Prompt Injection | AI-001 -- AI-003, AI-010 | LLM01 | Boundary violations, RAG injection, indirect injection |
| Tool/Agent Safety | AI-004, AI-005, AI-011 | LLM06 | MCP write tools, wildcard allowlists, unrestricted agents |
| Insecure Logging | AI-006, AI-007 | LLM02 | Prompt/response logging, API key exposure |
| Output Handling | AI-009, AI-012, AI-015, AI-018 | LLM05 | eval()/exec(), SQL injection, XSS, path traversal |
| Information Disclosure | AI-013, AI-016 | LLM02, LLM07 | Stack traces in responses, system prompt leakage |
| Supply Chain | AI-008, AI-014 | LLM03 | Unpinned models, insecure HTTP model downloads |
| Resource Management | AI-017 | LLM10 | Unlimited token limits |

### Infrastructure as Code (488 rules)

Detects misconfigurations across **7 IaC categories**:

| Category | Rules | Examples |
|----------|-------|---------|
| Dockerfile | IAC-001 -- IAC-003, IAC-022 -- IAC-025 | Root user, unpinned images, secrets in ARG, curl-pipe-sh |
| Terraform/Cloud | IAC-004 -- IAC-006, IAC-036 -- IAC-045 | Public access, disabled encryption, wildcard IAM, public S3 |
| Kubernetes | IAC-007 -- IAC-010, IAC-026 -- IAC-035 | Privileged pods, host namespaces, dangerous capabilities, cluster-admin |
| GitHub Actions | IAC-011 -- IAC-018, IAC-505 -- IAC-508 | pull_request_target, pwn requests, cache poisoning (in one workflow and across two), secrets inherited by a mutable reusable workflow, script injection, mutable action tags and reusable workflows, write-all |
| Docker Compose | IAC-019 -- IAC-021, IAC-049 | Privileged mode, host networking, Docker socket mount |
| Helm | IAC-046 -- IAC-048 | Tiller deployment, hardcoded passwords, RBAC disabled |
| CI/CD General | IAC-050 | Disabled security checks |

### Dependencies & SCA (6 rules)

Parses lockfiles from **8 ecosystems** (Go, npm, PyPI, RubyGems, Cargo, Maven, Gradle, NuGet) and asks [NOX Intelligence](docs/intelligence.md) — an OSV-compatible advisory source that is verified against [OSV.dev](https://osv.dev) on every lookup — for known vulnerabilities:

| Rule | Description |
|------|-------------|
| VULN-001 | Known vulnerability in dependency (severity mapped from CVSS) |

- Batches queries (up to 1000 packages per request); the same `/v1/querybatch` wire format as OSV.dev
- Every intelligence answer is checked against OSV.dev; a withheld advisory is restored from OSV and reported as a degradation, so the service can never cost a scan a finding
- CVSS scores mapped to nox severity levels (Critical/High/Medium/Low/Info)
- Graceful degradation on network errors (offline-first): an unreachable service degrades to the OSV.dev scan nox always ran
- Ask OSV.dev directly with `scan.intelligence.disabled: true`; disable lookups entirely with `--no-osv` / `--offline` / `scan.osv.disabled: true`
- Vulnerability data enriches CycloneDX and SPDX SBOM output

### Supply-chain integrity (deterministic, offline)

Beyond version-based SCA, nox flags supply-chain risks that have no CVE — the
insecure *shape*, not a known-bad version:

| Rule | Description |
|------|-------------|
| SLOP-001 | Imported package is not declared in any manifest, standard library, or local module — a hallucinated / slopsquatted package (Python + JS/TS) |
| VARIANT-001..006 | First-party code reproducing a known-CVE root cause (Log4Shell, PyYAML full-loader, tar path traversal, Zip Slip, SSTI, shell interpolation). See `nox variants` |
| PROV-001 | Dependency from a non-registry source (VCS/URL/tarball) — provenance cannot be verified (ASI04 / SLSA) |
| PROV-002 | VCS dependency pinned to a mutable ref instead of an immutable commit SHA |

All four never contact a registry. `nox variants [CVE-ID] [path]` reports CVE
variants directly; `nox variants --list` enumerates the signatures.

### Data Protection (12 rules)

Detects personally identifiable information (PII) and sensitive data patterns in code and configuration:

| Category | Rules | Examples |
|----------|-------|---------|
| Contact Info | DATA-001, DATA-004 | Email addresses, US phone numbers |
| Financial | DATA-003, DATA-007 | Credit card numbers (Visa/MC/Amex/Discover), IBAN |
| Government IDs | DATA-002, DATA-008 -- DATA-012 | SSN, UK National Insurance, Tax IDs, driver's license, passport |
| Health | DATA-010 | Health record identifiers (MRN, patient_id) |
| Infrastructure | DATA-005 | Hardcoded public IP addresses |
| Personal | DATA-006 | Date of birth fields |

### Memory safety (Go)

| Rule | Description |
|------|-------------|
| MEMSAFE-001 | Integer truncation reaching a `make()` size or a slice bound — a narrowed or sign-flipped length that wraps (CWE-190) |

Deliberately narrow. Reporting every narrowing conversion does not pay:
measured across sixteen Go repositories, that produced 96 findings
and no real bugs. This rule reports only truncation that sizes memory, and
suppresses masks, modulo, unsigned shifts, guarded values and length-derived
values. Conversions whose operand type is not provable from the enclosing
function are not reported — nox parses Go with `go/ast`, not `go/types`. See
[`docs/design/go-integer-overflow.md`](docs/design/go-integer-overflow.md).

### Application logic

| Rule | Description |
|------|-------------|
| PROTO-001 | A JavaScript/TypeScript recursive merge that walks into `target[key]` with no `__proto__`/`constructor` guard — prototype pollution (CWE-1321) |
| AUTHN-002 | A login, OTP or token-consuming password-reset route, or Spring Security form login / HTTP Basic, with no rate limit, throttle or lockout visible in the application (CWE-307) |
| AUTHN-003 | A registration, forgot-password or one-time-code issuing route with no throttle visible in the application (CWE-770) |
| AUTHN-004 | A POST route authenticated by the session cookie in a Flask or Express application with no CSRF library, token check or SameSite session cookie (CWE-352) |
| AUTHZ-003 | A missing authorization check (CWE-862). In Java and Kotlin: a Spring or JAX-RS handler that reads or changes data with no authorization annotation, in a controller where most handlers carry one (@PreAuthorize, @Secured, @RolesAllowed, @RequiresPermissions, @SaCheckPermission). In Express, Fastify, NestJS, Flask, FastAPI, Django, Laravel, Go, Rust (Actix) and ASP.NET: a route that changes data with no role or permission guard, in a file where most routes carry one |
| AUTHZ-004 | An upload folder served to anyone beside a download that checks access before it reads the same folder (CWE-862): `express.static`, a Fastify static plugin, FastAPI's `StaticFiles`, Django's `static()` while `DEBUG` is on |
| AUTHN-007 | A password hasher applied to a string literal -- bcrypt.hash("Password123!"), hashpw(b"admin"), make_password, set_password, a Spring PasswordEncoder, password_hash / Hash::make, BCrypt::Password.create, HashPassword, bcrypt.GenerateFromPassword -- so the account a seed, an import or a bootstrap sets has a password anyone who reads the source knows; timing decoys, tests, test helpers and factories are not reported (CWE-798) |
| AUTHN-008 | A sign-in that writes the user, or Spring's security context, into the session the request arrived with and does not renew the session id -- servlet and Spring sessions, Express, Django, aiohttp, PHP, Laravel, ASP.NET, Go scs and Fiber -- so an id planted in the browser before login becomes the authenticated session; sessions kept whole in a signed cookie are not reported (CWE-384) |
| CSVINJ-001 | A CSV export that writes stored text -- names, titles, notes, e-mail addresses -- without neutralising a leading `=`, `+`, `-` or `@`, so a spreadsheet runs it as a formula; Python, JavaScript/TypeScript, Java, Kotlin, Go, C#, PHP, Ruby and Rust. An export that calls a neutralising helper, also from another file, or sets the CSV library's own option, is not reported (CWE-1236) |
| APPCFG-015 | A cookie that states its holder's role or user id, or an organisation together with either, unsigned (CWE-565): plain text, joined with a separator, JSON or Base64. The value is followed through the function's locals and plain encoders. A signed or encrypted value, an opaque reference, an organisation on its own and a remembered user name are not reported. At most 200 cookie writes are read in one file. JavaScript/TypeScript, Python, Java, Kotlin, Scala, Go, C#, PHP, Ruby, Rust, Swift |
| ERRLEAK-001 | A caught exception's stack trace, object or traceback -- or the message of an exception of a generic type -- written into the HTTP response, in JavaScript/TypeScript, Python and Java (CWE-209) |
| LOGLEAK-001 | A credential's value, an Authorization or cookie header, or a request's whole body passed to a log call in JavaScript/TypeScript, Python or Java; Django mail sent to the console outside development settings; sqlite statements traced to the log (CWE-532) |
| RESPLEAK-001 | A stored secret (webhook signing secret, API key, password, private key) read back into an HTTP response or view, or a password-reset token, verification code or reset link returned to the requester, in JavaScript/TypeScript, Python, Java, Kotlin, Go, C#, PHP and Ruby; a credential returned once on creation is not reported (CWE-200) |
| DOS-001 | A count read from the request (query, body, header, or a parameter bound from one: Spring `@RequestParam int`, ASP.NET `[FromQuery] int`, a FastAPI route's `int`, NestJS `@Query()`) that bounds a loop or sizes an array, buffer or string with no upper limit, in JavaScript/TypeScript, Python, Java, Kotlin, Go, C#, PHP and Ruby; a cap (`min`, `clamp`, `coerceAtMost`, `le=`, `@Max`, zod `.max()`, a comparison against a limit) is not reported (CWE-400) |
| DOS-002 | A database read that loads every row of a table, or every row a query matches, with no row limit, in a file that declares request handlers: `findAll()`, `getResultList()`, `findMany()`, `.query.all()`, a consumed `objects.all()`, `Find(&rows)`, `ToListAsync()`, `::all()`, `@x = Model.all`, Diesel `load`, in Java, Kotlin, JavaScript/TypeScript, Python, Go, C#, PHP, Ruby and Rust; a limit, take, page or slice in the statement, or `LIMIT` in the query, is not reported; nor is a lazy query kept in a local name or returned to the framework, or a JavaScript call on the application's own service (CWE-400) |
| AUDIT-001 | A handler or service that deletes a record, or changes an account's role, status, enabled/active flag, permissions or owner, without the audit call its own file makes for its other changes, in JavaScript/TypeScript, Python, Java, Kotlin, Go, C#, PHP and Ruby; registration, import, housekeeping deletes (sessions, tokens) and calls into a service that may audit are not reported (CWE-778) |
| SSRF-001 | A request sent to an address a user can choose -- a saved webhook or callback URL, a URL field of a request body, a parameter named for one -- with no check of where it leads (CWE-918), in JavaScript/TypeScript, Python, Java and Kotlin. **Go, PHP, C# and Ruby are not covered by this rule:** there, nox reports an address only when it can follow it from the request to a call it knows (TAINT-006), not one that was saved first |
| UPLOAD-001 | An uploaded file, bytes read from it or the raw request body written to the server's filesystem in Python, JavaScript/TypeScript or Java, with no extension, content-type, magic-byte or allowlist check in the function (CWE-434) |
| FILEPATH-001 | A file created, overwritten or appended to under the function's own base directory joined with a name it was handed -- a parameter (or a property of one, such as `dto.memoName` or an upload's `originalname`), a request field or the uploaded file's client-side name -- with no leaf reduction (`basename`, `getFileName`, `secure_filename`) or containment check (`normalize().startsWith`, `path.relative`, `filepath.IsLocal`), in JavaScript/TypeScript, Python, Java, Kotlin, Go, C#, PHP and Ruby; identifiers (ids, keys, numeric or UUID parameters), generated names, a whole path handed in, and CLI/example/script code are not reported (CWE-73) |
| ARCHIVE-001 | An archive entry (tar or zip) written to a path built from its name with no check that the path stays inside the destination (CWE-22). Go reads `archive/tar` and `archive/zip` through the syntax tree, including a write or a check in a helper in the same file. Python (`tarfile`, `zipfile`; `tarfile` `extract`/`extractall` without a `filter`, or with `fully_trusted`), Java and Kotlin (`java.util.zip`, Commons Compress), JavaScript/TypeScript (`unzipper`, `yauzl`, `adm-zip`, `tar-stream`), C# (`ZipArchiveEntry.FullName`), PHP (`ZipArchive`) and Ruby (rubyzip, `Gem::Package::TarReader`) are read lexically. Extraction through an `*os.Root`, a base name, `securejoin`, or a check on the canonical or real path (Go: after `filepath.EvalSymlinks`) is not reported; nor is a path returned by a helper nox cannot read from the file (another file or package) given the destination and the name, nor a write a taint flow already reports as CWE-22 on the same line |
| ARCHIVE-002 | Archive extraction that checks entry paths as text (a prefix test after a join, a relative-path or locality test, a `..` test) while also creating symbolic or hard links from the archive (CWE-59): the check describes the path, not what the file system resolves it to. Same languages as ARCHIVE-001. Not reported when the extraction creates no links, checks the canonical or real path, or goes through an `*os.Root` |
| CRYPTO-004 | A credential kept in a database column as it came: a password column (SQLAlchemy, Django, JPA/Hibernate, TypeORM, Mongoose, Sequelize, Prisma, GORM, EF Core, Doctrine, Laravel or Rails migration, or a CREATE TABLE) in a repository that hashes no password anywhere, or a password reset, invite or verification token, API key, client/webhook/TOTP secret or third-party password whose model neither hashes nor encrypts it and that no line in the repository digests on its way in (CWE-256) |
| CRYPTO-005 | A padding oracle: a catch clause for a padding error (`BadPaddingException`, a `PaddingError` type), or a condition on a caught error that tests it for a padding failure (`bad decrypt`, `wrong final block length`, "Padding is incorrect"), answered on its own by a return, throw, response or page message, or a framework handler for the padding exception (Spring `@ExceptionHandler`, Micronaut `@Error`, a JAX-RS `ExceptionMapper`), so a client can tell a padding failure from any other and decrypt CBC ciphertext byte by byte; all source languages (CWE-203, and CWE-649 unless a MAC check always runs before the decryption) |

## Configuration

Create a `.nox.yaml` in your project root to customize scan behavior:

> nox reports configuration it cannot act on. A key it does not recognise, and a
> key it parses but ignores, both mean the policy you wrote is not the policy in
> force — so `nox scan` names them under `[degraded]` rather than passing in
> silence. Two keys are currently accepted and ignored: `compliance.framework`
> (no framework filtering is applied) and `cache` (nox never caches a scan, so
> the block configures nothing; the `--no-cache` flag is accepted as a no-op for
> the same reason).

`scan.include` is an allow-list of glob patterns: when set, only matching files
are scanned. `scan.exclude` still wins over it, so writing both means the
intersection. Directories are still descended — a glob cannot tell you in
advance whether a subtree contains a match, and pruning on that guess loses
files silently; use `scan.exclude` to keep a subtree out of the walk entirely.
Plugins receive the exclude patterns too, so a plugin that walks the tree itself
honours them rather than crashing on a path you asked it to skip.

```yaml
scan:
  exclude:
    - "vendor/"
    - "testdata/"
    - "*.test.js"
  osv:
    disabled: false          # Set true to skip vulnerability lookups (offline mode)
    base_url: ""             # OSV-compatible reference database (default api.osv.dev; a self-hosted mirror works)
  intelligence:
    disabled: false          # Set true to ask OSV.dev directly instead of NOX Intelligence
    endpoint: ""             # Self-hosted service (default: NOX_INTEL_ENDPOINT, else https://intel.klarlabs.de)
    verify_against_osv: true # Check every answer against the reference; a withheld advisory is restored and reported
    contribute: false        # Send redacted observations back (opt-in; see docs/intelligence.md)
  rules:
    disable:
      - "AI-008"           # Unpinned model refs OK here
    severity_override:
      SEC-005: low          # Downgrade for this project

output:
  format: sarif             # Default output format
  directory: reports        # Default output directory

policy:
  fail_on: high             # Only fail on high+ severity (critical, high)
  warn_on: medium           # Warn on medium findings
  baseline_mode: warn       # warn | strict | off
  baseline_path: ""         # Default: .nox/baseline.json

explain:
  api_key_env: OPENAI_API_KEY   # Env var to read API key from
  model: gpt-4o                 # LLM model name
  base_url: ""                  # Custom OpenAI-compatible endpoint
  timeout: 2m                   # Per-request timeout
  batch_size: 10                # Findings per LLM request
  output: explanations.json     # Output file path
```

CLI flags always take precedence over config file values.

### Entropy Configuration

Fine-tune entropy-based secret detection thresholds via `.nox.yaml`:

```yaml
scan:
  entropy:
    threshold: 5.0           # General entropy threshold (default: 5.0)
    hex_threshold: 4.5       # Threshold for hex strings (default: rule-specific)
    base64_threshold: 5.2    # Threshold for base64 strings (default: rule-specific)
    require_context: true    # Only flag when secret keyword is present (default: false)
```

- **`threshold`** -- Minimum Shannon entropy (bits per character) to flag a candidate string. Higher values reduce false positives; lower values catch more secrets.
- **`require_context`** -- When `true`, only flag high-entropy strings on lines that contain secret-suggestive keywords (`password`, `secret`, `key`, `token`, `credential`, `api_key`, `private`). Useful for reducing noise in codebases with many random-looking constants.
- **Context boost** -- When a secret keyword is present on the same line, the effective threshold is automatically reduced by 0.5 bits, increasing sensitivity where it matters.

### Baseline Management

Manage known findings to track progress and suppress accepted risks:

```bash
# Create a baseline from all current findings
nox baseline write .

# Write to a specific file
nox baseline write . --output my-baseline.json

# Update baseline (add new, prune stale)
nox baseline update .
nox baseline update . --baseline my-baseline.json

# Show baseline statistics
nox baseline show .
```

### Inline Suppressions

Suppress specific findings directly in source code:

```go
// nox:ignore SEC-001 -- false positive in test
var testKey = "AKIAEXAMPLEFAKEKEY"

var apiKey = "test" // nox:ignore SEC-005
```

Supports all comment styles: `//`, `#`, `--`, `/*`, `<!--`. Multi-rule: `nox:ignore SEC-001,SEC-002`. Expiring: `nox:ignore SEC-001 -- expires:2025-12-31`.

### Diff Mode

Show what a branch changed: what is new, what is no longer present, what got
worse, which agents gained a capability, and which routes became authorization
leads. Both refs are scanned from git's object database and compared; your
working tree is never touched.

```bash
nox diff --base main --head HEAD
nox diff --base main --json
nox diff . --rules custom-rules.yaml
```

Compare with an earlier run instead of a ref (keep its `findings.json` and the
`ai.inventory.json` beside it):

```bash
nox scan . --previous last-run/findings.json
```

### Watch Mode

Re-scan automatically on file changes:

```bash
nox watch .
nox watch . --debounce 1s
nox watch . --json
```

### Finding Inspector

Inspect findings interactively with a TUI or as JSON:

```bash
# Interactive TUI
nox show .

# Filter by severity, rule, or file
nox show . --severity critical,high --rule "SEC-*" --file "src/"

# JSON output from a previous scan
nox show --input findings.json --json

# Control source context lines
nox show . --context 10
```

### LLM-Powered Explanations

Generate human-readable explanations of findings using any OpenAI-compatible API:

```bash
export OPENAI_API_KEY=sk-...
nox explain . --model gpt-4o --output explanations.json

# With custom endpoint and timeout
nox explain . --base-url http://localhost:11434/v1 --model llama3 --timeout 5m

# Control batch size for large scans
nox explain . --batch-size 20

# Enrich with plugin data
nox explain . --plugin-dir ./plugins --enrich threat-intel.lookup
```

This produces per-finding explanations with remediation guidance and an executive summary. The explain module is optional and never affects scan results.

### Security Badge

Generate an SVG security grade badge:

```bash
# Generate from a live scan
nox badge .

# From existing findings
nox badge --input findings.json

# Custom output path and label
nox badge . --output status.svg --label "security"

# Generate per-severity breakdown badges
nox badge . --by-severity
```

### Security Dashboard

Generate a standalone HTML dashboard with security grade, severity breakdown, and dependency overview:

```bash
# Generate and open in browser
nox dashboard .

# Save to a specific path
nox dashboard . --output reports/dashboard.html --no-browser
```

The dashboard is a single self-contained HTML file with no external dependencies — share it, embed it, or archive it.

### Shell Completions

```bash
# Bash
eval "$(nox completion bash)"

# Zsh
nox completion zsh > "${fpath[1]}/_nox"

# Fish
nox completion fish | source

# PowerShell
nox completion powershell | Out-String | Invoke-Expression
```

### PR Annotations

Post inline review comments on GitHub PRs:

```bash
nox annotate --input findings.json --pr 123 --repo owner/name
```

Auto-detects PR number and repo from `GITHUB_REF` and `GITHUB_REPOSITORY` environment variables in CI.

### Pre-commit Hooks

Block commits that contain secrets or security issues:

```bash
# Install the nox pre-commit hook
nox protect install

# With custom severity threshold
nox protect install --severity-threshold critical

# Force overwrite existing hook
nox protect install --force

# Custom hook path
nox protect install --hook-path /path/to/.git/hooks/pre-commit

# Check status
nox protect status

# Remove
nox protect uninstall
```

**For nox contributors**, install the project-level hook that also runs gofmt, go vet, and golangci-lint (including gocritic) -- matching CI:

```bash
make hooks
```

### Dynamic Exploit Validation

Static analysis tells you what is dangerous. `nox attack` tells you whether an
attacker can actually do it.

```bash
nox scan ./my-app --output .          # static, offline
nox attack plan .                     # exploit hypotheses — offline, sends nothing
nox attack run --profile safe         # simulate: what would be attempted
nox attack run --target http://127.0.0.1:8000 \
  --route /chat --fields persona,message \
  --profile sandbox --authorize       # ACTIVE
nox attack regress --record           # confirmed exploits become regression tests
```

Findings carry an exploitability state independent of severity — `POTENTIAL`,
`PLAUSIBLE`, `PREVENTED`, `INCONCLUSIVE`, `CONFIRMED`. Reaching `CONFIRMED`
requires an observed invariant violation, a sound benign control, reproduction
under a k-of-n gate, **and** deterministic evidence: a model's opinion that an
attack "probably worked" is recorded, labelled, and cannot confirm anything.

Success is never scored on a string the payload carried, so an app that merely
echoes input can never be mistaken for one that obeyed it.

`nox attack plan` is offline and read-only. `run`, `replay`, and `regress` are
ACTIVE — they send attack payloads, are never part of `nox scan`, refuse to run
without `--authorize`, and do not sandbox your target.

Over MCP, only `attack_plan` is exposed. The ACTIVE subcommands are deliberately
absent: `--authorize` exists so a *human* affirms they own the target, and nox
analyses untrusted repositories — an MCP-exposed attack runner would let text in
a README steer requests at a host of its choosing. Plan and read over MCP; act
from the CLI. See [docs/attack.md](docs/attack.md).

## CLI Reference

```
nox <command> [flags]

Commands:
  scan <path>              Scan a directory for security issues
  show [path]              Inspect findings interactively (TUI or JSON)
  explain <path>           Explain findings using an LLM
  badge [path]             Generate an SVG status badge
  baseline <cmd> [path]    Manage finding baselines (write, update, show)
  diff [path]              Show findings in changed files only
  watch [path]             Watch for changes and re-scan automatically
  annotate                 Annotate a GitHub PR with inline findings
  protect <cmd> [path]     Manage git pre-commit hooks (install, uninstall, status)
  completion <shell>       Generate shell completions (bash, zsh, fish, powershell)
  dashboard [path]         Generate an interactive HTML security dashboard
  cache <cmd>              Manage scan cache (clear, status)
  serve                    Start MCP server on stdio
  registry <cmd>           Manage plugin registries (add, list, remove)
  plugin <cmd>             Manage and invoke plugins (search, info, install, update,
                              list, remove, call, init, test, entry)
  vex <cmd>                OpenVEX waiver document tools (vex init)
  install-hook             Install pre-commit/pre-push git hooks
  fix                      Apply OSV fixed_in remediation upgrades (go/npm/pypi/cargo)
  doctor                   Report environment, plugin state, config sanity
  agent-graph              Render agent capability lattice (mermaid/dot)
  confirm                  ACTIVE: dynamically confirm AI prompt-injection findings
  attack <cmd>             Dynamic exploit validation (plan, run, replay, regress)
                              `plan` is offline; the rest are ACTIVE and need --authorize
  bench                    Scan a corpus directory; report rule fire-rates
  calibrate                Suggest severity overrides from a bench report
  version                  Print version and exit

Global Flags:
  --rules string           Path to custom rules YAML file or directory
  --quiet, -q              Suppress output except errors
  --verbose, -v            Verbose output

Scan Flags:
  --format string          Output formats: json, sarif, cdx, spdx, html, all (default: json)
  --output string          Output directory (default: .)
  --staged                 Scan only git-staged files
  --severity-threshold     Minimum severity to report (critical, high, medium, low)
  --no-osv                 Disable OSV.dev vulnerability lookups (offline mode)
  --no-cache               No-op; accepted for compatibility (scans are never cached)
  --changed-since string   Only scan files changed since git ref
  --sarif-gating-only      Only findings that fail the scan in results.sarif; all in results.full.sarif

Show Flags:
  --severity string        Filter by severity (comma-separated: critical,high,medium,low,info)
  --rule string            Filter by rule pattern (e.g., AI-*, SEC-001)
  --file string            Filter by file pattern (e.g., src/)
  --input string           Path to findings.json (default: run scan)
  --json                   Output JSON instead of interactive TUI
  --context int            Number of source context lines (default: 5)

Explain Flags:
  --model string           LLM model name (default: gpt-4o)
  --base-url string        Custom OpenAI-compatible API base URL
  --batch-size int         Findings per LLM request (default: 10)
  --output string          Output file path (default: explanations.json)
  --plugin-dir string      Directory containing plugin binaries for enrichment
  --enrich string          Comma-separated list of plugin tools to invoke
  --timeout duration       Timeout per LLM request (default: 2m)

Badge Flags:
  --input string           Path to findings.json (default: run scan)
  --output string          Output SVG file path (default: .github/nox-badge.svg)
  --label string           Badge label text (default: nox)
  --by-severity            Generate additional badges per severity level

Diff Flags:
  --base string            Base git ref for comparison (default: main)
  --head string            Head git ref for comparison (default: HEAD)
  --json                   Output as JSON

Watch Flags:
  --debounce duration      Debounce interval for file changes (default: 500ms)
  --json                   Output as JSON

Protect Flags:
  --severity-threshold     Minimum severity to block commit (default: high)
  --hook-path string       Custom path to pre-commit hook file
  --force                  Overwrite existing hook without prompting

Baseline Flags:
  --output string          Baseline file path for write (default: .nox/baseline.json)
  --baseline string        Baseline file path for update (default: .nox/baseline.json)

Annotate Flags:
  --input string           Path to findings.json (default: .nox/reports/findings.json)
  --pr string              PR number (auto-detected from GITHUB_REF)
  --repo string            Repository owner/name (auto-detected from GITHUB_REPOSITORY)

Dashboard Flags:
  --output string          Output HTML file path (default: temp file)
  --no-browser             Write HTML file without opening browser

Cache Commands:
  clear                    Clear the scan cache
  status                   Show cache statistics

Serve Flags:
  --allowed-paths string   Comma-separated list of allowed workspace paths
  --plugins                Host installed plugins (plugin.list, plugin.call_tool)

Exit Codes:
  0   No findings (or policy pass)
  1   Findings detected (or policy fail)
  2   Error
```

See [`docs/usage.md`](docs/usage.md) for the full CLI reference.

## Architecture

Seven top-level packages with strict dependency direction (`core` imports none of the others):

```
core/       Scan engine, rule catalog, report generation (no CLI; no network with --offline)
cli/        Argument parsing, TUI, output handling
server/     MCP server (stdio, sandboxed, rate-limited)
plugin/     gRPC-based plugin host with safety profiles
sdk/        Plugin authoring SDK with conformance tests
registry/   Plugin registry client (index + OCI distribution)
assist/     Optional LLM-powered explanations (no side effects)
```

### Scan Pipeline

```
1. Load config (.nox.yaml)
2. Discover artifacts (respects .gitignore + excludes)
3. Run analyzers (secrets, IaC, AI security, dependencies)
4. Apply rule config (disable, severity override)
5. Deduplicate by fingerprint
6. Sort deterministically
7. Apply inline suppressions (nox:ignore)
8. Apply baseline matching
9. Evaluate policy (pass/fail thresholds)
10. Emit reports (JSON, SARIF, CycloneDX, SPDX)
```

## Plugin Ecosystem

Nox supports a gRPC-based plugin system organized into **10 security tracks**, enabling extensibility into domains like DAST, CSPM, secret verification, and more -- without bloating the core scanner:

| Track | Purpose | Example Capabilities |
|-------|---------|---------------------|
| core-analysis | Static analysis, secrets, code patterns | Custom SAST rules, language-specific analysis |
| dynamic-runtime | Runtime behavior and dynamic analysis | DAST scanning, runtime security monitoring |
| ai-security | AI/ML-specific security concerns | Model supply chain, prompt fuzzing |
| threat-modeling | Threat identification and modeling | STRIDE analysis, attack surface mapping |
| supply-chain | Dependency and supply chain security | Malicious package detection, license compliance |
| intelligence | Threat intelligence integration | Secret verification, IOC enrichment |
| policy-governance | Policy enforcement and compliance | CSPM, regulatory compliance checks |
| incident-readiness | Incident response preparation | Runbook validation, playbook testing |
| developer-experience | Developer tooling and feedback | Fix suggestions, IDE integrations |
| agent-assistance | AI agent integration and safety | Agent guardrails, tool safety verification |

Each track has built-in safety profiles that control what plugins can and cannot do (e.g., `passive` plugins are read-only, `active` plugins can write files, `runtime` plugins can execute code).

### Scaffold a Plugin

```bash
nox plugin init --name my-scanner --track core-analysis
cd nox-plugin-my-scanner
make test
```

Additional init flags:
- `--risk-class <passive|active|runtime>` -- Override the default risk class for the track
- `--output <dir>` -- Custom output directory

See [`docs/plugin-authoring.md`](docs/plugin-authoring.md) for the full SDK guide.

### Install and Use Plugins

The official registry is auto-added on first run; no `nox registry add` needed for the public set. Operators add private registries on top.

**Declaring plugins in `.nox.yaml` is what makes them run during a scan.**
Installing a plugin puts it on the machine; listing it under `plugins.required`
is what enables it for a project. That separation is deliberate — it keeps a
scan's results from depending on which plugins happen to be installed, so
everyone cloning your project gets the same set and the same findings:

```yaml
# .nox.yaml
plugins:
  required:
    - nox/reachability@>=0.5
    - nox/ai-eval
    - nox/depconfusion
  registries:
    # Used only by `nox install --project-registries`, for that install;
    # `nox scan` never uses them. Add a registry you trust with
    # `nox registry add`.
    - acme=https://registry.acme.internal/nox/index.json
```

```bash
nox install                       # reads plugins.required, fetches each
nox scan .                        # auto-installs missing required plugins
nox scan . --no-auto-install      # opt out
```

**Working with plugins directly (no manifest).** These commands address a
plugin by name and do not consult `.nox.yaml`. Note that `nox plugin install`
alone does *not* make a plugin participate in `nox scan` — add it to
`plugins.required` for that. `nox plugin list` shows which installed plugins
are active in the current directory:

```bash
# Search and install (registry auto-configured)
nox plugin search ai
nox plugin search --track ai-security
nox plugin install nox/ai-eval
nox plugin install nox/reachability@0.5.0

# Inspect, run, update, remove
nox plugin info nox/ai-eval
nox plugin list
nox plugin call ai-eval ai_eval endpoint=http://localhost:8080/chat
nox plugin update nox/ai-eval
nox plugin remove nox/ai-eval

# Add a private / enterprise registry on top
nox registry add https://registry.acme.internal/nox/index.json --name acme
nox registry list
nox registry remove acme
```

All plugins in the official registry ship Cosign-signed (keyless via
GitHub OIDC). The default trust policy is `default`: nox downloads
the release's `checksums.txt` + Sigstore bundle, verifies the bundle
against the plugin's `release.yml` workflow OIDC subject, and
confirms the artifact's SHA-256 is listed in the signed checksums.
Install fails closed unless either Cosign keyless **or** an in-tool
Ed25519 signature from a key in the keyring
(`$NOX_HOME/trust/keyring.json`) passes; operators
bypass with `--allow-unverified` or `NOX_PLUGIN_TRUST_POLICY=permissive`.
The policy is the operator's: `plugins.trust_policy` in a project's
`.nox.yaml` is not applied. See
[`docs/marketplace.md`](docs/marketplace.md) for the trust model
details.

```bash
$ nox plugin install nox/reachability
Trust: community (signer: cosign-keyless:(?i)https://github.com/nox-hq/nox-plugin-reachability/.github/workflows/release.yml@.*)
Installed nox/reachability@0.6.5 (community)
```

### Currently published plugins

| Plugin | Track | What it adds |
|---|---|---|
| `nox/reachability` | core-analysis | Multi-language reachability analysis. Annotates VULN findings as REACH-001 (unreachable), REACH-002 (reachable), or REACH-003 (undetermined). Supports Go, PyPI, npm, Cargo, Maven, RubyGems, NuGet. |
| `nox/k8s-runtime` | dynamic-runtime | Inspect running Kubernetes workloads for security misconfigurations |
| `nox/grc` | policy-governance | Governance, Risk & Compliance assessment with 13-framework coverage, gap analysis, and evidence collection |
| `nox/ai-eval` | dynamic-runtime | Adversarial prompt corpus runner. Fires a bundled jailbreak / prompt-leak / role-confusion corpus against a configured chat endpoint and reports which attacks succeeded. |
| `nox/dast` | dynamic-runtime | DAST web/API scanning with HTTP misconfig probes (headers, CORS, TLS, cookies, rate-limit, open-redirect) |
| `nox/container` | core-analysis | Dockerfile linting + image vulnerability scanning + container SBOM (22 rules) |
| `nox/depconfusion` | supply-chain | Dependency confusion detection across npm, PyPI, RubyGems, Maven (3 rules) |
| `nox/threat-enrich` | intelligence | CVE enrichment, CWE mapping, MITRE ATT&CK correlation (13 rules) |
| `nox/triage-agent` | agent-assistance | LLM-powered finding prioritization and false-positive reduction (4 rules + 7-provider LLM: openai, anthropic, gemini, ollama, cohere, bedrock, copilot) |
| `nox/threat-model` | threat-modeling | STRIDE-based threat pattern detection in source code; opt-in AI threat modeling via ai_model: true (5 rules + LLM) |
| `nox/api-abuse` | dynamic-runtime | API authorization testing for BOLA, BFLA, rate-limit, and abuse patterns in server code (5 rules) |
| `nox/attack-surface` | dynamic-runtime | Static endpoint extraction and exposure mapping across Go (net/http, Gin, Echo, Chi), Python (Flask, Django, FastAPI), and JavaScript/TypeScript (Express, Koa, Fastify) frameworks |
| `nox/remediate` | remediation | Deterministic remediation planning and application for code findings |
| `nox/llm-triage` | dynamic-runtime | Optional LLM second-opinion triage. Sends each finding plus a code snippet to a configured chat endpoint and attaches a true/false-positive verdict as an enrichment. Never gates the scan; the deterministic core is unaffected. |

Taint analysis, attack validation (`nox attack`), EPSS/KEV prioritisation and
CWE metadata are built into core; the plugins that used to provide them are
retired and marked deprecated in the registry. The full, current list is at
[nox-hq.dev/plugins](https://nox-hq.dev/plugins).

### Publish a plugin

Start from `nox plugin init`, which scaffolds the release pipeline the registry
verifies, and check the built binary with `nox plugin test` before tagging:

```bash
make build && nox plugin test ./nox-plugin-foo
git tag v0.1.0 && git push --tags   # GoReleaser builds, cosign signs (keyless)
```

A plugin's first release needs an entry in
[`nox-hq/registry`](https://github.com/nox-hq/registry); later releases are
added by its daily sync. See [`docs/plugin-authoring.md`](docs/plugin-authoring.md#distribution)
and [`docs/marketplace.md`](docs/marketplace.md).

## MCP Server

The built-in MCP server allows AI agents to invoke scans safely. It confines
itself to its working directory unless `--allowed-paths` widens it, so an agent
cannot talk it into scanning `$HOME`:

```bash
nox serve                                    # the working directory
nox serve --allowed-paths /path/to/project   # or name the roots
nox serve --plugins                          # also let the agent call installed plugins
```

### Tools

| Tool | Parameters | Description |
|------|-----------|-------------|
| `scan` | `path` (required), `only`, `skip`, `previous` | Scan a directory; `only`/`skip` narrow it to scopes, `previous` reports what changed since an earlier run |
| `summary` | -- | Counts for the last scan by severity, confidence and rule family. The place to start |
| `analysis_capabilities` | -- | What this installation can establish, and what the last scan actually established |
| `list_findings` | `severity`, `rule`, `file`, `include_suppressed`, `limit`, `offset` | List findings, filtered and paginated |
| `get_findings` | `format` (json\|sarif) | Get every finding from the last scan |
| `get_finding_detail` | `finding_id`, `context_lines` | Get one finding with source context and remediation |
| `get_finding_by_fingerprint` | `fingerprint` | Look up one finding and its status (new, baselined, suppressed, VEX) |
| `why` | `fingerprint` | Explain a finding: what was observed, what supports it, what argues against it, what was not evaluated |
| `fix_plan` | `path`, `include_major` | Plan the fixes: safe to apply, needs review, needs information. Changes nothing |
| `advisories` | `previous`, `policy` | Decide what to do about dependency advisories in the last scan (new, relevance, policy). Read-only: never opens a pull request or merges |
| `get_sbom` | `format` (cdx\|spdx) | Get the software bill of materials |
| `diff` | `path`, `base`, `head`, `offline` | Scan only the files changed between two git refs |
| `rules` | -- | List every rule with its severity, CWE and remediation |
| `baseline_status` | `path` | Get baseline statistics |
| `baseline_add` | `path`, `fingerprint`, `reason`, `confirmed` (all required), `owner` | Add a finding to the baseline, which stops nox reporting it |
| `baseline_add_many` | `path`, `fingerprints`, `reason`, `confirmed` (all required), `owner` | Add several findings to the baseline in one call |
| `vex_status` | `path` | Load a VEX document and summarise its statuses |
| `protect_status` | `path` | Report whether the nox pre-commit hook is installed |
| `annotate` | -- | Build a GitHub pull request review payload from the findings. Builds it; does not post it |
| `badge` | `label` | Render the security grade as an SVG badge |
| `dashboard` | `path` | Render the last scan as a standalone HTML dashboard |
| `agent_graph` | `format` (mermaid\|dot) | Render which tools each detected agent can call |
| `data_sensitivity_report` | -- | Summarise the PII and sensitive-data findings |
| `threat_model` | `path`, `previous` | Assemble a threat model from a scan in the current MCP session, with a STRIDE table and the evidence for each entry |
| `compliance_iso27001` | -- | Map the scan's evidence to ISO/IEC 27001:2022 Annex A controls, and say what it cannot show |
| `attack_plan` | `path` | Build exploit hypotheses from a scan in the current MCP session. Offline: contacts no target, executes nothing |
| `plugin_install` | `name`, `confirmed` (both required), `version` | Install a plugin from a configured registry: fetch, verify the digest, register |
| `version` | -- | Report the nox version, commit and build date |

### Resources

| URI | Type | Description |
|-----|------|-------------|
| `nox://findings` | application/json | Canonical findings |
| `nox://sarif` | application/json | SARIF 2.1.0 report |
| `nox://sbom/cdx` | application/json | CycloneDX SBOM |
| `nox://sbom/spdx` | application/json | SPDX SBOM |
| `nox://ai-inventory` | application/json | AI component inventory |
| `nox://rules` | application/json | Every rule, with its metadata |
| `nox://dashboard` | text/html | HTML dashboard of the last scan |
| `nox://project/{project}/findings` | application/json | Findings of one project |
| `nox://project/{project}/sarif` | application/json | SARIF 2.1.0 report of one project |
| `nox://project/{project}/sbom/cdx` | application/json | CycloneDX SBOM of one project |
| `nox://project/{project}/sbom/spdx` | application/json | SPDX SBOM of one project |
| `nox://project/{project}/ai-inventory` | application/json | AI component inventory of one project |
| `nox://project/{project}/dashboard` | text/html | HTML dashboard of one project |

In the per-project URIs, `{project}` is the URL-encoded absolute path of a
directory the server has scanned.

Both tables are checked against the running server by
`server/docs_surface_test.go`, so they cannot fall behind it.

Output is truncated at 1 MB. Workspace paths are allowlisted.

Every tool carries MCP annotations (`readOnlyHint`, `destructiveHint`,
`idempotentHint`, `openWorldHint`). Most tools are read-only. The exceptions are explicit: `baseline_add` /
`baseline_add_many` write the baseline file, and `plugin_install` runs new code
on the operator's machine. All three refuse without `confirmed: true`, which the
MCP host must collect from a human; the baseline tools also refuse without a
`reason`, and record it on the entry together with `"source": "mcp"`. A refusal
is returned with `isError` set, as every tool failure is.

**No ACTIVE capability is exposed over MCP.** `nox attack run` / `replay` /
`regress` and `nox confirm` send attack payloads at a network target, and they
are CLI-only by design. `--authorize` exists so a *human* affirms they own and
have isolated the target; a model-initiated tool call cannot make that
affirmation. And because nox analyses untrusted repositories, an MCP-exposed
attack runner would let attacker-controlled text steer requests at a host of its
choosing — the confused-deputy pattern nox itself scans for. `attack_plan` is
exposed because it only reasons over artifacts already on disk.

## Contributing

Contributions are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md) for development setup, coding standards, and the pull request process.

## Security

For reporting security vulnerabilities, please see [SECURITY.md](SECURITY.md).

## License

Nox is licensed under the [Apache License 2.0](LICENSE).
