package catalog

import (
	"testing"

	"github.com/nox-hq/nox/core/findings"
)

func TestCatalogContainsAllRules(t *testing.T) {
	cat := Catalog()

	// We expect 1564 built-in rules across all analyzers (SEC + DATA + AI
	// + IAC + VULN + SLOP-001/002 slopsquatting + VARIANT-001..006 CVE variants
	// + PROV-001/002 provenance). AI includes AI-PI-* (LLM01),
	// AI-EMBED-* (LLM08), MCP-* families: MCP-001..008 (server
	// hardening), MCP-009..014 (tool poisoning, OWASP MCP03),
	// MCP-016..021 (authorization & token safety, OWASP MCP07), and
	// MCP-022 (shadow/remote server, OWASP MCP09); and AGENT-001..006
	// (agent-config artifacts: rule-file injection, permission bypass,
	// wildcard tool grants, exfiltration directives, unauthenticated A2A
	// cards, DXT command injection). MCP-015 (rug pull, core/mcppin) and
	// MCP-023/024 (shadowing, core/mcpshadow) are emitted relationally
	// outside the regex engine.
	// 1547 = 1553 minus the six duplicate secret rules merged away
	// (SEC-152, SEC-451, SEC-452, SEC-470, SEC-558, SEC-673).
	// 1528 = 1547 minus the 19 redundant bare-connection-scheme secret rules
	// deleted (SEC-356..SEC-370 and SEC-430..SEC-433): they fired on
	// password-less URLs, and the credential-aware DSN rules SEC-073/074/076
	// already cover connection strings carrying userinfo credentials.
	// 1529 = 1528 plus SLOP-002 (predictive slopsquat-target match, emitted by
	// the slop analyzer when a verified blocklist feed is loaded).
	// 1519 = 1529 minus the ten duplicate IaC rules retired in #394 (IAC-237,
	// IAC-283, IAC-287, IAC-291, IAC-292, IAC-310, IAC-312, IAC-321, IAC-333,
	// IAC-337): each reported a condition an older rule already reported, and
	// each lives on as an alias on that rule so existing waivers keep matching.
	// 1537 = 1519 plus the 18 rules from the six analyzers that publish rules
	// but were never registered in allRuleSets: AGENTFLOW-001/002, TAINT-001..007
	// and TAINT-AI-001, CRYPTO-001/002, HARDEN-001/002, PERM-001/002 and
	// MEMSAFE-001. Their findings appeared in scans while `nox rules` and the
	// MCP rules tool denied the rules existed.
	//
	// 1537 -> 1535 removed two secrets rules whose pattern was a bare
	// character class plus a file-level keyword: SEC-542 (retired into
	// SEC-087, which detects the same credential by requiring the assignment)
	// and SEC-524 (an Azure subscription ID is not a credential).
	// 1535 -> 1534 retired IAC-374 into IAC-360: the two declared a
	// byte-identical pattern and description, so one `restartPolicy: Never`
	// reported twice. The alias on IAC-360 keeps waivers written against
	// IAC-374 matching, so the drop is in rule COUNT only, not in coverage.
	// 1534 -> 1531 retired three Kubernetes duplicates: IAC-183 into IAC-132
	// (byte-identical absence configuration; IAC-183 also lacked the subject
	// precondition, so it re-reported what IAC-132 refuted), IAC-176 into
	// IAC-145 (same missing securityContext, from the weaker text path), and
	// IAC-286 into IAC-131 (same NetworkPolicy advisory, same kinds, same file
	// patterns). Each survivor carries the alias, so the drop is in rule COUNT
	// only, not in coverage.
	// 1531 -> 1530 retired IAC-214 into IAC-211: a Galaxy requirements entry
	// spells its dependency `src:` or `name:`, never both, so the two rules
	// partitioned one condition by spelling. IAC-211 carries the alias.
	// 1530 -> 1529 retired SEC-696 ("Detected Timber API Key") into SEC-005:
	// its whole discriminating signal was the ordinary English word "timber"
	// near a 32-character run, and it was suppressed by SEC-005 on the shape it
	// existed for while being the sole reporter on the shape it got wrong.
	// 1529 -> 1528 retired SEC-163 ("High-entropy hex string detected") into
	// SEC-161, which now carries the hex candidate kind under its own
	// threshold. A threshold is meaningful only against its alphabet — hex
	// cannot exceed 4.0 bits — so the fold needed the matcher to hold a policy
	// per kind first.
	// 1528 -> 1529 adds IAC-501, "Docker Compose service image is not pinned to
	// a version". It is evaluated by parsing rather than by a matcher — Compose
	// resolves `${VAR:-default}` before it reads an image reference, so a
	// pattern looking for `:latest` at the end of the value sees a `}`.
	// 1529 -> 1528 REMOVED MCP-008 ("MCP tool handler appears unbounded").
	// Not retired: nothing else reports the condition, because a rate limiter
	// is middleware declared away from the registration site and no pattern
	// anchored there can see whether one exists. It never fired — `$` with no
	// (?m), a lower-case `server\.tool` against Go's `Tool`, and a `[^.]*` that
	// cannot cross the `.` of a fluent chain — and it had no test.
	// 1528 -> 1526 retired SEC-692 ("ELK Stack") and SEC-697 ("Literal") into
	// SEC-005, alongside SEC-696. These three are the only rules of the 69
	// sharing that Gitleaks shape whose single keyword is an ordinary English
	// word, which is what makes the prose case reachable: measured, each is
	// suppressed by SEC-005 on the assignment it exists for and is the sole
	// reporter on a 32-character run sitting near the word in prose.
	// 1526 -> 1523 removed IAC-159, IAC-170 and IAC-173, the three of the eight
	// uncompilable-pattern rules whose claims cannot be established from the
	// document: branch protection is a repository setting, a Terraform
	// `backend "s3"` block has no `versioning` argument, and a blanket AWS tags
	// check needs a per-type taggability table. The other five were given
	// working detection and keep their IDs — IAC-179/180/182 are now evaluated
	// per service by parsing, so they leave the engine's set and stay here.
	// 1523 -> 1522 retired IAC-002 into CONT-002. Container base-image
	// semantics belong to the analyzer that PARSES the Dockerfile — which is
	// what lets it know `scratch` is not an image and `FROM certbot` may name a
	// build stage — rather than to a regex over the FROM line. CONT-002 carries
	// the alias, and core.attachRetiredIdentities is what makes an alias reach a
	// finding an analyzer built by hand.
	// 1522 -> 1521 retired SEC-569 into SEC-007: a Gemini API key is a Google
	// API key, so the format SEC-569 was named for was already covered, while
	// the pattern it actually held could not match it.
	// 1521 -> 1514 retired seven bare-token vendor duplicates into the bound
	// rules that already reported the same credentials (see TestAllRules_Count).
	// 1514 -> 1501 merged twelve identical-pattern groups that described one
	// condition with two rule IDs (see TestAllRules_Count).
	// 1501 -> 1498 retired the `sk_live_` group into SEC-030 (see
	// TestAllRules_Count): a prefix that belongs to Stripe, claimed by rules
	// named for Square and PayPal.
	// 1498 -> 1496 retired AI-029 and AI-041: LLM tuning guidance with no
	// security proposition (see core/analyzers/ai/tuning_params_retired_test.go).
	// 1496 -> 1492 withdrew AI-022, AI-023, AI-028 and AI-037 on the same standard
	// (see core/analyzers/ai/reliability_rules_retired_test.go).
	// 1492 -> 1491 removed SEC-572, whose pattern encoded a Payoneer credential
	// format Payoneer does not publish (see TestSEC572IsGone).
	// 1491 -> 1492 added SEC-951, the generic credential rule.
	// 1492 -> 1494 added TAINT-008 (XPath injection) and TAINT-009 (LDAP
	// injection), the first two new taint sink classes since TAINT-007.
	// 1494 -> 1495 added TAINT-010 (XML external entity resolution).
	// 1495 -> 1497 added HARDEN-003 (cookie secure=False) and TAINT-011
	// (untrusted data stored in the session, opt-in).
	// 1497 -> 1498 added SEC-952, a JWT in a non-compact JSON layout.
	// 1498 -> 1499 added AUTHZ-001, possible broken object-level
	// authorization in Express routes (opt-in).
	// 1499 -> 1502 adds IAC-502, IAC-503 (a credential-named environment
	// variable with a literal value, Kubernetes/Helm and Compose), IAC-504
	// (Terraform S3 public access block disabled) and MCP-025 (an MCP server
	// launched from a package registry without a pinned version).
	// 1503 -> 1505 adds AUTHN-001 (a route with no visible authentication,
	// opt-in) and WEBHOOK-001 (a Stripe, GitHub or Slack webhook payload
	// accepted without signature verification).
	// 1505 -> 1506 adds TAINT-012 (argument injection, CWE-88), split out of
	// TAINT-002 for Rust's Command::arg (#1106).
	// 1506 -> 1507 adds MCP-027, a hidden instruction in an MCP tool
	// description.
	// 1507 -> 1509 adds IAC-505 (a privileged workflow checks out the pull
	// request's code) and IAC-506 (that job saves a cache the base branch
	// restores).
	// 1509 -> 1510 adds IAC-507 (a release workflow restores a cache that a
	// pull request workflow can write), decided across workflows.
	// 1510 -> 1513 adds APPCFG-001..003 (debug mode, CORS from any origin, a
	// JWT read without its signature verified).
	// 1513 -> 1515 adds APPCFG-004/005 (cookie HttpOnly and Secure).
	// 1515 -> 1516 adds APPCFG-006 (a signing key written in the source).
	// 1516 -> 1517 adds XSS-001 (a template printing a value unescaped).
	// 1517 -> 1518 adds TAINT-013 (log injection, CWE-117).
	// 1518 -> 1519 adds APPCFG-007 (a secret setting with a literal default).
	// 1519 -> 1520 adds APPCFG-008 (Spring Security CSRF protection switched off).
	// 1520 -> 1521 adds TAINT-014 (mass assignment, CWE-915).
	// 1521 -> 1522 adds PROTO-001 (an unguarded recursive merge, CWE-1321).
	// 1522 -> 1524 adds AUTHN-002 (a credential check with no attempt
	// limiting, CWE-307) and AUTHN-003 (account creation or a reset message
	// with no throttling, CWE-770).
	// 1524 -> 1525 adds AUTHN-004 (a session-authenticated POST in a Flask or
	// Express application with no CSRF protection, CWE-352).
	// 1525 -> 1526 adds ERRLEAK-001 (exception detail written into the HTTP
	// response, CWE-209).
	// 1526 -> 1527 adds LOGLEAK-001 (sensitive data written to a log,
	// CWE-532).
	// 1527 -> 1529 adds APPCFG-009 (framing protection switched off,
	// CWE-1021) and APPCFG-010 (session fixation protection off, CWE-384).
	// 1529 -> 1530 adds CRYPTO-003 (a password hashed with a fast digest or a
	// KDF below its work-factor floor, CWE-916).
	// 1530 -> 1531 adds AUTHN-005 (an authentication path that answers that
	// the account does not exist, CWE-204).
	// 1531 -> 1532 adds UPLOAD-001 (an uploaded file written to the filesystem
	// with no type check, CWE-434).
	// 1532 -> 1533 adds APPCFG-011 (a credential set to a well-known default
	// or dictionary password, CWE-798).
	// 1533 -> 1534 adds AUTHN-006 (a password changed without ending the
	// user's other sessions or tokens, CWE-613).
	// 1534 -> 1535 adds APPCFG-012 (a credential sent to a plain-HTTP
	// endpoint, CWE-523).
	// 1535 -> 1536 adds DATA-013 (a sensitive identifier persisted in
	// cleartext, CWE-312).
	// 1536 -> 1537 adds AUTHZ-002 (an access decision made on a client-
	// controlled header, cookie or query value, CWE-807).
	// 1537 -> 1538 adds APPCFG-013 (a JWT whose expiry is not enforced,
	// CWE-613).
	// 1538 -> 1539 adds APPCFG-014 (a session or token lifetime beyond the
	// NIST SP 800-63B AAL2 re-authentication limits, CWE-613).
	// 1539 -> 1540 adds RESPLEAK-001 (a stored secret or an out-of-band
	// verifier written into the HTTP response, CWE-200).
	// 1540 -> 1541 adds DOS-001 (a request-controlled loop bound or
	// allocation size with no upper limit, CWE-400).
	// 1541 -> 1542 adds AUDIT-001 (a privileged or destructive change with no
	// audit record in a file that audits its other changes, CWE-778).
	// 1542 -> 1543 adds FILEPATH-001 (a file written under the function's
	// base directory joined with a name it was handed, CWE-73).
	// 1543 -> 1544 adds CRYPTO-004 (a credential column stored in plaintext,
	// CWE-256).
	// 1544 -> 1545 adds AUTHN-007 (a password hasher applied to a string
	// literal, CWE-798).
	// 1545 -> 1546 adds CMDI-001 (a shell command built from a non-constant
	// value, CWE-78).
	// 1546 -> 1547 adds SSRF-001 (a request to a stored or caller-supplied
	// URL, CWE-918).
	// 1547 -> 1548 adds PATH-001 (a read of a path joined with an unconfined
	// value, CWE-22).
	// 1548 -> 1549 adds XXE-001 (an XML parser left able to resolve
	// external entities, CWE-611).
	// 1549 -> 1550 adds SQLI-001 (SQL text built from a non-constant value
	// and run as a query, CWE-89).
	// 1550 -> 1551 adds DESER-001 (data handed to a deserializer that
	// builds arbitrary objects, CWE-502).
	// 1551 -> 1552 adds CODEINJ-001 (text that is not a constant evaluated
	// as code, CWE-94).
	// 1552 -> 1553 adds IAC-508 (a reusable workflow at a mutable ref
	// inherits every secret, #1257).
	// 1553 -> 1554 adds XSS-002 (HTML built in code from a value and sent
	// or written into the page unescaped, CWE-79).
	// 1554 -> 1555 adds TAINT-015 (NoSQL injection, CWE-943).
	// 1555 -> 1556 adds CRYPTO-005 (padding oracle, CWE-203).
	// 1556 -> 1557 adds AUTHZ-003 (a handler missing its siblings' authorization, CWE-862).
	// 1557 -> 1558 adds DOS-002 (an unbounded database read in a request
	// handler's file, CWE-400/CWE-770).
	// 1558 -> 1560 adds ARCHIVE-001 and ARCHIVE-002 (archive extraction with
	// no containment, CWE-22; textual containment beside link creation,
	// CWE-59; #1386).
	// 1560 -> 1561 adds AUTHN-008 (a sign-in that keeps the session id the
	// browser already had, CWE-384).
	// 1561 -> 1562 adds CSVINJ-001 (a CSV export that leaves spreadsheet
	// formulas live, CWE-1236).
	// 1562 -> 1563 adds APPCFG-015 (a cookie that states its holder's role or
	// identity unsigned, CWE-565).
	// 1563 -> 1562 retires IAC-308 into IAC-155 (#1528).
	// 1562 -> 1563 adds TAINT-016 (an object the client sends used as a
	// database filter, CWE-639; #1464).
	// 1563 -> 1564 adds AUTHZ-004 (an upload folder served beside a guarded
	// download, CWE-862; #1464).
	if got := len(cat); got != 1564 {
		t.Errorf("Catalog() returned %d rules, want 1564", got)
	}
}

func TestCatalogRulesHaveRemediation(t *testing.T) {
	cat := Catalog()

	for id, meta := range cat {
		if meta.Remediation == "" {
			t.Errorf("rule %s has no remediation text", id)
		}
	}
}

func TestCatalogRulesHaveDescription(t *testing.T) {
	cat := Catalog()

	for id, meta := range cat {
		if meta.Description == "" {
			t.Errorf("rule %s has no description", id)
		}
		if meta.Severity == "" {
			t.Errorf("rule %s has no severity", id)
		}
	}
}

func TestCatalogLookup(t *testing.T) {
	cat := Catalog()

	tests := []struct {
		id   string
		want string
	}{
		{"SEC-001", "AWS Access Key ID detected"},
		{"SEC-002", "AWS Secret Access Key detected"},
		{"AI-004", "MCP server exposes file system write tool without restrictions"},
		// Reworded when IAC-007 absorbed IAC-065's privileged branch (ECS)
		// and IAC-237 (Kustomize) in #394 -- it is no longer k8s-only.
		{"IAC-007", "Container runs in privileged mode"},
	}

	for _, tt := range tests {
		meta, ok := cat[tt.id]
		if !ok {
			t.Errorf("rule %s not found in catalog", tt.id)
			continue
		}
		if meta.Description != tt.want {
			t.Errorf("rule %s description = %q, want %q", tt.id, meta.Description, tt.want)
		}
	}
}

func TestCatalog_AllRulesHaveValidSeverityAndConfidence(t *testing.T) {
	for id, meta := range Catalog() {
		if !findings.Severity(meta.Severity).IsValid() {
			t.Errorf("rule %s has invalid severity %q", id, meta.Severity)
		}
		if !findings.Confidence(meta.Confidence).IsValid() {
			t.Errorf("rule %s has invalid confidence %q", id, meta.Confidence)
		}
	}
}
