package hardening

import (
	"bytes"
	"regexp"
	"strings"

	"github.com/nox-hq/nox/core/findings"
	"github.com/nox-hq/nox/core/internal/workcount"
	"github.com/nox-hq/nox/core/lexctx"
)

// HARDEN-001 outside Go.
//
// The Go detection walks the AST (tls.go). Every other language is matched
// here, on source with its comments blanked, against the one API call or
// option in that language whose only meaning is "do not verify the peer":
// Python's ssl._create_unverified_context and CERT_NONE, Node's
// rejectUnauthorized: false, a Java X509TrustManager whose checkServerTrusted
// has an empty body, a C# validation callback that returns true, and so on.
// Each pattern names the switch, not a value that might be one: a variable
// passed to verify= is not reported, for the reason given in KNOWN LIMITS (1)
// on Analyzer.
//
// One pattern needs context. Python's verify=False keyword is also accepted
// by JWT decoders and form libraries; it is reported only when the call it
// belongs to is an HTTP client (requests, httpx, aiohttp, urllib3, a session
// or client object, or an HTTP verb method), and never for a JWT decode.

// tlsOffPattern is one verification-off form in one language.
type tlsOffPattern struct {
	re   *regexp.Regexp
	what string
}

func tlsOff(re, what string) tlsOffPattern {
	return tlsOffPattern{re: regexp.MustCompile(re), what: what}
}

var (
	pyTLSOff = []tlsOffPattern{
		tlsOff(`\bssl\._create_unverified_context\s*\(`, "ssl._create_unverified_context()"),
		tlsOff(`\b(?:verify_mode|cert_reqs)\s*=\s*(?:ssl\.)?['"]?CERT_NONE\b`, "CERT_NONE"),
		tlsOff(`\bcheck_hostname\s*=\s*False\b`, "check_hostname = False"),
	}
	jvmTLSOff = []tlsOffPattern{
		tlsOff(`\bcheckServerTrusted\s*\([^)]*\)\s*(?:throws\s+[\w.,\s]+?)?(?:\{\s*\}|=\s*Unit\b)`,
			"an X509TrustManager whose checkServerTrusted accepts every certificate"),
		tlsOff(`\bboolean\s+verify\s*\(\s*String\s+\w+\s*,\s*SSLSession\s+\w+\s*\)\s*\{\s*return\s+true\s*;\s*\}`,
			"a HostnameVerifier that accepts every host"),
		tlsOff(`\bfun\s+verify\s*\([^)]*SSLSession[^)]*\)\s*(?::\s*Boolean\s*)?(?:=\s*true\b|\{\s*return\s+true\s*\})`,
			"a HostnameVerifier that accepts every host"),
		tlsOff(`(?i)hostnameVerifier\s*(?:\(|=)?\s*[{(]\s*\(?\s*\w*\s*,\s*\w*\s*\)?\s*->\s*true\b`,
			"a HostnameVerifier that accepts every host"),
		tlsOff(`\bHostnameVerifier\s+\w+\s*=\s*\(?\s*\w+\s*,\s*\w+\s*\)?\s*->\s*true\b`,
			"a HostnameVerifier that accepts every host"),
		tlsOff(`\b(?:NoopHostnameVerifier|ALLOW_ALL_HOSTNAME_VERIFIER|AllowAllHostnameVerifier)\b`,
			"a host-name verifier that accepts every host"),
		tlsOff(`\bTrustAllStrategy\b`, "TrustAllStrategy"),
	}
	jsTLSOff = []tlsOffPattern{
		tlsOff(`\brejectUnauthorized\s*:\s*false\b`, "rejectUnauthorized: false"),
		tlsOff(`\bNODE_TLS_REJECT_UNAUTHORIZED\b['"\]]*\s*=\s*['"]?0`, "NODE_TLS_REJECT_UNAUTHORIZED=0"),
		tlsOff(`\bstrictSSL\s*:\s*false\b`, "strictSSL: false"),
	}
	csTLSOff = []tlsOffPattern{
		tlsOff(`\b(?:ServerCertificateCustomValidationCallback|ServerCertificateValidationCallback|RemoteCertificateValidationCallback)\s*\+?=\s*(?:(?:\([^)]*\)|\w+)\s*=>\s*true\b|delegate\s*(?:\([^)]*\))?\s*\{\s*return\s+true\s*;\s*\})`,
			"a certificate validation callback that always returns true"),
		tlsOff(`\bDangerousAcceptAnyServerCertificateValidator\b`, "DangerousAcceptAnyServerCertificateValidator"),
	}
	curlTLSOff = tlsOff(`(?i)\bCURLOPT_SSL_VERIFY(?:PEER|HOST)\s*(?:=>|,)\s*(?:false|0L?)\b`, "CURLOPT_SSL_VERIFYPEER/VERIFYHOST off")
	phpTLSOff  = []tlsOffPattern{
		curlTLSOff,
		tlsOff(`(?i)['"]verify_peer(?:_name)?['"]\s*=>\s*false\b`, "verify_peer => false"),
		tlsOff(`(?i)['"]verify['"]\s*=>\s*false\b`, "'verify' => false"),
	}
	rubyTLSOff = []tlsOffPattern{
		tlsOff(`\bVERIFY_NONE\b`, "OpenSSL::SSL::VERIFY_NONE"),
		tlsOff(`\bssl:\s*\{[^}]*\bverify:\s*false\b`, "ssl: { verify: false }"),
	}
	rustTLSOff = []tlsOffPattern{
		tlsOff(`\bdanger_accept_invalid_(?:certs|hostnames)\s*\(\s*true\s*\)`, "danger_accept_invalid_certs(true)"),
	}
	dartTLSOff = []tlsOffPattern{
		tlsOff(`\bbadCertificateCallback\s*=\s*\([^)]*\)\s*(?:=>\s*true\b|\{\s*return\s+true\s*;\s*\})`,
			"a badCertificateCallback that always returns true"),
	}
	elixirTLSOff = []tlsOffPattern{
		tlsOff(`\bverify:\s*:verify_none\b`, "verify: :verify_none"),
	}
	perlTLSOff = []tlsOffPattern{
		tlsOff(`\bSSL_verify_mode\s*=>\s*(?:SSL_VERIFY_NONE|0)\b`, "SSL_verify_mode => SSL_VERIFY_NONE"),
		tlsOff(`\bverify_hostname\s*=>\s*0\b`, "verify_hostname => 0"),
	}
	shellTLSOff = []tlsOffPattern{
		tlsOff(`\bcurl\b[^\n|;&]*\s(?:-[a-zA-Z]*k[a-zA-Z]*|--insecure)(?:\s|$)`, "curl --insecure"),
		tlsOff(`\bwget\b[^\n|;&]*\s--no-check-certificate\b`, "wget --no-check-certificate"),
	}
	psTLSOff = []tlsOffPattern{
		tlsOff(`(?i)-SkipCertificateCheck\b`, "-SkipCertificateCheck"),
		tlsOff(`(?i)\bServerCertificateValidationCallback\s*=\s*\{\s*\$true\s*\}`,
			"a certificate validation callback that always returns true"),
	}
	cTLSOff = []tlsOffPattern{curlTLSOff}

	tlsOffByLang = map[lexctx.Lang][]tlsOffPattern{
		lexctx.LangPython:     pyTLSOff,
		lexctx.LangJava:       jvmTLSOff,
		lexctx.LangKotlin:     jvmTLSOff,
		lexctx.LangScala:      jvmTLSOff,
		lexctx.LangJavaScript: jsTLSOff,
		lexctx.LangCSharp:     csTLSOff,
		lexctx.LangPHP:        phpTLSOff,
		lexctx.LangRuby:       rubyTLSOff,
		lexctx.LangRust:       rustTLSOff,
		lexctx.LangDart:       dartTLSOff,
		lexctx.LangElixir:     elixirTLSOff,
		lexctx.LangPerl:       perlTLSOff,
		lexctx.LangShell:      shellTLSOff,
		lexctx.LangPowerShell: psTLSOff,
		lexctx.LangCPP:        cTLSOff,
	}

	// tlsOffTriggers: a file mentioning none of these cannot match, and is
	// skipped before its comments are classified.
	tlsOffTriggers = []string{
		"_create_unverified", "CERT_NONE", "check_hostname", "verify", "Verify", "erifier",
		"rejectUnauthorized", "NODE_TLS_REJECT", "strictSSL", "checkServerTrusted",
		"TrustAllStrategy", "ValidationCallback", "DangerousAccept", "VERIFY",
		"danger_accept", "badCertificateCallback", "curl", "wget", "SkipCertificateCheck",
	}

	// Python's verify= keyword, and requests' session.verify attribute.
	pyVerifyKwRe   = regexp.MustCompile(`\b(?:verify|verify_ssl|ssl)\s*=\s*False\b`)
	pyVerifyAttrRe = regexp.MustCompile(`\b(\w+)\.verify\s*=\s*False\b`)
	pyHTTPCalleeRe = regexp.MustCompile(`(?i)requests|httpx|aiohttp|urllib3|session|client|http|connector`)
	pyHTTPVerbRe   = regexp.MustCompile(`\.(?:get|post|put|patch|delete|head|options|request|stream|send|urlopen)$`)
	pyNotHTTPRe    = regexp.MustCompile(`(?i)jwt|decode`)
	pySessionRe    = regexp.MustCompile(`(?i)sess|client|http|^s$`)
)

// scanTLSOff reports HARDEN-001 in a non-Go source file.
func scanTLSOff(path string, content []byte) []findings.Finding {
	lang := lexctx.LangFromPath(path)
	pats, ok := tlsOffByLang[lang]
	if !ok || isTestTree(path) || !hasTLSOffTrigger(content) {
		return nil
	}
	code := blankCodeComments(lang, content)
	var out []findings.Finding
	seen := map[int]bool{}
	add := func(off int, what string, conf findings.Confidence) {
		line := lexctx.LineForOffset(content, off) // code keeps the offsets
		if seen[line] {
			return
		}
		seen[line] = true
		out = append(out, tlsOffFinding(path, line, what, conf))
	}
	py := pyFile{content: content, code: code}
	for _, p := range pats {
		for _, m := range p.re.FindAllStringIndex(code, -1) {
			if lang == lexctx.LangPython && py.staysLocal(m[0]) {
				continue
			}
			add(m[0], p.what, findings.ConfidenceHigh)
		}
	}
	if lang == lexctx.LangPython {
		calls := callees{code: code}
		for _, m := range pyVerifyKwRe.FindAllStringIndex(code, -1) {
			if callee, ok := calls.enclosing(m[0]); ok && isPyHTTPCallee(callee) {
				add(m[0], code[m[0]:m[1]]+" on "+callee+"()", findings.ConfidenceMedium)
			}
		}
		for _, m := range pyVerifyAttrRe.FindAllStringSubmatchIndex(code, -1) {
			if pySessionRe.MatchString(code[m[2]:m[3]]) {
				add(m[0], code[m[0]:m[1]], findings.ConfidenceMedium)
			}
		}
	}
	return out
}

// isTestTree widens KNOWN LIMITS (2) for this rule: besides what
// source.IsTestPath recognises, a test/ or tests/ directory and a script named
// test.* or test-*. source.IsTestPath leaves bare test/ out because it is a real
// source directory in some projects and every analyzer shares the answer; here
// the cost of that miss is small and the case it removes is exactly the one
// limit (2) names, a test harness talking to a local TLS endpoint (an e2e run
// through a ZAP proxy, a load test against a self-signed server).
func isTestTree(path string) bool {
	p := "/" + strings.ReplaceAll(strings.ToLower(path), "\\", "/")
	if strings.Contains(p, "/test/") || strings.Contains(p, "/tests/") {
		return true
	}
	base := p[strings.LastIndexByte(p, '/')+1:]
	return strings.HasPrefix(base, "test.") || strings.HasPrefix(base, "test-")
}

func hasTLSOffTrigger(content []byte) bool {
	for _, t := range tlsOffTriggers {
		if bytes.Contains(content, []byte(t)) {
			return true
		}
	}
	return false
}

// blankCodeComments returns content with comment bytes blanked and offsets kept.
func blankCodeComments(lang lexctx.Lang, raw []byte) string {
	out := []byte(string(raw))
	for _, r := range lexctx.Classify(lang, raw) {
		if r.Kind != lexctx.KindComment {
			continue
		}
		for i := r.Start; i < r.End; i++ {
			if out[i] != '\n' {
				out[i] = ' '
			}
		}
	}
	return string(out)
}

// callees finds the calls around offsets that only grow, reading the code once.
type callees struct {
	code string
	at   int   // read up to here
	open []int // the brackets still open there
}

// enclosing returns the dotted name called by the innermost unclosed
// parenthesis before off: for `requests.get(url,\n verify=False)` it is
// "requests.get". Offsets must not go backwards.
func (c *callees) enclosing(off int) (string, bool) {
	workcount.Add(workcount.Rescan, off-c.at)
	for ; c.at < off; c.at++ {
		switch c.code[c.at] {
		case '(', '[', '{':
			c.open = append(c.open, c.at)
		case ')', ']', '}':
			if len(c.open) > 0 {
				c.open = c.open[:len(c.open)-1]
			}
		}
	}
	if len(c.open) == 0 {
		return "", false
	}
	i := c.open[len(c.open)-1]
	if c.code[i] != '(' {
		return "", false
	}
	end := len(strings.TrimRight(c.code[:i], " \t\n\f\r"))
	start := end
	for start > 0 && (c.code[start-1] == '.' || isWordByte(c.code[start-1])) {
		start--
	}
	return c.code[start:end], start < end
}

func isWordByte(b byte) bool {
	return b == '_' || b >= '0' && b <= '9' || b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z'
}

func isPyHTTPCallee(callee string) bool {
	if pyNotHTTPRe.MatchString(callee) {
		return false
	}
	return pyHTTPCalleeRe.MatchString(callee) || pyHTTPVerbRe.MatchString(callee)
}

func tlsOffFinding(path string, line int, what string, conf findings.Confidence) findings.Finding {
	return findings.Finding{
		RuleID:     ruleInsecureSkipVerify,
		Severity:   findings.SeverityHigh,
		Confidence: conf,
		Message:    "TLS certificate verification is disabled (" + what + ")",
		Location: findings.Location{
			FilePath:  path,
			StartLine: line,
			EndLine:   line,
		},
		Metadata: map[string]string{"cwe": "CWE-295"},
	}
}
