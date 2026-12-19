// Package outbound reports a server-side request to a URL read from a record
// or a caller's field (SSRF-001, CWE-918).
//
// TAINT-006 reports server-side request forgery when it traces a request value
// to an HTTP client. The RealVuln development split showed what it misses: 53
// SSRF labels, most of them one of two shapes. A webhook, callback or feed URL
// a user saved earlier is read back from its record and requested
// (`fetch(webhook.url)`, `restTemplate.postForEntity(wh.getTargetUrl(), ...)`);
// or a caller's field is requested directly (`fetch(body.sourceUrl)`). The
// first is stored SSRF: no request reaches the call in the same flow, which is
// why a taint engine cannot see it.
//
// So this reader states the request: an HTTP client called with a URL that is
// a record's or a request body's URL field, or a variable named for a
// user-supplied address (sourceUrl, feedUrl, callbackUrl, webhookUrl ...), in
// server code, with no destination check -- an allowlist, a private-address
// test, a validateUrl -- in the 40 lines before it. A URL from configuration,
// the environment or a constant is not reported, and neither is browser code,
// where fetch(url) calls the application's own API.
package outbound

import (
	"context"
	"os"
	"regexp"
	"strings"

	"github.com/nox-hq/nox/core/analyzers/upload"
	"github.com/nox-hq/nox/core/discovery"
	"github.com/nox-hq/nox/core/findings"
	"github.com/nox-hq/nox/core/lexctx"
	"github.com/nox-hq/nox/core/rules"
	"github.com/nox-hq/nox/core/source"
)

// RuleID is SSRF-001.
const RuleID = "SSRF-001"

// Analyzer reports requests to stored or caller-supplied URLs.
type Analyzer struct{}

// NewAnalyzer constructs the analyzer.
func NewAnalyzer() *Analyzer { return &Analyzer{} }

// Rules returns the rule this analyzer can emit.
func (a *Analyzer) Rules() *rules.RuleSet {
	rs := rules.NewRuleSet()
	rs.Add(&rules.Rule{
		ID:      RuleID,
		Version: "1.0",
		Description: "Server-side request to a URL a user controls: an HTTP client is called with a record's or request body's URL field " +
			"(a saved webhook, callback, feed or source URL) and no allowlist or private-address check precedes it, so the server can be " +
			"made to request internal addresses and cloud metadata (CWE-918)",
		Severity: findings.SeverityHigh,
		// Medium: the request and the missing check are read from the code;
		// whether the stored URL was validated when it was saved is not.
		Confidence: findings.ConfidenceMedium,
		Tags:       []string{"ssrf", "webhook", "cwe-918", "owasp-a10"},
		Remediation: "Check the destination before requesting it: parse the URL, allow only https and the hosts or domains the feature needs, " +
			"resolve the host and reject private, loopback, link-local and metadata addresses (169.254.169.254, fd00::/8), and repeat the " +
			"check on every redirect (or disable redirects). Validate when the URL is saved and again when it is used: DNS can change between the two.",
		References: []string{
			"https://cwe.mitre.org/data/definitions/918.html",
			"https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html",
		},
		Metadata: map[string]string{"cwe": "CWE-918"},
	})
	return rs
}

// ScanArtifacts reports requests to stored or caller-supplied URLs.
func (a *Analyzer) ScanArtifacts(ctx context.Context, artifacts []discovery.Artifact) (*findings.FindingSet, error) {
	fs := findings.NewFindingSet()
	for _, art := range artifacts {
		if err := ctx.Err(); err != nil {
			return fs, err
		}
		lang := lexctx.LangFromPath(art.Path)
		if calls[lang] == nil || skipped(art.Path, lang) {
			continue
		}
		content, err := os.ReadFile(art.AbsPath)
		if err != nil || source.IsGenerated(content) {
			continue
		}
		for _, f := range ScanFile(art.Path, lang, content) {
			fs.Add(f)
		}
	}
	return fs, nil
}

var operatorDirs = map[string]bool{
	"cmd": true, "scripts": true, "script": true, "tools": true, "bin": true, "examples": true, "example": true,
	"docs": true, "migrations": true, "seeds": true, "seed": true, "test": true, "tests": true, "testdata": true,
	"fixtures": true, "__tests__": true, "e2e": true, "site-packages": true, ".venv": true, "venv": true,
	"node_modules": true, "vendor": true, "third_party": true, "mocks": true, "mock": true,
}

func operatorPath(path string) bool {
	segs := strings.Split(strings.ToLower(strings.ReplaceAll(path, "\\", "/")), "/")
	for _, s := range segs[:len(segs)-1] {
		if operatorDirs[s] || strings.HasSuffix(s, "-mocks") {
			return true
		}
	}
	return false
}

// urlField is the URL argument this rule reports: a record's or body's URL
// field (webhook.url, wh.getTargetUrl(), body.sourceUrl, endpoint.getUrl()),
// or a variable named for an address a user supplies.
var urlField = regexp.MustCompile(`^(?:` +
	`[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*\.(?:get)?[A-Za-z]*(?:[Uu]rl|URL|[Uu]ri)(?:\(\))?` +
	`|(?:source|feed|callback|webhook|target|remote|image|avatar|picture|import|external|redirect|partner|ack|candidate|destination|hook|endpoint)` +
	`(?:Url|URL|Uri|_url|_uri)` + `)$`)

// wrapped is a URL expression wrapped in a conversion that does not change
// where it points: URI.create(x), new URL(x), x.trim().
var (
	wrappedCall  = regexp.MustCompile(`^(?:(?:java\.net\.)?URI\.create|new\s+(?:java\.net\.)?(?:URL|URI))\s*\(([\s\S]*)\)$`)
	wrappedTrail = regexp.MustCompile(`\.(?:trim|strip|toString)\(\)$`)
	identRe      = regexp.MustCompile(`^[A-Za-z_$][\w$]*$`)
)

func unwrap(e string) string {
	for {
		e = strings.TrimSpace(e)
		if m := wrappedCall.FindStringSubmatch(e); m != nil {
			e = m[1]
			continue
		}
		if loc := wrappedTrail.FindStringIndex(e); loc != nil {
			e = e[:loc[0]]
			continue
		}
		return e
	}
}

// userURL reports whether the URL expression is one a user supplies: a
// record's or body's URL field, a variable named for one, a request-bound
// parameter (@RequestParam, @PathVariable, @QueryParam ...), or a local
// assigned from one of these in the window above (up to three hops).
func userURL(expr, window string, depth int) bool {
	e := unwrap(expr)
	if configured.MatchString(e) {
		return false
	}
	if urlField.MatchString(e) {
		return true
	}
	if depth >= 3 || !identRe.MatchString(e) {
		return false
	}
	q := regexp.QuoteMeta(e)
	if regexp.MustCompile(`@(?:RequestParam|PathVariable|QueryValue|QueryParam|PathParam|FormParam|RequestHeader)\b(?:\s*\([^)]*\))?\s+(?:final\s+)?[\w.<>]+\s+` + q + `\b`).MatchString(window) {
		return true
	}
	as := regexp.MustCompile(`(?:^|[^\w$.])`+q+`\s*=\s*([^=;\n][^;\n]*)`).FindAllStringSubmatch(window, -1)
	if len(as) == 0 {
		return false
	}
	return userURL(as[len(as)-1][1], window, depth+1)
}

// configured is a URL the operator sets, not a user: configuration, the
// environment, a base URL, a constant-style name, or the URL a connection
// already opened (http.getURL(), the base of a redirect).
var configured = regexp.MustCompile(`(?i:(?:^|\.)(?:config|settings|env|process\.env|properties|props|conf|options|cfg)\b|baseurl|base_url|api_?url|apiurl|^this\.|^self\.|^(?:http|conn|connection|urlConnection|con|response|resp)\.getURL\(\))|^[A-Z][A-Z0-9_]*$`)

// destinationCheck is a validation of the destination before the request.
//
// "origins" is not in it: an allowed-origins list is CORS configuration, which
// says who may call this server, not where it may call.
var destinationCheck = regexp.MustCompile(`(?i)(?:allow(?:ed)?|approved|trusted|permitted)_?(?:[a-z0-9]+_?){0,4}?(?:list|hosts?|domains?)\b|whitelist|is_?private|isPrivate|isLoopback|` +
	`isSiteLocal|isLinkLocal|isAnyLocal|is_global|ipaddress\.|validate_?(?:url|uri|webhook|callback|destination|target)|` +
	`assert_?safe|safe_?url|isSafeUrl|ssrf|block(?:ed)?_?(?:hosts?|ips?|ranges?)|deny_?list|private_?(?:ip|address|range)`)

// checksDestination reports whether the window checks the destination of the
// URL that is requested. window is masked: a check named in a comment, a log
// message or any other literal checks nothing (#1279).
//
// A check counts only where it consults a value on the URL's data flow
// (flowNames), as one of:
//
//   - an argument of the check: ALLOWED_HOSTS.includes(new URL(url).host),
//     isPrivate(host), validateUrl(req.body.callbackUrl),
//     ipaddress.ip_address(host).is_private;
//   - its receiver: InetAddress.getByName(host).isSiteLocalAddress();
//   - the left side of a membership test: host not in ALLOWED_HOSTS.
//
// An allowlist only declared there (`const allowedHosts = new Set([...])`)
// checks nothing until something consults it. One consulted about another
// value checks that value: CORS configuration, a different field, another
// request's URL (#1272 review), or the same field name on another object:
// a check of req.query.url says nothing about fetch(req.body.url), and a
// log line that passes the allowlist and the URL side by side consults
// neither.
func checksDestination(window, url string) bool {
	names := flowNames(url, window)
	for _, m := range destinationCheck.FindAllStringIndex(window, -1) {
		if declared.MatchString(window[m[1]:]) {
			continue
		}
		if consults(window, m[0], m[1], names) {
			return true
		}
	}
	return false
}

var (
	// checkCall continues a check's name into the call that consults it:
	// .includes(, .has(, (, .ip_address(, Address(.
	checkCall = regexp.MustCompile(`^[\w$.]*\s*\(`)
	// membership is `x in`/`x not in` right before the check (Python).
	membership = regexp.MustCompile(`\s(?:not\s+)?in\s+$`)
)

// consults reports whether the check matched at [start, end) consults one of
// names: in its call's arguments, its receiver, or a membership test's left
// side.
func consults(window string, start, end int, names map[string]bool) bool {
	if loc := checkCall.FindStringIndex(window[end:]); loc != nil {
		open := end + loc[1] - 1
		if end := closeParen(window, open); end > open && mentionsPath(window[open+1:end], names) {
			return true
		}
	}
	// The receiver: the expression ending in the "." before the check, back
	// to the start of the expression.
	if start > 0 && window[start-1] == '.' {
		if mentionsPath(exprBefore(window, start-1), names) {
			return true
		}
	}
	if loc := membership.FindStringIndex(window[lineStart(window, start):start]); loc != nil {
		at := lineStart(window, start) + loc[0]
		if mentionsPath(exprBefore(window, at), names) {
			return true
		}
	}
	return false
}

func lineStart(s string, i int) int { return strings.LastIndexByte(s[:i], '\n') + 1 }

// closeParen is the index of the parenthesis closing the one at open, on the
// masked text, or -1.
func closeParen(s string, open int) int {
	depth := 0
	for i := open; i < len(s); i++ {
		switch s[i] {
		case '(':
			depth++
		case ')':
			depth--
			if depth == 0 {
				return i
			}
		}
	}
	return -1
}

// exprBefore is the expression ending just before end: names, dots, and
// balanced (...) and [...] groups, back to whatever starts it.
func exprBefore(s string, end int) string {
	i := end
	for i > 0 {
		c := s[i-1]
		switch {
		case c == ')' || c == ']':
			open, depth := byte('('), 0
			if c == ']' {
				open = '['
			}
			j := i - 1
			for ; j >= 0; j-- {
				if s[j] == c {
					depth++
				} else if s[j] == open {
					depth--
					if depth == 0 {
						break
					}
				}
			}
			if j < 0 {
				return s[i:end]
			}
			i = j
		case c == '.' || c == '_' || c == '$' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z':
			i--
		default:
			return s[i:end]
		}
	}
	return s[:end]
}

// flowNames are the values on the requested URL's data flow in the window, as
// access paths: the URL expression itself (webhook.url, req.body.url,
// hook.getUrl(), url), the paths it was assigned from, and the locals derived
// from it (`host = new URL(url).hostname`, `ip = lookup(host)`). A path is
// matched whole: req.body.url is not req.query.url, and dto.sourceUrl is not
// dto (#1279).
func flowNames(url, window string) map[string]bool {
	names := map[string]bool{}
	addPaths(names, url)
	assigns := flowAssign.FindAllStringSubmatch(window, -1)
	for round := 0; round < 4; round++ {
		grew := false
		for _, a := range assigns {
			lhs, rhs := a[1], a[2]
			switch {
			case names[lhs]:
				before := len(names)
				addPaths(names, rhs)
				grew = grew || len(names) > before
			case !names[lhs] && mentionsPath(rhs, names):
				names[lhs], grew = true, true
			}
		}
		if !grew {
			break
		}
	}
	return names
}

// addPaths adds the access paths in expr: each name.name… chain (a getter's
// trailing () kept) that is not a bare function being called and not a word
// that names no particular value.
func addPaths(names map[string]bool, expr string) {
	for _, loc := range flowPath.FindAllStringIndex(expr, -1) {
		if loc[0] > 0 && expr[loc[0]-1] == '.' {
			continue // the tail of a chain flowPath could not start at
		}
		p := expr[loc[0]:loc[1]]
		rest := strings.TrimLeft(expr[loc[1]:], " \t")
		if !strings.Contains(p, ".") && strings.HasPrefix(rest, "(") {
			continue // fn( -- a function, not a value
		}
		p = strings.TrimSuffix(strings.TrimSuffix(p, "()"), ".toString")
		if flowStop[p] || p == "" {
			continue
		}
		if head, _, _ := strings.Cut(p, "."); flowStop[head] && !strings.Contains(p, ".") {
			continue
		}
		names[p] = true
	}
}

// mentionsPath reports whether s holds one of names as a whole access path:
// not the tail of a longer chain (req.query.url holds no url), not the head
// of a longer name. A path may be followed by more of a chain:
// parsed.hostname holds parsed.
func mentionsPath(s string, names map[string]bool) bool {
	for n := range names {
		for i := 0; ; {
			j := strings.Index(s[i:], n)
			if j < 0 {
				break
			}
			at := i + j
			endAt := at + len(n)
			before := at == 0 || !isIdentByte(s[at-1]) && s[at-1] != '.'
			after := endAt == len(s) || !isIdentByte(s[endAt])
			if before && after {
				return true
			}
			i = at + 1
		}
	}
	return false
}

func isIdentByte(c byte) bool {
	return c == '_' || c == '$' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

var (
	flowPath   = regexp.MustCompile(`[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*(?:\(\))?`)
	flowAssign = regexp.MustCompile(`(?m)(?:^|[^\w$.])([A-Za-z_$][\w$]*)\s*(?::\s*[\w.<>\[\]]+\s*)?=\s*([^=;\n][^;\n]*)`)
	// flowStop are words that name no particular value: receivers of every
	// request on their own, keywords, and URL plumbing.
	flowStop = map[string]bool{
		"req": true, "request": true, "res": true, "response": true, "ctx": true, "context": true, "this": true, "self": true,
		"body": true, "query": true, "params": true, "param": true, "args": true, "data": true, "form": true, "json": true,
		"new": true, "await": true, "const": true, "let": true, "var": true, "final": true, "return": true, "String": true,
		"URL": true, "URI": true, "create": true, "toString": true, "trim": true, "get": true, "getHost": true,
		"null": true, "true": true, "false": true, "None": true,
	}
)

var declared = regexp.MustCompile(`^\w*\s*(?::[^=\n]*)?=[^=]`)

type callSpec struct {
	re *regexp.Regexp // matched on the masked code; ends at the opening parenthesis
	// arg is the index of the URL argument.
	arg int
}

var calls = map[lexctx.Lang][]callSpec{
	lexctx.LangJavaScript: {
		{re: regexp.MustCompile(`(?:^|[^\w$.])fetch\s*\(`)},
		{re: regexp.MustCompile(`\b(?:axios|got|superagent|ky|needle)(?:\.(?:get|post|put|delete|head|patch|request))?\s*\(`)},
	},
	lexctx.LangPython: {
		{re: regexp.MustCompile(`\b(?:requests|httpx|session)\.(?:get|post|put|delete|head|patch)\s*\(`)},
		{re: regexp.MustCompile(`\burllib\.request\.(?:urlopen|Request)\s*\(`)},
		{re: regexp.MustCompile(`(?:^|[^\w.])(?:urlopen)\s*\(`)},
	},
	lexctx.LangJava:   javaCalls,
	lexctx.LangKotlin: javaCalls,
}

var javaCalls = []callSpec{
	{re: regexp.MustCompile(`\.uri\s*\(`)},
	{re: regexp.MustCompile(`\bURI\.create\s*\(`)},
	{re: regexp.MustCompile(`\bnew\s+URL\s*\(`)},
	{re: regexp.MustCompile(`\b(?:restTemplate|RT|rest|template)\.(?:getForObject|getForEntity|postForObject|postForEntity|exchange|put|delete)\s*\(`)},
	{re: regexp.MustCompile(`\.target\s*\(`)},
	{re: regexp.MustCompile(`\bHttpRequest\.(?:GET|POST|PUT|DELETE)\s*\(`)},
	{re: regexp.MustCompile(`\bHttpRequest\.newBuilder\s*\(`)},
}

// skipped is code this rule does not read: tests, operator and vendored
// code, and browser code, where fetch(url) calls the application's own API.
func skipped(path string, lang lexctx.Lang) bool {
	return strings.HasSuffix(path, ".d.ts") || source.IsTestPath(path) || operatorPath(path) ||
		upload.ClientSide(path, lang) || browserDir(path)
}

// browserDirs hold a front end's code, which upload.ClientSide does not name.
var browserDirs = map[string]bool{"frontend": true, "client": true, "ui": true, "browser": true, "web-client": true}

func browserDir(path string) bool {
	segs := strings.Split(strings.ToLower(strings.ReplaceAll(path, "\\", "/")), "/")
	for _, s := range segs[:len(segs)-1] {
		if browserDirs[s] {
			return true
		}
	}
	return false
}

// ScanFile returns the findings in one source file.
func ScanFile(path string, lang lexctx.Lang, content []byte) []findings.Finding {
	specs := calls[lang]
	if specs == nil || skipped(path, lang) {
		return nil
	}
	mask := lexctx.MaskNonCode(lang, content)
	text := string(content)
	seen := map[int]bool{}
	var out []findings.Finding
	for _, sp := range specs {
		for _, m := range sp.re.FindAllIndex(mask, -1) {
			open := m[1] - 1
			end := matchClose(mask, open)
			if end < 0 {
				continue
			}
			args := splitTop(mask, text, open+1, end)
			if len(args) <= sp.arg {
				continue
			}
			url := strings.TrimSpace(args[sp.arg])
			window := windowAbove(text, m[0], 40)
			if !userURL(url, window, 0) {
				continue
			}
			if checksDestination(windowAbove(string(mask), m[0], 40), url) {
				continue
			}
			line := lexctx.LineForOffset(content, m[0])
			if seen[line] {
				continue
			}
			seen[line] = true
			out = append(out, findings.Finding{
				RuleID:     RuleID,
				Severity:   findings.SeverityHigh,
				Confidence: findings.ConfidenceMedium,
				Message: "Server-side request to a URL a user controls: " + url + " is requested with no allowlist or " +
					"private-address check before it, so the server can be made to call internal addresses (CWE-918)",
				Location: findings.Location{FilePath: path, StartLine: line, EndLine: line},
				Metadata: map[string]string{"cwe": "CWE-918", "language": lang.String(), "url_expression": url},
			})
		}
	}
	return out
}

// windowAbove is the n lines before at, and the line at holds.
func windowAbove(text string, at, n int) string {
	start := at
	for i := 0; i < n && start > 0; i++ {
		start = strings.LastIndexByte(text[:start], '\n')
		if start < 0 {
			start = 0
		}
	}
	end := strings.IndexByte(text[at:], '\n')
	if end < 0 {
		return text[start:]
	}
	return text[start : at+end]
}

func matchClose(mask []byte, open int) int {
	depth := 0
	for i := open; i < len(mask) && i < open+4000; i++ {
		switch mask[i] {
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			depth--
			if depth == 0 {
				return i
			}
		}
	}
	return -1
}

func splitTop(mask []byte, text string, from, to int) []string {
	var out []string
	depth, start := 0, from
	for i := from; i < to; i++ {
		switch mask[i] {
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			depth--
		case ',':
			if depth == 0 {
				out = append(out, text[start:i])
				start = i + 1
			}
		}
	}
	if s := text[start:to]; strings.TrimSpace(s) != "" {
		out = append(out, s)
	}
	return out
}
