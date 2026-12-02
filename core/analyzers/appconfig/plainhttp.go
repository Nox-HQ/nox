package appconfig

import (
	"bytes"
	"regexp"
	"sort"
	"strings"

	"github.com/nox-hq/nox/core/findings"
	"github.com/nox-hq/nox/core/lexctx"
	"github.com/nox-hq/nox/core/source"
)

// RulePlainHTTPCredential (APPCFG-012) reports a credential sent to a plain
// http:// endpoint (CWE-523, Unprotected Transport of Credentials).
//
// THE PROPOSITION. Application code makes an outbound request whose URL is a
// plain `http://` URL to a host that is not on the local machine, and the same
// request carries a credential: in the URL (`?api_key=`, `&token=`,
// `&password=`), in an `Authorization` / `X-Api-Key` / `X-Auth-Token` header,
// as basic or bearer authentication, or as a credential-named parameter or
// body field. Nothing encrypts the request, so anyone on the path reads the
// credential, and a credential in a query string is also written to every
// proxy and access log on the way.
//
// What binds the URL to the request, and the credential to the request:
//
//   - the literal is an argument of the request call (`fetch("http://...")`,
//     `requests.get("http://...")`, `restTemplate.getForObject("http://...")`,
//     `HttpRequest.newBuilder(URI.create("http://..."))`), or it is assigned to
//     a name (a constant, a local, an object property, the fallback default of
//     an environment lookup: `process.env.X ?? 'http://...'`,
//     `os.getenv("X", "http://...")`) and a request call uses that name in the
//     enclosing function or block (one alias hop: `url = f"{base}?k={k}"`);
//   - the credential is part of THAT request: its URL string, or the call's
//     headers, params, data, json, body or auth arguments (one level of a
//     local `headers = {...}` the call passes in). A credential that merely
//     exists in the same function is not enough.
//
// COUNTEREXAMPLES, each with a test:
//
//   - https:// URLs; an http:// URL whose request carries no credential;
//   - a credential in a different request of the same function;
//   - loopback and local hosts: localhost, 127.x, 0.0.0.0, [::1], *.localhost,
//     *.local, host.docker.internal, *.svc and *.cluster.local, link-local
//     169.254.x; and a bare host name with no dot (`http://billing:8080`), read
//     as a container-network name (a known false negative, see below);
//     `*.internal` and private IP ranges are NOT exempt: an internal network is
//     still sniffable;
//   - XML namespaces and schema URLs (www.w3.org, schemas.*, xmlns, ...);
//   - a URL inside a comment, or inside a larger string (an `href="http://..."`
//     in an HTML or e-mail template, a sentence quoting a link): only a literal
//     that BEGINS with http:// is a URL, and only a code string is read;
//   - a literal used to test or strip a scheme (`url.startsWith("http://")`,
//     `.replace("http://", "")`) and a key that names a referrer, redirect or
//     namespace rather than the request URL;
//   - minified, bundled, vendored, generated, test, fixture, example, mock,
//     seed, story, static and documentation files.
//
// WHERE IT IS REPORTED: the line of the http:// literal (the URL, or the
// fallback default of the environment lookup that supplies it), one finding per
// literal. Metadata carries the credential carriers seen (query, header, auth,
// body). The credential value is never put in the finding.
//
// KNOWN FALSE NEGATIVES: Go, C#, PHP and Ruby clients; a request whose headers
// are set by a separate statement (`conn.setRequestProperty(...)`,
// `headers["Authorization"] = ...`, `xhr.setRequestHeader`); a headers object
// built in another function or passed through more than one name; a URL
// reaching the request through more than two aliases or through a function
// return; a bare container host name (`http://billing:8080`), which can be a
// real remote host; a URL assembled from a scheme variable (`f"{scheme}://"`);
// a base URL set through a client constructor (`WebClient.create("http://...")`,
// axios `baseURL`) rather than the request call; and a plain-HTTP URL read
// from configuration (nothing to report in code).
const RulePlainHTTPCredential = "APPCFG-012"

var plainHTTPRules = []rule{{
	id: RulePlainHTTPCredential, cwe: "CWE-523", severity: findings.SeverityHigh,
	confidence:  findings.ConfidenceMedium,
	message:     "Credential sent over a plain-HTTP endpoint",
	description: "An outbound request goes to a plain http:// URL on a non-local host and carries a credential in its query string, an Authorization or API-key header, basic or bearer authentication, or a credential-named parameter or body field, so anyone on the network path can read it",
	remediation: "Use an https:// endpoint so the request is encrypted in transit. Never put a credential in a query string, where proxies and access logs also record it; send it in an Authorization header over TLS.",
	tags:        []string{"transport", "credentials", "configuration", "cleartext", "owasp-a02"},
}}

// maxPlainHTTPFile bounds the file read; maxMinLine and maxAvgLine mark a
// minified file.
const (
	maxPlainHTTPFile = 2 << 20
	maxMinLine       = 1000
	maxAvgLine       = 300
	maxStmtLines     = 80
)

func plainHTTPLang(lang lexctx.Lang) bool {
	switch lang {
	case lexctx.LangJavaScript, lexctx.LangPython, lexctx.LangJava, lexctx.LangKotlin:
		return true
	}
	return false
}

var plainHTTPSkipDirs = func() map[string]bool {
	m := map[string]bool{"static": true, "vendor": true, "dist": true, "build": true, "public": true, "assets": true,
		"seed": true, "seeds": true, "stories": true, "storybook": true, "generated": true, "out": true, "target": true,
		"fixtures": true, "bower_components": true, "migrations": false}
	for d := range skipDirs {
		m[d] = true
	}
	return m
}()

// plainHTTPSkipPath is a file whose URLs are not the application's own
// requests: tests, fixtures, examples, mocks, seeds, stories, documentation,
// vendored, built or minified output.
func plainHTTPSkipPath(path string) bool {
	if source.IsTestPath(path) || signingTestPath(path) || exampleFile(path) {
		return true
	}
	p := strings.ReplaceAll(strings.ToLower(path), "\\", "/")
	segs := strings.Split(p, "/")
	for _, d := range segs[:len(segs)-1] {
		if plainHTTPSkipDirs[d] {
			return true
		}
	}
	base := segs[len(segs)-1]
	for _, w := range []string{".min.", "bundle", "mock", "fixture", ".stories.", ".story.", "seed", ".spec.", ".test.", "-lock", ".lock"} {
		if strings.Contains(base, w) {
			return true
		}
	}
	return false
}

// minifiedContent reports a file whose lines are too long to be hand-written.
func minifiedContent(content []byte) bool {
	lines := bytes.Count(content, []byte{'\n'}) + 1
	if len(content)/lines > maxAvgLine {
		return true
	}
	for rest := content; len(rest) > 0; {
		i := bytes.IndexByte(rest, '\n')
		if i < 0 {
			i = len(rest)
		}
		if i > maxMinLine {
			return true
		}
		if i == len(rest) {
			break
		}
		rest = rest[i+1:]
	}
	return false
}

// ptext is a file prepared for the reading: code has comments blanked and
// strings intact, masked has comments and string bodies blanked, depthStart is
// the number of open call, index and object-literal brackets at the start of
// each line, and blocks are the line spans of block braces.
type ptext struct {
	lang       lexctx.Lang
	content    []byte
	code       []byte
	masked     []byte
	regions    []lexctx.Region
	lineStart  []int
	depthStart []int
	blocks     [][2]int
	units      []span
}

type span struct{ start, end int }

func newPText(lang lexctx.Lang, content []byte) *ptext {
	t := &ptext{lang: lang, content: content}
	t.regions = lexctx.Classify(lang, content)
	t.masked = lexctx.MaskNonCode(lang, content)
	t.code = make([]byte, len(content))
	copy(t.code, content)
	for _, r := range t.regions {
		if r.Kind == lexctx.KindComment {
			for k := r.Start; k < r.End; k++ {
				if t.code[k] != '\n' {
					t.code[k] = ' '
				}
			}
		}
	}
	t.lineStart = []int{0}
	for i, c := range content {
		if c == '\n' {
			t.lineStart = append(t.lineStart, i+1)
		}
	}
	t.depthStart = make([]int, len(t.lineStart))
	type open struct {
		block bool
		line  int
	}
	var stack []open
	groups, line := 0, 0
	for i, c := range t.masked {
		switch c {
		case '\n':
			line++
			t.depthStart[line] = groups
		case '(', '[':
			stack = append(stack, open{false, line})
			groups++
		case '{':
			if lang == lexctx.LangPython || objectBrace(t.masked, i) {
				stack = append(stack, open{false, line})
				groups++
			} else {
				stack = append(stack, open{true, line})
			}
		case ')', ']', '}':
			if len(stack) == 0 {
				continue
			}
			top := stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			if top.block {
				t.blocks = append(t.blocks, [2]int{top.line, line})
			} else {
				groups--
			}
		}
	}
	return t
}

// objectBrace reports a `{` that opens an object, dict or interpolation rather
// than a block: it follows an assignment, an opening bracket, a comma, a
// colon, `return` or a `$`.
func objectBrace(b []byte, i int) bool {
	j := i - 1
	for j >= 0 && (b[j] == ' ' || b[j] == '\t' || b[j] == '\n' || b[j] == '\r') {
		j--
	}
	if j < 0 {
		return false
	}
	switch b[j] {
	case '=', '(', ',', ':', '[', '?', '$', '|', '&':
		return true
	case '>':
		return false // =>, ->, generics: a block
	}
	return j >= 5 && string(b[j-5:j+1]) == "return"
}

func (t *ptext) lineOf(off int) int {
	return sort.Search(len(t.lineStart), func(i int) bool { return t.lineStart[i] > off }) - 1
}

func (t *ptext) lineText(l int) []byte {
	end := len(t.masked)
	if l+1 < len(t.lineStart) {
		end = t.lineStart[l+1] - 1
	}
	return t.masked[t.lineStart[l]:max(end, t.lineStart[l])]
}

// continues reports that line c continues the statement of line p.
func (t *ptext) continues(p, c int) bool {
	prev := bytes.TrimSpace(t.lineText(p))
	cur := bytes.TrimSpace(t.lineText(c))
	if len(prev) == 0 || len(cur) == 0 {
		return false
	}
	if bytes.ContainsRune([]byte("=,+.?\\"), rune(prev[len(prev)-1])) || bytes.HasSuffix(prev, []byte("&&")) || bytes.HasSuffix(prev, []byte("||")) {
		return true
	}
	for _, p := range []string{".", "?.", "&&", "||", "+", "?"} {
		if bytes.HasPrefix(cur, []byte(p)) && !bytes.HasPrefix(cur, []byte("..")) {
			return true
		}
	}
	return false
}

// stmt returns the byte span of the statement that contains line l.
func (t *ptext) stmt(l int) span {
	s, e := l, l
	for s > 0 && l-s < maxStmtLines && (t.depthStart[s] > 0 || t.continues(s-1, s)) {
		s--
	}
	for e+1 < len(t.lineStart) && e-l < maxStmtLines && (t.depthStart[e+1] > 0 || t.continues(e, e+1)) {
		e++
	}
	end := len(t.content)
	if e+1 < len(t.lineStart) {
		end = t.lineStart[e+1]
	}
	return span{t.lineStart[s], end}
}

// scope returns the byte span in which a name declared on line l is visible:
// the innermost enclosing block, the indented block in Python, else the file.
func (t *ptext) scope(l int) span {
	whole := span{0, len(t.content)}
	if t.lang == lexctx.LangPython {
		ind := func(i int) int {
			ln := t.lineText(i)
			return len(ln) - len(bytes.TrimLeft(ln, " \t"))
		}
		if ind(l) == 0 {
			return whole
		}
		h := l - 1
		for h >= 0 && (len(bytes.TrimSpace(t.lineText(h))) == 0 || ind(h) >= ind(l)) {
			h--
		}
		if h < 0 {
			return whole
		}
		e := l + 1
		for e < len(t.lineStart) && (len(bytes.TrimSpace(t.lineText(e))) == 0 || ind(e) > ind(h)) {
			e++
		}
		end := len(t.content)
		if e < len(t.lineStart) {
			end = t.lineStart[e]
		}
		return span{t.lineStart[h], end}
	}
	best, bestSize := -1, 0
	for i, b := range t.blocks {
		if b[0] <= l && l <= b[1] && (best < 0 || b[1]-b[0] < bestSize) {
			best, bestSize = i, b[1]-b[0]
		}
	}
	if best < 0 {
		return whole
	}
	b := t.blocks[best]
	end := len(t.content)
	if b[1]+1 < len(t.lineStart) {
		end = t.lineStart[b[1]+1]
	}
	return span{t.lineStart[b[0]], end}
}

var (
	// requestCallee matches the call that sends a request; the match ends at
	// its opening parenthesis (or, for a builder, at its name).
	requestCallee = regexp.MustCompile(`(?i)(?:\b(?:fetch|axios|urlopen|urlretrieve|got|ky|superagent|needle|ofetch)\s*\(` +
		`|\bnew\s+Http(?:Get|Post|Put|Delete|Patch|Head)\s*\(` +
		`|\bHttpRequest\s*\.\s*newBuilder\s*\(` +
		`|\bRequest\s*\.\s*Builder\s*\(` +
		`|\bJsoup\s*\.\s*connect\s*\(` +
		`|\b(?:new\s+)?Request\s*\(` +
		`|\b\w*(?:http|client|session|axios|request|fetch|rest|api|got|ky|superagent|needle|urllib)\w*(?:\s*\(\s*\))?\s*\.\s*(?:get|post|put|patch|delete|head|options|request|exchange|execute|send|getForObject|getForEntity|postForObject|postForEntity|postForLocation|stream)\s*\()`)

	// chainMethod are the builder methods that stay part of one request.
	chainMethod = regexp.MustCompile(`^\s*\??\.\s*(?:uri|url|header|headers|setHeader|addHeader|GET|POST|PUT|DELETE|PATCH|method|timeout|version|basicAuth|bearerAuth|auth|query|queryParam|param|params|body|data|form|json|contentType|accept|bodyValue|retrieve|build|newBuilder|get|post|put|delete|patch|addFormDataPart|setBody|setUri)\s*\(`)

	identRe = regexp.MustCompile(`[A-Za-z_$][\w$]*`)

	// assignTo finds the name a literal is assigned to: `x = `, `x: `, `x := `,
	// including a typed declaration and the leading part of a fallback
	// expression (`process.env.X || `, `os.getenv("X", `).
	assignTo = regexp.MustCompile(`([A-Za-z_$][\w$]*)\s*(?:\??:\s*[\w<>\[\],. ?|]+?)?\s*(?::=|[^=!<>]=|:)\s*(?:[^=;{}]|\$\{)*$`)

	// notURLCtx is what precedes a literal that tests or strips a scheme, or
	// names a referrer, redirect or namespace instead of the request URL.
	notURLCall = regexp.MustCompile(`(?i)(?:\.(?:startswith|endswith|includes|indexof|contains|replace|replaceall|equals|equalsignorecase|split|strip|lstrip|removeprefix|match|find|count|substring|trimprefix)|\b(?:re\.\w+|strings\.\w+))\s*\(\s*$`)
	notURLKey  = regexp.MustCompile(`(?i)(?:referer|referrer|origin|redirect\w*|callback\w*|return_?url|next|xmlns\w*|namespace\w*|schema\w*|issuer|audience|href|link|docs?\w*|homepage|website|license|repository|helpurl|documentation\w*)["'\x60]?\s*(?:\??:|=)\s*$`)

	// Credential carriers, read in the code of one request.
	credQuery  = regexp.MustCompile(`(?i)[?&;](?:api[_-]?key|key|token|access[_-]?token|auth[_-]?token|api[_-]?token|password|passwd|pwd|pass|secret|client[_-]?secret|auth)=`)
	credHeader = regexp.MustCompile(`(?i)(?:["'\x60](?:authorization|proxy-authorization|x-api-key|x-auth-token|x-access-token|x-api-token|x-apikey|api-key|x-client-secret)["'\x60]\s*(?:[:=,)]|\]\s*=)|\b(?:authorization|x-api-key)\s*[:=]|\bHttpHeaders\.AUTHORIZATION\b|\bAUTHORIZATION\b\s*,)`)
	credAuth   = regexp.MustCompile(`(?i)(?:\bauth\s*=\s*(?:\(|\w*Auth\w*\(|Basic|Digest)|\bauth\s*:\s*\{|\.\s*(?:basicAuth|bearerAuth|setBasicAuth|setBearerAuth)\s*\(|\bsetBasicAuth\s*\(|\bCredentials\s*\.\s*basic\s*\(|\bUsernamePasswordCredentials\b|\bHTTP(?:Basic|Digest)Auth\s*\()`)
	emptyValue = regexp.MustCompile(`^\s*(?:""|''|None\b|null\b|undefined\b|nil\b)`)

	bodyGroup  = regexp.MustCompile(`(?i)\b(params|data|json|body|form|formdata|payload|fields)\s*[=:]\s*|\b(URLSearchParams)\s*\(\s*`)
	bodyKey    = regexp.MustCompile(`(?i)(?:^|[{,(\s])["'\x60]?(?:api[_-]?key|apikey|access[_-]?token|auth[_-]?token|client[_-]?secret|secret|password|passwd|pwd|pass|token)["'\x60]?\s*(?:[:=,})]|$)`)
	paramKey   = regexp.MustCompile(`(?i)(?:^|[{,(\s])["'\x60]?(?:api[_-]?key|apikey|key|access[_-]?token|auth[_-]?token|api[_-]?token|client[_-]?secret|secret|password|passwd|pwd|pass|token|auth)["'\x60]?\s*(?:[:=,})]|$)`)
	adderField = regexp.MustCompile(`(?i)(?:\.\s*(?:add|set|put|param|queryParam|addParameter|addFormDataPart|form|field|formParam)\s*\(|\bBasicNameValuePair\s*\()\s*["'](api[_-]?key|apikey|access[_-]?token|auth[_-]?token|client[_-]?secret|secret|password|passwd|pwd|pass|token)["']`)

	urlUserinfo = regexp.MustCompile(`^[^/@\s"'\x60]+:[^/@\s"'\x60]+@`)
	hostRe      = regexp.MustCompile(`^[a-z0-9]([a-z0-9._-]*[a-z0-9])?$`)
)

// requestUnits finds the span of every request call in the file: the call and
// its arguments, extended over a builder chain.
func (t *ptext) requestUnits() []span {
	var out []span
	for _, m := range requestCallee.FindAllIndex(t.masked, -1) {
		end := t.balancedEnd(m[1] - 1)
		if end < 0 {
			continue
		}
		for {
			loc := chainMethod.FindIndex(t.masked[end:min(len(t.masked), end+200)])
			if loc == nil {
				break
			}
			next := t.balancedEnd(end + loc[1] - 1)
			if next < 0 {
				break
			}
			end = next
		}
		out = append(out, span{m[0], end})
	}
	return out
}

// balancedEnd returns the offset just past the bracket group that opens at
// open, or -1.
func (t *ptext) balancedEnd(open int) int {
	if open < 0 || open >= len(t.masked) || (t.masked[open] != '(' && t.masked[open] != '[' && t.masked[open] != '{') {
		return -1
	}
	depth := 0
	for i := open; i < len(t.masked) && i-open < 6000; i++ {
		switch t.masked[i] {
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			depth--
			if depth == 0 {
				return i + 1
			}
		}
	}
	return -1
}

// plainURL is one http:// literal.
type plainURL struct {
	off      int // offset of the literal's first character after the quote
	host     string
	dynamic  bool
	userinfo bool
}

// httpLiterals finds the code strings that begin with http://.
func (t *ptext) httpLiterals() []plainURL {
	var out []plainURL
	for _, r := range t.regions {
		if r.Kind != lexctx.KindString {
			continue
		}
		s := t.content[r.Start:r.End]
		i := 0
		for i < len(s) && i < 2 && ((s[i] >= 'a' && s[i] <= 'z') || (s[i] >= 'A' && s[i] <= 'Z')) {
			i++
		}
		if i >= len(s) || (s[i] != '"' && s[i] != '\'' && s[i] != '`') {
			continue // a continuation of an interpolated string
		}
		for i < len(s) && (s[i] == '"' || s[i] == '\'' || s[i] == '`') {
			i++
		}
		body := s[i:]
		if len(body) < 7 || !strings.EqualFold(string(body[:7]), "http://") {
			continue
		}
		u := plainURL{off: r.Start + i}
		rest := string(body[7:])
		if m := urlUserinfo.FindString(rest); m != "" {
			u.userinfo = true
			rest = rest[len(m):]
		}
		u.host, u.dynamic = parseHost(rest)
		if u.host == "" && !u.dynamic {
			// "http://" alone: a scheme prefix, a URL only when more is
			// appended after the literal.
			end := r.End
			for end < len(t.content) && (t.content[end] == ' ' || t.content[end] == '\t') {
				end++
			}
			if end >= len(t.content) || !strings.ContainsRune("+.%${", rune(t.content[end])) {
				continue
			}
			u.dynamic = true
		}
		out = append(out, u)
	}
	return out
}

// parseHost reads the host of the text after "http://". dynamic is true when
// the host is an interpolation or format placeholder.
func parseHost(rest string) (host string, dynamic bool) {
	if rest == "" {
		return "", false
	}
	switch rest[0] {
	case '$', '{', '%', '<':
		return "", true
	case '[':
		if j := strings.IndexByte(rest, ']'); j > 0 {
			return strings.ToLower(rest[:j+1]), false
		}
		return "", false
	}
	j := strings.IndexAny(rest, "/?#:\"'`\\ \t$%{")
	if j < 0 {
		j = len(rest)
	}
	if j < len(rest) && (rest[j] == '$' || rest[j] == '{' || rest[j] == '%') {
		return "", true // http://api${suffix}.example.com
	}
	return strings.ToLower(strings.TrimRight(rest[:j], ".")), false
}

var nonRequestHosts = []string{"www.w3.org", "w3.org", "xmlns.jcp.org", "java.sun.com", "schemas.xmlsoap.org", "schemas.microsoft.com",
	"www.springframework.org", "maven.apache.org", "json-schema.org", "purl.org", "ns.adobe.com", "www.opengis.net", "xmlpull.org",
	"xml.apache.org", "www.sitemaps.org", "ogp.me", "schema.org", "www.apple.com", "docbook.org", "www.eclipse.org"}

// exemptHost reports a host that is local, a container-network name or a
// namespace URI rather than a remote endpoint.
func exemptHost(h string) bool {
	switch h {
	case "", "localhost", "0.0.0.0", "[::1]", "[::]", "host.docker.internal", "kubernetes.docker.internal":
		return true
	}
	if strings.HasPrefix(h, "127.") || strings.HasPrefix(h, "169.254.") || strings.HasPrefix(h, "[") {
		return true
	}
	for _, suf := range []string{".localhost", ".local", ".svc", ".cluster.local", ".docker.internal"} {
		if strings.HasSuffix(h, suf) {
			return true
		}
	}
	for _, n := range nonRequestHosts {
		if h == n || strings.HasSuffix(h, "."+n) {
			return true
		}
	}
	if strings.HasPrefix(h, "schemas.") || strings.HasPrefix(h, "xmlns") {
		return true
	}
	if !strings.Contains(h, ".") {
		return true // a bare name: a container-network host
	}
	return !hostRe.MatchString(h)
}

// request is the text of one request that a literal reaches, and the
// supporting statements that build its URL.
type request struct {
	unit string // code of the request call
	urls string // code of the statements that build the URL
	aux  string // code of local headers/params objects the call passes in
}

// carriers returns the credential carriers in a request.
func (rq request) carriers(userinfo bool) map[string]bool {
	out := map[string]bool{}
	if userinfo {
		out["auth"] = true
	}
	for _, s := range []string{rq.unit, rq.urls} {
		if credQuery.MatchString(s) {
			out["query"] = true
		}
	}
	for _, s := range []string{rq.unit, rq.aux} {
		if hasHeader(s) {
			out["header"] = true
		}
		if credAuth.MatchString(s) {
			out["auth"] = true
		}
		if adderField.MatchString(s) {
			out["body"] = true
		}
		for _, g := range bodyGroup.FindAllStringSubmatchIndex(s, -1) {
			name := strings.ToLower(s[g[0]:g[1]])
			expr := groupExpr(s[g[1]:])
			if strings.HasPrefix(name, "params") || strings.HasPrefix(name, "urlsearchparams") {
				if paramKey.MatchString(expr) {
					out["query"] = true
				}
			} else if bodyKey.MatchString(expr) {
				out["body"] = true
			}
		}
	}
	return out
}

func hasHeader(s string) bool {
	for _, loc := range credHeader.FindAllStringIndex(s, -1) {
		if !emptyValue.MatchString(s[loc[1]:min(len(s), loc[1]+16)]) {
			return true
		}
	}
	return false
}

// groupExpr returns the expression that starts s: up to a comma or closing
// bracket at depth zero, at most 600 bytes.
func groupExpr(s string) string {
	depth := 0
	for i := 0; i < len(s) && i < 600; i++ {
		switch s[i] {
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			depth--
			if depth < 0 {
				return s[:i]
			}
		case ',':
			if depth == 0 {
				return s[:i]
			}
		}
	}
	return s[:min(len(s), 600)]
}

// scanPlainHTTPCred reports the plain-HTTP credential requests of one file.
func scanPlainHTTPCred(path string, lang lexctx.Lang, content []byte) []findings.Finding {
	if !plainHTTPLang(lang) || len(content) > maxPlainHTTPFile || !bytes.Contains(bytes.ToLower(content), []byte("http://")) ||
		plainHTTPSkipPath(path) || minifiedContent(content) || source.IsGenerated(content) {
		return nil
	}
	t := newPText(lang, content)
	lits := t.httpLiterals()
	if len(lits) == 0 {
		return nil
	}
	t.units = t.requestUnits()
	if len(t.units) == 0 {
		return nil
	}
	var out []findings.Finding
	for _, u := range lits {
		if (!u.dynamic && exemptHost(u.host)) || t.notRequestURL(u) {
			continue
		}
		carriers := t.requestCarriers(u)
		if len(carriers) == 0 {
			continue
		}
		names := make([]string, 0, len(carriers))
		for c := range carriers {
			names = append(names, c)
		}
		sort.Strings(names)
		host := u.host
		if u.dynamic || host == "" {
			host = "an interpolated host"
		}
		line := t.lineOf(u.off) + 1
		r := plainHTTPRules[0]
		out = append(out, findings.Finding{
			RuleID: r.id, Severity: r.severity, Confidence: r.conf(),
			Message:  r.message + " (" + host + ", credential in " + strings.Join(names, ", ") + ")",
			Location: findings.Location{FilePath: path, StartLine: line, EndLine: line},
			Metadata: map[string]string{"cwe": r.cwe, "language": lang.String(), "credential_carrier": strings.Join(names, ",")},
		})
	}
	return out
}

// notRequestURL reports a literal that tests a scheme or names a referrer.
func (t *ptext) notRequestURL(u plainURL) bool {
	ls := t.lineStart[t.lineOf(u.off)]
	// u.off is after the opening quote; look before the quote.
	q := u.off
	for q > ls && (t.content[q-1] == '"' || t.content[q-1] == '\'' || t.content[q-1] == '`') {
		q--
	}
	for q > ls && ((t.content[q-1] >= 'a' && t.content[q-1] <= 'z') || (t.content[q-1] >= 'A' && t.content[q-1] <= 'Z')) && u.off-q < 3 {
		q--
	}
	before := string(t.code[ls:q])
	trimmed := strings.TrimRight(before, " \t")
	if strings.HasSuffix(trimmed, "==") || strings.HasSuffix(trimmed, "!=") || strings.HasSuffix(trimmed, "===") {
		return true
	}
	return notURLCall.MatchString(before) || notURLKey.MatchString(trimmed)
}

// requestCarriers returns the credential carriers of every request the
// literal reaches.
func (t *ptext) requestCarriers(u plainURL) map[string]bool {
	out := map[string]bool{}
	merge := func(rq request) {
		for c := range rq.carriers(u.userinfo) {
			out[c] = true
		}
	}
	// The literal is an argument of a request call.
	if unit, ok := t.unitAt(u.off); ok {
		merge(t.requestOf(unit, ""))
		return out
	}
	// The literal is assigned to a name that a request uses.
	name, stmtSpan, ok := t.boundName(u.off)
	if !ok {
		return out
	}
	urls := string(t.code[stmtSpan.start:stmtSpan.end])
	t.followName(name, t.lineOf(u.off), stmtSpan, urls, 0, map[string]bool{name: true}, merge)
	return out
}

// unitAt returns the request call that contains off.
func (t *ptext) unitAt(off int) (span, bool) {
	var best span
	found := false
	for _, u := range t.units {
		if u.start <= off && off < u.end && (!found || u.end-u.start < best.end-best.start) {
			best, found = u, true
		}
	}
	return best, found
}

// requestOf builds the request for a call: its code, the statements that
// built the URL, and local objects passed into it.
func (t *ptext) requestOf(unit span, urls string) request {
	rq := request{unit: string(t.code[unit.start:unit.end]), urls: urls}
	l := t.lineOf(unit.start)
	sc := t.scope(l)
	seen := map[string]bool{}
	for _, id := range identRe.FindAllStringIndex(string(t.masked[unit.start:unit.end]), -1) {
		name := string(t.masked[unit.start+id[0] : unit.start+id[1]])
		abs := unit.start + id[1]
		if seen[name] || len(name) < 2 || len(seen) >= 10 || abs < len(t.masked) && t.masked[abs] == '(' {
			continue
		}
		seen[name] = true
		if s, ok := t.declaration(name, sc, unit.start); ok && (s.start > unit.start || unit.start >= s.end) {
			rq.aux += "\n" + string(t.code[s.start:s.end])
		}
	}
	return rq
}

// declaration finds the statement that assigns name, within sc, before off.
func (t *ptext) declaration(name string, sc span, off int) (span, bool) {
	re := regexp.MustCompile(`(?:^|[^\w$.])` + regexp.QuoteMeta(name) + `\s*(?:\??:\s*[\w<>\[\],. ?|]+?)?\s*(?::=|[^=!<>=]=(?:[^=]|$)|=\s)`)
	hay := t.masked[sc.start:min(off, sc.end)]
	loc := re.FindAllIndex(hay, -1)
	if len(loc) == 0 {
		return span{}, false
	}
	last := loc[len(loc)-1]
	return t.stmt(t.lineOf(sc.start + last[0] + 1)), true
}

// boundName returns the name a literal is assigned to and its statement.
func (t *ptext) boundName(off int) (string, span, bool) {
	l := t.lineOf(off)
	st := t.stmt(l)
	prefix := t.masked[st.start:off]
	// the literal's own opening quote and prefix are not part of the name.
	m := assignTo.FindSubmatch(prefix)
	if m == nil {
		return "", span{}, false
	}
	return string(m[1]), st, true
}

// followName finds the requests that use name after its assignment, and
// follows one alias hop (a statement that assigns another name from this one).
func (t *ptext) followName(name string, line int, bound span, urls string, depth int, seen map[string]bool, merge func(request)) {
	sc := t.scope(line)
	for _, o := range occurrences(t.masked[sc.start:sc.end], name) {
		abs := sc.start + o
		if bound.start <= abs && abs < bound.end {
			continue
		}
		if unit, ok := t.unitAt(abs); ok {
			merge(t.requestOf(unit, urls))
			continue
		}
		if depth >= 2 {
			continue
		}
		st := t.stmt(t.lineOf(abs))
		alias, _, ok := t.boundNameIn(st, abs)
		if !ok || seen[alias] {
			continue
		}
		seen[alias] = true
		t.followName(alias, t.lineOf(abs), st, urls+"\n"+string(t.code[st.start:st.end]), depth+1, seen, merge)
	}
}

// boundNameIn is boundName for a use inside statement st at off.
func (t *ptext) boundNameIn(st span, off int) (string, span, bool) {
	m := assignTo.FindSubmatch(t.masked[st.start:off])
	if m == nil {
		return "", span{}, false
	}
	return string(m[1]), st, true
}

// occurrences returns the offsets of name as a whole identifier in b.
func occurrences(b []byte, name string) []int {
	var out []int
	n := []byte(name)
	for from := 0; ; {
		i := bytes.Index(b[from:], n)
		if i < 0 {
			return out
		}
		i += from
		from = i + len(n)
		if i > 0 && isIdentByte(b[i-1]) || from < len(b) && isIdentByte(b[from]) {
			continue
		}
		out = append(out, i)
	}
}

func isIdentByte(c byte) bool {
	return c == '_' || c == '$' || (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}
