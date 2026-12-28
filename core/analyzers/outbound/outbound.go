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
	"bytes"
	"context"
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/nox-hq/nox/core/analyzers/upload"
	"github.com/nox-hq/nox/core/discovery"
	"github.com/nox-hq/nox/core/findings"
	"github.com/nox-hq/nox/core/lexctx"
	"github.com/nox-hq/nox/core/rules"
	"github.com/nox-hq/nox/core/source"
	"github.com/nox-hq/nox/core/srcfile"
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
	var files srcfile.Reader
	defer files.Close()
	for _, art := range artifacts {
		if err := ctx.Err(); err != nil {
			return fs, err
		}
		lang := lexctx.LangFromPath(art.Path)
		if calls[lang] == nil || skipped(art.Path, lang) {
			continue
		}
		content, err := files.Next(art.AbsPath)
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
	`[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*\.(?:get)?[A-Za-z_]*(?:[Uu]rl|URL|[Uu]ri)(?:\(\))?` +
	`|(?:source|feed|callback|webhook|target|remote|image|avatar|picture|photo|logo|asset|media|file|document|attachment|import|external|redirect|partner|ack|candidate|destination|hook|endpoint)` +
	`(?:Url|URL|Uri|_url|_uri)` + `)$`)

// urlKey is a request parameter's name that names a URL or its host: url,
// uri, callback_url, imageUrl, callback, redirect, target, endpoint, webhook,
// link, href, src, source, feed, image, host, proxy, location, next, in any
// case (#1368).
const urlKey = `(?:(?i:url|uri|callback|redirect|redirect_to|target|endpoint|webhook|link|href|src|source|feed|image|host|proxy|location|next)` +
	`|[A-Za-z]\w*_(?i:url|uri)|[a-z]\w*(?:Url|URL|Uri))`

// requestAccessor is the whole argument read from the request by a framework
// accessor, under a literal key that names a URL (#1335): Flask and Django
// request.args.get('url'), request.json['url'], request.get_json()['url'],
// a servlet's getParameter("url"), Express req.query['url']. Any other key
// (page, id) is not a URL. The accessor starts the expression: joined to a
// base, it only varies the path; followed by a suffix, the host is still
// the user's.
var requestAccessor = regexp.MustCompile(`^(?:` +
	`request\.(?:args|form|values|json|GET|POST|query_params|data|get_json\([^()]*\))` +
	`(?:\.get\(\s*(?:'` + urlKey + `'|"` + urlKey + `")\s*(?:,[^()]*)?\)|\[\s*(?:'` + urlKey + `'|"` + urlKey + `")\s*\])` +
	`|(?:request|req|httpRequest|servletRequest|httpServletRequest)\.getParameter\(\s*"` + urlKey + `"\s*\)` +
	`|req(?:uest)?\.(?:query|body|params)\[\s*(?:'` + urlKey + `'|"` + urlKey + `")\s*\]` +
	// The Host header names the host the request is for (#1373).
	`|request\.headers\.get\(\s*['"]` + hostHeader + `['"]\s*(?:,[^()]*)?\)|request\.headers\[\s*['"]` + hostHeader + `['"]\s*\]` +
	`|req(?:uest)?\.headers(?:\.host|\[\s*['"]` + hostHeader + `['"]\s*\])|req\.get\(\s*['"]` + hostHeader + `['"]\s*\)` +
	`|(?:request|req|httpRequest|servletRequest|httpServletRequest)\.getHeader\(\s*"` + hostHeader + `"\s*\)|request\.get_host\(\)` +
	`)`)

// hostHeader is a request header that names a host.
const hostHeader = `(?i:host|x-forwarded-host)`

// schemePrefix is a literal scheme put before a value, in a concatenation or
// an f-string: 'http://' + request.args.get('host'), f"https://{...}". What
// follows is the host, so the user's (#1368).
var (
	schemeConcat  = regexp.MustCompile(`^['"]https?://['"]\s*\+\s*`)
	fstringLead   = regexp.MustCompile(`^[fF]["'](?:https?://)?\{([^{}]*)\}`)
	templateLead  = regexp.MustCompile("^`(?:https?://)?\\$\\{([^{}]*)\\}")
	accessorByKey = regexp.MustCompile(`^request\.(?:args|form|values|json|GET|POST|query_params|data)\.get\(\s*([A-Z][A-Z0-9_]*)\s*(?:,[^()]*)?\)`)
)

// requestKeyed reports whether e reads the request under a key that names a
// URL: by a literal (requestAccessor), or by a constant the window binds to
// one (request.args.get(KEY) after KEY = 'url').
func requestKeyed(e, window string) bool {
	if requestAccessor.MatchString(e) {
		return true
	}
	if m := accessorByKey.FindStringSubmatch(e); m != nil {
		return regexp.MustCompile(`(?m)^\s*` + m[1] + `\s*=\s*['"]` + urlKey + `['"]\s*$`).MatchString(window)
	}
	return false
}

// destructuredFromRequest reports whether the local name was destructured
// from the request under a key that names a URL: const { url } = req.query.
func destructuredFromRequest(name, window string) bool {
	if !regexp.MustCompile(`^` + urlKey + `$`).MatchString(name) {
		return false
	}
	return regexp.MustCompile(`\{[^{}]*\b` + srcfile.Quote(name) + `\b[^{}]*\}\s*=\s*(?:await\s+)?req(?:uest)?\.(?:query|body|params)\b`).MatchString(window)
}

// wrapped is a URL expression wrapped in a conversion that does not change
// where it points: URI.create(x), new URL(x), x.trim().
var (
	wrappedCall  = regexp.MustCompile(`^(?:(?:java\.net\.)?URI\.create|(?:new\s+)?(?:java\.net\.)?(?:URL|URI))\s*\(([\s\S]*)\)$`)
	wrappedTrail = regexp.MustCompile(`\.(?:trim|strip|toString|toExternalForm|toASCIIString|toURI|toURL)\(\)$`)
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

// above is the 40 lines above a request and its own line: as written, and with
// comments and strings masked.
type above struct {
	text, code string
	forms      *formChecks
	at         int // where the expression is read
	start      int // where text begins in the file
	// next and nextCode are what follows: the request may go on in the next line.
	next, nextCode string
	// later: the value was only found below the place that reads it.
	later bool
}

// userURL reports whether the URL expression is one a user supplies: a
// record's or body's URL field, a variable named for one, a request-bound
// parameter (@RequestParam, @PathVariable, @QueryParam ...), or a local
// assigned from one of these in the window above (up to three hops).
func userURL(expr string, up above, depth int) bool {
	e, window := unwrap(expr), up.text
	if m := nullDefault.FindStringSubmatch(e); m != nil && depth < 3 {
		return userURL(m[1]+m[2], up, depth+1)
	}
	if up.forms.lang == lexctx.LangKotlin {
		e = nullSafe.Replace(e)
		if value, otherwise, ok := strings.Cut(e, "?:"); ok && depth < 3 {
			return userURL(value, up, depth+1) || userURL(otherwise, up, depth+1)
		}
	}
	if m := eitherOf.FindStringSubmatch(e); m != nil && depth < 3 {
		return (nothing[strings.TrimSpace(m[1])] || userURL(m[1], up, depth+1)) && (nothing[strings.TrimSpace(m[2])] || userURL(m[2], up, depth+1))
	}
	// target = validateUrl(webhook.getUrl()) is still the user's, if that only
	// looks at its form (#1417).
	if given, ok := up.forms.checkedValue(e); ok && depth < 3 {
		return userURL(given, up, depth+1)
	}
	if configured.MatchString(e) && !configRecord(e, up.code) {
		return false
	}
	if urlField.MatchString(e) || requestKeyed(e, window) || savedURL(e, up) {
		return true
	}
	// What follows a literal scheme, or leads an f-string or a template, is
	// the host: judged like the whole URL, through locals too (#1373).
	if lead, ok := hostLead(e); ok && depth < 3 {
		return userURL(lead, up, depth+1)
	}
	if depth >= 3 || !identRe.MatchString(e) {
		return false
	}
	if destructuredFromRequest(e, window) {
		return true
	}
	q := srcfile.Quote(e)
	if up.boundParameter(e) {
		return true
	}
	// The type is Kotlin's: val url: String = hook.url.
	as := regexp.MustCompile(`(?:^|[^\w$.])`+q+`(?:\s*:\s*[A-Z][\w.<>?]*)?\s*=\s*(?:\\\n\s*)?([^=;\n][^;\n]*)`).FindAllStringSubmatchIndex(up.code, -1)
	if len(as) == 0 {
		return false
	}
	last := as[len(as)-1]
	up.later = up.later || as[0][0] >= up.at
	for i := len(as) - 1; i >= 0; i-- {
		if as[i][0] < up.at { // not what the name holds later
			last = as[i]
			break
		}
	}
	if below := as[len(as)-1]; below[0] >= up.at && loopWord.MatchString(up.code[:up.at]) { // the next time round
		again := up
		if again.at = below[2]; userURL(window[below[2]:below[3]], again, depth+1) {
			return true
		}
	}
	up.at = last[2]
	return userURL(window[last[2]:last[3]], up, depth+1)
}

// loopWord begins a loop.
var loopWord = regexp.MustCompile(`\b(?:for|foreach|forEach|while|do|loop|until|each|map)\b`)

// requestAnnotation marks a parameter the framework fills from the request.
const requestAnnotation = `@(?:RequestParam|PathVariable|QueryValue|QueryParam|PathParam|FormParam|RequestHeader)\b(?:\s*\([^)]*\))?`

// boundParameter reports whether the last declaration of name above the request is a
// parameter filled from the request, of the method the request is in (#1425, #1440). A
// local of that name below it is another value, and so is a parameter, unless its method
// is handed the first one: furBall(url). A new value for the name is not another one.
func (up above) boundParameter(name string) bool {
	quoted := srcfile.Quote(name)
	pattern := `\b([\w.<>\[\]]+)\s+` + quoted + `\s*[=;,):]`
	if up.forms.lang == lexctx.LangKotlin {
		pattern = `\b(?:(?:val|var)\s+` + quoted + `\b|` + quoted + `\s*:\s*[A-Z])()`
	}
	decls := regexp.MustCompile(`(`+requestAnnotation+`\s+(?:@\w+(?:\s*\([^)]*\))?\s+)*(?:final\s+)?)?`+pattern).FindAllStringSubmatchIndex(up.code, -1)
	handed := false
	for i := len(decls) - 1; i >= 0; i-- {
		d := decls[i]
		if noType[up.code[d[4]:d[5]]] {
			continue // return url;
		}
		open := openBefore(up.code, d[0])
		if d[2] < 0 {
			if open < 0 || !handedTo(up.code, open, quoted) {
				return false
			}
			handed = true
			continue
		}
		return handed || open < 0 || stillOpen(up.code, open, name)
	}
	return false
}

// handedTo reports whether code calls the method whose parameters begin at open with the
// value of that name, or names the method for another to call: map(this::read).
func handedTo(code string, open int, quoted string) bool {
	method := lastName.FindString(code[:open])
	if method == "" {
		return false
	}
	calls := regexp.MustCompile(`::`+method+`\b|\b`+method+`\s*(\()[^;{}()]*\b`+quoted+`\b`).FindAllStringSubmatchIndex(code, -1)
	return slices.ContainsFunc(calls, func(m []int) bool { return m[2] != open })
}

var (
	lastName = regexp.MustCompile(`\w+$`)
	noType   = map[string]bool{"return": true, "throw": true, "else": true, "case": true, "new": true, "yield": true, "assert": true, "instanceof": true, "in": true}
	// nullSafe reads hook?.url!! like hook.url.
	nullSafe = strings.NewReplacer("?.", ".", "!!", "")
	// eitherOf is a choice between two values, whatever decides it.
	eitherOf = regexp.MustCompile(`^[^?"]*[^?"\s]\s*\?(` + choice + `):(` + choice + `)$`)
	nothing  = map[string]bool{`""`: true, "null": true}
)

// configured is a URL the operator sets, not a user: configuration, the
// environment, a base URL, a constant-style name, or the URL a connection
// already opened (http.getURL(), the base of a redirect).
var configured = regexp.MustCompile(`(?i:(?:^|\.)(?:config|settings|env|process\.env|properties|props|conf|options|cfg)\b|baseurl|base_url|api_?url|apiurl|^this\.|^self\.|^(?:http|conn|connection|urlConnection|con|response|resp)\.getURL\(\))|^[A-Z][A-Z0-9_]*$`)

// choice is one side of a ?: with no other ?: in it.
const choice = `(?:"[^"\n]*"|[^:?"])*`

// configRecord reports whether e is the URL of a user's record that is only
// called config: WebhookConfig config, passed to this method or taken from a
// list. Settings of the operator arrive as a field, or are passed to a
// constructor or a @Bean method.
func configRecord(e, window string) bool {
	name, field, ok := strings.Cut(e, ".")
	if !ok || !configName.MatchString(name) || configured.MatchString(field) {
		return false
	}
	const kind = `(?:Webhook|Hook|Callback|Feed|Subscription|Endpoint)\w*`
	decls := regexp.MustCompile(`\b`+kind+`\s+`+name+`\s*[,):]|[(,]\s*`+name+`\s*:\s*`+kind).FindAllStringIndex(window, -1)
	for _, d := range decls {
		at := d[0]
		if window[at] == '(' {
			at++
		}
		open := openBefore(window, at)
		if open < 0 || !stillOpen(window, open, e) {
			continue
		}
		header := window[strings.LastIndexAny(window[:open], ";{}")+1 : open]
		if !settingsHeader.MatchString(header) {
			return true
		}
	}
	return false
}

// stillOpen reports whether e, on the window's last line, is in the method or the
// loop whose header has its parenthesis at open.
func stillOpen(window string, open int, e string) bool {
	shut := closeParen(window, open)
	if shut < 0 {
		return true // the header itself holds the request
	}
	body := shut + strings.IndexAny(window[shut:]+";", ";{")
	if nextFun.MatchString(window[shut:body]) {
		return false // a Kotlin function written as an expression, over where the next one starts
	}
	if body == len(window) {
		return true // an expression, over the window's last line
	}
	if window[body] != '{' {
		return false
	}
	end := matchBrace(window, body)
	return end < 0 || end >= lineStart(window, len(window)) && strings.Contains(window[body:end], e)
}

var (
	// settingsHeader is a method that receives the operator's settings: a @Bean,
	// or a constructor, which has no return type.
	settingsHeader = regexp.MustCompile(`@Bean\b|(?:^|\n)\s*(?:(?:public|protected|private)\s+)?[A-Z]\w*\s*$|\bclass\s+\w+\s*$|\bconstructor\s*$`)
	nextFun        = regexp.MustCompile(`\bfun\s`)
	configName     = regexp.MustCompile(`^(?:config|cfg|conf|settings|properties|props|options)$`)
	// nullDefault gives a missing value a default: u == null ? "" : u.trim().
	nullDefault = regexp.MustCompile(`^[\w$.()]+\s*(?:==\s*null\s*\?` + choice + `:(` + choice + `)|!=\s*null\s*\?(` + choice + `):` + choice + `)$`)
)

// destinationCheck is a validation of the destination before the request.
//
// "origins" is not in it: an allowed-origins list is CORS configuration, which
// says who may call this server, not where it may call.
var destinationCheck = regexp.MustCompile(`(?i)(?:allow(?:ed)?|approved|trusted|permitted)_?(?:[a-z0-9]+_?){0,4}?(?:list|hosts?|domains?)\b|whitelist|is_?private|isPrivate|isLoopback|` +
	`isSiteLocal|isLinkLocal|isAnyLocal|is_global|ipaddress\.|validate_?(?:url|uri|webhook|callback|destination|target)|` +
	`assert_?safe|safe_?url|isSafeUrl|url_has_allowed_host_and_scheme|ssrf|block(?:ed)?_?(?:hosts?|ips?|ranges?)|deny_?list|private_?(?:ip|address|range)|` +
	// A set named only ALLOWED or TRUSTED (#1368).
	`\b(?-i:ALLOWED|TRUSTED|PERMITTED)\b`)

// prefixGuard is a prefix check whose literal ends the host with a slash:
// what follows can only be a path on that host (#1368). Without the slash,
// https://api.example.com.evil passes. It is read on the unmasked text, as
// the literal is the check; the match covers only the call's name, which is
// the same in the masked window.
var prefixGuard = regexp.MustCompile(`\b(?:startswith|startsWith|hasPrefix|HasPrefix|starts_with)\s*\((?:\s*[\w$.]+\s*,)?\s*['"]https?://[^'"/\s]+/`)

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
//
// The value is the one that is requested: a local reassigned after the check
// holds something the check never saw (#1327 review). And the check's result
// must decide something (used): a check computed and then ignored checks
// nothing.
//
// window holds the 40 lines above the request through the request's own
// line, with the request at [reqStart, reqEnd). A check counts only before
// the request ends (#1336): one after it, even on the same line, runs too
// late.
//
// A function in this file that looks only at the address's form checks no
// destination (#1417): weak is its name.
func checksDestination(window, raw, url string, reqStart, reqEnd int, forms *formChecks) (ok bool, weak string) {
	f := flowNames(url, window, reqStart)
	depth := parenDepths(window)
	checks := destinationCheck.FindAllStringIndex(window, -1)
	for _, m := range prefixGuard.FindAllStringIndex(raw, -1) {
		name := strings.IndexByte(raw[m[0]:m[1]], '(')
		checks = append(checks, []int{m[0], m[0] + name})
	}
	sort.Slice(checks, func(i, j int) bool { return checks[i][0] < checks[j][0] })
	for _, m := range checks {
		// allowed_hosts= inside a call is a keyword argument of that call,
		// not a declaration (#1341).
		if (m[0] >= reqEnd && !receiverHolds(window, m[0], reqStart)) || depth[m[0]] == 0 && declared.MatchString(window[m[1]:]) {
			continue
		}
		names := f.at(m[0])
		// In a loop, a value assigned by the request's own statement
		// (currentUrl = new URL(response.url(), location)) is checked here
		// on the next pass: a redirect loop checks each hop at its top. One
		// assigned before the request in the same pass reaches the request
		// unchecked (#1336). The window ends at the request's line, so an
		// assignment completing at or after the request is in its statement.
		for p, spans := range f {
			for _, sp := range spans {
				if !names[p] && sp.from > m[0] && sp.done >= reqEnd && sameLoop(window, m[0], sp.from) {
					names[p] = true
				}
			}
		}
		start, end := m[0], m[1]
		byKeyword := false
		ok := consults(window, start, end, names)
		if name := forms.calledAt(window, start); ok && name != "" {
			weak = name
			continue
		}
		for !ok {
			// A check passed whole to a call is that call:
			// new Set(ALLOWED_HOSTS).has(host), host in set(ALLOWED).
			ls, le, lifted := liftCall(window, start, end)
			if !lifted {
				// A check given as a keyword argument is the call it is
				// given to: host_ok(url, allowed_hosts=ALLOWED_HOSTS).
				ls, le, lifted = liftKeyword(window, start, end)
				byKeyword = lifted
			}
			if !lifted {
				break
			}
			start, end = ls, le
			ok = consults(window, start, end, names)
		}
		// A call lifted to by a keyword argument is a check only when
		// something decides on its result: called as a statement, it is as
		// likely log.info(..., allowed_hosts=ALLOWED_HOSTS, url=u) (#1343
		// review).
		if byKeyword && bareStatementCall(window, depth, start) {
			continue
		}
		if ok && used(window, depth, start, end, url, reqStart) {
			return true, ""
		}
	}
	return false, weak
}

// receiverHolds reports whether the check at start is called on an
// expression that holds position at: in
// InetAddress.getByName(URI.create(url).getHost()).isSiteLocalAddress(),
// URI.create(url) feeds the check rather than running before it.
func receiverHolds(w string, start, at int) bool {
	if start == 0 || w[start-1] != '.' {
		return false
	}
	recv := exprBefore(w, start-1)
	return at >= start-1-len(recv) && at < start
}

// sameLoop reports whether b lies in the body of a for, while or do loop
// whose body also holds a.
func sameLoop(w string, a, b int) bool {
	for o := enclosingBrace(w, a); o >= 0; o = enclosingBrace(w, o) {
		if !loopHeader.MatchString(blockHeader(w, o)) {
			continue
		}
		c := matchBrace(w, o)
		if c < 0 {
			c = len(w) // the window ends inside the loop
		}
		return c > b && b > o
	}
	return false
}

var loopHeader = regexp.MustCompile(`^(?:for|while|do|foreach|loop)\b`)

// enclosingBrace is the unclosed { before i, or -1.
func enclosingBrace(w string, i int) int {
	depth := 0
	for j := i - 1; j >= 0; j-- {
		switch w[j] {
		case '}':
			depth++
		case '{':
			if depth == 0 {
				return j
			}
			depth--
		}
	}
	return -1
}

// matchBrace is the } closing the { at o, or -1.
func matchBrace(w string, o int) int {
	depth := 0
	for j := o; j < len(w); j++ {
		switch w[j] {
		case '{':
			depth++
		case '}':
			depth--
			if depth == 0 {
				return j
			}
		}
	}
	return -1
}

// blockHeader is the statement text before the { at o: for (…; …; …).
func blockHeader(w string, o int) string {
	depth := 0
	j := o - 1
	for ; j >= 0; j-- {
		c := w[j]
		stop := false
		switch {
		case c == ')' || c == ']':
			depth++
		case (c == '(' || c == '[') && depth > 0:
			depth--
		case depth == 0 && strings.IndexByte(";{}", c) >= 0:
			stop = true
		}
		if stop {
			break
		}
	}
	return strings.TrimSpace(w[j+1 : o])
}

// liftCall widens a check that is the whole argument of a call to that call:
// ALLOWED_HOSTS in new Set(ALLOWED_HOSTS) becomes new Set(ALLOWED_HOSTS).
func liftCall(w string, start, end int) (from, to int, ok bool) {
	j := end
	for j < len(w) && (w[j] == ' ' || w[j] == '\t') {
		j++
	}
	i := start
	for i > 0 && (w[i-1] == ' ' || w[i-1] == '\t') {
		i--
	}
	if j >= len(w) || w[j] != ')' || i == 0 || w[i-1] != '(' {
		return 0, 0, false
	}
	callee := exprBefore(w, i-1)
	if callee == "" || notCallee[callee] {
		return 0, 0, false
	}
	return i - 1 - len(callee), j + 1, true
}

// liftKeyword widens a check that is, or is the value of, a keyword argument
// to the call it is passed to, returning the callee's name: in
// url_ok(hook.url, allowed_hosts=settings.ALLOWED_HOSTS), url_ok is what
// consults hook.url.
func liftKeyword(w string, start, end int) (from, to int, ok bool) {
	open := openBefore(w, start)
	if open <= 0 || w[open] != '(' {
		return 0, 0, false
	}
	// The argument holding the check: from the last top-level comma (or the
	// parenthesis) before it.
	argStart, d := open+1, 0
	for j := open + 1; j < start; j++ {
		switch w[j] {
		case '(', '[', '{':
			d++
		case ')', ']', '}':
			d--
		case ',':
			if d == 0 {
				argStart = j + 1
			}
		}
	}
	if !keywordArg.MatchString(w[argStart:]) {
		return 0, 0, false
	}
	callee := exprBefore(w, open)
	if callee == "" || notCallee[callee] {
		return 0, 0, false
	}
	return open - len(callee), open, true
}

// bareStatementCall reports whether the call whose callee starts at start is
// a whole statement, its result unused.
func bareStatementCall(w string, depth []int, start int) bool {
	return bareCall.MatchString(strings.TrimSpace(w[stmtStart(w, depth, start):start]))
}

// keywordArg is an argument written name=value (not name == value).
var keywordArg = regexp.MustCompile(`^\s*[A-Za-z_]\w*\s*=[^=]`)

// notCallee are words before a parenthesis that are not a call.
var notCallee = map[string]bool{"if": true, "while": true, "for": true, "switch": true, "return": true, "not": true, "and": true, "or": true, "elif": true, "assert": true}

// parenDepths is the (…)/[…] nesting before each byte of w, counted afresh
// inside each {…} block: a handler body passed to app.get(…, (req, res) =>
// { … }) is a sequence of statements, not one argument. A brace itself is at
// depth 0, since it always bounds a statement.
func parenDepths(w string) []int {
	d := make([]int, len(w)+1)
	n := 0
	var outer []int
	for i := 0; i < len(w); i++ {
		d[i] = n
		switch w[i] {
		case '(', '[':
			n++
		case ')', ']':
			if n > 0 {
				n--
			}
		case '{':
			outer = append(outer, n)
			d[i], n = 0, 0
		case '}':
			d[i], n = 0, 0
			if k := len(outer); k > 0 {
				n, outer = outer[k-1], outer[:k-1]
			}
		}
	}
	d[len(w)] = n
	return d
}

// stmtStart and stmtEnd bound the statement holding position i: a ;, {, }
// or line break outside any parenthesis. Braces the statement goes on after
// are part of it: x not in {'a'} or y (#1425).
func stmtStart(w string, depth []int, i int) int {
	for j := i - 1; j >= 0; j-- {
		if w[j] == '}' && goesOn.MatchString(w[j+1:]) {
			if open := enclosingBrace(w, j); open >= 0 {
				j = open
				continue
			}
		}
		if strings.IndexByte(";{}\n", w[j]) >= 0 && depth[j] == 0 {
			return j + 1
		}
	}
	return 0
}

// goesOn is what only an expression has after its closing brace, never a block.
var goesOn = regexp.MustCompile(`^\s*(?:[!=]=|[)\],.|&\[]|(?:or|and)\b)`)

func stmtEnd(w string, depth []int, i int) int {
	for j := i; j < len(w); j++ {
		if strings.IndexByte(";{}\n", w[j]) >= 0 && depth[j] == 0 {
			return j
		}
	}
	return len(w)
}

var (
	// ternary follows a check whose result picks a ternary's branch.
	ternary = regexp.MustCompile(`^[^;]*?\?[^?.]`)
	// shortCircuit follows a check whose result short-circuits into a
	// throw, return or abort.
	shortCircuit = regexp.MustCompile(`^[^;]*?(?:&&|\|\||\bor\b|\band\b)\s*(?:throw|return|raise|abort|panic|reject|next\()`)
	// decides is either.
	decides = regexp.MustCompile(ternary.String() + `|` + shortCircuit.String())
	// predicate is a check named for the answer it returns (isPrivate,
	// is_private, hasHost, allowed, Django's url_has_allowed_host_and_scheme):
	// called on its own and ignored, it decides
	// nothing. A check named for an action (validateUrl, assert_safe,
	// checkSsrfHttpUrl) is called for the exception it throws.
	predicate = regexp.MustCompile(`^(?:is|has|can|should|allowed|allows|contains|includes|matches)(?:[A-Z_0-9]|$)|^url_has_`)
	bareCall  = regexp.MustCompile(`^(?:await\b\s*)?(?:[\w$]+\.)*$`)
	// assignedTo is a statement that stores the check's result.
	assignedTo = regexp.MustCompile(`^(?:(?:const|let|var|final|val|auto|bool|boolean)\s+)?([A-Za-z_$][\w$]*)\s*(?::[^=]*)?:?=(?:[^=]|$)`)
)

// used reports whether the result of the check at [start, end) decides
// something: it heads or is the condition of a guard, picks a ternary's
// branch, short-circuits into a throw or return, is a validator called for
// its throw, or is stored in a local that a later guard tests.
// guardOperand reports whether a check that follows head (its statement up
// to the check) is what a guard decides on: the condition of an if or while
// that is still open, or the value of a return, throw, raise, assert or
// require, and not an argument of some other call. In
// `if (DEBUG) console.log(isPrivate(u))` the if's condition is DEBUG, and
// the check only feeds a log line (#1336).
func guardOperand(head string) bool {
	m := guardKeyword.FindStringSubmatchIndex(head)
	if m == nil {
		return false
	}
	rest := head[m[1]:]
	switch head[m[2]:m[3]] {
	case "if", "elif", "elsif", "unless", "while", "until":
		t := strings.TrimLeft(rest, " \t")
		if strings.HasPrefix(t, "(") {
			if shut := closeParen(t, 0); shut >= 0 && !moreCondition.MatchString(strings.TrimLeft(t[shut+1:], " \t\r\n")) {
				return false // the condition closed before the check
			}
		} else if colonAtTopLevel(t) {
			return false // python: the check is in the body after "cond:"
		}
	}
	return !inOtherCall(rest)
}

// guardDecides reports whether the check at at, after head (its statement up
// to it), is a guard's operand that decides the request at reqStart. The
// value of return, throw or raise leaves the function, and nothing after it
// in its block runs: it decides only a request in its own statement
// (return ok(u) ? fetch(u) : null), never one after it (#1344).
// if (x) { return isPrivate(u); } fetch(u) requests u unchecked when x is
// false.
func guardDecides(w string, depth []int, head string, at, reqStart int) bool {
	if !guardOperand(head) {
		return false
	}
	m := guardKeyword.FindStringSubmatchIndex(head)
	keyword := head[m[2]:m[3]]
	if branchKeywords[keyword] {
		// One that only logs checks nothing (#1373).
		return reqStart < at || branchDecides(w, depth, at-len(head)+m[3], reqStart)
	}
	if !exitKeywords[keyword] {
		return true
	}
	return reqStart >= stmtStart(w, depth, at) && reqStart < stmtEnd(w, depth, at)
}

// branchKeywords open a branch whose body runs only on one outcome.
var branchKeywords = map[string]bool{"if": true, "elif": true, "elsif": true, "unless": true}

// exitKeywords leave the function with their operand.
var exitKeywords = map[string]bool{"return": true, "throw": true, "raise": true}

var guardKeyword = regexp.MustCompile(`^\s*(?:\}\s*)?(?:else\s+)?(if|elif|elsif|unless|while|until|return|throw|raise|assert|require|guard|abort|panic|invariant)\b`)

// inOtherCall reports whether text ends inside an unclosed call's argument
// list: log(, format(. any( and all( are tests of their own and count as
// part of the condition, as do bool( and Boolean(.
func inOtherCall(text string) bool {
	var open []bool // true for a call's parenthesis
	for i := 0; i < len(text); i++ {
		switch text[i] {
		case '(':
			j := i
			for j > 0 && (text[j-1] == ' ' || text[j-1] == '\t') {
				j--
			}
			k := j
			for k > 0 && isIdentByte(text[k-1]) {
				k--
			}
			callee := text[k:j]
			isCall := j > 0 && (isIdentByte(text[j-1]) || text[j-1] == ')' || text[j-1] == ']') && !conditionCallee[callee]
			open = append(open, isCall)
		case ')':
			if len(open) > 0 {
				open = open[:len(open)-1]
			}
		}
	}
	for _, c := range open {
		if c {
			return true
		}
	}
	return false
}

// conditionCallee are words before a parenthesis that keep a check part of
// the condition: keywords, and boolean combinators.
var conditionCallee = map[string]bool{
	"if": true, "elif": true, "while": true, "return": true, "not": true, "and": true, "or": true,
	"any": true, "all": true, "bool": true, "Boolean": true, "require": true, "assert": true, "invariant": true,
}

// colonAtTopLevel reports whether s holds a ':' outside any bracket.
func colonAtTopLevel(s string) bool {
	d := 0
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '(', '[', '{':
			d++
		case ')', ']', '}':
			if d > 0 {
				d--
			}
		case ':':
			if d == 0 {
				return true
			}
		}
	}
	return false
}

func used(w string, depth []int, start, end int, requested string, reqStart int) bool {
	raw := w[stmtStart(w, depth, start):start]
	head := strings.TrimSpace(raw)
	tail := w[end:stmtEnd(w, depth, end)]
	if guardDecides(w, depth, raw, start, reqStart) || !inOtherCall(raw) && shortCircuit.MatchString(tail) {
		return true
	}
	if !inOtherCall(raw) && ternary.MatchString(tail) {
		// A ternary stored in a local decides that local's value: it checks
		// the request only if the local is what is requested, or a later
		// guard tests it (#1341). const target = ok(u) ? u : FALLBACK;
		// fetch(u) requests u unchecked.
		// A request in one of the ternary's own branches is decided by it:
		// const r = ok(u) ? await fetch(u) : null (#1343 review).
		m := assignedTo.FindStringSubmatch(head)
		if len(m) < 2 || mentionsPath(requested, map[string]bool{m[1]: true}) || reqStart > end && reqStart < stmtEnd(w, depth, end) {
			return true
		}
	}
	// A statement that is only the call: the check's whole name is the
	// callee, and it is not a predicate.
	idStart, idEnd := start, end
	for idStart > 0 && isIdentByte(w[idStart-1]) {
		idStart--
	}
	for idEnd < len(w) && isIdentByte(w[idEnd]) {
		idEnd++
	}
	callHead := strings.TrimSpace(w[stmtStart(w, depth, idStart):idStart])
	if bareCall.MatchString(callHead) && strings.HasPrefix(strings.TrimLeft(w[idEnd:], " \t"), "(") && !predicate.MatchString(w[idStart:idEnd]) {
		return true
	}
	m := assignedTo.FindStringSubmatch(head)
	if m == nil {
		return false
	}
	re := regexp.MustCompile(`(?:^|[^\w$.])` + srcfile.Quote(m[1]) + `\b`)
	from := stmtEnd(w, depth, end)
	for _, loc := range re.FindAllStringIndex(w[from:], -1) {
		at := from + loc[1] - len(m[1])
		h := w[stmtStart(w, depth, at):at]
		if guardDecides(w, depth, h, at, reqStart) || !inOtherCall(h) && decides.MatchString(w[at+len(m[1]):stmtEnd(w, depth, at)]) {
			return true
		}
	}
	return false
}

var (
	// checkCall continues a check's name into the call that consults it:
	// .includes(, .has(, (, .ip_address(, Address(.
	checkCall = regexp.MustCompile(`^[\w$.]*\s*\(`)
	// membership is `x in`/`x not in` right before the check (Python), which
	// may end an access path: host not in self.allowed_hosts.
	membership = regexp.MustCompile(`\s(?:not\s+)?in\s+[\w$.]*$`)
	// forTarget is a generator's loop variable: any(... for d in ALLOWED).
	forTarget = regexp.MustCompile(`\bfor\s+$`)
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
		left := exprBefore(window, at)
		if mentionsPath(left, names) {
			return true
		}
		// for d in ALLOWED_DOMAINS: d is the loop variable, and what is
		// checked is the generator's body, host.endswith(d).
		lstart := at - len(left)
		if forTarget.MatchString(window[lineStart(window, lstart):lstart]) {
			if open := openBefore(window, lstart); open >= 0 && mentionsPath(window[open+1:lstart], names) {
				return true
			}
		}
	}
	return false
}

// openBefore is the unclosed ( or [ that encloses position i, or -1.
func openBefore(s string, i int) int {
	depth := 0
	for j := i - 1; j >= 0; j-- {
		switch s[j] {
		case ')', ']':
			depth++
		case '(', '[':
			if depth == 0 {
				return j
			}
			depth--
		}
	}
	return -1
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
//
// Each name holds the requested value only over a span of the window: from
// the assignment that gives it that value to the next one, so a check of an
// alias before it is reassigned does not check what is requested (#1327
// review). A path no statement assigns holds it throughout.
func flowNames(url, window string, reqAt int) flow {
	type assign struct {
		lhs, rhs string
		at, done int
	}
	var as []assign
	for _, a := range flowAssign.FindAllStringSubmatchIndex(window, -1) {
		as = append(as, assign{window[a[2]:a[3]], window[a[4]:a[5]], a[2], a[5]})
	}
	// span is the stretch over which lhs keeps the value it is given at from.
	span := func(name string, from, done int) flowSpan {
		to := len(window)
		for _, a := range as {
			if a.lhs == name && a.at > from {
				to = a.at
				break
			}
		}
		return flowSpan{from, to, done}
	}
	f := flow{}
	type want struct {
		path string
		at   int // the value the path holds here flows to the request
	}
	var work []want
	push := func(expr string, at int) {
		ps := map[string]bool{}
		addPaths(ps, expr)
		// A method called on a value derives from it: the value of
		// imageUrl.replace(a, b) is imageUrl's, transformed.
		for _, loc := range flowPath.FindAllStringIndex(expr, -1) {
			p := expr[loc[0]:loc[1]]
			i := strings.LastIndexByte(p, '.')
			if i <= 0 || !strings.HasPrefix(strings.TrimLeft(expr[loc[1]:], " \t"), "(") {
				continue
			}
			// Not a receiver that names no particular value: the value of
			// request.args.get('url') is not all of request.args.
			recv := p[:i]
			if flowStop[recv[strings.LastIndexByte(recv, '.')+1:]] {
				continue
			}
			ps[recv] = true
		}
		for p := range ps {
			work = append(work, want{p, at})
		}
	}
	push(url, reqAt)
	seen := map[want]bool{}
	for len(work) > 0 {
		w := work[0]
		work = work[1:]
		if seen[w] {
			continue
		}
		seen[w] = true
		last := -1
		for i, a := range as {
			if a.lhs == w.path && a.at < w.at {
				last = i
			}
		}
		if last < 0 {
			f.add(w.path, flowSpan{0, len(window), 0})
			continue
		}
		f.add(w.path, span(w.path, as[last].at, as[last].done))
		push(as[last].rhs, as[last].at)
	}
	// Locals derived from a value while it flows: host = new URL(url).host.
	for round := 0; round < 4; round++ {
		grew := false
		for _, a := range as {
			if mentionsPath(a.rhs, f.at(a.at)) && !f.has(a.lhs, a.at) {
				f.add(a.lhs, span(a.lhs, a.at, a.done))
				grew = true
			}
		}
		if !grew {
			break
		}
	}
	return f
}

// flowSpan is a stretch [from, to) of the window.
type flowSpan struct{ from, to, done int }

// flow holds, for each access path, the spans over which it holds the
// requested value.
type flow map[string][]flowSpan

func (f flow) add(p string, s flowSpan) {
	for _, x := range f[p] {
		if x == s {
			return
		}
	}
	f[p] = append(f[p], s)
}

func (f flow) has(p string, at int) bool {
	for _, s := range f[p] {
		if s.from <= at && at < s.to {
			return true
		}
	}
	return false
}

// at is the paths holding the requested value at position i.
func (f flow) at(i int) map[string]bool {
	out := map[string]bool{}
	for p := range f {
		if f.has(p, i) {
			out[p] = true
		}
	}
	return out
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
		if strings.HasPrefix(rest, "(") && p[0] >= 'A' && p[0] <= 'Z' {
			// URI.create( -- a static call; its arguments are the values.
			// As a path it would match every URI.create(...) in the window,
			// so a check of another URL would count (#1341).
			continue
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
	// parse marks a call that builds a URL rather than requesting it
	// (URI.create, new URL). Stored in a local that a later request uses,
	// it is judged there, after any check of the local (#1341).
	parse bool
}

// find returns the calls in mask, each from its name to its opening parenthesis.
// A pattern may take in the byte before the name. That may be the end
// of the line above, and a request belongs to its own line (#1515).
func (c callSpec) find(mask []byte) [][]int {
	found := c.re.FindAllIndex(mask, -1)
	for _, m := range found {
		if !isIdentByte(mask[m[0]]) {
			m[0]++
		}
	}
	return found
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
	lexctx.LangKotlin: append([]callSpec{{re: regexp.MustCompile(`(?:^|[^\w$.])(?:java\.net\.)?URL\s*\(`), parse: true}}, javaCalls...),
}

var javaCalls = []callSpec{
	{re: regexp.MustCompile(`\.uri\s*\(`)},
	{re: regexp.MustCompile(`\bURI\.create\s*\(`), parse: true},
	{re: regexp.MustCompile(`\bnew\s+URL\s*\(`), parse: true},
	{re: regexp.MustCompile(`\b(?:restTemplate|RT|rest|template)\.(?:getForObject|getForEntity|postForObject|postForEntity|exchange|put|delete)\s*(?:<[^()]{0,200}>\s*)?\(`)},
	{re: regexp.MustCompile(`\.target\s*\(`)},
	// OkHttp: new Request.Builder().header(…).url(u).
	{re: regexp.MustCompile(`\bRequest\.Builder\s*\(\s*\)(?:\s*\.\w+\s*\((?:[^()]|\((?:[^()]|\([^()]*\))*\))*\))*\s*\.url\s*\(`)},
	{re: regexp.MustCompile(`\bHttpRequest\.(?:GET|POST|PUT|DELETE)\s*\(`)},
	{re: regexp.MustCompile(`\bHttpRequest\.newBuilder\s*\(`)},
}

// parsedInto is the local a URL built at at is stored in: the name in
// `URI uri = URI.create(url)` or `u = new URL(url)`.
var parsedInto = regexp.MustCompile(`(?:^|[\s;{}(])(?:final\s+)?(?:[\w.<>\[\]]+\s+)?([A-Za-z_$][\w$]*)\s*=\s*$`)

// requests are the calls in a file that request a URL. The file is searched for
// them once, when a parsed URL first asks for one that follows it.
type requests struct {
	mask  []byte
	text  string
	specs []callSpec
	forms *formChecks
	code  string // mask
	all   []request
}

// request is a call at at that is given url.
type request struct {
	at       int
	url      string
	from, to int // of url
}

// requestedLater reports whether the URL built by the parse call at
// [at, end] is stored in a local that a later request in its block is given:
// that request is the one judged, with any check of the local before it.
func (r *requests) requestedLater(at, end int) bool {
	mask := r.mask
	ls := bytes.LastIndexAny(mask[:at], ";{}\n") + 1
	m := parsedInto.FindStringSubmatch(string(mask[ls:at]))
	if m == nil {
		return false
	}
	local := regexp.MustCompile(`(?:^|[^\w$.])` + srcfile.Quote(m[1]) + `\b`)
	// Only the block the parse is in: a local declared there is scoped to
	// it, and the same name in another method is another variable (#1343
	// review). A reassignment of a local declared further out errs toward
	// keeping the parse as the finding.
	r.read()
	limit := len(mask)
	if o := enclosingBrace(r.code, at); o >= 0 {
		if c := matchBrace(r.code, o); c > end {
			limit = c
		}
	}
	checked := false
	for _, q := range r.all[sort.Search(len(r.all), func(i int) bool { return r.all[i].at > end }):] {
		if q.at >= limit {
			break
		}
		if !local.MatchString(q.url) {
			continue
		}
		if userURL(q.url, linesAbove(r.mask, r.text, q.at, r.forms), 0) {
			return true // that request is the one to judge
		}
		// It is given something made of the URL: the parse stays the finding,
		// unless the URL is checked before each such request (#1425).
		w, start, end := requestWindow(r.mask, q.at, q.to)
		if ok, _ := checksDestination(w, r.text[q.at-start:q.at-start+len(w)], unwrap(q.url), start, end, r.forms); !ok {
			return false
		}
		checked = true
	}
	return checked
}

// partRequested reports whether a part of the URL built at [at, end], such as its path, is
// kept in a local that a later request of its block is given as the whole address,
// unchecked (#1440).
func (r *requests) partRequested(at, end int) bool {
	m := parsedInto.FindStringSubmatch(string(r.mask[bytes.LastIndexAny(r.mask[:at], ";{}\n")+1 : at]))
	if m == nil {
		return false
	}
	r.read()
	limit := len(r.mask)
	if o := enclosingBrace(r.code, at); o >= 0 {
		if c := matchBrace(r.code, o); c > end {
			limit = c
		}
	}
	for _, q := range r.all[sort.Search(len(r.all), func(i int) bool { return r.all[i].at > end }):] {
		if q.at >= limit {
			break
		}
		if unwrap(q.url) != m[1] {
			continue
		}
		w, start, stop := requestWindow(r.mask, q.at, q.to)
		if ok, _ := checksDestination(w, r.text[q.at-start:q.at-start+len(w)], m[1], start, stop, r.forms); !ok {
			return true
		}
	}
	return false
}

func (r *requests) read() {
	if r.code != "" {
		return
	}
	r.code = string(r.mask)
	for _, sp := range r.specs {
		if sp.parse {
			continue
		}
		for _, m := range sp.find(r.mask) {
			shut := matchClose(r.mask, m[1]-1)
			if shut < 0 {
				continue
			}
			if args := splitTop(r.mask, r.text, m[1], shut); len(args) > sp.arg {
				from := m[1]
				for _, a := range args[:sp.arg] {
					from += len(a) + 1
				}
				r.all = append(r.all, request{m[0], args[sp.arg], from, from + len(args[sp.arg])})
			}
		}
	}
	sort.Slice(r.all, func(i, j int) bool { return r.all[i].at < r.all[j].at })
}

// inURL reports whether at is in what a request is given as its URL.
func (r *requests) inURL(at int) bool {
	r.read()
	for i := sort.Search(len(r.all), func(i int) bool { return r.all[i].at > at }) - 1; i >= 0; i-- {
		if q := r.all[i]; at >= q.from && at < q.to {
			return true
		} else if at-q.from > matchLimit {
			return false // no call reaches further
		}
	}
	return false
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
	forms := &formChecks{lang: lang, mask: mask, text: text}
	later := &requests{mask: mask, text: text, specs: specs, forms: forms}
	var out []findings.Finding
	for _, sp := range specs {
		for _, m := range sp.find(mask) {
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
			if sp.parse && (later.requestedLater(m[0], end) || !later.inURL(m[0]) && readForHost(mask, end) && !later.partRequested(m[0], end) || later.notRequested(m[0], end)) {
				continue
			}
			if !userURL(url, linesAbove(mask, text, m[0], forms), 0) {
				continue
			}
			w, reqStart, reqEnd := requestWindow(mask, m[0], end)
			raw := text[m[0]-reqStart : m[0]-reqStart+len(w)]
			checked, weak := checksDestination(w, raw, unwrap(url), reqStart, reqEnd, forms)
			if checked {
				continue
			}
			if fixedHost(lang, mask, text, m[0], end, unwrap(url)) {
				continue
			}
			line := lexctx.LineForOffset(content, open) // of a chain over lines, where its URL stands
			if seen[line] {
				continue
			}
			seen[line] = true
			why := " is requested with no allowlist or private-address check before it"
			if weak != "" {
				why = " is requested, and " + weak + " only checks the form of the address, not where it leads"
			}
			out = append(out, findings.Finding{
				RuleID:     RuleID,
				Severity:   findings.SeverityHigh,
				Confidence: findings.ConfidenceMedium,
				Message:    "Server-side request to a URL a user controls: " + url + why + ", so the server can be made to call internal addresses (CWE-918)",
				Location:   findings.Location{FilePath: path, StartLine: line, EndLine: line},
				Metadata:   map[string]string{"cwe": "CWE-918", "language": lang.String(), "url_expression": url},
			})
		}
	}
	return out
}

// requestWindow is the masked text a check is looked for in, for the request
// at [at, closeAt]: the 40 lines above it through its own line, with the
// request's bounds in it.
func requestWindow(mask []byte, at, closeAt int) (w string, reqStart, reqEnd int) {
	text := string(mask)
	w = windowAbove(text, at, 40)
	lineEnd := at + strings.IndexByte(text[at:], '\n')
	if lineEnd < at {
		lineEnd = len(text)
	}
	start := lineEnd - len(w)
	return w, at - start, closeAt + 1 - start
}

func linesAbove(mask []byte, text string, at int, forms *formChecks) above {
	w := windowAbove(text, at, 40)
	end := len(text)
	if i := strings.IndexByte(text[at:], '\n'); i >= 0 {
		end = at + i
	}
	stop := min(len(text), end+1000)
	return above{text: w, code: string(mask[end-len(w) : end]), forms: forms, at: at - (end - len(w)), start: end - len(w), next: text[end:stop], nextCode: string(mask[end:stop])}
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

// matchLimit is how long a call may be.
const matchLimit = 4000

func matchClose(mask []byte, open int) int {
	depth := 0
	for i := open; i < len(mask) && i < open+matchLimit; i++ {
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

// hostRead is a parsed URL of which one part is read.
var hostRead = regexp.MustCompile(`^\s*\.\s*(?:getHost|getAuthority|getScheme|getPort|getProtocol|getPath)\s*\(`)

// readForHost reports whether the parse call closing at end is read only for
// a part, as its host: URI.create(u).getHost() feeds a check, it requests nothing
// (#1368).
func readForHost(mask []byte, end int) bool {
	return hostRead.Match(mask[end+1:])
}

// hostLead is the operand that names the host after a literal scheme
// ('http://' + h + '/x'), or that leads an f-string or a template literal
// (f"{h}/x", `http://${h}/x`).
func hostLead(e string) (string, bool) {
	if m := fstringLead.FindStringSubmatch(e); m != nil {
		return strings.TrimSpace(m[1]), true
	}
	if m := templateLead.FindStringSubmatch(e); m != nil {
		return strings.TrimSpace(m[1]), true
	}
	loc := schemeConcat.FindStringIndex(e)
	if loc == nil {
		return "", false
	}
	rest := e[loc[1]:]
	depth := 0
	for i := 0; i < len(rest); i++ {
		switch rest[i] {
		case '(', '[':
			depth++
		case ')', ']':
			depth--
		case '+':
			if depth == 0 {
				return strings.TrimSpace(rest[:i]), true
			}
		}
	}
	return strings.TrimSpace(rest), true
}
