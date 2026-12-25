package appconfig

import (
	"bytes"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/nox-hq/nox/core/findings"
	"github.com/nox-hq/nox/core/internal/workcount"
	"github.com/nox-hq/nox/core/lexctx"
	"github.com/nox-hq/nox/core/source"
	"github.com/nox-hq/nox/core/srcfile"
)

// RuleIdentityCookie is APPCFG-015, a cookie that states who its holder is
// (CWE-565).
//
// THE PROPOSITION. A response sets a cookie whose value is a role, a user's
// identifier, or an organisation together with either, in a form anyone can
// read and rewrite: as it is, joined with a separator, in JSON, in Base64. The
// browser holds the cookie, so whoever holds the browser edits it, and a
// server that reads it back believes the edit.
//
// THE VALUE is followed from the call through the locals of the same function,
// string building and plain encoders. It is not claimed when
//   - any name on the way says it is protected or opaque: sign, hmac, seal,
//     encrypt, protect, jwt, token, hash, uuid, random, nonce;
//   - a call this rule does not know takes the identity as an argument
//     (`store.open(role)` answers a reference, not the role);
//   - `dumps`, `encode` or the like is called on an object that is a signer
//     (a URLSafeSerializer, a Fernet) or that the file does not place;
//   - the framework signs or encrypts it: `signed: true`, Rails' signed and
//     encrypted jars, Rust's PrivateCookieJar and SignedCookieJar, AdonisJS,
//     and Koa, which signs whenever the application has keys.
//
// AN ORGANISATION ALONE is a selection ("the workspace I last opened") that a
// server usually checks against the user's memberships, and a user name in a
// cookie named for remembering it fills in a sign-in form: neither is claimed.
//
// Read in JavaScript/TypeScript, Python, Java, Kotlin, Scala, Go, C#, PHP,
// Ruby, Rust and Swift, and in a Set-Cookie value written out as a string.
// KNOWN FALSE NEGATIVES: a value built in another function or assigned in a
// branch that has closed, and an identity under a name of the project's own.
// KNOWN FALSE POSITIVE: cookie options imported from another file that say
// signed: true. Most options objects do not, so an unseen one is no excuse.
const RuleIdentityCookie = "APPCFG-015"

var identityCookieRules = []rule{{
	id: RuleIdentityCookie, cwe: "CWE-565", severity: findings.SeverityMedium, confidence: findings.ConfidenceMedium,
	message:     "Cookie states the user's identity or role in a form the user can change",
	description: "Cookie whose value is a role, a user identifier, or an organisation together with either, unsigned: plain text, joined with a separator, JSON or Base64, in JavaScript/TypeScript, Python, Java, Kotlin, Scala, Go, C#, PHP, Ruby, Rust and Swift, or in a Set-Cookie value written out as a string",
	remediation: "Keep the role and the identity on the server, in the session, and put only an opaque session id in the cookie. If the cookie must carry them, sign it and check the signature before reading it: Express res.cookie(name, v, { signed: true }) with req.signedCookies, Django set_signed_cookie, itsdangerous, Rails cookies.encrypted, ASP.NET Core IDataProtector, an HMAC in Java, Go and PHP. Base64 is not protection. Whatever the cookie says, check the user's own role and membership on each request.",
	tags:        []string{"cookie", "authorization", "owasp-a01"},
	references:  []string{"https://owasp.org/Top10/A01_2021-Broken_Access_Control/"},
}}

// identityCookieExtraExt are languages no other APPCFG rule reads.
var identityCookieExtraExt = map[string]lexctx.Lang{".scala": lexctx.LangScala, ".rs": lexctx.LangRust, ".swift": lexctx.LangSwift}

const (
	maxCookieWrites = 200  // per file
	maxCookieCall   = 4000 // bytes of one call's arguments
	cookieLookback  = 5000 // bytes searched for a local's assignment
	maxCookieExpr   = 1500 // bytes of one assigned expression
	maxCookieHops   = 4    // locals followed in a row
)

// cookieArgs is where a call's name and value stand among its arguments.
type cookieArgs struct {
	re          *regexp.Regexp // ends at the opening parenthesis
	name, value int
	minArgs     int
}

var (
	scalaKotlinCookie = regexp.MustCompile(`(?:^|[^.\w])Cookie\s*\(`)
	idCookieCalls     = map[lexctx.Lang][]cookieArgs{
		lexctx.LangJavaScript: {{jsCookieCall, 0, 1, 1}, {jsCookiesSet, 0, 1, 1}},
		lexctx.LangPython:     {{pyCookieCall, 0, 1, 2}},
		lexctx.LangJava:       jvmCookieCalls,
		lexctx.LangKotlin: append([]cookieArgs{
			{scalaKotlinCookie, 0, 1, 2},
			{regexp.MustCompile(`\bresponse\s*\.\s*cookies\s*\.\s*append\s*\(`), 0, 1, 2},
		}, jvmCookieCalls...),
		lexctx.LangScala: append([]cookieArgs{{scalaKotlinCookie, 0, 1, 2}}, jvmCookieCalls...),
		// gin's SetCookie(name, value, maxAge, path, domain, secure, httpOnly);
		// net/http's takes a cookie literal, read by its braces below.
		lexctx.LangGo:     {{regexp.MustCompile(`\.\s*SetCookie\s*\(`), 0, 1, 5}},
		lexctx.LangCSharp: {{csAppend, 0, 1, 2}, {csHTTPCookie, 0, 1, 2}},
		lexctx.LangPHP:    {{phpSetCookie, 0, 1, 2}},
		lexctx.LangRust:   {{regexp.MustCompile(`\bCookie\s*::\s*(?:new|build)\s*\(`), 0, 1, 1}},
	}
	jvmCookieCalls = []cookieArgs{
		{javaNewCookie, 0, 1, 2},
		{javaRespCookie, 0, 1, 1},
		{regexp.MustCompile(`\bnew\s+NewCookie(?:\s*\.\s*Builder)?\s*\(`), 0, 1, 1},
	}
	goFiberCookie   = regexp.MustCompile(`\bfiber\s*\.\s*Cookie\s*\{`)
	jvmBuilderValue = regexp.MustCompile(`^\s*(?:\.\s*\w+\s*\([^()]*\)\s*){0,6}?\.\s*value\s*\(`)
	swiftCookieSet  = regexp.MustCompile(`\bresponse\s*\.\s*cookies\s*\[([^\]\n]*)\]\s*=\s*[\w.]*\(\s*string\s*:`)
	cookieSigned    = regexp.MustCompile(`\bsigned\s*[:=]\s*true\b`)
	signingJar      = regexp.MustCompile(`\b(?:PrivateCookieJar|SignedCookieJar)\b|@adonisjs/`)
	koaImport       = regexp.MustCompile(`['"]@?koa['"/]`)
	argKeyword      = regexp.MustCompile(`^\s*(?:key|name|value)\s*[=:]`)
	argShorthand    = regexp.MustCompile(`^\s*value\s*$`)
	formFillCookie  = regexp.MustCompile(`(?i)remember|last|recent|prefill|saved`)
)

// scanIdentityCookies reports the cookies of one file that state an identity.
func scanIdentityCookies(path string, content []byte) []findings.Finding {
	ext := strings.ToLower(filepath.Ext(path))
	lang, ok := langByExt[ext]
	if !ok {
		if lang, ok = plainHTTPExtraExt[ext]; !ok {
			if lang, ok = identityCookieExtraExt[ext]; !ok {
				return nil
			}
		}
	}
	if !bytes.Contains(content, []byte("ookie")) || len(content) > maxPlainHTTPFile || plainHTTPSkipPath(path) ||
		signingJar.Match(content) || source.IsGenerated(content) || (lang == lexctx.LangJavaScript && minifiedContent(content)) {
		return nil
	}
	var out []findings.Finding
	seen := map[int]bool{}
	for _, at := range identityCookies(lang, content) {
		line := lexctx.LineForOffset(content, at)
		if seen[line] {
			continue
		}
		seen[line] = true
		r := identityCookieRules[0]
		out = append(out, findings.Finding{
			RuleID: r.id, Severity: r.severity, Confidence: r.confidence, Message: r.message,
			Location: findings.Location{FilePath: path, StartLine: line, EndLine: line},
			Metadata: map[string]string{"cwe": r.cwe, "language": lang.String()},
		})
	}
	return out
}

type byteRange struct{ from, to int }

// cookieWrite is one cookie set on a response.
type cookieWrite struct {
	at    int
	name  string
	value byteRange
}

// identityCookies returns the offsets of the cookie writes that state an
// identity.
func identityCookies(lang lexctx.Lang, content []byte) []int {
	c := &cookieReader{lang: lang, content: content, masked: lexctx.MaskNonCode(lang, content)}
	c.collect()
	var out []int
	for _, w := range c.writes[:min(len(c.writes), maxCookieWrites)] {
		if c.statesIdentity(w) {
			out = append(out, w.at)
		}
	}
	return out
}

type cookieReader struct {
	lang            lexctx.Lang
	content, masked []byte
	writes          []cookieWrite
	file            map[string][]int // every assignment in the file, by name
	localsOf        map[string]byteRange
	localsAt        int
}

func (c *cookieReader) text(s byteRange) string { return string(c.content[s.from:s.to]) }

// collect finds the cookie writes.
func (c *cookieReader) collect() {
	koa := c.lang == lexctx.LangJavaScript && koaImport.Match(c.content)
	for _, call := range idCookieCalls[c.lang] {
		for _, loc := range call.re.FindAllIndex(c.masked, maxCookieWrites) {
			if c.lang == lexctx.LangPython && defBefore.Match(c.masked[max(0, loc[0]-16):loc[0]]) {
				continue
			}
			if koa && bytes.HasSuffix(bytes.TrimSpace(c.masked[max(0, loc[0]-8):loc[0]]), []byte("ctx.")) {
				continue // signed whenever the application has keys
			}
			c.addCall(firstNonSpace(c.masked, loc[0], loc[1]), loc[1]-1, call.name, call.value, call.minArgs)
		}
	}
	switch c.lang {
	case lexctx.LangJavaScript:
		for _, m := range jsCookieStore.FindAllSubmatchIndex(c.masked, 8) {
			set := regexp.MustCompile(`\b` + srcfile.Quote(string(c.masked[m[2]:m[3]])) + `\s*\.\s*set\s*\(`)
			for _, loc := range set.FindAllIndex(c.masked[m[1]:], maxCookieWrites) {
				c.addCall(m[1]+loc[0], m[1]+loc[1]-1, 0, 1, 1)
			}
		}
		if bytes.Contains(c.content, []byte("hono/cookie")) {
			for _, loc := range honoSetCookie.FindAllIndex(c.masked, maxCookieWrites) {
				c.addCall(loc[1]-1, loc[1]-1, 1, 2, 3)
			}
		}
	case lexctx.LangGo:
		for _, re := range []*regexp.Regexp{goHTTPCookie, goFiberCookie} {
			for _, loc := range re.FindAllIndex(c.masked, maxCookieWrites) {
				end := c.closing(loc[1] - 1)
				if end < 0 || (re == goHTTPCookie && !goResponseCookie(c.masked, loc[0], end+1)) {
					continue
				}
				c.addFields(loc[0], byteRange{loc[1], end})
			}
		}
	case lexctx.LangRuby:
		for _, m := range rbCookieAssign.FindAllSubmatchIndex(c.masked, maxCookieWrites) {
			if head := c.masked[m[0]:m[2]]; bytes.Contains(head, []byte("signed")) || bytes.Contains(head, []byte("encrypted")) {
				continue
			}
			rhs := c.expression(m[1] - 1)
			if t := bytes.TrimSpace(c.masked[rhs.from:rhs.to]); len(t) > 0 && t[0] == '{' {
				c.addFields(m[0], byteRange{rhs.from + bytes.IndexByte(c.masked[rhs.from:rhs.to], '{') + 1, rhs.to})
				continue
			}
			c.writes = append(c.writes, cookieWrite{m[0], c.text(byteRange{m[2], m[3]}), rhs})
		}
	case lexctx.LangSwift:
		for _, m := range swiftCookieSet.FindAllSubmatchIndex(c.masked, maxCookieWrites) {
			c.writes = append(c.writes, cookieWrite{m[0], c.text(byteRange{m[2], m[3]}), c.expression(m[1])})
		}
	}
	c.collectHeaders()
}

// collectHeaders reads Set-Cookie values written out as strings.
func (c *cookieReader) collectHeaders() {
	for _, m := range setCookieLiteral.FindAllSubmatchIndex(c.content, maxCookieWrites) {
		q := m[0]
		if c.masked[q] != c.content[q] || q+1 >= len(c.masked) || c.masked[q+1] == c.content[q+1] ||
			!cookieAttr.Match(c.content[m[8]:m[9]]) || documentCookie.Match(c.masked[max(0, q-40):q]) {
			continue
		}
		v := byteRange{m[4], m[5]}
		if m[6] >= 0 {
			v = byteRange{m[6], m[7]}
		}
		c.writes = append(c.writes, cookieWrite{q, c.text(byteRange{m[2], m[3]}), v})
	}
}

// addCall records the call whose arguments open at open.
func (c *cookieReader) addCall(at, open, name, value, minArgs int) {
	end := c.closing(open)
	if end < 0 || cookieSigned.Match(c.masked[open:end]) {
		return
	}
	args := c.split(byteRange{open + 1, end})
	if c.lang == lexctx.LangJavaScript && c.signedByName(args, at) {
		return
	}
	if len(args) == 1 {
		// An options object, or Rust's Cookie::build((name, value)).
		if in, ok := c.inside(args[0]); ok {
			if c.masked[in.from-1] == '{' {
				c.addFields(at, in)
				return
			}
			args = c.split(in)
		}
	}
	if len(args) < minArgs || len(args) == 0 {
		return
	}
	w := cookieWrite{at: at, name: c.text(args[name])}
	keyed := false
	for _, a := range args {
		if k := argKeyword.FindIndex(c.masked[a.from:a.to]); k != nil {
			v := byteRange{a.from + k[1], a.to}
			if strings.HasPrefix(strings.TrimSpace(c.text(a)), "value") {
				w.value, keyed = v, true
			} else {
				w.name = c.text(v)
			}
		}
	}
	switch {
	case keyed:
	case len(args) > value:
		w.value = args[value]
	default:
		// ResponseCookie.from(name).value(v), new NewCookie.Builder(name).value(v)
		m := jvmBuilderValue.FindIndex(c.masked[end+1 : min(len(c.masked), end+1+600)])
		if m == nil {
			return
		}
		vOpen := end + m[1]
		vEnd := c.closing(vOpen)
		if vEnd < 0 {
			return
		}
		w.value = byteRange{vOpen + 1, vEnd}
	}
	c.writes = append(c.writes, w)
}

// addFields records a cookie given as named fields: { name: n, value: v }.
func (c *cookieReader) addFields(at int, body byteRange) {
	w := cookieWrite{at: at}
	found := false
	for _, a := range c.split(body) {
		text := c.masked[a.from:a.to]
		if argShorthand.Match(text) {
			w.value, found = a, true
			continue
		}
		i := bytes.IndexByte(text, ':')
		if i < 0 {
			continue
		}
		switch v := (byteRange{a.from + i + 1, a.to}); strings.ToLower(strings.TrimSpace(string(text[:i]))) {
		case "value":
			w.value, found = v, true
		case "name":
			w.name = c.text(v)
		}
	}
	if found {
		c.writes = append(c.writes, w)
	}
}

// inside is the content of s when s is one bracketed group.
func (c *cookieReader) inside(s byteRange) (byteRange, bool) {
	i := firstNonSpace(c.masked, s.from, s.to)
	if i < 0 || (c.masked[i] != '{' && c.masked[i] != '(') {
		return byteRange{}, false
	}
	end := c.closing(i)
	if end < 0 || end >= s.to {
		return byteRange{}, false
	}
	return byteRange{i + 1, end}, true
}

// closing is the bracket closing the one at open, within maxCookieCall.
func (c *cookieReader) closing(open int) int {
	limit := min(len(c.masked), open+maxCookieCall)
	end := closeParen(c.masked[:limit], open)
	if end >= 0 {
		limit = end
	}
	workcount.Add(workcount.CookieScan, limit-open)
	return end
}

// split cuts s at its top-level commas.
func (c *cookieReader) split(s byteRange) []byteRange {
	workcount.Add(workcount.CookieScan, s.to-s.from)
	var out []byteRange
	depth, start := 0, s.from
	for i := s.from; i < s.to; i++ {
		switch c.masked[i] {
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			depth--
		case ',':
			if depth == 0 {
				out = append(out, byteRange{start, i})
				start = i + 1
			}
		}
	}
	if len(bytes.TrimSpace(c.content[start:s.to])) > 0 {
		out = append(out, byteRange{start, s.to})
	}
	return out
}

// expression is the expression starting at from: to the `;`, the closing
// bracket or the comma of what holds it, or the end of a line that does not
// continue.
func (c *cookieReader) expression(from int) (s byteRange) {
	defer func() { workcount.Add(workcount.CookieScan, s.to-s.from) }()
	limit := min(len(c.masked), from+maxCookieExpr)
	depth := 0
	for i := from; i < limit; i++ {
		switch c.masked[i] {
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			depth--
			if depth < 0 {
				return byteRange{from, i}
			}
		case ';', ',':
			if depth == 0 {
				return byteRange{from, i}
			}
		case '\n':
			if depth == 0 && c.lineEnds(from, i) {
				return byteRange{from, i}
			}
		}
	}
	return byteRange{from, limit}
}

// lineEnds reports whether the statement begun at from ends at the newline at
// nl, rather than going on with an operator or a method call.
func (c *cookieReader) lineEnds(from, nl int) bool {
	switch c.lang {
	case lexctx.LangJava, lexctx.LangCSharp, lexctx.LangPHP, lexctx.LangRust:
		return false // a `;` ends the statement
	}
	workcount.Add(workcount.CookieScan, nl-from)
	before := bytes.TrimSpace(c.masked[from:nl])
	if len(before) == 0 || bytes.IndexByte([]byte("+=?:|&.\\"), before[len(before)-1]) >= 0 {
		return false
	}
	next := firstNonSpace(c.masked, nl, min(len(c.masked), nl+200))
	return next < 0 || bytes.IndexByte([]byte("+.?:|&"), c.masked[next]) < 0
}

var (
	// localAssign is `v = `, `v := `, `v: T = ` and Go's `v, err := `.
	localAssign = regexp.MustCompile(`([A-Za-z_]\w*)\s*(?::\s*[A-Za-z_][\w.<>\[\]?| ]*)?(?:,\s*\w+\s*)?:?=`)
	pyRubyDef   = regexp.MustCompile(`(?m)^[ \t]*(?:async[ \t]+)?def[ \t]`)
	// identPath is a dotted path, its argument-less calls included.
	identPath = regexp.MustCompile(`[A-Za-z_]\w*(?:\s*\(\s*\))?(?:\s*(?:\?\.|\.|->|::)\s*[A-Za-z_]\w*(?:\s*\(\s*\))?)*`)
	callName  = regexp.MustCompile(`([A-Za-z_]\w*)\s*!?\s*\(`)
	quotedKey = regexp.MustCompile(`["']([A-Za-z_][\w-]*)["']\s*(?::|=>)\s*[^\s"'\x60]`)
	// constField is an object field given a literal: { role: "guest" }.
	constField = regexp.MustCompile("([{,]\\s*)[A-Za-z_]\\w*\\s*:\\s*[\"'`]")
	// interpolated finds what a Kotlin or C# string interpolates; the other
	// lexers leave it visible in the mask.
	kotlinInterp = regexp.MustCompile(`\$\{([^{}"]*)\}|\$([A-Za-z_]\w*)`)
	braceInterp  = regexp.MustCompile(`\{([^{}":]+)(?::[^{}"]*)?\}`)
	dollarString = regexp.MustCompile(`\$@?"([^"\n]*)"`)
	rustFormat   = regexp.MustCompile(`\bformat!\s*\(\s*"([^"\n]*)"`)
)

// locals maps the locals assigned before at, in the function holding it, to
// the last expression each was given. An assignment inside a block that has
// closed before at belongs to another function or a branch, and is not read.
func (c *cookieReader) locals(at int) map[string]byteRange {
	if c.localsOf != nil && c.localsAt == at {
		return c.localsOf
	}
	from := max(0, at-cookieLookback)
	if c.lang == lexctx.LangPython || c.lang == lexctx.LangRuby {
		if defs := pyRubyDef.FindAllIndex(c.masked[from:at], -1); defs != nil {
			from += defs[len(defs)-1][0]
		}
	}
	workcount.Add(workcount.CookieScan, at-from)
	closed := make([]bool, at-from)
	depth := 0
	for i := at - 1; i >= from; i-- {
		switch c.masked[i] {
		case '}':
			depth++
		case '{':
			depth = max(0, depth-1)
		}
		closed[i-from] = depth > 0
	}
	out := map[string]byteRange{}
	for _, m := range localAssign.FindAllSubmatchIndex(c.masked[from:at], -1) {
		end := from + m[1]
		if closed[m[0]] || c.masked[end] == '=' || c.masked[end] == '>' ||
			(from+m[0] > 0 && bytes.IndexByte([]byte(".>"), c.masked[from+m[0]-1]) >= 0) {
			continue // ==, =>, or a property
		}
		out[string(c.masked[from+m[2]:from+m[3]])] = byteRange{end, at}
	}
	c.localsOf, c.localsAt = out, at
	return out
}

// code is the expression with its literals blanked and what its strings
// interpolate kept.
func (c *cookieReader) code(s byteRange) string {
	workcount.Add(workcount.CookieScan, s.to-s.from)
	raw := c.text(s)
	out := constField.ReplaceAllString(string(c.masked[s.from:s.to]), `$1"`)
	add := func(re *regexp.Regexp, text string) {
		for _, m := range re.FindAllStringSubmatch(text, -1) {
			out += " + " + strings.Join(m[1:], " ")
		}
	}
	switch c.lang {
	case lexctx.LangKotlin:
		add(kotlinInterp, raw)
	case lexctx.LangCSharp:
		for _, m := range dollarString.FindAllStringSubmatch(raw, -1) {
			add(braceInterp, m[1])
		}
	case lexctx.LangRust:
		for _, m := range rustFormat.FindAllStringSubmatch(raw, -1) {
			add(braceInterp, m[1])
		}
	}
	for _, m := range quotedKey.FindAllStringSubmatch(raw, -1) {
		out += " + " + m[1]
	}
	return out
}

// identity is what an expression says about its holder.
type identity struct{ role, user, org bool }

func (i *identity) add(o identity) {
	i.role, i.user, i.org = i.role || o.role, i.user || o.user, i.org || o.org
}

// statesIdentity decides one write.
func (c *cookieReader) statesIdentity(w cookieWrite) bool {
	code := c.code(w.value)
	var id identity
	seen := map[string]bool{}
	for hop, exprs := 0, []string{code}; len(exprs) > 0 && hop <= maxCookieHops; hop++ {
		var next []string
		for _, e := range exprs {
			found, ok := c.readIdentity(e, w.at)
			if !ok {
				return false
			}
			id.add(found)
			if hop == maxCookieHops {
				continue
			}
			for _, p := range identPath.FindAllStringIndex(e, -1) {
				v, ok := localIn(e[p[0]:p[1]])
				if !ok || seen[v] {
					continue
				}
				seen[v] = true
				def, ok := c.locals(w.at)[v]
				if !ok {
					continue
				}
				text := c.code(c.expression(def.from))
				if !classify(v).empty() {
					// The name already says what it holds; its definition matters
					// only if it protects the value.
					if c.disguised(text, w.at) {
						return false
					}
					continue
				}
				next = append(next, text)
			}
		}
		exprs = next
	}
	if id.role || (id.user && id.org) {
		return true
	}
	return id.user && !formFillCookie.MatchString(w.name)
}

// localIn is the local a path reads: v itself, or v with only its form
// changed (v.getBytes(), v.trim()).
func localIn(path string) (string, bool) {
	segs := pathSep.Split(path, -1)
	if strings.Contains(segs[0], "(") {
		return "", false
	}
	for _, s := range segs[1:] {
		if !formOnly[strings.ToLower(strings.TrimRight(s, "() "))] {
			return "", false
		}
	}
	return segs[0], true
}

func (i identity) empty() bool { return !i.role && !i.user && !i.org }

// protectedWords say that a value is signed, encrypted or carries no meaning.
var protectedWords = map[string]bool{
	"sign": true, "signed": true, "signer": true, "signature": true, "signing": true, "hmac": true, "mac": true,
	"seal": true, "sealed": true, "encrypt": true, "encrypted": true, "encryptor": true, "cipher": true, "crypto": true, "crypt": true,
	"protect": true, "protector": true, "jwt": true, "jws": true, "jwe": true, "token": true, "tokens": true, "hash": true,
	"hashed": true, "digest": true, "uuid": true, "guid": true, "random": true, "nonce": true, "secret": true, "csrf": true, "xsrf": true,
	"password": true, "bcrypt": true, "itsdangerous": true, "fernet": true, "securecookie": true, "serializer": true, "sid": true, "otp": true,
}

func protected(code string) bool {
	for _, w := range nameWords(code) {
		if protectedWords[w] {
			return true
		}
	}
	return false
}

// plainCalls are the calls that hand their argument on readable: encoders,
// formatters, string building, and reads of one named value. A call with no
// arguments, or only a literal one, is an accessor and needs no entry.
var plainCalls = regexp.MustCompile(`(?i)^(?:b64\w*|base64\w*|btoa|encode\w*|\w*encode|getbytes|bytes?|string|str|valueof|tostring|to_s|to_string|` +
	`stringify|dumps|marshal\w*|serialize\w*|writevalueasstring|to_json|tobase64string|from|new|format|sprintf|concat|join\w*|implode|` +
	`quote\w*|escape\w*|trim|strip|lower|upper|tolowercase|touppercase|name|of|entry|(?:list|map|set|array)of|map|list|dict|array|hash_?map|some|ok|` +
	`strict_encode64|urlsafe_encode64|requirenonnull\w*|ofnullable|orelse\w*|` +
	`fromstring|parse\w*|cast|int|long|number|stream|value|if|when|switch|init|into|as_bytes|wrap)$`)

// literalArgs is what follows the parenthesis of a call given nothing, or only
// a literal: user.role(), row.get("role"), name.encode("utf-8").
var literalArgs = regexp.MustCompile("^\\s*(?:\"[^\"]*\"|'[^']*'|`[^`]*`)?\\s*\\)")

var (
	// objectVerb are the calls whose result depends on whose they are:
	// json.dumps(v) is readable, URLSafeSerializer(key).dumps(v) is signed.
	objectVerb = regexp.MustCompile(`(?i)^(?:dumps|encode|encodetostring|marshal|serialize|wrap)$`)
	// plainOwner names a library or object that only changes a value's form.
	plainOwner = regexp.MustCompile(`(?i)json|gson|jackson|objectmapper|pickle|msgpack|yaml|cbor|marshal|base64|b64|hex|encoding|` +
		`urlencoder|url|uri|querystring|convert|buffer|textencoder|html|codecs|proto`)
	importedDumps = regexp.MustCompile(`\bfrom\s+\w*json\s+import\b[^\n]*\bdumps\b`)
	// csharpJSON is a serializer whose name would read as itsdangerous'.
	csharpJSON = regexp.MustCompile(`\bJson(?:Serializer|Convert)\b`)
)

// disguised reports whether an expression signs, encrypts or otherwise hides
// what it is given: by a word in it, or by a verb of an object that is a
// signer or that cannot be placed.
func (c *cookieReader) disguised(code string, at int) bool {
	code = csharpJSON.ReplaceAllString(code, "JSON")
	if protected(code) {
		return true
	}
	for _, m := range callName.FindAllStringSubmatchIndex(code, -1) {
		if name := code[m[2]:m[3]]; objectVerb.MatchString(name) && !literalArgs.MatchString(code[m[1]:]) &&
			!c.plainVerb(name, receiver(code, m[2]), at) {
			return true
		}
	}
	return false
}

// plainVerb reports whether owner.name(v) leaves v readable. An owner held in
// a local, a field or a module variable is judged by what it was given.
func (c *cookieReader) plainVerb(name, owner string, at int) bool {
	if owner == "" {
		workcount.Add(workcount.CookieScan, len(c.content))
		return (c.lang == lexctx.LangPHP && strings.EqualFold(name, "serialize")) ||
			(name == "dumps" && importedDumps.Match(c.content))
	}
	segs := pathSep.Split(owner, -1)
	if v := segs[len(segs)-1]; !strings.ContainsAny(owner, "()") {
		plain := false
		for _, def := range c.definitions(v, at) {
			if protected(def) {
				return false
			}
			plain = plain || plainOwner.MatchString(def)
		}
		if plain {
			return true
		}
	}
	return plainOwner.MatchString(owner)
}

// receiver is the dotted path, calls included, before the name at end.
func receiver(code string, end int) string {
	i := len(strings.TrimRight(code[:end], " \t\r\n"))
	switch {
	case strings.HasSuffix(code[:i], "."):
		i--
	case strings.HasSuffix(code[:i], "->"), strings.HasSuffix(code[:i], "::"):
		i -= 2
	default:
		return ""
	}
	stop, depth := i, 0
	defer func() { workcount.Add(workcount.CookieScan, stop-i) }()
	for ; i > 0; i-- {
		switch b := code[i-1]; {
		case b == ')':
			depth++
		case b == '(':
			if depth == 0 {
				return strings.TrimSpace(code[i:stop])
			}
			depth--
		case depth > 0, isWordByte(b), strings.IndexByte(".:$?->\n\t ", b) >= 0:
		default:
			return strings.TrimSpace(code[i:stop])
		}
	}
	return strings.TrimSpace(code[:stop])
}

func isWordByte(b byte) bool {
	return b == '_' || b >= '0' && b <= '9' || b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z'
}

// maxDefinitions bounds the assignments read for one name.
const maxDefinitions = 4

// definitions are the expressions name is given: the local's in the function
// holding at, or else every one in the file, fields and module variables
// included.
func (c *cookieReader) definitions(name string, at int) []string {
	if def, ok := c.locals(at)[name]; ok {
		return []string{c.code(c.expression(def.from))}
	}
	if c.file == nil {
		workcount.Add(workcount.CookieScan, len(c.masked))
		c.file = map[string][]int{}
		for _, m := range localAssign.FindAllSubmatchIndex(c.masked, -1) {
			if m[1] < len(c.masked) && c.masked[m[1]] != '=' && c.masked[m[1]] != '>' {
				n := string(c.masked[m[2]:m[3]])
				if len(c.file[n]) < maxDefinitions {
					c.file[n] = append(c.file[n], m[1])
				}
			}
		}
	}
	var out []string
	for _, from := range c.file[name] {
		out = append(out, c.code(c.expression(from)))
	}
	return out
}

// optionsVar is an options argument given by name, whole or spread.
var optionsVar = regexp.MustCompile(`^\s*([A-Za-z_$][\w$]*)\s*$|\.{3}\s*([A-Za-z_$][\w$]*)`)

// signedByName reports whether an argument names options that say signed: true.
// Options defined in another file are not seen, and do not silence a finding.
func (c *cookieReader) signedByName(args []byteRange, at int) bool {
	for _, a := range args {
		for _, m := range optionsVar.FindAllSubmatch(c.masked[a.from:a.to], -1) {
			for _, def := range c.definitions(string(m[1])+string(m[2]), at) {
				if cookieSigned.MatchString(def) {
					return true
				}
			}
		}
	}
	return false
}

// readIdentity reads one expression. It answers false when the value is
// protected, or goes through a call that may answer something else.
func (c *cookieReader) readIdentity(code string, at int) (identity, bool) {
	if c.disguised(code, at) {
		return identity{}, false
	}
	dumps := false
	for _, m := range callName.FindAllStringSubmatchIndex(code, -1) {
		name := code[m[2]:m[3]]
		if literalArgs.MatchString(code[m[1]:]) {
			continue
		}
		if !plainCalls.MatchString(name) {
			return identity{}, false
		}
		dumps = dumps || dumpCall.MatchString(name)
	}
	var id identity
	for _, p := range identPath.FindAllString(code, -1) {
		found := classify(p)
		if dumps && wholeUser[strings.ToLower(p)] {
			found.user = true
		}
		id.add(found)
	}
	return id, true
}

var (
	dumpCall  = regexp.MustCompile(`(?i)^(?:stringify|dumps|marshal\w*|serialize\w*|json_?encode|writevalueasstring|to_json)$`)
	wholeUser = map[string]bool{"user": true, "currentuser": true, "current_user": true, "account": true, "principal": true, "profile": true}

	pathSep = regexp.MustCompile(`\s*(?:\?\.|\.|->|::)\s*`)
	// formOnly are path segments that only change a value's form.
	formOnly = map[string]bool{"name": true, "tostring": true, "value": true, "trim": true, "string": true, "lower": true, "upper": true,
		"tolowercase": true, "touppercase": true, "getbytes": true, "to_s": true, "clone": true, "to_string": true, "getname": true, "encode": true, "code": true, "get": true}
	idWords        = []string{"id", "ids", "ref", "code", "email", "name", "no", "number", "uid"}
	authorityWords = []string{"role", "roles", "permission", "permissions", "privilege", "privileges", "admin", "superuser", "clearance", "entitlement", "entitlements"}
	holderWords    = []string{"user", "account", "principal", "patient", "customer", "employee", "member", "operator", "officer", "teacher", "student", "staff", "actor"}
	soloUser       = []string{"username", "userid", "operator", "officer", "uid"}
	orgWords       = []string{"org", "organization", "organisation", "tenant", "company", "workspace", "branch", "vendor", "team"}
	// authorityNouns after a role word make it something other than the role held.
	authorityNouns = []string{"service", "repository", "color", "colour", "url", "path", "theme", "count", "manager", "lang", "locale"}
)

// classify says what a dotted path names, from its last two segments that
// carry meaning: user.role.name is a role, principal.userId() a user.
func classify(path string) identity {
	segs := pathSep.Split(strings.NewReplacer("(", "", ")", "", " ", "").Replace(path), -1)
	last := ""
	for len(segs) > 1 && formOnly[strings.ToLower(segs[len(segs)-1])] {
		last = segs[len(segs)-1]
		segs = segs[:len(segs)-1]
	}
	leaf := nameWords(segs[len(segs)-1])
	if len(leaf) == 0 {
		return identity{}
	}
	if len(leaf) > 1 && (leaf[0] == "get" || leaf[0] == "current") {
		leaf = leaf[1:]
	}
	tail := leaf[len(leaf)-1]
	var id identity
	if hasWord(leaf, authorityWords) && !slices.Contains(authorityNouns, tail) {
		id.role = true
	}
	owner := leaf
	if len(leaf) == 1 && slices.Contains(idWords, tail) && len(segs) > 1 {
		owner = append(nameWords(segs[len(segs)-2]), tail) // user.id
	} else if last != "" && slices.Contains(idWords, strings.ToLower(last)) {
		owner = append(slices.Clone(leaf), strings.ToLower(last)) // user.name
	}
	named := slices.Contains(idWords, owner[len(owner)-1])
	id.user = (named && hasWord(owner, holderWords)) || (len(leaf) == 1 && slices.Contains(soloUser, leaf[0])) || slices.Contains(soloUser, tail)
	id.org = hasWord(owner, orgWords) && (named || len(owner) == 1)
	return id
}

func hasWord(words, of []string) bool {
	return slices.ContainsFunc(words, func(w string) bool { return slices.Contains(of, w) })
}
