package appconfig

import (
	"bytes"
	"math"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/nox-hq/nox/core/findings"
	"github.com/nox-hq/nox/core/lexctx"
	"github.com/nox-hq/nox/core/source"
	"github.com/nox-hq/nox/core/srcfile"
)

// RuleJWTExpiry (APPCFG-013) reports a JSON Web Token whose lifetime is not
// bounded (CWE-613, Insufficient Session Expiration).
//
// THE PROPOSITION. A bearer token that never expires is a credential that can
// never be revoked by waiting: a token copied from a log, a browser, a proxy or
// a departed employee's laptop works for ever. Two ways of writing that down
// are in source, and both are one rule, told apart by metadata `shape`:
//
//   - verify-no-exp (high severity, high confidence): the code that VERIFIES a
//     token switches the expiry check off, or widens its tolerance to a year or
//     more, so even a token that carries `exp` is accepted after it. jsonwebtoken
//     `ignoreExpiration: true`; PyJWT / python-jose `options={"verify_exp":
//     False}`; C# `ValidateLifetime = false`; golang-jwt
//     `jwt.WithoutClaimsValidation()` and `SkipClaimsValidation: true`; ruby-jwt
//     `verify_expiration: false`; auth0 `acceptExpiresAt(N)`, jjwt
//     `setAllowedClockSkewSeconds(N)` / `clockSkewSeconds(N)` and firebase
//     php-jwt `JWT::$leeway = N`, where N is `Long.MAX_VALUE` or a number of
//     seconds of a year (31536000) or more.
//   - issued-no-exp (medium severity, medium confidence): a token is SIGNED with
//     no expiry claim and no expiry option, so every token the application
//     issues is valid until its key is rotated. jsonwebtoken `jwt.sign`, Fastify
//     `app.jwt.sign` / `reply.jwtSign`, NestJS `jwtService.sign`, PyJWT
//     `jwt.encode`, jjwt `Jwts.builder()...compact()`, auth0
//     `JWT.create()...sign()`, golang-jwt `jwt.NewWithClaims`, C#
//     `JwtSecurityToken` / `SecurityTokenDescriptor`, ruby-jwt `JWT.encode` and
//     firebase `JWT::encode`.
//
// The Fastify and NestJS plugins take a default sign expiry at REGISTRATION
// (`app.register(jwt, { secret, sign: { expiresIn: '1h' } })`,
// `JwtModule.register({ signOptions: { expiresIn: '1h' } })`), often in another
// file than the sign call. The project is therefore read in two passes: every
// scanned JS/TS file contributes what it registers, and a plugin sign call that
// carries no expiry of its own is reported only when the project registers the
// plugin and NO registration anywhere sets a sign expiry. A project that
// registers it with an expiry, one whose registration is not visible (it is in
// a dependency, or its options are a variable), or one that never registers it,
// reports nothing: the defaults are not seen, so they are not guessed.
//
// COUNTEREXAMPLES, each with a test:
//
//   - verify: `ignoreExpiration: false`, `verify_exp: True`,
//     `ValidateLifetime = true`, a small leeway or clock skew (60 seconds), and
//     the same words in a comment or a plain string that is not an options key;
//   - issue: an `expiresIn`, `exp`, `maxAge`, `setExpiration`, `.expiration`,
//     `withExpiresAt`, `ExpiresAt`, `expires:`, `Expires =` in the call, in the
//     payload literal, or (JS, Python, PHP, Ruby, Go) assigned on the payload
//     variable before the call; a plugin registered with a sign expiry in
//     another file; a Java/Kotlin class that also writes to a cache or Redis
//     with a TTL (`opsForValue().set(k, v, n, TimeUnit.X)`, `.expire(`,
//     `setCacheObject(k, v, n, TimeUnit.X)`, a `Duration`), where the store, not
//     the token, ends the session;
//   - commented-out code; test, spec, fixture, example, mock, seed, vendored,
//     minified, bundled and generated files.
//
// WHERE IT IS REPORTED: the line of the option for verify-no-exp; the line of
// the signing call for issued-no-exp, and for a builder chain the line where
// the chain starts. Metadata carries `cwe`, `language` and `shape`.
//
// KNOWN FALSE NEGATIVES: a token whose payload is built in another function or
// is a call result (`jwt.sign(buildClaims(u), key)`), a payload literal with a
// spread (`{...user}`), which may carry `exp`; a builder held in a variable and
// finished elsewhere; an options object that is a parameter or lives more than
// a screen above; a Go claims value built by a helper; a lifetime set on the
// verifying side only (a server-side session store); and a verify tolerance
// written as a computed expression other than a product of integer literals.
const RuleJWTExpiry = "APPCFG-013"

// Shapes of APPCFG-013, in the `shape` metadata.
const (
	shapeVerifyNoExp = "verify-no-exp"
	shapeIssuedNoExp = "issued-no-exp"
)

var jwtExpiryRules = []rule{{
	id: RuleJWTExpiry, cwe: "CWE-613", severity: findings.SeverityHigh,
	confidence:  findings.ConfidenceMedium,
	message:     "JSON Web Token expiry is not enforced",
	description: "A JWT is verified with its expiry check switched off or widened to a year or more (ignoreExpiration: true, verify_exp False, ValidateLifetime = false, WithoutClaimsValidation, acceptExpiresAt, clock skew, leeway), or is signed with no expiry claim and no expiry option (jwt.sign, Fastify and NestJS plugins with no registered sign expiry, jwt.encode, Jwts.builder, JWT.create, NewWithClaims, JwtSecurityToken)",
	remediation: "Set an expiry on every token (expiresIn, exp, setExpiration, withExpiresAt, ExpiresAt, Expires) and keep access tokens short, minutes to hours, with a refresh token for longer sessions. Never disable the expiry check at verification: leave ignoreExpiration, verify_exp and ValidateLifetime at their defaults and keep clock skew to seconds, not days. Where a server-side session store ends the session instead, give the store entry a TTL and waive this finding with that reason.",
	tags:        []string{"jwt", "authentication", "session", "owasp-a07"},
	references: []string{
		"https://datatracker.ietf.org/doc/html/rfc7519#section-4.1.4",
		"https://owasp.org/www-project-application-security-verification-standard/",
		"https://pages.nist.gov/800-63-3/sp800-63b.html#sec7",
	},
}}

const (
	// maxJWTSpan bounds how far a bracket or a statement is followed.
	maxJWTSpan = 1 << 14
	// jwtLookBackLines is how far above a call an assignment on its payload
	// is looked for when the function's start is not seen first.
	jwtLookBackLines = 60
	// yearSeconds is the smallest tolerance read as expiry switched off.
	yearSeconds = 86400 * 365
)

// jwtTriggers are lower-case words one of which a file must hold to be read.
var jwtTriggers = [][]byte{[]byte("jwt"), []byte("jsonwebtoken"), []byte("securitytokendescriptor"), []byte("validatelifetime"), []byte("verify_exp"),
	[]byte("ignoreexpiration"), []byte("acceptexpiresat"), []byte("clockskew"), []byte("claimsvalidation"), []byte("leeway")}

func jwtLang(lang lexctx.Lang) bool {
	switch lang {
	case lexctx.LangJavaScript, lexctx.LangPython, lexctx.LangJava, lexctx.LangKotlin, lexctx.LangGo,
		lexctx.LangCSharp, lexctx.LangPHP, lexctx.LangRuby:
		return true
	}
	return false
}

func jwtTrigger(content []byte) bool {
	low := bytes.ToLower(content)
	for _, w := range jwtTriggers {
		if bytes.Contains(low, w) {
			return true
		}
	}
	return false
}

// jwtKind is how a sign call gets its default expiry.
type jwtKind int

const (
	kindLibrary jwtKind = iota // the options of the call are all there is
	kindFastify                // plugin: the registration may set a default
	kindNest
)

// jwtRegistry is what a project's plugin registrations say about the default
// expiry of a plugin's sign calls.
type jwtRegistry struct {
	fastifyExp, fastifyNoExp bool
	nestExp, nestNoExp       bool
}

func (r *jwtRegistry) merge(o jwtRegistry) {
	r.fastifyExp = r.fastifyExp || o.fastifyExp
	r.fastifyNoExp = r.fastifyNoExp || o.fastifyNoExp
	r.nestExp = r.nestExp || o.nestExp
	r.nestNoExp = r.nestNoExp || o.nestNoExp
}

// unbounded reports that the project registers the plugin and none of its
// registrations sets a sign expiry.
func (r jwtRegistry) unbounded(k jwtKind) bool {
	switch k {
	case kindFastify:
		return r.fastifyNoExp && !r.fastifyExp
	case kindNest:
		return r.nestNoExp && !r.nestExp
	}
	return false
}

// pendingJWT is a plugin sign call with no expiry of its own, reported once
// the project's registrations are known.
type pendingJWT struct {
	kind    jwtKind
	finding findings.Finding
}

// jwtScan is the result of reading one file.
type jwtScan struct {
	findings []findings.Finding
	pending  []pendingJWT
	registry jwtRegistry
}

// resolve returns the pending findings the registry makes true.
func (r jwtRegistry) resolve(p []pendingJWT) []findings.Finding {
	var out []findings.Finding
	for _, c := range p {
		if r.unbounded(c.kind) {
			out = append(out, c.finding)
		}
	}
	return out
}

// scanJWTExpiryFile is the single-file entry: the file's own registrations are
// the whole project.
func scanJWTExpiryFile(path string, lang lexctx.Lang, content []byte) []findings.Finding {
	s := scanJWTFile(path, lang, content)
	return append(s.findings, s.registry.resolve(s.pending)...)
}

// jwtText is a file prepared for reading: code has comments blanked and strings
// intact, masked has comments and string bodies blanked. Offsets are shared.
type jwtText struct {
	lang      lexctx.Lang
	path      string
	content   []byte
	code      []byte
	masked    []byte
	lineStart []int
}

func newJWTText(path string, lang lexctx.Lang, content []byte) *jwtText {
	t := &jwtText{lang: lang, path: path, content: content}
	t.masked = lexctx.MaskNonCode(lang, content)
	t.code = make([]byte, len(content))
	copy(t.code, content)
	for _, r := range lexctx.Classify(lang, content) {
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
	return t
}

// line is the 1-based line of an offset.
func (t *jwtText) line(off int) int {
	return sort.Search(len(t.lineStart), func(i int) bool { return t.lineStart[i] > off })
}

// back is the offset of the start of the line n lines above off's line.
func (t *jwtText) back(off, n int) int {
	l := max(t.line(off)-1-n, 0)
	return t.lineStart[l]
}

// funcStart is the start of the innermost function above off: the nearest
// line matching boundary, searched up to jwtLookBackLines lines, else the
// start of the window.
func (t *jwtText) funcStart(off int, boundary *regexp.Regexp) int {
	cur := t.line(off) - 1
	for l := cur; l >= 0 && cur-l <= jwtLookBackLines; l-- {
		end := len(t.masked)
		if l+1 < len(t.lineStart) {
			end = t.lineStart[l+1]
		}
		if boundary.Match(t.masked[t.lineStart[l]:end]) {
			return t.lineStart[l]
		}
	}
	return t.back(off, jwtLookBackLines)
}

// closeOf is the offset of the bracket closing the one at open, or -1.
func (t *jwtText) closeOf(open int) int {
	depth := 0
	for i := open; i < len(t.masked) && i-open < maxJWTSpan; i++ {
		switch t.masked[i] {
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			depth--
			if depth == 0 {
				return i
			}
			if depth < 0 {
				return -1
			}
		}
	}
	return -1
}

// split cuts [from, to) at top-level commas and trims each part.
func (t *jwtText) split(from, to int) []span {
	var out []span
	depth, start := 0, from
	add := func(s, e int) {
		for s < e && isSpaceByte(t.code[s]) {
			s++
		}
		for e > s && isSpaceByte(t.code[e-1]) {
			e--
		}
		if e > s {
			out = append(out, span{s, e})
		}
	}
	for i := from; i < to; i++ {
		switch t.masked[i] {
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			depth--
		case ',':
			if depth == 0 {
				add(start, i)
				start = i + 1
			}
		}
	}
	add(start, to)
	return out
}

// args returns the arguments of the call whose "(" is at open and the offset
// of its ")", or nil and -1.
func (t *jwtText) args(open int) (args []span, closeAt int) {
	end := t.closeOf(open)
	if end < 0 {
		return nil, -1
	}
	return t.split(open+1, end), end
}

func (t *jwtText) text(s span) []byte { return t.code[s.start:s.end] }

// stmtEnd is the end of the statement or builder chain starting at from: a `;`
// or a line break at depth zero that no leading `.` continues.
func (t *jwtText) stmtEnd(from int) int {
	depth := 0
	for i := from; i < len(t.masked) && i-from < maxJWTSpan; i++ {
		switch t.masked[i] {
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			depth--
			if depth < 0 {
				return i
			}
		case ';':
			if depth == 0 {
				return i
			}
		case '\n':
			if depth != 0 {
				continue
			}
			j := i + 1
			for j < len(t.masked) && isSpaceByte(t.masked[j]) {
				j++
			}
			if j < len(t.masked) && (t.masked[j] == '.' || (t.masked[j] == '?' && j+1 < len(t.masked) && t.masked[j+1] == '.')) {
				continue
			}
			k := i - 1
			for k > from && isSpaceByte(t.masked[k]) {
				k--
			}
			if strings.IndexByte(".,+(", t.masked[k]) >= 0 {
				continue
			}
			return i
		}
	}
	return min(from+maxJWTSpan, len(t.masked))
}

func isSpaceByte(c byte) bool { return c == ' ' || c == '\t' || c == '\n' || c == '\r' }

// inCode finds re in the code (comments blanked, strings kept) and keeps a
// match only when its first byte is code or a string delimiter: a key written
// inside a string or a comment is text, not an option.
func (t *jwtText) inCode(re *regexp.Regexp) [][]int {
	var out [][]int
	for _, m := range re.FindAllSubmatchIndex(t.code, -1) {
		if t.masked[m[0]] == t.code[m[0]] {
			out = append(out, m)
		}
	}
	return out
}

// onMasked finds re in the masked text, where names and brackets are visible
// and strings are not.
func (t *jwtText) onMasked(re *regexp.Regexp) [][]int { return re.FindAllSubmatchIndex(t.masked, -1) }

// verifyOptions are the verify-no-exp spellings, by language.
var verifyNoExpRes = map[lexctx.Lang][]*regexp.Regexp{
	lexctx.LangJavaScript: {regexp.MustCompile(`["']?\bignoreExpiration["']?\s*[:=]\s*true\b`)},
	lexctx.LangPython:     {regexp.MustCompile(`["']verify_exp["']\s*:\s*False\b`)},
	lexctx.LangCSharp:     {regexp.MustCompile(`\bValidateLifetime\s*=\s*false\b`)},
	lexctx.LangGo: {
		regexp.MustCompile(`\bjwt\s*\.\s*WithoutClaimsValidation\s*\(`),
		regexp.MustCompile(`\bSkipClaimsValidation\s*[:=]\s*true\b`),
	},
	lexctx.LangRuby: {
		regexp.MustCompile(`\bverify_expiration\s*:\s*false\b`),
		regexp.MustCompile(`(?::verify_expiration|["']verify_expiration["'])\s*=>\s*false\b`),
	},
}

// tolerance spellings: the call, and where its argument starts.
var (
	javaToleranceRe = regexp.MustCompile(`\.\s*(?:acceptExpiresAt|setAllowedClockSkewSeconds|clockSkewSeconds)\s*\(`)
	phpLeewayRe     = regexp.MustCompile(`\bJWT\s*::\s*\$leeway\s*=\s*([^;]+);`)
)

// scanVerify reports the places the expiry check is switched off.
func (t *jwtText) scanVerify() []findings.Finding {
	var out []findings.Finding
	for _, re := range verifyNoExpRes[t.lang] {
		for _, m := range t.inCode(re) {
			out = append(out, t.finding(m[0], shapeVerifyNoExp))
		}
	}
	switch t.lang {
	case lexctx.LangJava, lexctx.LangKotlin:
		for _, m := range t.onMasked(javaToleranceRe) {
			args, end := t.args(m[1] - 1)
			if end >= 0 && len(args) == 1 && toleratesAYear(string(t.text(args[0]))) {
				out = append(out, t.finding(m[0], shapeVerifyNoExp))
			}
		}
	case lexctx.LangPHP:
		for _, m := range t.inCode(phpLeewayRe) {
			if toleratesAYear(string(t.code[m[2]:m[3]])) {
				out = append(out, t.finding(m[0], shapeVerifyNoExp))
			}
		}
	}
	return out
}

// toleratesAYear reads a duration in seconds written as an integer, a product
// of integers (86400 * 365) or the largest integer, and reports one of a year
// or more. Anything it cannot read is not a year: a variable may hold 60.
func toleratesAYear(expr string) bool {
	switch strings.TrimSpace(expr) {
	case "Long.MAX_VALUE", "Integer.MAX_VALUE", "PHP_INT_MAX", "Int.MAX_VALUE", "Long.MaxValue", "Int.MaxValue":
		return true
	}
	e := strings.NewReplacer("_", "", " ", "", "\t", "", "\n", "", "(long)", "", "(int)", "", "(", "", ")", "").Replace(expr)
	prod := int64(1)
	for _, f := range strings.Split(e, "*") {
		f = strings.TrimRight(f, "Ll")
		n, err := strconv.ParseInt(f, 10, 64)
		if err != nil || n < 0 {
			return false
		}
		if n != 0 && prod > math.MaxInt64/n {
			return true
		}
		prod *= n
	}
	return prod >= yearSeconds
}

// finding builds a finding at the line of off.
func (t *jwtText) finding(off int, shape string) findings.Finding {
	line := t.line(off)
	r := jwtExpiryRules[0]
	sev, conf, msg := findings.SeverityHigh, findings.ConfidenceHigh, "JSON Web Token expiry check is switched off or widened to a year or more"
	if shape == shapeIssuedNoExp {
		sev, conf, msg = findings.SeverityMedium, findings.ConfidenceMedium, "JSON Web Token is signed with no expiry claim and no expiry option"
	}
	return findings.Finding{
		RuleID: r.id, Severity: sev, Confidence: conf, Message: msg,
		Location: findings.Location{FilePath: t.path, StartLine: line, EndLine: line},
		Metadata: map[string]string{"cwe": r.cwe, "language": t.lang.String(), "shape": shape},
	}
}

// scanJWTFile reads one file for APPCFG-013.
func scanJWTFile(path string, lang lexctx.Lang, content []byte) jwtScan {
	var s jwtScan
	if !jwtLang(lang) || len(content) > maxPlainHTTPFile || !jwtTrigger(content) ||
		plainHTTPSkipPath(path) || minifiedContent(content) || source.IsGenerated(content) {
		return s
	}
	t := newJWTText(path, lang, content)
	out := t.scanVerify()
	switch lang {
	case lexctx.LangJavaScript:
		s.registry = t.jsRegistry()
		var pend []pendingJWT
		out, pend = t.scanJSIssue(out)
		s.pending = pend
	case lexctx.LangPython:
		out = append(out, t.scanPythonIssue()...)
	case lexctx.LangJava, lexctx.LangKotlin:
		out = append(out, t.scanJavaIssue()...)
	case lexctx.LangGo:
		out = append(out, t.scanGoIssue()...)
	case lexctx.LangCSharp:
		out = append(out, t.scanCSharpIssue()...)
	case lexctx.LangPHP:
		out = append(out, t.scanPHPIssue()...)
	case lexctx.LangRuby:
		out = append(out, t.scanRubyIssue()...)
	}
	s.findings = dedupeJWT(out)
	return s
}

// dedupeJWT orders findings by line and drops a second finding of one shape on
// one line.
func dedupeJWT(in []findings.Finding) []findings.Finding {
	sort.SliceStable(in, func(i, j int) bool {
		if in[i].Location.StartLine != in[j].Location.StartLine {
			return in[i].Location.StartLine < in[j].Location.StartLine
		}
		return in[i].Metadata["shape"] < in[j].Metadata["shape"]
	})
	seen := map[string]bool{}
	var out []findings.Finding
	for _, f := range in {
		k := strconv.Itoa(f.Location.StartLine) + f.Metadata["shape"]
		if !seen[k] {
			seen[k] = true
			out = append(out, f)
		}
	}
	return out
}

// storeTTLRe is a write to a cache or a key-value store with a lifetime.
var storeTTLRe = regexp.MustCompile(`\.\s*expire(?:At)?\s*\(|\bsetex\s*\(|\b(?:set|setIfAbsent|setCacheObject|put|add)\s*\([^;]{0,300}?(?:TimeUnit\s*\.|Duration\s*\.|Duration\s*\()`)

// storeEnforcesExpiry reports a class that keeps what it issues in a store
// with a TTL: the store ends the session, not the token.
func (t *jwtText) storeEnforcesExpiry() bool { return storeTTLRe.Match(t.masked) }

// bareIdentRe is a bare identifier (a variable passed as an argument).
var bareIdentRe = regexp.MustCompile(`^[A-Za-z_$][\w$]*$`)

// declInfo describes the last assignment to a name found in a window.
type declInfo struct {
	found, literal bool
	body           span // the literal's brackets, inclusive
}

// lastDecl finds the last `name = <value>` in [from, to) and says whether its
// value is a literal opened by one of the given opening brackets or words.
func (t *jwtText) lastDecl(from, to int, name string, opens ...string) declInfo {
	re := regexp.MustCompile(`(?:^|[^.\w$@])(?:(?:const|let|var|val|final)\s+)?` + srcfile.Quote(name) + `\s*(?::[^=\n]+)?:?=\s*`)
	var info declInfo
	for _, m := range re.FindAllIndex(t.masked[from:to], -1) {
		at := from + m[1]
		if at < len(t.masked) && t.masked[at] == '=' {
			continue // a comparison, not an assignment
		}
		info = declInfo{found: true}
		for _, o := range opens {
			if bytes.HasPrefix(t.masked[at:], []byte(o)) {
				bi := at + len(o) - 1
				if end := t.closeOf(bi); end >= 0 {
					info.literal, info.body = true, span{bi, end + 1}
				}
				break
			}
		}
	}
	return info
}

// assignsKey reports `name.key = ` or `name[key] = ` for any of the keys in
// [from, to).
func (t *jwtText) assignsKey(from, to int, name, keyRe string) bool {
	n := srcfile.Quote(name)
	re := regexp.MustCompile(n + `\s*(?:\.\s*(?:` + keyRe + `)\b|\[\s*["':]?(?:` + keyRe + `)["']?\s*\])\s*=[^=>~]`)
	return re.Match(t.code[from:to])
}
