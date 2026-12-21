package appconfig

import (
	"regexp"

	"github.com/nox-hq/nox/core/findings"
	"github.com/nox-hq/nox/core/lexctx"
)

// RuleFramingOff (APPCFG-009) reports source that switches a response's
// framing protection off (CWE-1021), where the developer writes the decision
// down:
//
//   - Spring Security: `frameOptions().disable()`, `frameOptions(f -> f.disable())`,
//     `frameOptions(FrameOptionsConfig::disable)`, the Kotlin DSL
//     `frameOptions { disable() }`, and `headers().disable()` /
//     `headers(h -> h.disable())`, which drops X-Frame-Options with every other
//     security header.
//   - Java, Kotlin, JavaScript, Python, Go, C#, PHP and Ruby: X-Frame-Options
//     set to ALLOWALL or `*` (not values a browser knows, so the page is
//     framed as if the header were absent) or to the empty string, the header
//     removed or deleted from a response (Go's Header().Del, Rails'
//     default_headers.delete), a Content-Security-Policy whose frame-ancestors
//     is `*`, or a Content-Security-Policy set to the empty string, which
//     replaces the policy middleware set, frame-ancestors with it. PHP writes
//     the header and its value in one string: header('X-Frame-Options: …'),
//     header_remove('X-Frame-Options').
//   - Express: helmet's `frameguard: false` or `xFrameOptions: false`.
//   - Django: `@xframe_options_exempt` on a view, X_FRAME_OPTIONS = 'ALLOWALL',
//     and a settings module whose MIDDLEWARE keeps sessions but not
//     XFrameOptionsMiddleware (commented out or never listed), with no
//     frame-ancestors policy or header middleware of its own in its place.
//
// Another origin can then load the page in an invisible frame and have the
// user click through it as themselves. A response that is never rendered (a
// JSON API) is not exposed, which is why this is reported at medium
// confidence: the finding is the switch, the reader decides whether the
// response is a page a user acts on.
const RuleFramingOff = "APPCFG-009"

// RuleSessionFixationOff (APPCFG-010) reports Spring Security configuration
// that keeps the pre-login session id after authentication (CWE-384):
// `sessionFixation().none()`, `sessionFixation(f -> f.none())`, a method
// reference to `none`, and the Kotlin DSL `sessionFixation { none() }`. A
// session id planted in the victim's browser before they log in is then the
// id of their authenticated session.
const RuleSessionFixationOff = "APPCFG-010"

// lambdaOrRef matches the argument a Spring configurer takes to call one
// method on its configuration: `x -> x.m(`, `(x) -> x.m(`, `Type::m`.
func lambdaOrRef(method string) string {
	return `(?:[\w.]+\s*::\s*` + method + `\b|\(?\s*\w+\s*\)?\s*->\s*\w+\s*\.\s*` + method + `\s*\()`
}

// badFrameValue is an X-Frame-Options value that protects nothing.
const badFrameValue = `["'](?:ALLOWALL|ALLOW-FROM\s+\*|\*)["']`

// emptyHeaderValue is an empty string literal: a header set to it replaces
// the value middleware set with nothing. It must be the whole value, so
// valueEnd has to follow it.
const emptyHeaderValue = `(?:""|'')`

// valueEnd is what may follow a value for it to be the whole value: the call
// closing, another argument, the statement ending, a trailing comment, or the
// end of the line when the next line does not continue the expression with an
// operator (`+ policy`, `. $policy`, `|| mode`). RE2 has no lookahead, so the
// next line's first character is consumed; only the match's start is used.
const valueEnd = `[ \t]*(?:\)|,|;|#|//|\r?\n\s*[^\s+\-.?:|&]|\s*\z)`

// headerSetter is a call that writes a response header, whichever way the
// framework spells it: set/setHeader/set_header, add/addHeader/append,
// header (Express, Laravel, Spring's builder), put (a header map),
// setdefault, withHeader (PSR-7), TryAddWithoutValidation (.NET). A read
// such as get("H", "") or getOrDefault("H", "") passes a default, not a value.
const headerSetter = `(?:set|set_?header|add|add_?header|append|header|put|setdefault|with_?header|tryAddWithoutValidation)`

// headerSetTo is a header's value in a setter call (`set("H", v)`) or an
// index assignment (`h["H"] = v`), for a value pattern bad.
func headerSetTo(name, bad string) []*regexp.Regexp {
	return []*regexp.Regexp{
		regexp.MustCompile(`(?i)\b` + headerSetter + `\s*\(\s*["']` + name + `["']\s*,\s*` + bad),
		regexp.MustCompile(`(?i)\b\w+\s*\[\s*["']` + name + `["']\s*\]\s*=\s*` + bad),
	}
}

var (
	xfoSet      = headerSetTo("X-Frame-Options", `(?:`+badFrameValue+`|`+emptyHeaderValue+valueEnd+`)`)
	cspEmptySet = headerSetTo("Content-Security-Policy", emptyHeaderValue+valueEnd)
)

// phpHeader is PHP's header('Name: value') for a value pattern bad, in either
// quote, ending the string where the call closes or takes its replace flag: a
// value concatenated after the quote ('X-Frame-Options: ' . $mode) is not
// empty. A double-quoted string may hold single quotes ('self') before the
// part that matters, and the other way round.
func phpHeader(name string, bad func(quote string) string) *regexp.Regexp {
	return regexp.MustCompile(`(?i)\bheader\s*\(\s*(?:"` + name + `\s*:` + bad(`"`) + `|'` + name + `\s*:` + bad(`'`) + `)`)
}

// phpBadXFO: the value is empty, ALLOWALL or *, and is the whole string.
func phpBadXFO(q string) string {
	return `\s*(?:ALLOWALL|ALLOW-FROM\s+\*|\*)?\s*` + q + `\s*[,)]`
}

// phpBadCSP: the policy is empty, or lets any origin frame the page.
func phpBadCSP(q string) string {
	return `(?:\s*` + q + `\s*[,)]|[^` + q + `\n]*\bframe-ancestors\s+\*)`
}

// xfoNeed and cspNeed are the literals a header-name pattern needs.
const (
	xfoNeed = "rame-Options|RAME-OPTIONS|rame-options"
	cspNeed = "ecurity-Policy|ECURITY-POLICY|ecurity-policy"
)

var framingRules = []rule{{
	id: RuleFramingOff, cwe: "CWE-1021", severity: findings.SeverityMedium,
	confidence:  findings.ConfidenceMedium,
	message:     "Framing protection (X-Frame-Options / frame-ancestors) is switched off in source",
	description: "Clickjacking protection switched off: Spring Security frameOptions().disable(), frameOptions(f -> f.disable()), headers().disable(); X-Frame-Options set to ALLOWALL, * or the empty string, or removed from the response; Content-Security-Policy frame-ancestors *, or the policy set to the empty string; helmet frameguard: false / xFrameOptions: false; Django @xframe_options_exempt, X_FRAME_OPTIONS = 'ALLOWALL', XFrameOptionsMiddleware left out of MIDDLEWARE",
	remediation: "Send X-Frame-Options: DENY (or SAMEORIGIN where the application frames its own pages) and Content-Security-Policy: frame-ancestors 'none' or a list of the origins allowed to frame the page. Spring Security: keep the default headers, or use frameOptions(f -> f.sameOrigin()). Express: keep helmet's frameguard. Django: keep XFrameOptionsMiddleware and remove @xframe_options_exempt from views a user acts on.",
	tags:        []string{"clickjacking", "headers", "spring", "express", "django", "owasp-a05"},
	patterns: []pattern{
		{langs: java, need: "frameOptions", re: regexp.MustCompile(`\bframeOptions\s*\(\s*\)\s*\.\s*disable\s*\(`)},
		{langs: java, need: "frameOptions", re: regexp.MustCompile(`\bframeOptions\s*\(\s*` + lambdaOrRef("disable"))},
		{langs: java, need: "frameOptions", re: regexp.MustCompile(`\bframeOptions\s*\{\s*disable\s*\(\s*\)`)},
		{langs: java, need: "headers", re: regexp.MustCompile(`\bheaders\s*\(\s*\)\s*\.\s*disable\s*\(`)},
		{langs: java, need: "headers", re: regexp.MustCompile(`\bheaders\s*\(\s*` + lambdaOrRef("disable"))},
		{langs: allCode, need: xfoNeed, re: xfoSet[0]},
		{langs: allCode, need: xfoNeed, re: xfoSet[1]},
		{langs: allCode, need: xfoNeed, re: regexp.MustCompile(`(?i)\b(?:remove|removeHeader|delete|del|pop)\s*\(\s*["']X-Frame-Options["']\s*\)`)},
		// Ruby calls delete without parentheses as often as with them.
		{langs: rbL, need: xfoNeed, re: regexp.MustCompile(`(?i)\bdelete\s+["']X-Frame-Options["']`)},
		{langs: py, need: xfoNeed, re: regexp.MustCompile(`(?i)\bdel\s+[\w.]+\s*\[\s*["']X-Frame-Options["']\s*\]`)},
		{langs: allCode, need: "frame-ancestors", re: regexp.MustCompile(`(?i)\b\w+\s*\(\s*["']Content-Security-Policy["']\s*,\s*(?:"[^"\n]*|'[^'\n]*)\bframe-ancestors\s+\*`)},
		{langs: allCode, need: cspNeed, re: cspEmptySet[0]},
		{langs: allCode, need: cspNeed, re: cspEmptySet[1]},
		// PHP names the header and its value in one string.
		{langs: phpL, need: xfoNeed, re: phpHeader("X-Frame-Options", phpBadXFO)},
		{langs: phpL, need: cspNeed, re: phpHeader("Content-Security-Policy", phpBadCSP)},
		{langs: phpL, need: xfoNeed, re: regexp.MustCompile(`(?i)\bheader_remove\s*\(\s*["']X-Frame-Options["']`)},
		{langs: js, need: "frameguard", near: "helmet", re: regexp.MustCompile(`\bframeguard\s*:\s*false\b`)},
		{langs: js, need: "xFrameOptions", near: "helmet", re: regexp.MustCompile(`\bxFrameOptions\s*:\s*false\b`)},
		{langs: py, need: "xframe_options_exempt", re: regexp.MustCompile(`(?m)^[ \t]*@xframe_options_exempt\b`)},
		{langs: py, need: "X_FRAME_OPTIONS", re: regexp.MustCompile(`\bX_FRAME_OPTIONS\s*=\s*` + badFrameValue)},
	},
}, {
	id: RuleSessionFixationOff, cwe: "CWE-384", severity: findings.SeverityMedium,
	message:     "Session fixation protection is switched off: the session id is kept across login",
	description: "Spring Security sessionFixation().none(), sessionFixation(f -> f.none()), a method reference to none, Kotlin sessionFixation { none() }",
	remediation: "Keep Spring Security's default (changeSessionId), or use migrateSession / newSession, so authentication issues a new session id.",
	tags:        []string{"session", "spring", "owasp-a07"},
	patterns: []pattern{
		{langs: java, need: "sessionFixation", re: regexp.MustCompile(`\bsessionFixation\s*\(\s*\)\s*\.\s*none\s*\(`)},
		{langs: java, need: "sessionFixation", re: regexp.MustCompile(`\bsessionFixation\s*\(\s*` + lambdaOrRef("none"))},
		{langs: java, need: "sessionFixation", re: regexp.MustCompile(`\bsessionFixation\s*\{\s*none\s*\(\s*\)`)},
	},
}}

// djangoFramingFramedRe: the settings module protects its pages from being
// framed: a middleware that names frames or security headers (Django's own
// XFrameOptionsMiddleware, or one of the project's), or a frame-ancestors
// policy (django-csp's CSP_FRAME_ANCESTORS, or the directive in its policy
// dict). Read with comments blanked, so an entry commented out is removed.
var djangoFramingFramedRe = regexp.MustCompile(`(?i)frame[-_]ancestors|['"][\w.]*(?:frame|securityheader|secureheader)[\w.]*middleware['"]`)

// scanDjangoFraming reports a Django settings module whose MIDDLEWARE keeps
// sessions but not XFrameOptionsMiddleware: at the commented-out entry when
// there is one, at MIDDLEWARE otherwise. Django sends X-Frame-Options only
// from that middleware, so without it every page can be framed.
func scanDjangoFraming(path string, lang lexctx.Lang, content []byte) []findings.Finding {
	mw, ok := djangoSessionMiddleware(path, lang, content)
	if !ok || djangoFramingFramedRe.MatchString(commentsBlanked(lang, content)) {
		return nil
	}
	line := mw.lineOf(content, "XFrameOptionsMiddleware")
	return []findings.Finding{{
		RuleID:     RuleFramingOff,
		Severity:   findings.SeverityMedium,
		Confidence: findings.ConfidenceMedium,
		Message:    "Framing protection (X-Frame-Options / frame-ancestors) is switched off in source: Django MIDDLEWARE keeps sessions but not XFrameOptionsMiddleware",
		Location:   findings.Location{FilePath: path, StartLine: line, EndLine: line},
		Metadata:   map[string]string{"cwe": "CWE-1021", "language": lang.String()},
	}}
}
