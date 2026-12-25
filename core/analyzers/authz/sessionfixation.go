package authz

import (
	"regexp"
	"sort"
	"strings"

	"github.com/nox-hq/nox/core/findings"
	"github.com/nox-hq/nox/core/lexctx"
	"github.com/nox-hq/nox/core/srcfile"
)

// AUTHN-008, THE PROPOSITION.
//
//	A function signs a user in by writing who they are into the server-side
//	session the request arrived with, and does not give that session a new id.
//	An id planted in the victim's browser before they sign in is then the id of
//	their authenticated session (CWE-384, session fixation).
//
// APPCFG-010 reports the framework's own protection switched off. This rule
// reports the sign-in the framework never sees: a handler that writes the
// session itself.
//
// THE WRITE, one of:
//   - Spring's security context: `setAttribute(SPRING_SECURITY_CONTEXT_KEY,
//     ...)` or `<repository>.saveContext(...)`. That is a sign-in wherever it
//     is written;
//   - an identity key (user, userId, principal, token, role, loggedIn, ...) of
//     the session: Java and Kotlin `session.setAttribute` / `.put`, Express
//     `req.session.userId =`, Django `request.session["user_id"] =`,
//     aiohttp_session and flask_session, PHP `$_SESSION[...] =` and Laravel
//     `session()->put`, ASP.NET `Session["UserId"] =` / `SetString`, Go scs
//     `Put` and Fiber `Set`. It counts only in a function that signs someone
//     in: by its name, by the route it is registered on, or because it checks
//     a credential.
//
// COUNTEREXAMPLES, not reported:
//   - the function renews the session (`changeSessionId`, `invalidate`,
//     `req.session.regenerate`, `cycle_key`, `session_regenerate_id`,
//     `RenewToken`, a helper named for it), or the function in the same file
//     that calls it does;
//   - the framework renews: Django's `login(request, user)`, passport's
//     `req.login`, the servlet `request.login`, and Spring's success handlers,
//     which run after its session strategy;
//   - no server-side session: a SecurityContextRepository that keeps the
//     context in the request, and sessions kept whole in a signed cookie
//     (Flask, Starlette, cookie-session, iron-session), where there is no id to
//     fix. Rails keeps its session in a cookie by default, so Ruby is not read;
//   - a pending second factor, a profile change, a sign-out;
//   - an e-mail address or a token on its own, in a function that is only
//     named for a registration, a reset or an invitation: those remember one
//     or the other between their steps. It counts with a credential check, a
//     login-named function or route, a session or access token obtained in the
//     function, or a user written beside it.
//
// WHERE IT IS REPORTED: at the first such write in the function.

// SessionFixationRuleID is AUTHN-008.
const SessionFixationRuleID = "AUTHN-008"

var (
	springContextWriteRe = regexp.MustCompile(`\.\s*(?:setAttribute|put)\s*\(\s*(?:["']SPRING_SECURITY_CONTEXT["']|(?:\w+\s*\.\s*)*SPRING_SECURITY_CONTEXT(?:_KEY)?\b)|\b\w+(?:\s*\(\s*\))?\s*\.\s*saveContext\s*\(`)
	requestScopedCtxRe   = regexp.MustCompile(`\b(?:RequestAttribute|Null)SecurityContextRepository\b`)

	// The key is group 1 in every pattern.
	jvmSessionWriteRe     = regexp.MustCompile(`(?i)\b(?:\w*sess(?:ion)?|get(?:Http)?Session\s*\([^()]*\))\s*(?:\.\s*(?:getAttributes\s*\(\s*\)|attributes)\s*)?\.\s*(?:setAttribute|put)\s*\(\s*(["'][\w.\-]+["']|[\w.]+)\s*,`)
	jsSessionWriteRe      = regexp.MustCompile(`\b(?:req|request|ctx|context|c)\s*\.\s*session\s*(?:!\s*)?(?:\.\s*(\w+)|\[\s*(["'][\w.\-]+["'])\s*\])\s*=[^=>]`)
	jsSessionSetRe        = regexp.MustCompile(`\b(?:req|request|ctx|context|c)\s*\.\s*session\s*\.\s*set\s*\(\s*(["'][\w.\-]+["'])\s*,`)
	djangoSessionWriteRe  = regexp.MustCompile(`\brequest\s*\.\s*session\s*\[\s*(["'][\w.\-]+["'])\s*\]\s*=[^=]`)
	pySessionWriteRe      = regexp.MustCompile(`\bsession\s*\[\s*(["'][\w.\-]+["'])\s*\]\s*=[^=]`)
	phpSessionWriteRe     = regexp.MustCompile(`\$_SESSION\s*\[\s*(["'][\w.\-]+["'])\s*\]\s*=[^=>]`)
	laravelSessionWriteRe = regexp.MustCompile(`(?:\bsession\s*\(\s*\)\s*->\s*put|\bSession\s*::\s*put)\s*\(\s*(["'][\w.\-]+["'])\s*,`)
	csSessionWriteRe      = regexp.MustCompile(`\bSession\s*(?:\[\s*("[\w.\-]+")\s*\]\s*=[^=]|\.\s*Set(?:String|Int32)?\s*\(\s*("[\w.\-]+"|[\w.]+)\s*,)`)
	goSCSWriteRe          = regexp.MustCompile(`(?i)\b\w*sess\w*\s*\.\s*Put\s*\(\s*[^,\n]+,\s*("[\w.\-]+"|[\w.]+)\s*,`)
	goFiberWriteRe        = regexp.MustCompile(`\bsess(?:ion)?\s*\.\s*Set\s*\(\s*("[\w.\-]+")\s*,`)

	// A server-side store for the bare `session[...]` of Python.
	pyServerSessionRe = regexp.MustCompile(`\baiohttp_session\b|\bflask_session\b`)
	pySignedSessionRe = regexp.MustCompile(`\b(?:EncryptedCookieStorage|NaClCookieStorage|SimpleCookieStorage|starlette|fastapi)\b`)
	// JavaScript stores that keep the whole session in the cookie.
	jsSignedSessionRe = regexp.MustCompile(`["'](?:cookie-session|iron-session(?:/\w+)?|client-sessions|@fastify/secure-session|koa-session)["']`)

	identityKeyRe = regexp.MustCompile(`^(?:is|session|current|login|logged|loggedin|auth|portal)?` +
		`(?:user|username|userid|uid|useremail|userrole|usertype|userinfo|userdetails|userobj|email|principal|token|sessiontoken|accesstoken|authtoken|jwt|identity|identityid|caller|` +
		`account|accountid|member|memberid|customer|customerid|employee|employeeid|admin|adminid|role|loggedin|login|authenticated|auth)$`)
	// An e-mail address or a token is also what a reset or a registration
	// remembers between its steps, before anyone is signed in.
	weakKeyRe   = regexp.MustCompile(`^(?:email|useremail|token)$`)
	loginNameRe = regexp.MustCompile(`(?i)log[_-]?in|log[_-]?on|sign[_-]?in|sign[_-]?on|authenticat`)
	// The function obtains a session or an access token for the user, or
	// signs in at another service.
	issuesSessionRe = regexp.MustCompile(`(?i)\b(?:mint|issue|create|open)_?(?:user_?)?session\s*\(|\baccess_?token\b|["'][^"'\s]*/(?:login|sign-?in|authenticate)["']`)
	keySuffixRe     = regexp.MustCompile(`(?i)_?(?:attr|attribute|key)$`)

	signInNameRe    = regexp.MustCompile(`(?i)log[_-]?in|log[_-]?on|sign[_-]?in|sign[_-]?on|sign[_-]?up|authenticat|regist(?:er|ration)|reset[_-]?password|password[_-]?reset|recover|invit|activat|magic[_-]?link|(?:continue|resume)_?session`)
	notSignInNameRe = regexp.MustCompile(`(?i)log_?out|log_?off|sign_?out|update|change|edit|profile|setting`)
	// Spring runs these after its session authentication strategy.
	springAfterAuthRe = regexp.MustCompile(`^(?:successfulAuthentication|onAuthenticationSuccess|saveContext)$`)
	// A check of a secret the caller presented.
	credentialCheckRe = regexp.MustCompile(`(?i)\b(?:check_?password\w*|verify_?password\w*|password_?verify|checkpw|validate_?(?:login|credentials|user)|auth(?:enticate)?_?(?:user)?|password_?matches|compare_?password)\s*\(` +
		`|\bbcrypt\w*\s*\.\s*compare|\bargon2\w*\s*\.\s*verify|\bnotifyContainerAboutLogin\s*\(|\b\w*encoder\s*\.\s*matches\s*\(` +
		`|\b(?:recovery|reset|magic|invite|login|one_?time)_?(?:code|token)\s*!==?`)
	// A route in an annotation, a decorator or an attribute.
	routeMarkRe     = regexp.MustCompile(`[@\[]\s*[\w.]+\s*\([^)\n]*?["'](/[^"']*)["']`)
	routeCallbackRe = regexp.MustCompile(`\.\s*(?:get|post|put|patch|all|use|route)\s*\(\s*["'\x60](/[^"'\x60]*)["'\x60][^;]*$`)

	renewsSessionRe = regexp.MustCompile(`(?i)\bchangeSessionId\b|session\w*(?:\s*\([^()]*\))?\s*(?:\?\.|!!\.|\.|->)\s*(?:(?:invalidate|abandon|clear|migrate)\s*\(|regenerate\b)` +
		`|\binvalidateSession|\bcycle_key\b|\bsession\s*\.\s*flush\b|\bsession_regenerate_id\b|\bsess_regenerate\b|\bRenewToken\b|\bSessionIDManager\b` +
		`|\bsess\s*\.\s*(?:Regenerate|Reset|invalidate)\s*\(|\bSession\s*::\s*(?:regenerate|invalidate|migrate)\b|\bonAuthentication\s*\(` +
		`|\b(?:renew|rotate|regenerate|recreate|refresh|reset|new|fresh)_?\w*session\w*\s*\(`)
	// Sign-in calls that renew the session themselves.
	frameworkLoginRe = regexp.MustCompile(`(?m)\breq(?:uest)?\s*\.\s*log[iI]n\s*\(|^\s*(?:\w+\s*\.\s*)*(?:auth_|django_)?login\s*\(\s*(?:self\s*\.\s*)?request\s*,|\b(?:Auth\s*::\s*|auth\s*\([^()]*\)\s*->\s*)(?:guard\s*\([^()]*\)\s*->\s*)?(?:login|loginUsingId|attempt)\s*\(`)
	// A session held in a local under any name.
	jvmSessionLocalRe = regexp.MustCompile(`\b(\w+)\s*=\s*[\w.()]*\bgetSession\s*\(`)
	jvmInvalidateRe   = regexp.MustCompile(`\b(\w+)\s*(?:\?|!!)?\s*\.\s*invalidate\s*\(`)
	// Micronaut's session.clear() empties the session and keeps its id.
	jvmClearRe = regexp.MustCompile(`(?i)session\w*\s*\.\s*clear\s*\(\s*\)`)

	emptyValueRe = regexp.MustCompile(`^\s*(?:null|nil|None|undefined|false|False|""|'')\s*[;,)\n]`)
)

type sessionWrite struct {
	at      int
	context bool // Spring's security context: a sign-in wherever it is written
	weak    bool // an e-mail address or a token: needs more than the function's name
}

// scanSessionFixation reports AUTHN-008 in one source file.
func scanSessionFixation(path string, lang lexctx.Lang, raw []byte) []findings.Finding {
	if !mayWriteSession(raw) || skipPasswordChangePath(path, lang) {
		return nil
	}
	codeB := lexctx.MaskNonCode(lang, raw)
	code := string(codeB)
	view := withoutComments(lang, raw)
	writes := sessionWrites(lang, code, view)
	if len(writes) == 0 {
		return nil
	}
	fns := &functionFinder{lang: lang, codeB: codeB, code: code}
	reported := map[int]bool{}
	var out []findings.Finding
	for _, w := range writes {
		s, ok := fns.signIn(w.at, path, view)
		if !ok || reported[s.start] || notSignInNameRe.MatchString(s.name) || (isJVM(lang) && springAfterAuthRe.MatchString(s.name)) {
			continue
		}
		body := code[s.start:s.end]
		if !w.context && !signInNameRe.MatchString(s.name) && !signInNameRe.MatchString(s.route) && !credentialCheckRe.MatchString(body) {
			continue
		}
		if !strongWriteIn(writes, s.pwSpan) && !loginNameRe.MatchString(s.name) && !loginNameRe.MatchString(s.route) &&
			!credentialCheckRe.MatchString(body) && !issuesSessionRe.MatchString(view[s.start:s.end]) {
			continue
		}
		if renewsSession(lang, body) || fns.callerRenews(s) {
			continue
		}
		reported[s.start] = true
		line := lexctx.LineForOffset(raw, w.at)
		out = append(out, findings.Finding{
			RuleID:     SessionFixationRuleID,
			Severity:   findings.SeverityMedium,
			Confidence: findings.ConfidenceMedium,
			Message:    "Sign-in keeps the session id the browser already had, so an id planted before login becomes the authenticated session",
			Location:   findings.Location{FilePath: path, StartLine: line, EndLine: line},
			Metadata:   map[string]string{"cwe": "CWE-384", "language": lang.String()},
		})
	}
	return out
}

// strongWriteIn reports whether the function also writes who the user is.
func strongWriteIn(writes []sessionWrite, sp pwSpan) bool {
	for _, w := range writes {
		if !w.weak && sp.start <= w.at && w.at < sp.end {
			return true
		}
	}
	return false
}

func mayWriteSession(raw []byte) bool {
	s := string(raw)
	return strings.Contains(s, "ession") || strings.Contains(s, "sess.") || strings.Contains(s, "_SESSION") || strings.Contains(s, "saveContext")
}

func renewsSession(lang lexctx.Lang, body string) bool {
	if isJVM(lang) {
		body = jvmClearRe.ReplaceAllString(body, "")
		held := map[string]bool{}
		for _, m := range jvmSessionLocalRe.FindAllStringSubmatch(body, -1) {
			held[m[1]] = true
		}
		for _, m := range jvmInvalidateRe.FindAllStringSubmatch(body, -1) {
			if held[m[1]] {
				return true
			}
		}
	}
	return renewsSessionRe.MatchString(body) || frameworkLoginRe.MatchString(body)
}

// sessionWrites returns the writes of an identity into the session, in order.
// Keys are read from view, which keeps strings; the write itself must be code.
func sessionWrites(lang lexctx.Lang, code, view string) []sessionWrite {
	var res []*regexp.Regexp
	switch lang {
	case lexctx.LangJava, lexctx.LangKotlin:
		res = []*regexp.Regexp{jvmSessionWriteRe}
	case lexctx.LangJavaScript:
		res = []*regexp.Regexp{jsSessionWriteRe, jsSessionSetRe}
	case lexctx.LangPython:
		if pySignedSessionRe.MatchString(code) {
			return nil
		}
		res = []*regexp.Regexp{djangoSessionWriteRe}
		if pyServerSessionRe.MatchString(code) {
			res = append(res, pySessionWriteRe)
		}
	case lexctx.LangPHP:
		res = []*regexp.Regexp{phpSessionWriteRe, laravelSessionWriteRe}
	case lexctx.LangCSharp:
		res = []*regexp.Regexp{csSessionWriteRe}
	case lexctx.LangGo:
		res = []*regexp.Regexp{goSCSWriteRe, goFiberWriteRe}
	}
	var out []sessionWrite
	isCode := func(at int) bool { return at < len(code) && code[at] == view[at] }
	for _, re := range res {
		for _, m := range re.FindAllStringSubmatchIndex(view, -1) {
			if isCode(m[0]) && !emptyValueRe.MatchString(view[valueStart(view, m[1]):]) {
				if key := normalizeSessionKey(submatch(view, m)); identityKeyRe.MatchString(key) {
					out = append(out, sessionWrite{at: m[0], weak: weakKeyRe.MatchString(key)})
				}
			}
		}
	}
	if isJVM(lang) && !requestScopedCtxRe.MatchString(code) {
		for _, m := range springContextWriteRe.FindAllStringIndex(view, -1) {
			if isCode(m[0]) {
				out = append(out, sessionWrite{at: m[0], context: true})
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].at < out[j].at })
	return out
}

// submatch returns the first group that matched.
func submatch(s string, m []int) string {
	for i := 2; i+1 < len(m); i += 2 {
		if m[i] >= 0 {
			return s[m[i]:m[i+1]]
		}
	}
	return ""
}

// valueStart is where the written value begins: a pattern that ends in `=[^=]`
// has consumed one byte of it.
func valueStart(s string, end int) int {
	if end > 0 && s[end-1] != ',' {
		return end - 1
	}
	return end
}

// normalizeSessionKey is the last word of a session key, in lower case and
// without separators: "of.portal.userId" is userid, and
// SessionAuthFilter.TOKEN_ATTR is token.
func normalizeSessionKey(key string) string {
	key = strings.Trim(key, `"'`)
	key = key[strings.LastIndexByte(key, '.')+1:]
	key = keySuffixRe.ReplaceAllString(key, "")
	return strings.ToLower(strings.NewReplacer("_", "", "-", "").Replace(key))
}

// functionFinder finds the function a write belongs to.
type functionFinder struct {
	lang  lexctx.Lang
	codeB []byte
	code  string
	spans []pwSpan // Go and Python, listed once
}

func (f *functionFinder) at(at int) (pwSpan, bool) {
	switch f.lang {
	case lexctx.LangGo, lexctx.LangPython:
		if f.spans == nil {
			if f.lang == lexctx.LangGo {
				f.spans = goFunctionSpans(f.code)
			} else {
				f.spans = pyFunctionSpans(f.code)
			}
		}
		return pyInnermost(f.spans, f.code, at)
	case lexctx.LangJavaScript:
		return jsFunctionAt(f.codeB, at)
	}
	return braceFunctionAt(f.codeB, at)
}

type signInSpan struct {
	pwSpan
	route string
}

// signIn returns the function that owns the write. An anonymous callback
// belongs to the function around it, up to a named one or a route handler,
// whose path is returned. PHP code outside any function is the page itself,
// named after its file.
func (f *functionFinder) signIn(at int, path, view string) (signInSpan, bool) {
	sp, ok := f.at(at)
	if !ok {
		if f.lang != lexctx.LangPHP {
			return signInSpan{}, false
		}
		return signInSpan{pwSpan: pwSpan{end: len(f.code), name: path[strings.LastIndexByte(path, '/')+1:]}}, true
	}
	for sp.name == "" {
		if m := routeCallbackRe.FindStringSubmatch(view[max(0, sp.start-300):sp.start]); m != nil {
			return signInSpan{pwSpan: sp, route: m[1]}, true
		}
		outer, ok := f.at(sp.start)
		if !ok || outer.start >= sp.start {
			break
		}
		sp = outer
	}
	return signInSpan{pwSpan: sp, route: f.markedRoute(sp.start, view)}, true
}

// markedRoute returns the route written on the function that starts at start:
// in the lines of decorators right above a Python def, elsewhere between the
// end of the declaration before it and its body.
func (f *functionFinder) markedRoute(start int, view string) string {
	from := strings.LastIndexAny(f.code[:start], ";{}") + 1
	if f.lang == lexctx.LangPython {
		for from = start; from > 0; {
			prev := strings.LastIndexByte(f.code[:from-1], '\n') + 1
			if !strings.HasPrefix(strings.TrimSpace(f.code[prev:from]), "@") {
				break
			}
			from = prev
		}
	}
	if m := routeMarkRe.FindStringSubmatch(view[from:start]); m != nil {
		return m[1]
	}
	return ""
}

// callerRenews reports whether a function of this file that calls s renews
// the session.
func (f *functionFinder) callerRenews(s signInSpan) bool {
	if s.name == "" || s.start == 0 {
		return false
	}
	for _, m := range regexp.MustCompile(`\b`+srcfile.Quote(s.name)+`\s*\(`).FindAllStringIndex(f.code, -1) {
		if c, ok := f.at(m[0]); ok && renewsSession(f.lang, f.code[c.start:c.end]) {
			return true
		}
	}
	return false
}
