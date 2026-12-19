package authz

import (
	"fmt"
	"regexp"
	"sort"
	"strings"

	"github.com/nox-hq/nox/core/findings"
)

// A third claim is made over the same route inventory.
//
// AUTHN-002, THE PROPOSITION.
//
//	An unauthenticated route that checks a credential -- a login, an OTP or
//	second-factor step, or a password reset confirmed with a token -- has
//	nothing in front of it or inside it that limits how often a caller may
//	try: no rate limiter or throttle on the route, its router or the
//	application, and no attempt counting or lockout in the handler or the
//	functions it calls.
//
// A credential route is named so by the end of its path (login, signin,
// authenticate, otp, mfa, 2fa, a reset confirmed by token) or shows it in its
// handler (bcrypt.compare, check_password, authenticate(),
// passwordEncoder.matches). A route behind authentication middleware is not
// one: re-entering a password to change it needs a session first.
//
// Spring Security's own login is a credential route with no controller:
// formLogin() and httpBasic() install it, and Spring Security counts no
// failed attempts unless the application does. Each is reported where it is
// configured, unless the repository counts attempts or limits requests
// anywhere in its JVM code.
//
// COUNTEREXAMPLES. A limiter or throttle on the route chain or in the handler
// (express-rate-limit, @nestjs/throttler, slowapi, Flask-Limiter,
// django-ratelimit, Bucket4j, Resilience4j), attempt counting or a lockout
// (failed attempts, locked until, max attempts), a CAPTCHA; and, for the whole
// repository, a limiter applied to every request (app.use(limiter), a
// globally registered @fastify/rate-limit, ThrottlerGuard as APP_GUARD,
// django-axes, DRF DEFAULT_THROTTLE_CLASSES, Flask-Limiter default_limits).
//
// WHAT IT CANNOT SEE: a limit enforced by a reverse proxy, gateway or WAF.
// The message says so, and the confirming test is the one an attacker runs.
//
// WHERE IT IS REPORTED: at the route registration, or at the view a Django
// URL pattern names, where the limiting decorator belongs; and also at each
// password check the handler makes or reaches, where attempt counting belongs
// -- two different places, so a check in the handler's own body is reported
// too, unless it is on the very line the route finding is on. Only a
// credential route reports a check (not AUTHN-003, not Spring's formLogin),
// once per line however many routes reach it, and never in a test or example
// file. The handler's callees are resolved one level, as the handler text is,
// and a callee's own callee one more level where it stays in the callee's
// file (JavaScript, Python, Django) or class (NestJS, Spring/JAX-RS, through
// this, self or an unqualified call); nothing deeper. Callees: Express/Fastify
// (a named function or a method of an imported module), NestJS (a method of an
// injected service the handler calls through `this.<field>.<method>(`; only a
// route whose path names a credential, because Nest hands every route every
// service class), Django function views, Flask and FastAPI (a function called
// by name), and Spring and JAX-RS (a method called through a field or
// parameter whose declared type is a class, or the implementation of an
// interface, in the repository). A Next.js route handler reads the checks in its
// own file only (imports are not followed). Laravel, Go, ASP.NET, Rails and
// Actix report the check the same way, from the handler's own body (a closure,
// a controller action, an actix function) and from the functions it calls: in
// the same file or class for a Laravel controller, a Rails controller (its
// ancestors and modules), an ASP.NET controller or minimal API (a method of the
// class, or of the class a field's declared type names), and an actix handler;
// in the same package for a Go handler (a function or method called by name,
// whose callee's own callee must stay in its file). An argon2 or scrypt key
// derivation counts as a check in Go only when the same body compares it
// (subtle.ConstantTimeCompare, bytes.Equal, hmac.Equal). Known gaps: Razor
// Pages, axum (no route view of it), a service class outside the controllers
// directory of a Laravel or Rails application, a limiter written in a model,
// middleware class, initializer or proxy configuration this reader does not
// open.

// BruteForceRuleID is AUTHN-002.
const BruteForceRuleID = "AUTHN-002"

// UnthrottledIssueRuleID is AUTHN-003: the same proposition over the routes
// that create something for an anonymous caller instead of checking a
// credential -- an account, a password reset message, a one-time code. No
// credential is guessed there; each request allocates a record or sends a
// message, so an unthrottled one is CWE-770, mass account creation and
// e-mail or SMS flooding.
const UnthrottledIssueRuleID = "AUTHN-003"

// issueSegments name a route that creates an account or sends a reset
// message by its path.
var issueSegments = setOf(
	"register", "registration", "signup", "sign-up", "sign_up", "join",
	"forgot", "forgot-password", "forgot_password", "forgotpassword", "forgotpw", "forgot-pw", "forgot_pw", "password-reset-request", "reset-request", "request-reset",
	"resend", "resend-verification", "resend-code", "resend-otp",
)

// issueStepSegments mark the step of a reset or a one-time code that sends
// it rather than consumes it.
var issueStepSegments = setOf("request", "issue", "send", "resend", "start")

// otpSegments name a one-time code.
var otpSegments = setOf("otp", "mfa", "2fa", "totp", "code")

// limiterRe is attempt limiting on a route chain or in a handler.
var limiterRe = regexp.MustCompile(`(?i)rate[_-]?limit|ratelimit|throttl|\w*limiter\b|slow[_-]?down|express[_-]?brute|\bbrute\w*|lock[_-]?out|locked[_-]?until|account[_-]?locked|failed[_-]?(?:login[_-]?)?attempts?|(?:login|auth|signin|password)[_-]?attempts?|max[_-]?attempts|attempt[_-]?count|captcha|turnstile|bucket4j|@RateLimiter\b|\baxes\b|\block(?:able)\b|governor|\btollbooth\b|\bhttprate\b|\brack[_:-]*attack\b|\b(?:Check)?PasswordSignInAsync\s*\([^)]*,\s*true\s*\)`)

// globalLimiterRe is attempt limiting applied to every request of the
// application, wherever it is written.
var globalLimiterRe = regexp.MustCompile(`(?i)\.use\(\s*(?:['"]/['"]\s*,\s*)?\w*(?:rate[_-]?limit|limiter|throttl|brute|slow[_-]?down)\w*\s*[(),]` +
	`|\.register\(\s*(?:\w*rate[_-]?limit\w*|require\(\s*['"]@fastify/rate-limit['"]\s*\)|import\(\s*['"]@fastify/rate-limit['"]\s*\))` +
	`|provide\s*:\s*APP_GUARD\s*,\s*useClass\s*:\s*\w*Throttler\w*` +
	`|useGlobalGuards\([^)]*Throttler` +
	`|['"]axes['"]|\bAxesMiddleware\b|\bAxesBackend\b|\bAxesStandaloneBackend\b` +
	`|\bDEFAULT_THROTTLE_CLASSES\b|\bdefault_limits\s*=|\bSlowAPIMiddleware\b|\bRatelimitMiddleware\b`)

// lockClearRe is an expression that CLEARS a lock or a failure count: a
// password reset unlocks the account, and a login resets the count on success.
// That is the opposite of limiting attempts, though it names the same fields.
var lockClearRe = regexp.MustCompile(`(?i)\bset(?:locked(?:[_-]?until)?|account[_-]?locked|failed[_-]?(?:login[_-]?)?attempts?)\s*\(\s*(?:null|nil|none|undefined|false|0)\s*\)` +
	`|\b(?:locked[_-]?until|is[_-]?locked|account[_-]?locked|failed[_-]?(?:login[_-]?)?attempts?|lockout[_-]?(?:end|enabled|on[_-]?failure)|should[_-]?lockout)\s*[:=]\s*(?:null|nil|none|undefined|false|0)\b` +
	// ASP.NET Identity, Rails and Laravel name the clearing call, not a field
	// (ResetAccessFailedCountAsync names none of limiterRe's words, so it needs no entry).
	`|\bSetLockoutEndDateAsync\s*\(\s*\w+\s*,\s*(?:null|DateTimeOffset\s*\.\s*MinValue)\s*\)|\bSetLockoutEnabledAsync\s*\(\s*\w+\s*,\s*false\s*\)` +
	`|\breset[_-]?failed[_-]?(?:login[_-]?)?attempts?\w*|\bRateLimiter\s*::\s*(?:clear|resetAttempts)\s*\(`)

// limitsAttempts reports whether text limits or counts attempts, reading it
// without its lock-clearing expressions: only the clearing expression itself
// is set aside, so a function that also counts or sets a lock still limits.
func limitsAttempts(text string) bool {
	return limiterRe.MatchString(lockClearRe.ReplaceAllString(text, " "))
}

// credentialSegments name a route that checks a credential by its path.
var credentialSegments = setOf(
	"login", "signin", "sign-in", "sign_in", "logon", "log-in", "authenticate", "authentication",
	"otp", "verify-otp", "verify_otp", "mfa", "2fa", "totp", "two-factor", "two_factor", "verify-2fa", "verify-mfa",
)

// resetSegments name a password reset; it checks a credential when it is the
// step that consumes the token.
var resetSegments = setOf("reset", "reset-password", "reset_password", "password-reset", "password_reset", "resetpassword", "resetpw", "reset-pw", "reset_pw")

// resetConfirmSegments mark the reset step that consumes the token.
var resetConfirmSegments = setOf("confirm", "complete", "finish", "set", "new", "verify")

// principalReadRe is a handler reading the authenticated caller.
var principalReadRe = regexp.MustCompile(`\b(?:req|request|ctx|c)\s*\??\.\s*(?:user|auth|currentUser|principal|session\s*\.\s*user(?:Id)?)\b|\bcurrent_user\b|\bg\s*\.\s*user\b|\bgetServerSession\s*\(|@AuthenticationPrincipal|\bSecurityContextHolder\b`)

// passwordCheckRe is a handler comparing a submitted password with a stored one.
var passwordCheckRe = regexp.MustCompile(`\bbcrypt(?:js)?\s*\.\s*(?:compare|compareSync|checkpw)\s*\(|\bargon2\s*\.\s*verify\s*\(|\bcheck_password\s*\(|\bcheck_password_hash\s*\(|\bverify_password\s*\(|\bverifyPassword\s*\(|\bcomparePassword\s*\(|\bcheckPassword\s*\(|\bpwd_context\s*\.\s*verify\s*\(|\bpasswordEncoder\s*\.\s*matches\s*\(|\bauthenticate\s*\(\s*(?:request\s*,|username\s*=)`)

// credentialRoute reports whether r checks a credential, what kind, and
// whether its path says so.
func credentialRoute(v routeView) (kind string, byPath, ok bool) {
	r := v.route
	switch r.Method {
	case "GET", "HEAD", "OPTIONS", "DELETE":
		return "", false, false
	}
	segs := pathSegments(r.Path)
	// The action is named at the end of the path: /admin/login and
	// /login/auth log in, /sys/user/login/setting/userEdit edits a setting.
	tail := segs
	if len(tail) > 2 {
		tail = tail[len(tail)-2:]
	}
	if issuing(tail) {
		return "", false, false
	}
	for _, s := range tail {
		if credentialSegments[s] {
			return "a credential check", true, true
		}
	}
	if anySegment(tail, resetSegments) && (hasPathParam(r.Path) || anySegment(tail, resetConfirmSegments) && !djangoResetDone(v)) {
		return "a password reset token check", true, true
	}
	// NestJS hands the reader a handler together with every service class it
	// calls, so a login's password check would be read into every route of
	// the controller: there the path alone names a credential route.
	if v.known && v.framework != "nestjs" && passwordCheckRe.MatchString(v.handler) {
		return "a password check", false, true
	}
	return "", false, false
}

// issuing reports whether a path tail names a route that creates an account
// or sends a reset message or one-time code (AUTHN-003's routes).
func issuing(tail []string) bool {
	if anySegment(tail, issueSegments) {
		return true
	}
	return anySegment(tail, issueStepSegments) && (anySegment(tail, resetSegments) || anySegment(tail, otpSegments))
}

// anySegment reports whether one of segs is in set.
func anySegment(segs []string, set map[string]bool) bool {
	for _, s := range segs {
		if set[s] {
			return true
		}
	}
	return false
}

// djangoResetDone: Django names the page shown after a reset
// "password_reset_complete"; it consumes no token.
func djangoResetDone(v routeView) bool {
	segs := pathSegments(v.route.Path)
	return v.route.Reader == ReaderDjango && len(segs) > 0 && segs[len(segs)-1] == "complete"
}

// issueRoute reports whether r creates an account or sends a reset message
// or one-time code, and what it does.
func issueRoute(v routeView) (string, bool) {
	switch v.route.Method {
	case "GET", "HEAD", "OPTIONS", "DELETE":
		return "", false
	}
	segs := pathSegments(v.route.Path)
	if len(segs) > 2 {
		segs = segs[len(segs)-2:]
	}
	if !issuing(segs) {
		return "", false
	}
	switch {
	case anySegment(segs, setOf("register", "registration", "signup", "sign-up", "sign_up", "join")):
		return "creates an account", true
	case anySegment(segs, otpSegments):
		return "sends a one-time code", true
	default:
		return "sends a password reset or verification message", true
	}
}

type bruteForceHit struct {
	rule, file, route, kind string
	line                    int
	// sites are the password checks in functions the handler calls.
	sites []siteRef
	// site: the hit is one of those checks, not the route.
	site bool
}

// The password checks the compiled and server-side languages add. They are
// read only in a file of their own language: `.authenticate(` is a login in
// Ruby and the name of a Passport middleware in JavaScript.
var (
	goCheckRe     = regexp.MustCompile(`\bbcrypt\s*\.\s*CompareHashAndPassword\s*\(|\bargon2id?\s*\.\s*ComparePasswordAndHash\s*\(`)
	phpCheckRe    = regexp.MustCompile(`\bHash\s*::\s*check\s*\(|\bpassword_verify\s*\(|\bAuth\s*::\s*(?:guard\s*\([^)]*\)\s*->\s*)?attempt\s*\(|\bauth\s*\(\s*[^)]*\)\s*->\s*attempt\s*\(`)
	csharpCheckRe = regexp.MustCompile(`\b(?:PasswordSignInAsync|CheckPasswordAsync|CheckPasswordSignInAsync|VerifyHashedPassword)\s*\(|\bBCrypt\s*\.\s*(?:Enhanced)?Verify\s*\(`)
	rubyCheckRe   = regexp.MustCompile(`\.\s*authenticate\s*\(|\bvalid_password\?\s*\(|\bBCrypt::Password\s*\.\s*new\s*\([^)]*\)\s*==|\bauthenticate_by\s*\(`)
	rustCheckRe   = regexp.MustCompile(`\bbcrypt\s*::\s*verify\s*\(|\bpbkdf2\s*::\s*\w*(?:verify|check)\w*\s*\(|\bscrypt\s*::\s*scrypt_check\s*\(`)
	// goDeriveRe derives a key from a password; it is a check only where the
	// same body compares the result.
	goDeriveRe  = regexp.MustCompile(`\bargon2\s*\.\s*(?:IDKey|Key)\s*\(|\bscrypt\s*\.\s*Key\s*\(`)
	goCompareRe = regexp.MustCompile(`\bsubtle\s*\.\s*ConstantTimeCompare\s*\(|\bbytes\s*\.\s*Equal\s*\(|\bhmac\s*\.\s*Equal\s*\(`)
)

// checkPatterns are the regexps that find a password check in a file of the
// given path, and whether Go's key derivations count there.
func checkPatterns(file string) (res []*regexp.Regexp, derive bool) {
	lower := strings.ToLower(file)
	switch {
	case strings.HasSuffix(lower, ".go"):
		return []*regexp.Regexp{passwordCheckRe, goCheckRe}, true
	case strings.HasSuffix(lower, ".php"):
		return []*regexp.Regexp{passwordCheckRe, phpCheckRe}, false
	case strings.HasSuffix(lower, ".cs"):
		return []*regexp.Regexp{passwordCheckRe, csharpCheckRe}, false
	case strings.HasSuffix(lower, ".rb"):
		return []*regexp.Regexp{passwordCheckRe, rubyCheckRe}, false
	case strings.HasSuffix(lower, ".rs"):
		return []*regexp.Regexp{passwordCheckRe, rustCheckRe}, false
	}
	return []*regexp.Regexp{passwordCheckRe}, false
}

// passwordCheckSites returns the line of each password check in text[from:to].
// A declaration of a function named like a check (`function checkPassword(`) is
// not a check.
func passwordCheckSites(file, text string, lineStarts []int, from, to int) []siteRef {
	if from < 0 || to > len(text) || from >= to {
		return nil
	}
	res, derive := checkPatterns(file)
	if derive && goCompareRe.MatchString(text[from:to]) {
		res = append(res[:len(res):len(res)], goDeriveRe)
	}
	var out []siteRef
	seen := map[int]bool{}
	for _, re := range res {
		for _, loc := range re.FindAllStringIndex(text[from:to], -1) {
			at := from + loc[0]
			if seen[at] || declaresFunction(text, at, from+loc[1]-1) {
				continue
			}
			seen[at] = true
			out = append(out, siteRef{file, lineAt(lineStarts, at)})
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].line < out[j].line })
	return out
}

var declKeywordRe = regexp.MustCompile(`\b(?:def\s+(?:self\s*\.\s*)?|def\s+self\s*|function\s+&?|func\s*(?:\([^)]*\)\s*)?|fn\s+)$`)

// declModifierRe: modifiers and a return type before a name, `public async
// Task<bool> `, which a call never has.
var declModifierRe = regexp.MustCompile(`\b(?:public|private|protected|internal|static|async|override|virtual|abstract|sealed|extern|unsafe|pub)\s+(?:[\w<>\[\],.?:&*]+\s+)*$`)

// declaresFunction reports whether the call-shaped match at [at, open] is a
// declaration: preceded by a function keyword or by modifiers and a type, or
// its parameter list is followed by a body.
func declaresFunction(text string, at, open int) bool {
	lineStart := strings.LastIndexByte(text[:at], '\n') + 1
	before := text[lineStart:at]
	if declKeywordRe.MatchString(before) || declModifierRe.MatchString(before) {
		return true
	}
	end := matchClose(text, open)
	if end < 0 {
		return false
	}
	rest := strings.TrimLeft(text[end+1:min(len(text), end+1+64)], " \t\r\n")
	return strings.HasPrefix(rest, "{")
}

// unlimitedCredentialRoute reports whether v meets the proposition of
// AUTHN-002 (a credential check) or AUTHN-003 (an account or a message issued).
func unlimitedCredentialRoute(v routeView, globalLimiter bool) (bruteForceHit, bool) {
	r := v.route
	if globalLimiter || r.Authz != "" || nonProductionPath(r.FilePath) || v.loopbackOnly {
		return bruteForceHit{}, false
	}
	rule := BruteForceRuleID
	kind, byPath, ok := credentialRoute(v)
	credential := ok
	if !ok {
		if kind, ok = issueRoute(v); !ok {
			return bruteForceHit{}, false
		}
		rule, byPath = UnthrottledIssueRuleID, true
	}
	// An inline check (a 401 answer) is what a login handler does to a wrong
	// password, so it does not make the route authenticated. Middleware does;
	// so does a handler not named for logging in that reads the caller: it is
	// re-entering a password to change it, which needs a session first.
	inline := strings.HasPrefix(r.Authn, "an inline")
	guarded := r.Authn != "" && !inline && (!byPath || !loginStepAuthn(v))
	if guarded || inline && !byPath && principalReadRe.MatchString(v.handler) {
		return bruteForceHit{}, false
	}
	if limitsAttempts(v.chain) || limitsAttempts(v.handler) || limitsAttempts(v.extraText) {
		return bruteForceHit{}, false
	}
	sites := v.checkSites
	if v.resolveCallees != nil && credential {
		text, found := v.resolveCallees()
		if limitsAttempts(text) {
			return bruteForceHit{}, false
		}
		sites = append(append([]siteRef(nil), sites...), found...)
	}
	h := bruteForceHit{rule: rule, file: r.FilePath, line: r.Line, route: strings.TrimSpace(r.Method + " " + r.Path), kind: kind}
	// NestJS hands every route every service class it injects; only a route
	// whose path names a credential can own a check found in one.
	if credential && (v.framework != "nestjs" || byPath) {
		h.sites = sites
	}
	if v.defFile != "" {
		h.file, h.line = v.defFile, v.defLine
	}
	return h, true
}

// passportAuthnRe is Passport's authenticate middleware.
var passportAuthnRe = regexp.MustCompile(`\bpassport\s*\.\s*authenticate\s*\(`)

// guestOnlyRe is a guard that admits only a caller with NO session: the
// login and registration pages' own guard.
var guestOnlyRe = regexp.MustCompile(`(?i)not[_-]?(?:authenticated|authed|logged[_-]?in|signed[_-]?in)|ensure[_-]?logged[_-]?out|redirect[_-]?if[_-]?authenticated|guest[_-]?only`)

// loginStepAuthn reports whether the authentication a route view names is the
// credential step itself rather than a session in front of it, on a route
// whose path names logging in, registering or a reset: Passport's
// authenticate() there runs the strategy that checks the submitted password
// (or creates the account); a guest-only guard admits exactly the anonymous
// caller; and a lone argument read as a guard is the route's handler, since
// no route that logs a caller in can require a session first.
func loginStepAuthn(v routeView) bool {
	a := v.route.Authn
	return v.soleArgGuard || passportAuthnRe.MatchString(a) || guestOnlyRe.MatchString(a)
}

// bruteForceHits runs AUTHN-002 over the route views, one hit per location.
func bruteForceHits(views []routeView, globalLimiter bool) []bruteForceHit {
	var out, sites []bruteForceHit
	seen := map[string]bool{}
	for _, v := range views {
		h, ok := unlimitedCredentialRoute(v, globalLimiter)
		key := fmt.Sprintf("%s:%d", h.file, h.line)
		if ok && !seen[key] {
			seen[key] = true
			out = append(out, h)
		}
		if ok {
			sites = append(sites, h)
		}
	}
	// A check is reported once, after every route, however many routes reach it.
	for _, h := range sites {
		for _, s := range h.sites {
			key := fmt.Sprintf("%s:%d", s.file, s.line)
			if seen[key] || nonProductionPath(s.file) {
				continue
			}
			seen[key] = true
			out = append(out, bruteForceHit{rule: h.rule, file: s.file, line: s.line, route: h.route, kind: h.kind, site: true})
		}
	}
	return out
}

// springLoginRe is Spring Security installing its own login: form login or
// HTTP Basic, in the lambda DSL or the chained one.
var springLoginRe = regexp.MustCompile(`\.\s*(formLogin|httpBasic)\s*\(`)

// springDisabledRe: the configurer the match opened is switched off.
var springDisabledRe = regexp.MustCompile(`^\s*(?:\)\s*\.\s*disable\s*\(|AbstractHttpConfigurer\s*::\s*disable|\w+\s*->\s*\w+\s*\.\s*disable\s*\(\s*\)\s*\))`)

// springLogins reports Spring Security logins in files, unless the
// repository's JVM code counts attempts or limits requests anywhere.
func springLogins(files []*jvmFile) []bruteForceHit {
	for _, f := range files {
		if limiterRe.MatchString(f.sans) {
			return nil
		}
	}
	var out []bruteForceHit
	for _, f := range files {
		if nonProductionPath(f.path) {
			continue
		}
		for _, m := range springLoginRe.FindAllStringSubmatchIndex(f.code, -1) {
			if springDisabledRe.MatchString(f.code[m[1]:]) {
				continue
			}
			what := "form login"
			if f.code[m[2]:m[3]] == "httpBasic" {
				what = "HTTP Basic"
			}
			out = append(out, bruteForceHit{rule: BruteForceRuleID, file: f.path, line: lineAt(f.lineStarts, m[0]), route: "Spring Security " + what, kind: "a password check"})
		}
	}
	return out
}

func buildBruteForceFinding(h bruteForceHit) findings.Finding {
	if h.rule == UnthrottledIssueRuleID {
		return findings.Finding{
			RuleID:     UnthrottledIssueRuleID,
			Severity:   findings.SeverityLow,
			Confidence: findings.ConfidenceMedium,
			Location:   findings.Location{FilePath: h.file, StartLine: h.line, EndLine: h.line},
			Message: fmt.Sprintf("%s %s for an anonymous caller with no rate limit or throttle that this reader can see on the route, its router, the application or the handler: mass account creation or message flooding (CWE-770). A limit in a proxy or gateway is not visible here.",
				h.route, h.kind),
			Metadata: map[string]string{"cwe": "CWE-770", "route": h.route},
		}
	}
	if h.site {
		return findings.Finding{
			RuleID:     BruteForceRuleID,
			Severity:   findings.SeverityMedium,
			Confidence: findings.ConfidenceMedium,
			Location:   findings.Location{FilePath: h.file, StartLine: h.line, EndLine: h.line},
			Message: fmt.Sprintf("%s checks a password here (%s:%d is reached from that route) with no rate limit, throttle or lockout that this reader can see on the route, its router, the application or the code it calls: unlimited guessing (CWE-307). Count failed attempts here or limit the route. A limit in a proxy or gateway is not visible here.",
				h.route, h.file, h.line),
			Metadata: map[string]string{"cwe": "CWE-307", "route": h.route, "site": "credential check"},
		}
	}
	return findings.Finding{
		RuleID:     BruteForceRuleID,
		Severity:   findings.SeverityMedium,
		Confidence: findings.ConfidenceMedium,
		Location:   findings.Location{FilePath: h.file, StartLine: h.line, EndLine: h.line},
		Message: fmt.Sprintf("%s performs %s with no rate limit, throttle or lockout that this reader can see on the route, its router, the application or the handler: unlimited guessing (CWE-307). A limit in a proxy or gateway is not visible here.",
			h.route, h.kind),
		Metadata: map[string]string{
			"cwe":   "CWE-307",
			"route": h.route,
			"site":  "route",
		},
	}
}
