package authz

import (
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/nox-hq/nox/core/analyzers/upload"
	"github.com/nox-hq/nox/core/findings"
	"github.com/nox-hq/nox/core/internal/workcount"
	"github.com/nox-hq/nox/core/lexctx"
	nsource "github.com/nox-hq/nox/core/source"
	"github.com/nox-hq/nox/core/srcfile"
)

// AUTHZ-002, THE PROPOSITION.
//
//	A handler reads a role- or privilege-like value from a place the CLIENT
//	controls -- an HTTP header, a cookie or the query string -- and branches on
//	it as an access decision by comparing it with a string literal. Any caller
//	sets that header or that cookie, so the check grants whatever it guards
//	(CWE-807, reliance on untrusted inputs in a security decision). The
//	server-side truth is what should decide: the session, a verified token's
//	claims, or the user record loaded by id.
//
// Languages, and what each covers (the proposition is the same in all of them):
//   - Python: request.COOKIES/cookies, headers, META["HTTP_.."], GET/args/
//     query_params; FastAPI Header/Cookie/Query parameters. `if`, `elif`, ternary.
//   - JavaScript/TypeScript: req.headers/header()/get(), cookies, query,
//     searchParams, cookies()/headers(), destructuring, NestJS @Headers/@Query/
//     @Cookies. `if`, ternary, `switch`/`case`.
//   - Java: request.getHeader/getParameter, Spring @RequestHeader/@CookieValue/
//     @RequestParam (GET handlers). `if`, ternary, `.equals`, `switch`.
//   - Kotlin: the Java sources, Spring annotations in `name: Type` form, Ktor
//     call.request.headers/cookies/queryParameters["x"]. `==`, `in listOf(..)`,
//     `when (x) { "admin" -> }`.
//   - Go: r.Header.Get, r.Cookie(..) (+ .Value), r.URL.Query().Get, gin
//     GetHeader/Cookie/Query/DefaultQuery, echo QueryParam/Cookie, fiber
//     Get/Cookies/Query, and FormValue only in a handler that checks for GET.
//     `==`, `strings.EqualFold`, `switch x { case "admin": }`, and the
//     `if v := r.Header.Get(..); v == ".."` form.
//   - C#: Request.Headers/Cookies/Query["x"] (and TryGetValue), [FromHeader]/
//     [FromQuery] parameters. `==`, `x.Equals(..)`, `string.Equals(x, ..)`,
//     `is "admin"`, `switch`.
//   - PHP: $_COOKIE, $_GET, $_SERVER["HTTP_.."], getallheaders()[..], Laravel and
//     Symfony $request->header/cookie/query (and ->headers/cookies/query->get).
//     `==`, `===`, `in_array($x, [..])`, `switch`.
//   - Ruby: cookies[:x] and request.cookies[..] (NOT cookies.signed/encrypted:
//     those cannot be forged), request.headers/env["HTTP_.."], request.GET/
//     query_parameters, and params[:x] ONLY inside an index/show/search/...
//     action (params also carries the body elsewhere). `==`, `.eql?`,
//     `%w[..].include?(x)`, `case x when "admin"`, `unless`, modifier `if`.
// Not covered in any language: Rust, Scala, Swift, C/C++, Perl and the rest.
//
// THE SOURCE (never the request body: a body legitimately carries a role in an
// admin form, for example an invitation):
//   - Python: request.COOKIES/cookies, request.headers, request.META["HTTP_.."],
//     request.GET/args/query_params (.get or subscript); FastAPI parameters
//     defaulting to Header(...), Cookie(...) or Query(...);
//   - JS/TS: req.headers[..]/.x/.get(..), req.header(..)/req.get(..),
//     req.cookies.x/[..]/.get(..), cookies().get(..), headers().get(..),
//     req.query.x/[..], searchParams.get(..), a destructuring of req.headers,
//     req.cookies or req.query, NestJS @Headers/@Query/@Cookies parameters;
//   - Java/Kotlin: request.getHeader(..), request.getParameter(..), Spring
//     @RequestHeader, @CookieValue, and @RequestParam on a @GetMapping.
//
// The request's cookies or headers may go by a local name (`const cookies =
// request.cookies`, a cookie parser that verifies nothing, `await cookies()`,
// `await headers()`). A header or cookie object handed in as a parameter is not
// read: its name and type say nothing about whose it is. A path that looks like browser code is read only
// when the file reads the incoming request.
//
// THE FLOW is the source expression itself in the condition, or a local
// assigned from one in the same function (a destructuring, an `a or b`
// fallback, a cast or a trim included), followed through ONE alias.
//
// THE DECISION is an equality or inequality with a string literal (`==`, `===`,
// `!=`, `!==`, `.equals("x")`, `"x".equals(v)`, `v in ("a", "b")`, a literal
// array's `.includes(v)`) in an `if`, an `elif` or a ternary; for a header or a
// cookie also kept in a variable or returned. In Java also a cookie found by
// name and its value compared on the same line.
//
// THE VALUE IS ROLE-LIKE by name -- the variable, the header, the cookie or the
// key holds one of the words role, scope, admin, badge, tier, level,
// permission, privilege, group, clearance, staff, superuser, entitlement, plan,
// lane, access, or account type, or a header x-..internal.. -- or by the literal it is compared with
// (admin, owner, manager, lead, superuser, staff, elevated, executive,
// privileged, trusted_*, *_admin, enterprise*, internal ...).
//
// COUNTEREXAMPLES, not reported:
//   - the value comes from the server: req.user.role, request.user.is_staff,
//     session["role"], a verified token's claims, a principal;
//   - the request body (req.body, request.json, request.POST, @RequestBody);
//   - a null, presence or typeof check; validation by membership in an
//     identifier (`role in Role.values`, `ALL_ROLES.includes(role)`) or a
//     `not in` whose branch answers 400 / invalid;
//   - a comparison whose branch only builds a query filter
//     (`where.role = role`, `qb.andWhere(...)`) and answers nothing;
//   - names that are not roles: sort, format, lang, theme, page, and the
//     Accept, Content-Type, If-None-Match, User-Agent, Origin, Referer,
//     Authorization and CSRF headers;
//   - test, spec, fixture, seed, example, docs, mock, minified, vendored and
//     browser-side files.
//
// KNOWN FALSE NEGATIVES: a comparison hidden in a helper (`isAdmin(req)`), a
// switch or `match` statement, a value compared on a later alias, a Java cookie
// loop that compares name and value on separate lines, a path parameter, a
// query value compared into a boolean, and a role-like value compared only with
// a non-literal constant.
//
// WHERE IT IS REPORTED: at the `if` (or the ternary's line), once per line.
// The finding carries the source kind (header, cookie, query) and the name of
// the value, never a value.

// cvLongest bounds the line a kept comparison is read on.
const cvLongest = 4000

// ClientValueRuleID is AUTHZ-002.
const ClientValueRuleID = "AUTHZ-002"

type cvPattern struct {
	re       *regexp.Regexp
	kind     string
	keyGroup int
	noCall   bool // a match followed by `(` is a method call, not a property
	// recvGroup, when set, is the receiver in the match; a receiver named like
	// an HTTP response is not the incoming request.
	recvGroup int
	// needs names a condition on the enclosing function: "get" for a handler
	// that checks for GET (Go FormValue), "action" for a Rails read action.
	needs string
}

const cvKey = `(['"])([\w-]+)['"]`

var (
	cvJS = []cvPattern{
		{re: regexp.MustCompile(`\b(?:req|request)\s*\.\s*headers\s*\[\s*` + cvKey + `\s*\]`), kind: "header", keyGroup: 2},
		{re: regexp.MustCompile(`\b(?:req|request)\s*\.\s*headers\s*\??\.\s*([A-Za-z_$][\w$]*)`), kind: "header", keyGroup: 1, noCall: true},
		{re: regexp.MustCompile(`\b(?:req|request)\s*\.\s*headers\s*\.\s*get\s*\(\s*` + cvKey + `\s*\)`), kind: "header", keyGroup: 2},
		{re: regexp.MustCompile(`\b(?:req|request)\s*\.\s*(?:header|get)\s*\(\s*` + cvKey + `\s*\)`), kind: "header", keyGroup: 2},
		{re: regexp.MustCompile(`\bheaders\s*\(\s*\)\s*\.\s*get\s*\(\s*` + cvKey + `\s*\)`), kind: "header", keyGroup: 2},
		{re: regexp.MustCompile(`\b(?:req|request)\s*\.\s*cookies\s*\[\s*` + cvKey + `\s*\]`), kind: "cookie", keyGroup: 2},
		{re: regexp.MustCompile(`\b(?:req|request)\s*\.\s*cookies\s*\??\.\s*([A-Za-z_$][\w$]*)`), kind: "cookie", keyGroup: 1, noCall: true},
		{re: regexp.MustCompile(`\b(?:req|request)\s*\.\s*cookies\s*\.\s*get\s*\(\s*` + cvKey + `\s*\)(?:\s*\??\.\s*value)?`), kind: "cookie", keyGroup: 2},
		{re: regexp.MustCompile(`\bcookies\s*\(\s*\)\s*\.\s*get\s*\(\s*` + cvKey + `\s*\)(?:\s*\??\.\s*value)?`), kind: "cookie", keyGroup: 2},
		{re: regexp.MustCompile(`\b(?:req|request)\s*\.\s*query\s*\[\s*` + cvKey + `\s*\]`), kind: "query", keyGroup: 2},
		{re: regexp.MustCompile(`\b(?:req|request)\s*\.\s*query\s*\??\.\s*([A-Za-z_$][\w$]*)`), kind: "query", keyGroup: 1, noCall: true},
		{re: regexp.MustCompile(`\bsearchParams\s*\.\s*get\s*\(\s*` + cvKey + `\s*\)`), kind: "query", keyGroup: 2},
	}
	cvPy = []cvPattern{
		{re: regexp.MustCompile(`\brequest\s*\.\s*(?:COOKIES|cookies)\s*(?:\.\s*get\s*\(\s*|\[\s*)` + cvKey + `\s*(?:,[^()\n]*)?[)\]]`), kind: "cookie", keyGroup: 2},
		{re: regexp.MustCompile(`\brequest\s*\.\s*(?:headers|META)\s*(?:\.\s*get\s*\(\s*|\[\s*)` + cvKey + `\s*(?:,[^()\n]*)?[)\]]`), kind: "header", keyGroup: 2},
		{re: regexp.MustCompile(`\brequest\s*\.\s*(?:GET|args|query_params)\s*(?:\.\s*get\s*\(\s*|\[\s*)` + cvKey + `\s*(?:,[^()\n]*)?[)\]]`), kind: "query", keyGroup: 2},
	}
	cvJava = []cvPattern{
		{re: regexp.MustCompile(`\b(?:request|req|httpRequest|servletRequest|httpServletRequest)\s*\.\s*getHeader\s*\(\s*"([\w-]+)"\s*\)`), kind: "header", keyGroup: 1},
		{re: regexp.MustCompile(`\b(?:request|req|httpRequest|servletRequest|httpServletRequest)\s*\.\s*getParameter\s*\(\s*"([\w-]+)"\s*\)`), kind: "query", keyGroup: 1},
	}
	cvKotlin = []cvPattern{
		{re: regexp.MustCompile(`\b(?:call\s*\.\s*)?request\s*\.\s*headers\s*(?:\[|\.\s*get\s*\()\s*"([\w-]+)"\s*[\])]`), kind: "header", keyGroup: 1},
		{re: regexp.MustCompile(`\b(?:call\s*\.\s*)?request\s*\.\s*cookies\s*(?:\[|\.\s*get\s*\()\s*"([\w-]+)"\s*[\])]`), kind: "cookie", keyGroup: 1},
		{re: regexp.MustCompile(`\b(?:call\s*\.\s*)?request\s*\.\s*queryParameters\s*(?:\[|\.\s*get\s*\()\s*"([\w-]+)"\s*[\])]`), kind: "query", keyGroup: 1},
	}
	cvGoRecvBad = regexp.MustCompile(`(?i)^(?:resp|res|response|rsp|reply|w|rw)$`)
	cvGo        = []cvPattern{
		{re: regexp.MustCompile(`\b(\w+)\s*(?:\(\s*\))?\s*\.\s*Header\s*\.\s*Get\s*\(\s*"([\w-]+)"\s*\)`), kind: "header", keyGroup: 2, recvGroup: 1},
		{re: regexp.MustCompile(`\.\s*GetHeader\s*\(\s*"([\w-]+)"\s*\)`), kind: "header", keyGroup: 1},
		{re: regexp.MustCompile(`\b(?:c|ctx)\s*\.\s*Get\s*\(\s*"([\w-]+)"[^()]*\)`), kind: "header", keyGroup: 1},
		{re: regexp.MustCompile(`\.\s*Cookies?\s*\(\s*"([\w-]+)"\s*\)(?:\s*\.\s*Value)?`), kind: "cookie", keyGroup: 1},
		{re: regexp.MustCompile(`\.\s*Query\s*\(\s*\)\s*\.\s*Get\s*\(\s*"([\w-]+)"\s*\)`), kind: "query", keyGroup: 1},
		{re: regexp.MustCompile(`\.\s*(?:Query|DefaultQuery|QueryParam)\s*\(\s*"([\w-]+)"[^()]*\)`), kind: "query", keyGroup: 1},
		{re: regexp.MustCompile(`\.\s*FormValue\s*\(\s*"([\w-]+)"\s*\)`), kind: "query", keyGroup: 1, needs: "get"},
	}
	cvCS = []cvPattern{
		{re: regexp.MustCompile(`\bRequest\s*\.\s*Headers\s*\[\s*"([\w-]+)"\s*\]`), kind: "header", keyGroup: 1},
		{re: regexp.MustCompile(`\bRequest\s*\.\s*Cookies\s*\[\s*"([\w-]+)"\s*\]`), kind: "cookie", keyGroup: 1},
		{re: regexp.MustCompile(`\bRequest\s*\.\s*Query\s*\[\s*"([\w-]+)"\s*\]`), kind: "query", keyGroup: 1},
	}
	cvPHP = []cvPattern{
		{re: regexp.MustCompile(`\$_COOKIE\s*\[\s*` + cvKey + `\s*\]`), kind: "cookie", keyGroup: 2},
		{re: regexp.MustCompile(`\$_GET\s*\[\s*` + cvKey + `\s*\]`), kind: "query", keyGroup: 2},
		{re: regexp.MustCompile(`\$_SERVER\s*\[\s*(['"])(HTTP_\w+)['"]\s*\]`), kind: "header", keyGroup: 2},
		{re: regexp.MustCompile(`\bgetallheaders\s*\(\s*\)\s*\[\s*` + cvKey + `\s*\]`), kind: "header", keyGroup: 2},
		{re: regexp.MustCompile(`(?:\$request|\brequest\s*\(\s*\))\s*->\s*header\s*\(\s*` + cvKey + `(?:\s*,[^()]*)?\s*\)`), kind: "header", keyGroup: 2},
		{re: regexp.MustCompile(`(?:\$request|\brequest\s*\(\s*\))\s*->\s*cookie\s*\(\s*` + cvKey + `(?:\s*,[^()]*)?\s*\)`), kind: "cookie", keyGroup: 2},
		{re: regexp.MustCompile(`(?:\$request|\brequest\s*\(\s*\))\s*->\s*query\s*\(\s*` + cvKey + `(?:\s*,[^()]*)?\s*\)`), kind: "query", keyGroup: 2},
		{re: regexp.MustCompile(`\$request\s*->\s*headers\s*->\s*get\s*\(\s*` + cvKey + `(?:\s*,[^()]*)?\s*\)`), kind: "header", keyGroup: 2},
		{re: regexp.MustCompile(`\$request\s*->\s*cookies\s*->\s*get\s*\(\s*` + cvKey + `(?:\s*,[^()]*)?\s*\)`), kind: "cookie", keyGroup: 2},
		{re: regexp.MustCompile(`\$request\s*->\s*query\s*->\s*get\s*\(\s*` + cvKey + `(?:\s*,[^()]*)?\s*\)`), kind: "query", keyGroup: 2},
	}
	// Ruby: cookies[:x] is the raw cookie. cookies.signed[..] and
	// cookies.encrypted[..] do not match: the server verified those.
	cvRb = []cvPattern{
		{re: regexp.MustCompile(`\b(?:request\s*\.\s*)?cookies\s*\[\s*(?::|['"])([\w-]+)['"]?\s*\]`), kind: "cookie", keyGroup: 1},
		{re: regexp.MustCompile(`\brequest\s*\.\s*(?:headers|env)\s*\[\s*['"]([\w-]+)['"]\s*\]`), kind: "header", keyGroup: 1},
		{re: regexp.MustCompile(`\brequest\s*\.\s*(?:query_parameters|GET)\s*\[\s*(?::|['"])([\w-]+)['"]?\s*\]`), kind: "query", keyGroup: 1},
		{re: regexp.MustCompile(`\bparams\s*\[\s*(?::|['"])([\w-]+)['"]?\s*\]`), kind: "query", keyGroup: 1, needs: "action"},
		{re: regexp.MustCompile(`\bparams\s*\.\s*fetch\s*\(\s*(?::|['"])([\w-]+)['"]?[^()]*\)`), kind: "query", keyGroup: 1, needs: "action"},
	}

	// Parameters that bind a client-controlled value to a name.
	cvFastAPIRe  = regexp.MustCompile(`(\w+)\s*(?::\s*[^=,()\n]+(?:\[[^\]\n]*\])?)?\s*=\s*(Header|Cookie|Query)\s*\(([^)]*)\)`)
	cvAliasRe    = regexp.MustCompile(`alias\s*=\s*["']([\w-]+)["']`)
	cvNestRe     = regexp.MustCompile(`@(Headers|Query|Cookies)\s*\(\s*['"]([\w-]+)['"]\s*\)\s*(?:readonly\s+)?(\w+)`)
	cvSpringRe   = regexp.MustCompile(`@(RequestHeader|CookieValue|RequestParam)\s*(?:\(([^)]*)\))?\s*(?:final\s+)?[\w.]+(?:<[^>]*>)?(?:\[\])?\s+(\w+)`)
	cvSpringKtRe = regexp.MustCompile(`@(RequestHeader|CookieValue|RequestParam)\s*(?:\(([^)]*)\))?\s*(?:val\s+|var\s+)?(\w+)\s*:`)
	cvFromRe     = regexp.MustCompile(`\[(FromHeader|FromQuery)\s*(?:\(([^)]*)\))?\s*\]\s*(?:string|String|\w+)\??\s+(\w+)`)
	cvTryGetRe   = regexp.MustCompile(`\bRequest\s*\.\s*(Headers|Cookies|Query)\s*\.\s*TryGetValue\s*\(\s*"([\w-]+)"\s*,\s*out\s+(?:var|\w+)\s+(\w+)`)
	cvNameArgRe  = regexp.MustCompile(`Name\s*=\s*"([\w-]+)"`)
	cvQuotedRe   = regexp.MustCompile(`"([\w-]+)"`)
	cvDestrucRe  = regexp.MustCompile(`\b(?:const|let|var)\s*\{([^}]*)\}\s*=\s*(?:req|request)\s*\.\s*(headers|cookies|query)\b`)
	cvGetMapRe   = regexp.MustCompile(`@(Get|Post|Put|Delete|Patch|Request)Mapping`)

	// `name = <source>`: the text before the source on its line. Only a cast
	// or a decode may wrap the source; any other call is not a copy of it.
	cvAssignRe = regexp.MustCompile(`^\s*(?:(?:export\s+)?(?:const|let|var|final|val)\s+|[\w.<>\[\],?]+\s+)?(@?[A-Za-z_$][\w$]*)\s*(?::\s*[^=\n]+?)?\s*=\s*(?:(?:String|str|decodeURIComponent|unquote)?\s*\(\s*)?[^=>()]*$`)

	// Go: `v := src`, `v, ok := src`, `if v := src; ...`, `var v string = src`.
	cvGoAssignRe = regexp.MustCompile(`^\s*(?:(?:if|switch)\s+)?(?:var\s+)?([A-Za-z_]\w*)\s*(?:,\s*[A-Za-z_]\w*\s*)?(?:\s+[\w.*\[\]]+\s*)?(?::=|=)\s*(?:strings\.\w+\(\s*)?[^=()]*$`)

	cvLit  = `(?:'[^'\\\n]*'|"[^"\\\n]*")`
	cvWrap = `(?:!!)?(?:\s*as\s+\w+)?(?:\s*(?:\|\||\?\?|\?:|or)\s*` + cvLit + `)?\s*\)?` +
		`(?:\s*\??\.\s*(?:toLowerCase|toUpperCase|lower|upper|strip|trim|toString|ToString|ToLower|ToUpper|ToLowerInvariant|ToUpperInvariant|Trim|FirstOrDefault|lowercase|uppercase|downcase|upcase|to_s|Value)(?:\s*\(\s*\))?)*`
	cvList = `(` + cvLit + `(?:\s*,\s*` + cvLit + `)*)\s*,?\s*`

	cvFollowCmp  = regexp.MustCompile(`^` + cvWrap + `\s*(===|!==|==|!=|\bis\s+not\b|\bis\b)\s*(` + cvLit + `)`)
	cvFollowEq   = regexp.MustCompile(`^` + cvWrap + `\s*\.\s*(?:[eE]quals(?:IgnoreCase)?|eql\?)\s*\(\s*(` + cvLit + `)\s*(?:,[^()]*)?\)`)
	cvFollowIn   = regexp.MustCompile(`^` + cvWrap + `\s+(not\s+)?in\s*[(\[{]\s*` + cvList + `[)\]}]`)
	cvFollowInKt = regexp.MustCompile(`^` + cvWrap + `\s+(!)?in\s+(?:listOf|setOf|arrayOf|mutableListOf)\s*\(\s*` + cvList + `\)`)
	cvFollowFn   = regexp.MustCompile(`^` + cvWrap + `\s*,\s*(` + cvLit + `)(?:\s*,[^()]*)?\s*\)`)
	cvFollowInPH = regexp.MustCompile(`^` + cvWrap + `\s*,\s*(?:\[|array\s*\()\s*` + cvList + `[\])]`)
	cvPreCmp     = regexp.MustCompile(`(` + cvLit + `)\s*(===|!==|==|!=)\s*\(?\s*$`)
	cvPreEq      = regexp.MustCompile(`(` + cvLit + `)\s*\.\s*(?:[eE]quals(?:IgnoreCase)?|eql\?)\s*\(\s*$`)
	cvPreFn      = regexp.MustCompile(`\b(?:EqualFold|[Ee]quals|strcmp|strcasecmp|hash_equals)\s*\(\s*(` + cvLit + `)\s*,\s*$`)
	cvPreRbW     = regexp.MustCompile(`%w[\[(]([^\])]*)[\])]\s*\.\s*include\?\s*\(\s*$`)
	cvFnBefore   = regexp.MustCompile(`\b(?:EqualFold|[Ee]quals|strcmp|strcasecmp|hash_equals)\s*\(\s*$`)
	cvInArrayBef = regexp.MustCompile(`(!\s*)?\bin_array\s*\(\s*$`)
	cvPrefixWrap = regexp.MustCompile(`(?:strings\.(?:ToLower|ToUpper|TrimSpace)|strtolower|strtoupper|mb_strtolower|trim)\s*\(\s*$`)
	cvSwitchBef  = regexp.MustCompile(`\b(?:switch|when|case)\s*\(?\s*$`)
	cvSwitchRe   = regexp.MustCompile(`\b(?:switch|when|case)\b`)
	cvCaseRe     = regexp.MustCompile(`(?m)\b(?:case|when)\s+` + cvList + `(?::|->|\bthen\b|$)`)
	cvArrowRe    = regexp.MustCompile(`(?m)^\s*` + cvList + `->`)
	cvPreInclude = regexp.MustCompile(`[\[{]\s*` + cvList + `[\]}]\s*\.\s*(?:includes|indexOf|include\?|Contains)\s*\(\s*$`)
	cvLitRe      = regexp.MustCompile(cvLit)
	cvTernaryRe  = regexp.MustCompile(`^\s*\)*\s*\?[^.?]`)

	cvIfRe       = regexp.MustCompile(`\b(?:if|elif|elsif|elseif|unless)\b`)
	cvRbDefRe    = regexp.MustCompile(`(?m)^([ \t]*)def\s+([\w.?!=]+)`)
	cvRbActions  = setOf("index", "show", "search", "list", "new", "edit", "export", "download", "dashboard", "view", "lookup", "filter")
	cvFilterRe   = regexp.MustCompile(`(?i)\b(?:where|andWhere|orWhere|filter|filters|\$match|queryset|qs|query|qb|criteria|conditions?|find)\b`)
	cvResponseRe = regexp.MustCompile(`(?i)\b(?:return|res|response|reply|throw|raise|abort|redirect|render|send|status|jsonify|HttpResponse|JsonResponse|next|yield)\b`)
	cvInvalidRe  = regexp.MustCompile(`(?i)\b(?:400|422|invalid|validation|validationerror|bad_?request|badrequest|unprocessable)\b`)

	cvRoleWords = setOf("role", "roles", "scope", "scopes", "admin", "admins", "badge", "tier", "level", "permission",
		"permissions", "privilege", "privileges", "group", "groups", "clearance", "staff", "superuser", "entitlement",
		"entitlements", "plan", "lane", "access")
	// Words that say the value is something else: a presentation choice, a
	// content negotiation header, a credential or a CSRF token.
	cvBenignWords = setOf("sort", "order", "format", "lang", "language", "locale", "theme", "page", "pages", "debug",
		"log", "logging", "verbose", "color", "colour", "by", "accept", "content", "origin", "referer", "referrer",
		"agent", "host", "encoding", "etag", "match", "with", "forwarded", "csrf", "xsrf", "token", "secret",
		"password", "signature", "nonce", "authorization", "modified", "since", "cache", "control")
	cvRoleLiterals = setOf("admin", "administrator", "superadmin", "sysadmin", "owner", "manager", "lead", "superuser",
		"root", "staff", "elevated", "executive", "privileged", "trusted", "enterprise", "internal", "moderator",
		"supervisor", "director")
	cvTypeNames = setOf("string", "number", "object", "boolean", "undefined", "function", "null", "symbol", "bigint")
)

// cvWords splits a name into lower-case words at case changes and separators.
func cvWords(s string) []string {
	var words []string
	var cur []rune
	flush := func() {
		if len(cur) > 0 {
			words = append(words, strings.ToLower(string(cur)))
			cur = cur[:0]
		}
	}
	rs := []rune(s)
	for i, r := range rs {
		switch {
		case r >= 'A' && r <= 'Z':
			if i > 0 && (rs[i-1] >= 'a' && rs[i-1] <= 'z' || rs[i-1] >= '0' && rs[i-1] <= '9' ||
				(rs[i-1] >= 'A' && rs[i-1] <= 'Z' && i+1 < len(rs) && rs[i+1] >= 'a' && rs[i+1] <= 'z')) {
				flush()
			}
			cur = append(cur, r)
		case r >= 'a' && r <= 'z' || r >= '0' && r <= '9':
			cur = append(cur, r)
		default:
			flush()
		}
	}
	flush()
	return words
}

// cvNameVerdict reads the names a value goes by (variable, header, cookie,
// key): benign wins, otherwise role-like if any of them says so.
func cvNameVerdict(names []string) (roleLike, benign bool) {
	for _, n := range names {
		ws := cvWords(n)
		for i, w := range ws {
			if cvBenignWords[w] {
				benign = true
			}
			if cvRoleWords[w] || (w == "account" && i+1 < len(ws) && ws[i+1] == "type") {
				roleLike = true
			}
		}
	}
	return roleLike, benign
}

func cvLiteralRoleLike(lit string) bool {
	if len(lit) < 2 {
		return false
	}
	ws := cvWords(lit[1 : len(lit)-1])
	for i, w := range ws {
		if cvRoleLiterals[w] || (w == "super" && i+1 < len(ws) && ws[i+1] == "user") {
			return true
		}
	}
	return false
}

func cvLiteralIsTypeName(lit string) bool {
	return len(lit) >= 2 && cvTypeNames[strings.ToLower(lit[1:len(lit)-1])]
}

// clientValueOnlyLang names the languages whose files AUTHZ-002 reads and
// the route readers do not take through the main loop: Go and C# are consumed
// by the compiled-language readers, PHP and Ruby by none.
func clientValueOnlyLang(ext string) (lexctx.Lang, bool) {
	switch ext {
	case ".go":
		return lexctx.LangGo, true
	case ".cs":
		return lexctx.LangCSharp, true
	case ".php":
		return lexctx.LangPHP, true
	case ".rb":
		return lexctx.LangRuby, true
	}
	return lexctx.LangUnknown, false
}

// skipClientValuePath reports paths where the rule makes no claim.
func skipClientValuePath(path string, lang lexctx.Lang) bool {
	p := strings.ToLower(strings.ReplaceAll(path, "\\", "/"))
	if strings.Contains(p, ".min.") || strings.HasSuffix(p, ".d.ts") {
		return true
	}
	for _, s := range strings.Split(p, "/") {
		if strings.HasSuffix(s, ".tests") || strings.HasSuffix(s, ".test") {
			return true
		}
		switch s {
		case "node_modules", "vendor", "third_party", "dist", "build", "docs", "doc", "examples", "example",
			"samples", "sample", "demo", "demos", "mocks", "__mocks__", "fixtures", "fixture", "seeds", "seed",
			"migrations", "stories", "e2e", "spec", "specs", "testdata", "test", "tests", "__tests__":
			return true
		}
	}
	base := p[strings.LastIndexByte(p, '/')+1:]
	for _, w := range []string{"seed", "fixture", "mock", "example", "migration"} {
		if strings.Contains(base, w) {
			return true
		}
	}
	return nsource.IsTestPath(path)
}

func mayReadClientValue(raw []byte) bool {
	s := strings.ToLower(string(raw))
	for _, w := range []string{"header", "cookie", "query", "getparameter", "searchparams", "requestparam", "request.get", "request.args", "meta[", "$_get", "$_server", "params[", "params.fetch", "formvalue", "c.get(", "ctx.get(", "fromheader", "fromquery", "request.env"} {
		if strings.Contains(s, w) {
			return true
		}
	}
	return false
}

// cvTaint is a name bound to a client-controlled value over [start, end).
type cvTaint struct {
	name, key, kind string
	names           []string // every name the value has gone by
	start, end      int
}

type cvOperand struct {
	start, end int
	kind, key  string
	names      []string
}

type cvScan struct {
	lang   lexctx.Lang
	raw    []byte
	code   string
	codeB  []byte
	view   string
	spans  []pwSpan
	taints []cvTaint
	rbDefs []rbDef // Ruby: every def of the file, in order
	rbRead bool
}

// rbDef is one Ruby method: where its def matched, and where its `end` line
// starts, or -1 without one.
type rbDef struct {
	match []int
	end   int
}

func (s *cvScan) scopeEnd(at int) int {
	switch s.lang {
	case lexctx.LangPython:
		if sp, ok := pyInnermost(s.spans, s.code, at); ok {
			return sp.end
		}
		return len(s.code)
	case lexctx.LangRuby:
		if _, end, ok := s.rubyDef(at); ok {
			return end
		}
		return len(s.code)
	case lexctx.LangJavaScript, lexctx.LangJava:
		if sp, ok := jsFunctionAt(s.codeB, at); ok {
			return sp.end
		}
		return len(s.code)
	}
	return s.blockEnd(at)
}

// blockEnd is the end of the innermost `{ }` block around at: the scope of a
// local in Go, Kotlin, C# and PHP.
func (s *cvScan) blockEnd(at int) int {
	depth := 0
	for i := at - 1; i >= 0; i-- {
		switch s.code[i] {
		case '}':
			depth++
		case '{':
			if depth == 0 {
				if end := matchingBrace(s.codeB, i); end >= 0 {
					return end + 1
				}
				return len(s.code)
			}
			depth--
		}
	}
	return len(s.code)
}

// topBlock is the outermost `{ }` block around at: the whole top-level function.
func (s *cvScan) topBlock(at int) (start, end int) {
	start, end = 0, len(s.code)
	for pos := at; ; {
		depth, open := 0, -1
		for i := pos - 1; i >= 0 && open < 0; i-- {
			switch s.code[i] {
			case '}':
				depth++
			case '{':
				if depth == 0 {
					open = i
				} else {
					depth--
				}
			}
		}
		if open < 0 {
			return start, end
		}
		e := matchingBrace(s.codeB, open)
		if e < 0 {
			return start, end
		}
		start, end, pos = open, e+1, open
	}
}

// rubyDef returns the name and end of the nearest `def` before the offset, when
// the offset is still inside it.
func (s *cvScan) rubyDef(at int) (name string, end int, ok bool) {
	if !s.rbRead {
		s.rbRead = true
		s.rbDefs = readRubyDefs(s.view)
	}
	i := sort.Search(len(s.rbDefs), func(i int) bool { return s.rbDefs[i].match[1] > at })
	if i == 0 {
		return "", 0, false
	}
	d := s.rbDefs[i-1]
	name = s.view[d.match[4]:d.match[5]]
	switch {
	case d.end < 0:
		return name, len(s.view), true
	case d.end > at:
		return name, d.end, true
	}
	return "", 0, false
}

// readRubyDefs returns every def of a file with the line that closes it: the
// first `end` line below it with the same indent. It reads the lines once,
// from the last one up, and remembers the nearest `end` of each indent.
func readRubyDefs(view string) []rbDef {
	matches := cvRbDefRe.FindAllStringSubmatchIndex(view, -1)
	workcount.Add(workcount.Rescan, len(view))
	defs := make([]rbDef, len(matches))
	ends := map[int]int{}
	next := len(matches) - 1
	for stop := len(view); next >= 0; {
		start := strings.LastIndexByte(view[:stop], '\n') + 1
		// the defs whose name ends on this line are closed by a line below it
		for ; next >= 0 && matches[next][1] >= start; next-- {
			m := matches[next]
			end, ok := ends[m[3]-m[2]]
			if !ok {
				end = -1
			}
			defs[next] = rbDef{match: m, end: end}
		}
		line := view[start:stop]
		workcount.Add(workcount.Rescan, len(line)+1)
		if indent := leadingSpace(line); strings.HasPrefix(strings.TrimSpace(line), "end") {
			ends[indent] = start
		}
		stop = start - 1
	}
	return defs
}

// paramScopeEnd is the end of the body of the method a parameter belongs to.
func (s *cvScan) paramScopeEnd(at int) int {
	if s.lang == lexctx.LangPython {
		return s.scopeEnd(at)
	}
	open := strings.IndexByte(s.code[at:], '{')
	if open < 0 {
		return len(s.code)
	}
	if end := matchingBrace(s.codeB, at+open); end >= 0 {
		return end + 1
	}
	return len(s.code)
}

func (s *cvScan) unmasked(at int) bool { return at < len(s.code) && s.code[at] == s.view[at] }

func (s *cvScan) patterns() []cvPattern {
	switch s.lang {
	case lexctx.LangPython:
		return cvPy
	case lexctx.LangJava:
		return cvJava
	case lexctx.LangKotlin:
		return append(append([]cvPattern(nil), cvJava...), cvKotlin...)
	case lexctx.LangGo:
		return cvGo
	case lexctx.LangCSharp:
		return cvCS
	case lexctx.LangPHP:
		return cvPHP
	case lexctx.LangRuby:
		return cvRb
	}
	return cvJS
}

// sources finds every source expression in the file.
func (s *cvScan) sources() []cvOperand {
	var out []cvOperand
	for _, p := range s.patterns() {
		for _, m := range p.re.FindAllStringSubmatchIndex(s.view, -1) {
			if !s.unmasked(m[0]) {
				continue
			}
			if p.noCall && strings.HasPrefix(strings.TrimLeft(s.view[m[1]:], " \t"), "(") {
				continue
			}
			if p.recvGroup > 0 && cvGoRecvBad.MatchString(s.view[m[2*p.recvGroup]:m[2*p.recvGroup+1]]) {
				continue
			}
			if p.needs != "" && !s.needsMet(p.needs, m[0]) {
				continue
			}
			key := s.view[m[2*p.keyGroup]:m[2*p.keyGroup+1]]
			out = append(out, cvOperand{start: m[0], end: m[1], kind: p.kind, key: key, names: []string{key}})
		}
	}
	out = append(out, s.localSources()...)
	sort.Slice(out, func(i, j int) bool { return out[i].start < out[j].start })
	return out
}

// needsMet checks the condition a source pattern puts on its function.
func (s *cvScan) needsMet(need string, at int) bool {
	switch need {
	case "get":
		from, to := s.topBlock(at)
		return strings.Contains(s.code[from:to], "MethodGet") || strings.Contains(s.view[from:to], `"GET"`)
	case "action":
		name, _, ok := s.rubyDef(at)
		return ok && cvRbActions[name]
	}
	return true
}

func (s *cvScan) addTaint(name, key, kind string, at, end int) {
	for _, t := range s.taints {
		if t.name == name && t.start <= at && at < t.end {
			return
		}
	}
	names := []string{name}
	if key != "" && key != name {
		names = append(names, key)
	}
	s.taints = append(s.taints, cvTaint{name: name, key: key, kind: kind, names: names, start: at, end: end})
}

// lhsFor returns the local a source expression is assigned to, if the text
// before it on its line (or the line above) is `name = `.
func (s *cvScan) lhsFor(at int) string {
	ls := strings.LastIndexByte(s.view[:at], '\n') + 1
	prefix := s.view[ls:at]
	if strings.TrimSpace(prefix) == "" && ls > 0 {
		prev := strings.TrimRight(s.view[:ls-1], " \t\r")
		pls := strings.LastIndexByte(prev, '\n') + 1
		if strings.HasSuffix(prev, "=") {
			prefix = prev[pls:] + " "
		}
	}
	re := cvAssignRe
	if s.lang == lexctx.LangGo {
		re = cvGoAssignRe
	}
	if m := re.FindStringSubmatch(prefix); m != nil {
		return m[1]
	}
	return ""
}

func (s *cvScan) collect() {
	for _, src := range s.sources() {
		if name := s.lhsFor(src.start); name != "" {
			s.addTaint(name, src.key, src.kind, src.start, s.scopeEnd(src.start))
		}
	}
	for _, m := range cvDestrucRe.FindAllStringSubmatchIndex(s.view, -1) {
		if !s.unmasked(m[0]) {
			continue
		}
		kind := map[string]string{"headers": "header", "cookies": "cookie", "query": "query"}[s.view[m[4]:m[5]]]
		for _, ent := range strings.Split(s.view[m[2]:m[3]], ",") {
			ent = strings.TrimSpace(strings.SplitN(ent, "=", 2)[0])
			key, name := ent, ent
			if i := strings.IndexByte(ent, ':'); i >= 0 {
				key, name = strings.TrimSpace(ent[:i]), strings.TrimSpace(ent[i+1:])
			}
			if name != "" && !strings.ContainsAny(name, " {[") {
				s.addTaint(name, strings.Trim(key, `'"`), kind, m[0], s.scopeEnd(m[0]))
			}
		}
	}
	s.collectParams()
	s.collectAliases()
}

func (s *cvScan) collectParams() {
	switch s.lang {
	case lexctx.LangPython:
		for _, m := range cvFastAPIRe.FindAllStringSubmatchIndex(s.view, -1) {
			if !s.unmasked(m[0]) {
				continue
			}
			name := s.view[m[2]:m[3]]
			key := name
			if a := cvAliasRe.FindStringSubmatch(s.view[m[6]:m[7]]); a != nil {
				key = a[1]
			}
			s.addTaint(name, key, strings.ToLower(s.view[m[4]:m[5]]), m[0], s.paramScopeEnd(m[0]))
		}
	case lexctx.LangCSharp:
		s.collectCSharpParams()
	case lexctx.LangJava, lexctx.LangKotlin:
		springRe := cvSpringRe
		if s.lang == lexctx.LangKotlin {
			springRe = cvSpringKtRe
		}
		for _, m := range springRe.FindAllStringSubmatchIndex(s.view, -1) {
			if !s.unmasked(m[0]) {
				continue
			}
			ann, name := s.view[m[2]:m[3]], s.view[m[6]:m[7]]
			kind := map[string]string{"RequestHeader": "header", "CookieValue": "cookie", "RequestParam": "query"}[ann]
			if ann == "RequestParam" && !s.onGetMapping(m[0]) {
				continue
			}
			key := name
			if m[4] >= 0 {
				if q := cvQuotedRe.FindStringSubmatch(s.view[m[4]:m[5]]); q != nil {
					key = q[1]
				}
			}
			s.addTaint(name, key, kind, m[0], s.paramScopeEnd(m[0]))
		}
	default:
		for _, m := range cvNestRe.FindAllStringSubmatchIndex(s.view, -1) {
			if !s.unmasked(m[0]) {
				continue
			}
			kind := map[string]string{"Headers": "header", "Query": "query", "Cookies": "cookie"}[s.view[m[2]:m[3]]]
			s.addTaint(s.view[m[6]:m[7]], s.view[m[4]:m[5]], kind, m[0], s.paramScopeEnd(m[0]))
		}
	}
}

func (s *cvScan) collectCSharpParams() {
	for _, m := range cvFromRe.FindAllStringSubmatchIndex(s.view, -1) {
		if !s.unmasked(m[0]) {
			continue
		}
		kind := "query"
		if s.view[m[2]:m[3]] == "FromHeader" {
			kind = "header"
		}
		name := s.view[m[6]:m[7]]
		key := name
		if m[4] >= 0 {
			if q := cvNameArgRe.FindStringSubmatch(s.view[m[4]:m[5]]); q != nil {
				key = q[1]
			}
		}
		s.addTaint(name, key, kind, m[0], s.paramScopeEnd(m[0]))
	}
	for _, m := range cvTryGetRe.FindAllStringSubmatchIndex(s.view, -1) {
		if !s.unmasked(m[0]) {
			continue
		}
		kind := map[string]string{"Headers": "header", "Cookies": "cookie", "Query": "query"}[s.view[m[2]:m[3]]]
		s.addTaint(s.view[m[6]:m[7]], s.view[m[4]:m[5]], kind, m[0], s.scopeEnd(m[0]))
	}
}

// onGetMapping reports whether the nearest mapping annotation before at is a
// @GetMapping: a @RequestParam on a POST handler is a form field.
func (s *cvScan) onGetMapping(at int) bool {
	ms := cvGetMapRe.FindAllStringSubmatch(s.view[max(0, at-800):at], -1)
	return len(ms) > 0 && ms[len(ms)-1][1] == "Get"
}

// collectAliases follows each tainted name through one copy: `x = role`,
// `x = role.lower()`, `x = role or ""`.
func (s *cvScan) collectAliases() {
	base := append([]cvTaint(nil), s.taints...)
	for _, t := range base {
		re := regexp.MustCompile(`^\s*(?:(?:const|let|var|final|val)\s+|[\w<>\[\]]+\s+)?([A-Za-z_$][\w$]*)\s*(?::\s*[^=\n]+?)?\s*=\s*\(?\s*` +
			srcfile.Quote(t.name) + `\b` + cvWrap + `\s*;?\s*$`)
		for pos := t.start; pos < t.end && pos < len(s.view); {
			nl := strings.IndexByte(s.view[pos:], '\n')
			end := len(s.view)
			if nl >= 0 {
				end = pos + nl
			}
			if m := re.FindStringSubmatch(s.view[pos:end]); len(m) > 1 && m[1] != t.name && pos > t.start {
				s.addTaint(m[1], t.key, t.kind, pos, t.end)
				s.taints[len(s.taints)-1].names = append(s.taints[len(s.taints)-1].names, t.names...)
			}
			pos = end + 1
		}
	}
}

func isIdent(b byte) bool {
	return b == '_' || b == '$' || b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b >= '0' && b <= '9'
}

// operandsIn lists the tainted operands inside view[from:to].
// srcs are in the order they stand.
func (s *cvScan) operandsIn(srcs []cvOperand, from, to int) []cvOperand {
	var out []cvOperand
	first := sort.Search(len(srcs), func(i int) bool { return srcs[i].start >= from })
	for i := first; i < len(srcs) && srcs[i].start < to; i++ {
		workcount.Add(workcount.UseScan, 1)
		if srcs[i].end <= to {
			out = append(out, srcs[i])
		}
	}
	for _, t := range s.taints {
		if t.start >= to || from >= t.end {
			continue
		}
		for i := from; i < to; {
			j := strings.Index(s.view[i:to], t.name)
			if j < 0 {
				break
			}
			at := i + j
			i = at + len(t.name)
			if at > 0 && (isIdent(s.view[at-1]) || s.view[at-1] == '.') || i < len(s.view) && isIdent(s.view[i]) || !s.unmasked(at) {
				continue
			}
			out = append(out, cvOperand{start: at, end: i, kind: t.kind, key: t.key, names: t.names})
		}
	}
	return out
}

type cvHit struct {
	op     cvOperand
	lits   []string
	notIn  bool
	sw     bool // a switch / when / case on the value
	endCmp int
}

// compare reads an operand's comparison with literals, before or after it.
func (s *cvScan) compare(o cvOperand, condStart, condEnd int) (cvHit, bool) {
	follow, before := s.view[o.end:condEnd], s.view[condStart:o.start]
	if loc := cvPrefixWrap.FindStringIndex(before); loc != nil {
		before = before[:loc[0]]
	}
	hit := cvHit{op: o}
	switch {
	case cvSwitchBef.MatchString(before):
		hit.lits, hit.sw, hit.endCmp = s.caseLiterals(o.end), true, o.end
		if len(hit.lits) == 0 {
			return cvHit{}, false
		}
	case cvFollowCmp.MatchString(follow):
		m := cvFollowCmp.FindStringSubmatchIndex(follow)
		hit.lits, hit.endCmp = []string{follow[m[4]:m[5]]}, o.end+m[1]
	case cvFollowEq.MatchString(follow):
		m := cvFollowEq.FindStringSubmatchIndex(follow)
		hit.lits, hit.endCmp = []string{follow[m[2]:m[3]]}, o.end+m[1]
	case cvFollowIn.MatchString(follow):
		m := cvFollowIn.FindStringSubmatchIndex(follow)
		hit.lits, hit.endCmp = cvLitRe.FindAllString(follow[m[4]:m[5]], -1), o.end+m[1]
		hit.notIn = m[2] >= 0
	case cvFollowInKt.MatchString(follow):
		m := cvFollowInKt.FindStringSubmatchIndex(follow)
		hit.lits, hit.endCmp = cvLitRe.FindAllString(follow[m[4]:m[5]], -1), o.end+m[1]
		hit.notIn = m[2] >= 0
	case cvFnBefore.MatchString(before) && cvFollowFn.MatchString(follow):
		m := cvFollowFn.FindStringSubmatchIndex(follow)
		hit.lits, hit.endCmp = []string{follow[m[2]:m[3]]}, o.end+m[1]
	case cvInArrayBef.MatchString(before) && cvFollowInPH.MatchString(follow):
		m := cvFollowInPH.FindStringSubmatchIndex(follow)
		hit.lits, hit.endCmp = cvLitRe.FindAllString(follow[m[2]:m[3]], -1), o.end+m[1]
		hit.notIn = cvInArrayBef.FindStringSubmatch(before)[1] != ""
	case cvPreCmp.MatchString(before):
		hit.lits, hit.endCmp = []string{cvPreCmp.FindStringSubmatch(before)[1]}, o.end
	case cvPreEq.MatchString(before):
		hit.lits, hit.endCmp = []string{cvPreEq.FindStringSubmatch(before)[1]}, o.end
	case cvPreFn.MatchString(before):
		hit.lits, hit.endCmp = []string{cvPreFn.FindStringSubmatch(before)[1]}, o.end
	case cvPreInclude.MatchString(before):
		hit.lits, hit.endCmp = cvLitRe.FindAllString(cvPreInclude.FindStringSubmatch(before)[1], -1), o.end
	case cvPreRbW.MatchString(before):
		for _, w := range strings.Fields(cvPreRbW.FindStringSubmatch(before)[1]) {
			hit.lits = append(hit.lits, `"`+w+`"`)
		}
		hit.endCmp = o.end
	default:
		return cvHit{}, false
	}
	return hit, true
}

// caseLiterals reads the string literals of the arms of the switch, when or
// case whose subject ends at offset at.
func (s *cvScan) caseLiterals(at int) []string {
	var text string
	if s.lang == lexctx.LangRuby {
		lineStart := strings.LastIndexByte(s.view[:at], '\n') + 1
		lineEnd := len(s.view)
		if nl := strings.IndexByte(s.view[at:], '\n'); nl >= 0 {
			lineEnd = at + nl
		}
		indent := leadingSpace(s.view[lineStart:lineEnd])
		var b strings.Builder
		for pos, n := lineEnd+1, 0; pos < len(s.view) && n < 60; n++ {
			e := strings.IndexByte(s.view[pos:], '\n')
			end := len(s.view)
			if e >= 0 {
				end = pos + e
			}
			line := s.view[pos:end]
			if t := strings.TrimSpace(line); t != "" && (leadingSpace(line) < indent || leadingSpace(line) == indent && strings.HasPrefix(t, "end")) {
				break
			}
			b.WriteString(line + "\n")
			pos = end + 1
		}
		text = b.String()
	} else {
		open := strings.IndexByte(s.code[at:], '{')
		if open < 0 || open > 200 {
			return nil
		}
		end := matchingBrace(s.codeB, at+open)
		if end < 0 {
			return nil
		}
		text = s.view[at+open : end]
	}
	var lits []string
	for _, m := range cvCaseRe.FindAllStringSubmatch(text, -1) {
		lits = append(lits, cvLitRe.FindAllString(m[1], -1)...)
	}
	for _, m := range cvArrowRe.FindAllStringSubmatch(text, -1) {
		lits = append(lits, cvLitRe.FindAllString(m[1], -1)...)
	}
	return lits
}

// roleLike reports whether the decision is on a role-like value: by name, or by
// the literal it is compared with. A benign name wins over either.
func (h cvHit) roleLike() bool {
	nameRole, benign := cvNameVerdict(h.op.names)
	if benign {
		return false
	}
	for _, l := range h.lits {
		if len(l) == 2 || cvLiteralIsTypeName(l) { // "" is a presence check
			return false
		}
	}
	if nameRole {
		return true
	}
	// x-internal-request and its like mark a caller as the system's own.
	if key := strings.ToLower(h.op.key); h.op.kind == "header" && strings.HasPrefix(key, "x-") && slices.Contains(cvWords(key), "internal") {
		return true
	}
	for _, l := range h.lits {
		if cvLiteralRoleLike(l) {
			return true
		}
	}
	return false
}

// branchBody returns the text the condition guards: the block, the statement,
// or, in Python, the indented lines under it.
func (s *cvScan) branchBody(ls, lineEnd, ifAt int) string {
	switch s.lang {
	case lexctx.LangPython, lexctx.LangRuby:
		return s.indentedBody(ls, lineEnd, ifAt)
	case lexctx.LangGo:
		open := strings.IndexByte(s.code[ifAt:], '{')
		if open < 0 {
			return ""
		}
		if end := matchingBrace(s.codeB, ifAt+open); end >= 0 {
			return s.view[ifAt+open : end]
		}
		return ""
	}
	open := strings.IndexByte(s.code[ifAt:], '(')
	if open < 0 {
		return ""
	}
	closeAt := ifAt + open
	depth := 0
	for ; closeAt < len(s.code); closeAt++ {
		if s.code[closeAt] == '(' {
			depth++
		} else if s.code[closeAt] == ')' {
			depth--
			if depth == 0 {
				break
			}
		}
	}
	rest := s.code[min(closeAt+1, len(s.code)):]
	i := 0
	for i < len(rest) && strings.ContainsRune(" \t\r\n", rune(rest[i])) {
		i++
	}
	at := closeAt + 1 + i
	if i < len(rest) && rest[i] == '{' {
		if end := matchingBrace(s.codeB, at); end >= 0 {
			return s.view[at:end]
		}
		return ""
	}
	if semi := strings.IndexByte(s.code[min(at, len(s.code)):], ';'); semi >= 0 {
		return s.view[at : at+semi]
	}
	return s.view[min(at, len(s.view)):min(at+120, len(s.view))]
}

// indentedBody is the body of a Python or Ruby `if`: the text after a colon or
// before a modifier `if`, or the lines indented under it.
func (s *cvScan) indentedBody(ls, lineEnd, ifAt int) string {
	indent := leadingSpace(s.view[ls:lineEnd])
	if s.lang == lexctx.LangRuby {
		if before := strings.TrimSpace(s.view[ls:ifAt]); before != "" {
			return before
		}
	} else if colon := strings.LastIndexByte(s.view[ls:lineEnd], ':'); colon >= 0 {
		if inline := strings.TrimSpace(s.view[ls+colon+1 : lineEnd]); inline != "" {
			return inline
		}
	}
	var b strings.Builder
	for pos, n := lineEnd+1, 0; pos < len(s.view) && n < 25; n++ {
		e := strings.IndexByte(s.view[pos:], '\n')
		end := len(s.view)
		if e >= 0 {
			end = pos + e
		}
		line := s.view[pos:end]
		if strings.TrimSpace(line) != "" {
			if leadingSpace(line) <= indent {
				break
			}
			b.WriteString(line + "\n")
		}
		pos = end + 1
	}
	return b.String()
}

// scanClientValue reports AUTHZ-002 in one source file.
func scanClientValue(path string, lang lexctx.Lang, raw []byte) []findings.Finding {
	if !mayReadClientValue(raw) || skipClientValuePath(path, lang) {
		return nil
	}
	// A path that looks like browser code is not read, unless the file reads
	// the incoming request, and then only for what it reads from it.
	browserPath := upload.ClientSide(path, lang)
	if browserPath && (lang != lexctx.LangJavaScript || !cvServerReadRe.Match(lexctx.MaskNonCode(lang, raw))) {
		return nil
	}
	s := &cvScan{lang: lang, raw: raw}
	s.codeB = lexctx.MaskNonCode(lang, raw)
	s.code = string(s.codeB)
	s.view = withoutComments(lang, raw)
	if lang == lexctx.LangPython {
		s.spans = pyFunctionSpans(s.code)
	}
	srcs := s.sources()
	s.collect()
	var out []findings.Finding
	// from names, for each finding, the comparison it is about and whether its
	// line is read only because a value is kept there.
	var from []cvFrom
	report := func(at int, kind, name string, about cvFrom) {
		from = append(from, about)
		l := lexctx.LineForOffset(raw, at)
		out = append(out, findings.Finding{
			RuleID:     ClientValueRuleID,
			Severity:   findings.SeverityHigh,
			Confidence: findings.ConfidenceMedium,
			Message:    "Access decision made on a client-controlled " + kind + " (" + name + "): any caller can set it, so the check grants whatever it guards",
			Location:   findings.Location{FilePath: path, StartLine: l, EndLine: l},
			Metadata:   map[string]string{"cwe": "CWE-807", "source": kind, "name": name, "language": lang.String()},
		})
	}
	sort.SliceStable(srcs, func(i, j int) bool { return srcs[i].start < srcs[j].start })
	for ls := 0; ls < len(s.view); {
		lineEnd := len(s.view)
		if nl := strings.IndexByte(s.view[ls:], '\n'); nl >= 0 {
			lineEnd = ls + nl
		}
		next := lineEnd + 1
		codeLine := s.code[ls:lineEnd]
		start := ls
		ls = next
		isIf, isSwitch := cvIfRe.MatchString(codeLine), cvSwitchRe.MatchString(codeLine)
		if name, ok := s.cookieLoop(start, lineEnd); ok && isIf {
			report(start, "cookie", name, cvFrom{at: -1})
			continue
		}
		isBool := cvBoolRe.MatchString(codeLine)
		if !isIf && !isSwitch && !strings.Contains(codeLine, "?") && (!isBool || len(codeLine) > cvLongest) {
			continue // and a kept comparison on a generated or minified line is not read
		}
		condEnd := s.conditionEnd(start, lineEnd)
		hit, ok := s.firstHit(srcs, start, condEnd)
		if !ok {
			continue
		}
		// A comparison kept or returned is a decision for a header or a cookie;
		// a query value kept that way is mostly a choice of what to show.
		kept := isBool && hit.op.kind != "query"
		if !hit.sw && !isIf && !kept && !cvTernaryRe.MatchString(s.view[hit.endCmp:condEnd]) {
			continue
		}
		// A kept comparison belongs to the line only if the line runs on into
		// it: `return rows.map(x => {` does not.
		if kept && !isIf && hit.op.start > lineEnd && !cvRunsOnRe.MatchString(codeLine) {
			continue
		}
		if browserPath && hit.op.kind == "query" {
			continue
		}
		if isIf && !hit.sw {
			ifAt := start + cvIfRe.FindStringIndex(codeLine)[0]
			if s.branchIsBenign(hit, s.branchBody(start, lineEnd, ifAt)) {
				continue
			}
		}
		name := hit.op.key
		if name == "" {
			name = hit.op.names[0]
		}
		report(start, hit.op.kind, name, cvFrom{at: hit.op.start, keptOnly: isBool && !isIf && !isSwitch && !strings.Contains(codeLine, "?")})
	}
	return oncePerComparison(out, from)
}

// cvFrom is where a finding of scanClientValue comes from.
type cvFrom struct {
	at       int // where the compared value stands, or -1
	keptOnly bool
}

// oncePerComparison drops the findings of kept lines that run on into a line
// which already reports the same comparison: a line that decides, or else the
// last kept one, which is the nearest.
func oncePerComparison(found []findings.Finding, from []cvFrom) []findings.Finding {
	best := map[int]int{}
	for i, f := range from {
		if j, ok := best[f.at]; !ok || !f.keptOnly || from[j].keptOnly {
			best[f.at] = i
		}
	}
	out := found[:0]
	for i, f := range from {
		if !f.keptOnly || best[f.at] == i {
			out = append(out, found[i])
		}
	}
	return out
}

// conditionEnd extends a line over the continuation of an unbalanced
// parenthesis, three lines at most.
func (s *cvScan) conditionEnd(start, lineEnd int) int {
	end, depth := lineEnd, 0
	for n := 0; ; n++ {
		depth = 0
		for _, c := range s.code[start:end] {
			switch c {
			case '(':
				depth++
			case ')':
				depth--
			}
		}
		if depth <= 0 || n >= 3 || end >= len(s.view) {
			return end
		}
		nl := strings.IndexByte(s.view[end+1:], '\n')
		if nl < 0 {
			return len(s.view)
		}
		end += 1 + nl
	}
}

func (s *cvScan) firstHit(srcs []cvOperand, from, to int) (cvHit, bool) {
	ops := s.operandsIn(srcs, from, to)
	sort.Slice(ops, func(i, j int) bool { return ops[i].start < ops[j].start })
	for _, o := range ops {
		if h, ok := s.compare(o, from, to); ok && h.roleLike() {
			return h, true
		}
	}
	return cvHit{}, false
}

// branchIsBenign reports the branches that are not access decisions: one that
// only builds a query filter, and a `not in` that rejects a malformed value.
func (s *cvScan) branchIsBenign(h cvHit, body string) bool {
	if body == "" {
		return false
	}
	if cvFilterRe.MatchString(body) && !cvResponseRe.MatchString(body) {
		return true
	}
	return h.notIn && cvInvalidRe.MatchString(body)
}
