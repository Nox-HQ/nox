package appconfig

import (
	"regexp"
	"strings"

	"github.com/nox-hq/nox/core/lexctx"
	"github.com/nox-hq/nox/core/srcfile"
)

// More ways to set a cookie, by the rule scanCookies states: an omitted flag
// is reported only on a cookie that carries a session or a credential, a flag
// written as false on any cookie, and a flag passed as anything but a literal
// is a deployment switch and is not reported.
//
//   - a Set-Cookie value written out as a string, in any language:
//     `kiosk_session=${id}; Path=/`, "sid=%s; Path=/; Max-Age=3600". A cookie
//     attribute (Path, Max-Age, Expires, Domain, SameSite) is what makes it a
//     Set-Cookie value and not a Cookie request header. A string assigned to
//     document.cookie is a browser cookie, which cannot be HttpOnly at all.
//   - Fastify's reply.setCookie, Hono's setCookie(c, ...) and a Next.js
//     cookie store held in a variable (`const store = await cookies()`).
//   - Go's http.Cookie literal, C#'s Response.Cookies.Append and HttpCookie,
//     PHP's setcookie, and Rails' cookies[...] = .
//
// Frameworks that default HttpOnly on (Laravel's cookie(), Symfony's Cookie,
// Rails' session store) are not read.

var (
	// A cookie written out as a Set-Cookie value: name=value; attributes,
	// in one literal, or as "name=" + value + "; attributes" across a
	// concatenation (+ or PHP's .).
	setCookieLiteral = regexp.MustCompile("[\"'`]([A-Za-z0-9_.\\-]+)=([^\"'`\\n;]*)" +
		"(?:[\"'`]\\s*[+.]\\s*([^;\"'`\\n]{1,120}?)\\s*[+.]\\s*[\"'`])?" +
		";([^\"'`\\n]*)[\"'`]")
	cookieAttr      = regexp.MustCompile(`(?i)^\s*(?:path|max-age|expires|domain|samesite)\b|;\s*(?:path|max-age|expires|domain|samesite)\b`)
	cookieHTTPOnly  = regexp.MustCompile(`(?i)\bhttponly\b`)
	cookieSecure    = regexp.MustCompile(`(?i)(?:^|;)\s*secure\b`)
	cookieExpired   = regexp.MustCompile(`(?i)max-age\s*=\s*0\b|expires\s*=\s*[^;]*\b1970\b`)
	attrInterp      = regexp.MustCompile(`\$\{|#\{|%[sv]|\{\w*\}`)
	documentCookie  = regexp.MustCompile(`\.\s*cookie\s*[+]?=\s*$`)
	jsCookieStore   = regexp.MustCompile(`\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:await\s+)?cookies\s*\(\s*\)`)
	honoSetCookie   = regexp.MustCompile(`(?:^|[^.\w$])setCookie\s*\(`)
	goHTTPCookie    = regexp.MustCompile(`\bhttp\s*\.\s*Cookie\s*\{`)
	goInSetCookie   = regexp.MustCompile(`SetCookie\s*\([^()\n]*,\s*&?\s*$`)
	goAssigned      = regexp.MustCompile(`([A-Za-z_]\w*)\s*:?=\s*&?\s*$`)
	goNameField     = regexp.MustCompile(`\bName\s*:\s*([^,\n}]+)`)
	goValueField    = regexp.MustCompile(`\bValue\s*:\s*([^,\n}]+)`)
	goHTTPOnlyField = regexp.MustCompile(`\bHttpOnly\s*:\s*(\w+)`)
	goSecureField   = regexp.MustCompile(`\bSecure\s*:`)
	csAppend        = regexp.MustCompile(`\bCookies\s*\.\s*Append\s*\(`)
	csHTTPCookie    = regexp.MustCompile(`\bnew\s+(?:System\s*\.\s*Web\s*\.\s*)?HttpCookie\s*\(`)
	csHTTPOnlyTrue  = regexp.MustCompile(`\bHttpOnly\s*=\s*true\b`)
	csHTTPOnlyFalse = regexp.MustCompile(`\bHttpOnly\s*=\s*false\b`)
	csSecureSet     = regexp.MustCompile(`\bSecure\s*=`)
	phpSetCookie    = regexp.MustCompile(`(?:^|[^>:\w$])setcookie\s*\(`)
	phpHTTPOnlyKey  = regexp.MustCompile(`(?i)['"]httponly['"]\s*=>\s*(\w+)`)
	phpSecureKey    = regexp.MustCompile(`(?i)['"]secure['"]\s*=>`)
	rbCookieAssign  = regexp.MustCompile(`\bcookies(?:\s*\.\s*(?:signed|encrypted|permanent))*\s*\[\s*([^\]\n]+?)\s*\]\s*=[^=~]`)
	rbHTTPOnlyKey   = regexp.MustCompile(`\bhttponly\s*(?::|=>)\s*(\w+)`)
	rbSecureKey     = regexp.MustCompile(`\bsecure\s*(?::|=>)`)
	rbValueKey      = regexp.MustCompile(`\bvalue\s*(?::|=>)\s*([^,}\n]+)`)
)

// isAuthCookie reports a cookie whose name or value names a session or a
// credential.
func isAuthCookie(name, value string) bool {
	return authCookie.MatchString(name) || authCookie.MatchString(value)
}

// scanSetCookieStrings reports Set-Cookie values written out as strings.
func scanSetCookieStrings(content, masked []byte, report func(string, int)) {
	for _, m := range setCookieLiteral.FindAllSubmatchIndex(content, -1) {
		q := m[0]
		// The quote must open a string: kept in the mask, its body blanked.
		if masked[q] != content[q] || q+1 >= len(masked) || masked[q+1] == content[q+1] {
			continue
		}
		name := string(content[m[2]:m[3]])
		value := strings.TrimSpace(string(content[m[4]:m[5]]))
		if m[6] >= 0 {
			value += string(content[m[6]:m[7]])
		}
		attrs := string(content[m[8]:m[9]])
		if !cookieAttr.MatchString(attrs) || value == "" || cookieExpired.MatchString(attrs) {
			continue // a Cookie request header, or a cookie being cleared
		}
		if documentCookie.Match(masked[max(0, q-40):q]) {
			continue // a browser cookie: script-set, never HttpOnly
		}
		if !isAuthCookie(name, value) {
			continue
		}
		// An attribute list that interpolates a variable (`...${secure}`,
		// "%s", #{flags}) may carry either flag: a deployment switch.
		if attrInterp.MatchString(attrs) {
			continue
		}
		if !cookieHTTPOnly.MatchString(attrs) {
			report(RuleCookieHTTPOnly, q)
		}
		if !cookieSecure.MatchString(attrs) {
			report(RuleCookieSecure, q)
		}
	}
}

// jsCookieArgs judges a cookie call's (name, value, options) arguments the way
// scanCookies judges res.cookie.
func jsCookieArgs(args []string, at int, report func(string, int)) {
	if len(args) < 2 {
		return
	}
	name, value, opts := args[0], args[1], ""
	if len(args) >= 3 {
		opts = args[2]
		if !strings.HasPrefix(strings.TrimSpace(opts), "{") {
			return // options passed by name: not read
		}
	}
	if clearsCookie(value) || !isAuthCookie(name, value) {
		return
	}
	if !jsHTTPOnlyKey.MatchString(opts) {
		report(RuleCookieHTTPOnly, at)
	}
	if !jsSecureKey.MatchString(opts) {
		report(RuleCookieSecure, at)
	}
}

// scanJSCookieStores reads a Next.js cookie store held in a variable and
// Hono's setCookie(c, name, value, options).
func scanJSCookieStores(content, masked []byte, report func(string, int)) {
	for _, m := range jsCookieStore.FindAllSubmatchIndex(masked, -1) {
		v := string(masked[m[2]:m[3]])
		set := regexp.MustCompile(`\b` + srcfile.Quote(v) + `\s*\.\s*set\s*\(`)
		for _, loc := range set.FindAllIndex(masked[m[1]:], -1) {
			at := m[1] + loc[0]
			args := callArgs(content, masked, m[1]+loc[1]-1)
			if len(args) == 1 && strings.HasPrefix(strings.TrimSpace(args[0]), "{") {
				opts := args[0]
				args = []string{firstGroup(jsNameProp, opts), firstGroup(jsValueProp, opts), opts}
			}
			jsCookieArgs(args, at, report)
		}
	}
	if !strings.Contains(string(content), "hono/cookie") {
		return
	}
	for _, loc := range honoSetCookie.FindAllIndex(masked, -1) {
		open := loc[1] - 1
		args := callArgs(content, masked, open)
		if len(args) < 3 {
			continue
		}
		jsCookieArgs(args[1:], open, report)
	}
}

// scanGoCookieLiterals reads http.Cookie literals.
func scanGoCookieLiterals(content, masked []byte, report func(string, int)) {
	for _, loc := range goHTTPCookie.FindAllIndex(masked, -1) {
		body := spanText(content, masked, loc[1]-1)
		if body == "" || !goResponseCookie(masked, loc[0], loc[1]+len(body)) {
			continue
		}
		name, value := firstGroup(goNameField, body), firstGroup(goValueField, body)
		ho := firstGroup(goHTTPOnlyField, body)
		if ho == "false" {
			report(RuleCookieHTTPOnly, loc[0]) // switched off in writing
			continue
		}
		if clearsCookie(value) || !isAuthCookie(name, value) {
			continue
		}
		// The flags may be set on the variable afterwards: c.HttpOnly = true.
		after := string(content[loc[1]:min(len(content), loc[1]+len(body)+600)])
		if ho == "" && !strings.Contains(after, ".HttpOnly") {
			report(RuleCookieHTTPOnly, loc[0])
		}
		if !goSecureField.MatchString(body) && !strings.Contains(after, ".Secure") {
			report(RuleCookieSecure, loc[0])
		}
	}
}

// goResponseCookie reports an http.Cookie literal, spanning [start, end), that
// is set on a response: written inside SetCookie(w, ...), or held in a
// variable later passed to SetCookie. A cookie added to an outgoing request
// (req.AddCookie) has no HttpOnly or Secure to set.
func goResponseCookie(masked []byte, start, end int) bool {
	before := masked[max(0, start-80):start]
	if goInSetCookie.Match(before) {
		return true
	}
	m := goAssigned.FindSubmatch(before)
	if m == nil {
		return false
	}
	after := masked[end:min(len(masked), end+1500)]
	return regexp.MustCompile(`SetCookie\s*\([^()\n]*,\s*&?` + srcfile.Quote(string(m[1])) + `\s*\)`).Match(after)
}

// scanCSharpCookies reads ASP.NET Core's Response.Cookies.Append and
// System.Web's HttpCookie.
func scanCSharpCookies(content, masked []byte, report func(string, int)) {
	for _, loc := range csAppend.FindAllIndex(masked, -1) {
		args := callArgs(content, masked, loc[1]-1)
		if len(args) < 2 {
			continue
		}
		opts := ""
		if len(args) >= 3 {
			opts = args[2]
			if !strings.Contains(opts, "CookieOptions") {
				continue // options passed by name: not read
			}
		}
		if csHTTPOnlyFalse.MatchString(opts) {
			report(RuleCookieHTTPOnly, loc[0])
			continue
		}
		if clearsCookie(args[1]) || !isAuthCookie(args[0], args[1]) {
			continue
		}
		if !csHTTPOnlyTrue.MatchString(opts) {
			report(RuleCookieHTTPOnly, loc[0])
		}
		if !csSecureSet.MatchString(opts) {
			report(RuleCookieSecure, loc[0])
		}
	}
	for _, loc := range csHTTPCookie.FindAllIndex(masked, -1) {
		args := callArgs(content, masked, loc[1]-1)
		if len(args) < 2 || clearsCookie(args[1]) || !isAuthCookie(args[0], args[1]) {
			continue
		}
		// An object initializer or later assignments set the flags.
		after := string(content[loc[1]:min(len(content), loc[1]+1200)])
		if !strings.Contains(after, "HttpOnly") {
			report(RuleCookieHTTPOnly, loc[0])
		}
		if !csSecureSet.MatchString(after) {
			report(RuleCookieSecure, loc[0])
		}
	}
}

// scanPHPCookies reads setcookie(name, value, expires, path, domain, secure,
// httponly) and its options-array form.
func scanPHPCookies(content, masked []byte, report func(string, int)) {
	for _, loc := range phpSetCookie.FindAllIndex(masked, -1) {
		at := loc[1] - 1
		args := callArgs(content, masked, at)
		if len(args) < 2 {
			continue
		}
		var httpOnly, secureSet string
		hasSecure := false
		if len(args) == 3 && strings.HasPrefix(strings.TrimSpace(args[2]), "[") {
			httpOnly = firstGroup(phpHTTPOnlyKey, args[2])
			hasSecure = phpSecureKey.MatchString(args[2])
		} else {
			if len(args) >= 7 {
				httpOnly = strings.ToLower(strings.TrimSpace(args[6]))
			}
			if len(args) >= 6 {
				secureSet = strings.TrimSpace(args[5])
				hasSecure = secureSet != ""
			}
		}
		if strings.EqualFold(httpOnly, "false") {
			report(RuleCookieHTTPOnly, at)
			continue
		}
		if clearsCookie(args[1]) || !isAuthCookie(args[0], args[1]) {
			continue
		}
		if httpOnly == "" {
			report(RuleCookieHTTPOnly, at)
		}
		if !hasSecure {
			report(RuleCookieSecure, at)
		}
	}
}

// scanRubyCookies reads Rails' cookies[name] = value and
// cookies[name] = { value:, httponly:, secure: }.
func scanRubyCookies(content, masked []byte, report func(string, int)) {
	for _, m := range rbCookieAssign.FindAllSubmatchIndex(masked, -1) {
		name := string(content[m[2]:m[3]])
		rhsAt := m[1] - 1
		for rhsAt < len(masked) && (masked[rhsAt] == ' ' || masked[rhsAt] == '\t') {
			rhsAt++
		}
		var rhs, value string
		if rhsAt < len(masked) && masked[rhsAt] == '{' {
			rhs = spanText(content, masked, rhsAt)
			value = firstGroup(rbValueKey, rhs)
		} else {
			end := rhsAt
			for end < len(masked) && masked[end] != '\n' {
				end++
			}
			value = string(content[rhsAt:end])
		}
		ho := firstGroup(rbHTTPOnlyKey, rhs)
		if ho == "false" {
			report(RuleCookieHTTPOnly, m[0])
			continue
		}
		if clearsCookie(value) || strings.TrimSpace(value) == "nil" || !isAuthCookie(name, value) {
			continue
		}
		if ho == "" {
			report(RuleCookieHTTPOnly, m[0])
		}
		if !rbSecureKey.MatchString(rhs) {
			report(RuleCookieSecure, m[0])
		}
	}
}

// scanMoreCookies runs the readers for one language.
func scanMoreCookies(lang lexctx.Lang, content, masked []byte, report func(string, int)) {
	scanSetCookieStrings(content, masked, report)
	switch lang {
	case lexctx.LangJavaScript:
		scanJSCookieStores(content, masked, report)
	case lexctx.LangGo:
		scanGoCookieLiterals(content, masked, report)
	case lexctx.LangCSharp:
		scanCSharpCookies(content, masked, report)
	case lexctx.LangPHP:
		scanPHPCookies(content, masked, report)
	case lexctx.LangRuby:
		scanRubyCookies(content, masked, report)
	}
}
