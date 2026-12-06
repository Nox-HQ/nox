package appconfig

import (
	"strings"
	"testing"

	"github.com/nox-hq/nox/core/lexctx"
)

func TestCookieFlags(t *testing.T) {
	const (
		ho  = RuleCookieHTTPOnly
		sec = RuleCookieSecure
	)
	jsl, pyl, jl := lexctx.LangJavaScript, lexctx.LangPython, lexctx.LangJava
	for _, c := range []struct {
		name, path string
		lang       lexctx.Lang
		src, rule  string
		want       bool
	}{
		// Omitted flags on a session or credential cookie.
		{"express auth cookie no options", "r.js", jsl, "res.cookie('auth_token', token)\n", ho, true},
		{"express auth cookie no options secure", "r.js", jsl, "res.cookie('auth_token', token)\n", sec, true},
		{"express cookie named by value", "r.js", jsl, "res.cookie(\"Auth\", accessToken)\n", ho, true},
		{"express options without httpOnly", "r.js", jsl, "res.cookie('userAuthToken', n, {maxAge: 3600000, path: '/'});\n", ho, true},
		{"express both flags set", "r.js", jsl, "res.cookie('auth_token', token, { httpOnly: true, secure: true })\n", ho, false},
		{"express both flags set secure", "r.js", jsl, "res.cookie('auth_token', token, { httpOnly: true, secure: true })\n", sec, false},
		{"express flag from a switch", "r.js", jsl, "res.cookie('sid', s, { httpOnly: true, secure: isProd })\n", sec, false},
		{"express preference cookie", "r.js", jsl, "res.cookie('theme', 'dark')\n", ho, false},
		{"express options by name", "r.js", jsl, "res.cookie('session', s, cookieOptions)\n", ho, false},
		{"next cookies().set object", "route.ts", jsl, "cookies().set({ name: 'sessionId', value: token, path: '/' })\n", ho, true},
		{"next res.cookies.set", "route.ts", jsl, "res.cookies.set(\"sessionId\", token, { path: '/' })\n", sec, true},
		{"cookie call in a comment", "r.js", jsl, "// res.cookie('auth_token', token)\n", ho, false},
		{"express-session no cookie.secure", "app.js", jsl, "app.use(session({ secret: 'k', resave: false }))\n", sec, true},
		{"express-session cookie.secure", "app.js", jsl, "app.use(session({ secret: 'k', cookie: { secure: true } }))\n", sec, false},
		{"session() that is not middleware", "app.js", jsl, "const s = session({ user: u })\n", sec, false},
		{"flask session cookie", "app.py", pyl, "response.set_cookie('vulpy_session', session)\n", ho, true},
		{"flask session cookie secure", "app.py", pyl, "response.set_cookie(\"session\", username)\n", sec, true},
		{"flask key= value=", "app.py", pyl, "resp.set_cookie(key='auth_cookie', value=c)\n", ho, true},
		{"flask flags set", "app.py", pyl, "resp.set_cookie('session', s, httponly=True, secure=True)\n", ho, false},
		{"flask preference cookie", "app.py", pyl, "resp.set_cookie('preferences', prefs)\n", ho, false},
		{"framework's own set_cookie", "resp.py", pyl, "    def set_cookie(self, session_token, value):\n", ho, false},
		{"servlet session cookie", "C.java", jl, "Cookie c = new Cookie(\"JSESSIONID\", id);\nresponse.addCookie(c);\n", ho, true},
		{"servlet cookie with flags", "C.java", jl, "Cookie c = new Cookie(\"token\", t);\nc.setHttpOnly(true);\nc.setSecure(true);\nresponse.addCookie(c);\n", ho, false},
		{"servlet cookie with flags secure", "C.java", jl, "Cookie c = new Cookie(\"token\", t);\nc.setHttpOnly(true);\nc.setSecure(true);\nresponse.addCookie(c);\n", sec, false},
		{"servlet basket cookie", "C.java", jl, "response.addCookie(new Cookie(\"b_id\", basketId));\n", ho, false},
		{"ResponseCookie without flags", "C.java", jl, "ResponseCookie c = ResponseCookie.from(\"refresh_token\", t).path(\"/\").build();\n", sec, true},
		{"ResponseCookie with flags", "C.java", jl, "ResponseCookie c = ResponseCookie.from(\"refresh_token\", t).httpOnly(true).secure(true).build();\n", sec, false},

		{"servlet cookie deleted", "C.java", jl, "Cookie emptyCookie = new Cookie(\"token\", \"\");\n", ho, false},
		{"flask cookie deleted", "app.py", pyl, "response.set_cookie('vulpy_session', '', expires=0)\n", sec, false},
		{"flask cookie set to None", "app.py", pyl, "response.set_cookie(\"session_id\", None)\n", ho, false},
		{"express cookie deleted", "r.js", jsl, "res.cookie('auth_token', '', { maxAge: 0 })\n", ho, false},

		// Flags switched off in writing, on any cookie.
		{"express httpOnly false", "r.js", jsl, "res.cookie('theme', v, { httpOnly: false })\n", ho, true},
		{"express-session secure false", "app.js", jsl, "app.use(session({\n  secret: 'k',\n  cookie: { secure: false }\n}))\n", sec, true},
		{"nodemailer secure false", "mail.js", jsl, "nodemailer.createTransport({ host: h, port: 587, secure: false })\n" + strings.Repeat("// pad\n", 60) + "res.cookie('theme', 'dark')\n", sec, false},
		{"flask httponly False", "app.py", pyl, "resp.set_cookie('theme', v, httponly=False)\n", ho, true},
		{"django SESSION_COOKIE_SECURE False", "settings.py", pyl, "SESSION_COOKIE_SECURE = False\n", sec, true},
		{"django SESSION_COOKIE_HTTPONLY False", "settings.py", pyl, "SESSION_COOKIE_HTTPONLY = False\n", ho, true},
		{"java setHttpOnly false", "C.java", jl, "cookie.setHttpOnly(false);\n", ho, true},
	} {
		if got := rulesIn(c.path, c.lang, c.src)[c.rule]; got != c.want {
			t.Errorf("%s: %s reported = %v, want %v", c.name, c.rule, got, c.want)
		}
	}
}

func TestCookieFlagsInConfiguration(t *testing.T) {
	for _, c := range []struct {
		name, path, src, rule string
		want                  bool
	}{
		{"spring yaml secure false", "src/main/resources/application.yml", "server:\n  servlet:\n    session:\n      cookie:\n        secure: false\n", RuleCookieSecure, true},
		{"spring yaml http-only false", "application.yaml", "server:\n  servlet:\n    session:\n      cookie:\n        http-only: false\n", RuleCookieHTTPOnly, true},
		{"yaml secure false elsewhere", "application.yml", "spring:\n  mail:\n    properties:\n      secure: false\n", RuleCookieSecure, false},
		{"spring properties", "application.properties", "server.servlet.session.cookie.secure=false\n", RuleCookieSecure, true},
		{"spring properties true", "application.properties", "server.servlet.session.cookie.secure=true\n", RuleCookieSecure, false},
		{"tomcat useHttpOnly false", "META-INF/context.xml", "<Context reloadable=\"false\" useHttpOnly=\"false\">\n", RuleCookieHTTPOnly, true},
		{"tomcat useHttpOnly true", "META-INF/context.xml", "<Context useHttpOnly=\"true\">\n", RuleCookieHTTPOnly, false},
	} {
		got := false
		for _, f := range scanCookieConfig(c.path, []byte(c.src)) {
			got = got || f.RuleID == c.rule
		}
		if got != c.want {
			t.Errorf("%s: %s reported = %v, want %v", c.name, c.rule, got, c.want)
		}
	}
}

func TestCookieFlagsMoreWays(t *testing.T) {
	const (
		ho  = RuleCookieHTTPOnly
		sec = RuleCookieSecure
	)
	jsl, pyl, jl, gol := lexctx.LangJavaScript, lexctx.LangPython, lexctx.LangJava, lexctx.LangGo
	csl, phl, rbl := lexctx.LangCSharp, lexctx.LangPHP, lexctx.LangRuby
	for _, c := range []struct {
		name, path string
		lang       lexctx.Lang
		src, rule  string
		want       bool
	}{
		// Fastify, Hono, a Next.js cookie store in a variable.
		{"fastify setCookie session", "r.ts", jsl, "reply.setCookie('portalQuickAccess', quickAccessId, { path: '/' });\n", ho, true},
		{"fastify setCookie session id", "r.ts", jsl, "reply.setCookie(\"deviceSessionId\", freshSessionId, {\n  path: \"/\",\n  maxAge: 60,\n});\n", ho, true},
		{"fastify setCookie token value", "r.ts", jsl, "reply.setCookie('contractorAccess', grantToken, { path: '/' });\n", sec, true},
		{"fastify setCookie flags", "r.ts", jsl, "reply.setCookie('sid', sessionId, { path: '/', httpOnly: true, secure: true });\n", ho, false},
		{"fastify setCookie theme", "r.ts", jsl, "reply.setCookie('theme', 'dark', { path: '/' });\n", ho, false},
		{"next cookie store variable", "s.ts", jsl, "const cookieStore = await cookies();\ncookieStore.set(CO_TEACH_COOKIE, sessionId, {\n  path: '/',\n});\n", ho, true},
		{"next cookie store flags", "s.ts", jsl, "const store = await cookies();\nstore.set('session', token, { httpOnly: true, secure: true });\n", ho, false},
		{"next cookie store object", "s.ts", jsl, "const store = cookies();\nstore.set({ name: 'auth', value: jwt, path: '/' });\n", sec, true},
		{"map set is not a cookie store", "s.ts", jsl, "const store = new Map();\nstore.set('session', token);\n", ho, false},
		{"hono setCookie", "a.ts", jsl, "import { setCookie } from 'hono/cookie'\nsetCookie(c, 'session_id', sid, { path: '/' })\n", ho, true},
		{"hono setCookie flags", "a.ts", jsl, "import { setCookie } from 'hono/cookie'\nsetCookie(c, 'session_id', sid, { httpOnly: true, secure: true })\n", ho, false},
		{"setCookie without hono", "a.ts", jsl, "setCookie(c, 'session_id', sid, { path: '/' })\n", ho, false},

		// A Set-Cookie value written out as a string, any language.
		{"set-cookie header template", "a.ts", jsl, "reply.header('Set-Cookie', `device_trust=${deviceToken}; Path=/; Max-Age=2592000`);\n", ho, true},
		{"set-cookie header template secure", "a.ts", jsl, "reply.header('Set-Cookie', `companion_session=${t}; Path=/m`);\n", sec, true},
		{"set-cookie string in an array", "k.ts", jsl, "const cookies = [`kiosk_session=${sessionId}; Path=/`];\n", ho, true},
		{"set-cookie flags written", "a.ts", jsl, "res.setHeader('Set-Cookie', `sid=${sid}; Path=/; HttpOnly; Secure; SameSite=Lax`);\n", ho, false},
		{"set-cookie flags written secure", "a.ts", jsl, "res.setHeader('Set-Cookie', `sid=${sid}; Path=/; HttpOnly; Secure; SameSite=Lax`);\n", sec, false},
		{"set-cookie preference", "a.ts", jsl, "res.setHeader('Set-Cookie', `theme=${t}; Path=/`);\n", ho, false},
		{"set-cookie cleared", "a.ts", jsl, "res.setHeader('Set-Cookie', 'session=; Path=/; Max-Age=0');\n", ho, false},
		{"set-cookie cleared by expiry", "a.ts", jsl, "res.setHeader('Set-Cookie', `session=x; Path=/; Expires=Thu, 01 Jan 1970 00:00:00 GMT`);\n", ho, false},
		{"cookie request header", "a.ts", jsl, "fetch(u, { headers: { Cookie: `session=${sid}; theme=dark` } });\n", ho, false},
		{"browser cookie", "a.ts", jsl, "document.cookie = `session=${sid}; path=/`;\n", ho, false},
		{"set-cookie in a comment", "a.ts", jsl, "// res.setHeader('Set-Cookie', `sid=${sid}; Path=/`)\n", ho, false},
		{"python format string", "h.py", pyl, "self.send_header('Set-Cookie', 'sessionid=%s; Path=/' % sid)\n", ho, true},
		{"java concatenation", "S.java", jl, "response.setHeader(\"Set-Cookie\", \"JSESSIONID=\" + id + \"; Path=/; Secure\");\n", ho, true},
		{"java concatenation secure kept", "S.java", jl, "response.setHeader(\"Set-Cookie\", \"JSESSIONID=\" + id + \"; Path=/; Secure\");\n", sec, false},
		{"go sprintf", "h.go", gol, "w.Header().Set(\"Set-Cookie\", fmt.Sprintf(\"session=%s; Path=/; HttpOnly\", sid))\n", sec, true},
		{"go sprintf httponly kept", "h.go", gol, "w.Header().Set(\"Set-Cookie\", fmt.Sprintf(\"session=%s; Path=/; HttpOnly\", sid))\n", ho, false},

		// Go http.Cookie.
		{"go cookie literal", "h.go", gol, "http.SetCookie(w, &http.Cookie{Name: \"session_token\", Value: tok, Path: \"/\"})\n", ho, true},
		{"go cookie literal secure", "h.go", gol, "http.SetCookie(w, &http.Cookie{Name: \"session_token\", Value: tok, Path: \"/\"})\n", sec, true},
		{"go cookie flags", "h.go", gol, "http.SetCookie(w, &http.Cookie{Name: \"session_token\", Value: tok, HttpOnly: true, Secure: true})\n", ho, false},
		{"go cookie flags set after", "h.go", gol, "c := &http.Cookie{Name: \"sid\", Value: v}\nc.HttpOnly = true\nc.Secure = cfg.TLS\nhttp.SetCookie(w, c)\n", ho, false},
		{"go cookie httponly false", "h.go", gol, "http.SetCookie(w, &http.Cookie{Name: \"lang\", Value: l, HttpOnly: false})\n", ho, true},
		{"go cookie variable set on response", "h.go", gol, "c := &http.Cookie{Name: \"session_token\", Value: tok}\nhttp.SetCookie(w, c)\n", ho, true},
		{"go cookie value variable set on response", "h.go", gol, "c := http.Cookie{Name: \"session_token\", Value: tok}\nhttp.SetCookie(w, &c)\n", sec, true},
		{"go request cookie", "client.go", gol, "cookie0 := &http.Cookie{\n\tName:  \"__Host-session\",\n\tValue: v,\n}\nreq.AddCookie(cookie0)\n", ho, false},
		{"go cookie never set", "h.go", gol, "c := &http.Cookie{Name: \"session_token\", Value: tok}\nreturn c\n", ho, false},
		{"go preference cookie", "h.go", gol, "http.SetCookie(w, &http.Cookie{Name: \"lang\", Value: l})\n", ho, false},

		// C#.
		{"aspnet append no options", "C.cs", csl, "Response.Cookies.Append(\"AuthToken\", token);\n", ho, true},
		{"aspnet append options", "C.cs", csl, "Response.Cookies.Append(\"AuthToken\", token, new CookieOptions { HttpOnly = true, Secure = true });\n", ho, false},
		{"aspnet append options no secure", "C.cs", csl, "Response.Cookies.Append(\"AuthToken\", token, new CookieOptions { HttpOnly = true });\n", sec, true},
		{"aspnet append options by name", "C.cs", csl, "Response.Cookies.Append(\"AuthToken\", token, opts);\n", ho, false},
		{"aspnet httponly false", "C.cs", csl, "Response.Cookies.Append(\"lang\", l, new CookieOptions { HttpOnly = false });\n", ho, true},
		{"aspnet preference", "C.cs", csl, "Response.Cookies.Append(\"lang\", l);\n", ho, false},
		{"system.web HttpCookie", "C.cs", csl, "var c = new HttpCookie(\"SessionId\", sid);\nResponse.Cookies.Add(c);\n", ho, true},
		{"system.web HttpCookie flags", "C.cs", csl, "var c = new HttpCookie(\"SessionId\", sid) { HttpOnly = true, Secure = true };\n", ho, false},

		// PHP.
		{"php setcookie", "a.php", phl, "<?php setcookie('session_token', $token, time() + 3600, '/');\n", ho, true},
		{"php setcookie all flags", "a.php", phl, "<?php setcookie('session_token', $token, time() + 3600, '/', '', true, true);\n", ho, false},
		{"php setcookie httponly false", "a.php", phl, "<?php setcookie('lang', $l, 0, '/', '', true, false);\n", ho, true},
		{"php setcookie options", "a.php", phl, "<?php setcookie('auth', $jwt, ['expires' => 0, 'httponly' => true, 'secure' => true]);\n", ho, false},
		{"php setcookie options no secure", "a.php", phl, "<?php setcookie('auth', $jwt, ['expires' => 0, 'httponly' => true]);\n", sec, true},
		{"php preference", "a.php", phl, "<?php setcookie('lang', $l);\n", ho, false},
		{"php method setcookie", "a.php", phl, "<?php $response->setcookie('session', $s);\n", ho, false},

		// Ruby.
		{"rails cookie plain", "c.rb", rbl, "cookies[:auth_token] = user.auth_token\n", ho, true},
		{"rails cookie signed", "c.rb", rbl, "cookies.signed[:user_session] = session.id\n", sec, true},
		{"rails cookie hash flags", "c.rb", rbl, "cookies[:auth_token] = { value: token, httponly: true, secure: true }\n", ho, false},
		{"rails cookie hash no secure", "c.rb", rbl, "cookies[:auth_token] = { value: token, httponly: true }\n", sec, true},
		{"rails cookie httponly false", "c.rb", rbl, "cookies[:lang] = { value: l, httponly: false }\n", ho, true},
		{"rails preference", "c.rb", rbl, "cookies[:lang] = params[:lang]\n", ho, false},
		{"rails comparison", "c.rb", rbl, "if cookies[:auth_token] == token\nend\n", ho, false},
		{"rails cleared", "c.rb", rbl, "cookies[:auth_token] = nil\n", ho, false},
		{"set-cookie secure from a variable", "a.ts", jsl, "reply.header('Set-Cookie', `device_trust=${t}; Path=/; HttpOnly; SameSite=Strict${secure}`);\n", sec, false},
		{"set-cookie flags from a format", "h.py", pyl, "self.send_header('Set-Cookie', 'sessionid=%s; Path=/%s' % (sid, flags))\n", ho, false},
		{"set-cookie empty value", "a.ts", jsl, "res.setHeader('Set-Cookie', 'session=; Path=/');\n", ho, false},
		{"next cookie store options by name", "s.ts", jsl, "const store = await cookies();\nstore.set('session', token, cookieOpts);\n", ho, false},
		{"go cookie flags secure", "h.go", gol, "http.SetCookie(w, &http.Cookie{Name: \"session_token\", Value: tok, HttpOnly: true, Secure: true})\n", sec, false},
		{"aspnet append options secure", "C.cs", csl, "Response.Cookies.Append(\"AuthToken\", token, new CookieOptions { HttpOnly = true, Secure = true });\n", sec, false},
		{"php setcookie positional secure", "a.php", phl, "<?php setcookie('session_token', $token, 0, '/', '', true);\n", sec, false},
		{"rails cookie hash secure", "c.rb", rbl, "cookies[:auth_token] = { value: token, httponly: true, secure: true }\n", sec, false},
	} {
		if got := rulesIn(c.path, c.lang, c.src)[c.rule]; got != c.want {
			t.Errorf("%s: %s reported = %v, want %v", c.name, c.rule, got, c.want)
		}
	}
}
