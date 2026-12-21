package appconfig

import (
	"slices"
	"testing"

	"github.com/nox-hq/nox/core/lexctx"
)

func linesOf(rule, path string, lang lexctx.Lang, src string) []int {
	var got []int
	for _, f := range ScanFile(path, lang, []byte(src)) {
		if f.RuleID == rule {
			got = append(got, f.Location.StartLine)
		}
	}
	return got
}

// Framing protection switched off: X-Frame-Options disabled, removed or set to
// a value browsers ignore, or a frame-ancestors policy that admits any origin.
func TestFramingProtectionOff(t *testing.T) {
	for _, c := range []struct {
		name, path string
		lang       lexctx.Lang
		src        string
		want       []int
	}{
		{"spring chained", "SecurityConfig.java", lexctx.LangJava, "http.headers().frameOptions().disable();\n", []int{1}},
		{"spring lambda", "SecurityConfig.java", lexctx.LangJava, "http.headers(headers -> headers.frameOptions(frame -> frame.disable()));\n", []int{1}},
		{"spring lambda next line", "SecurityConfig.java", lexctx.LangJava, "http\n    .headers(h -> h\n        .frameOptions(fo -> fo.disable()));\n", []int{3}},
		{"spring method reference", "SecurityConfig.java", lexctx.LangJava, "http.headers(h -> h.frameOptions(HeadersConfigurer.FrameOptionsConfig::disable));\n", []int{1}},
		{"spring all headers off", "SecurityConfig.java", lexctx.LangJava, "http.headers(headers -> headers.disable());\n", []int{1}},
		{"spring all headers off chained", "SecurityConfig.java", lexctx.LangJava, "http.headers().disable();\n", []int{1}},
		{"spring all headers method reference", "SecurityConfig.java", lexctx.LangJava, "http.headers(AbstractHttpConfigurer::disable);\n", []int{1}},
		{"kotlin dsl", "SecurityConfig.kt", lexctx.LangKotlin, "headers {\n    frameOptions { disable() }\n}\n", []int{2}},
		{"servlet ALLOWALL", "ReportController.java", lexctx.LangJava, "response.setHeader(\"X-Frame-Options\", \"ALLOWALL\");\n", []int{1}},
		{"builder ALLOWALL", "FileController.java", lexctx.LangJava, "return HttpResponse.ok(f).header(\"X-Frame-Options\", \"ALLOWALL\");\n", []int{1}},
		{"header removed", "EmbedFilter.java", lexctx.LangJava, "exchange.getResponse().getHeaders().remove(\"X-Frame-Options\");\n", []int{1}},
		{"csp any ancestor", "Filter.java", lexctx.LangJava, "response.setHeader(\"Content-Security-Policy\", \"default-src 'self'; frame-ancestors *\");\n", []int{1}},
		{"express removeHeader", "app.js", lexctx.LangJavaScript, "res.removeHeader('X-Frame-Options');\n", []int{1}},
		{"express set ALLOWALL", "app.js", lexctx.LangJavaScript, "res.set('X-Frame-Options', 'ALLOWALL');\n", []int{1}},
		{"helmet frameguard off", "app.js", lexctx.LangJavaScript, "app.use(helmet({ frameguard: false }));\n", []int{1}},
		{"helmet v7 xFrameOptions off", "app.ts", lexctx.LangJavaScript, "app.use(helmet({\n  xFrameOptions: false,\n}));\n", []int{2}},
		{"django exempt view", "views.py", lexctx.LangPython, "@xframe_options_exempt\ndef embed(request):\n    return render(request, 'x.html')\n", []int{1}},
		{"django ALLOWALL", "settings.py", lexctx.LangPython, "X_FRAME_OPTIONS = 'ALLOWALL'\n", []int{1}},
		{"python header ALLOWALL", "app.py", lexctx.LangPython, "response.headers['X-Frame-Options'] = 'ALLOWALL'\n", []int{1}},
		{"python header deleted", "views.py", lexctx.LangPython, "del response['X-Frame-Options']\n", []int{1}},
		{"one decision, two statements", "embed.ts", lexctx.LangJavaScript, "res.removeHeader('X-Frame-Options');\nres.setHeader('Content-Security-Policy', \"frame-ancestors *\");\n", []int{1}},
		// Not reported.
		{"spring sameOrigin", "SecurityConfig.java", lexctx.LangJava, "http.headers(h -> h.frameOptions(fo -> fo.sameOrigin()));\n", nil},
		{"spring deny", "SecurityConfig.java", lexctx.LangJava, "http.headers().frameOptions().deny();\n", nil},
		{"spring cache control off", "SecurityConfig.java", lexctx.LangJava, "http.headers(h -> h.cacheControl(c -> c.disable()));\n", nil},
		{"csrf off is not framing", "SecurityConfig.java", lexctx.LangJava, "http.csrf().disable();\n", nil},
		{"servlet DENY", "Filter.java", lexctx.LangJava, "response.setHeader(\"X-Frame-Options\", \"DENY\");\n", nil},
		{"csp none", "Filter.java", lexctx.LangJava, "response.setHeader(\"Content-Security-Policy\", \"frame-ancestors 'none'\");\n", nil},
		{"commented", "SecurityConfig.java", lexctx.LangJava, "// http.headers().frameOptions().disable();\n", nil},
		{"in a string", "Doc.java", lexctx.LangJava, "String s = \"http.headers().frameOptions().disable()\";\n", nil},
		{"helmet on", "app.js", lexctx.LangJavaScript, "app.use(helmet({ frameguard: { action: 'deny' } }));\n", nil},
		{"helmet other option off", "app.js", lexctx.LangJavaScript, "app.use(helmet({ contentSecurityPolicy: false }));\n", nil},
		{"frameguard false without helmet", "opts.js", lexctx.LangJavaScript, "const o = { frameguard: false };\n", nil},
		{"django SAMEORIGIN", "settings.py", lexctx.LangPython, "X_FRAME_OPTIONS = 'SAMEORIGIN'\n", nil},
		{"python header DENY", "app.py", lexctx.LangPython, "response.headers['X-Frame-Options'] = 'DENY'\n", nil},
		// An empty Content-Security-Policy or X-Frame-Options overwrites the
		// policy middleware set, frame-ancestors with it (#1021 seeded shape).
		{"django csp blanked", "views.py", lexctx.LangPython, "response = JsonResponse({})\nresponse[\"Content-Security-Policy\"] = \"\"\n", []int{2}},
		{"fastapi csp blanked", "routes.py", lexctx.LangPython, "response.headers[\"Content-Security-Policy\"] = ''\n", []int{1}},
		{"python xfo blanked", "views.py", lexctx.LangPython, "response['X-Frame-Options'] = ''\n", []int{1}},
		{"express csp blanked", "app.js", lexctx.LangJavaScript, "res.setHeader('Content-Security-Policy', '');\n", []int{1}},
		{"servlet csp blanked", "Filter.java", lexctx.LangJava, "resp.setHeader(\"Content-Security-Policy\", \"\");\n", []int{1}},
		{"go csp blanked", "main.go", lexctx.LangGo, "w.Header().Set(\"Content-Security-Policy\", \"\")\n", []int{1}},
		{"go xfo allowall", "main.go", lexctx.LangGo, "w.Header().Set(\"X-Frame-Options\", \"ALLOWALL\")\n", []int{1}},
		{"go xfo deleted", "main.go", lexctx.LangGo, "w.Header().Del(\"X-Frame-Options\")\n", []int{1}},
		{"csharp xfo blanked", "Startup.cs", lexctx.LangCSharp, "context.Response.Headers[\"X-Frame-Options\"] = \"\";\n", []int{1}},
		{"csharp xfo removed", "Startup.cs", lexctx.LangCSharp, "context.Response.Headers.Remove(\"X-Frame-Options\");\n", []int{1}},
		{"php xfo allowall", "index.php", lexctx.LangPHP, "<?php\nheader('X-Frame-Options: ALLOWALL');\n", []int{2}},
		{"php csp blanked", "index.php", lexctx.LangPHP, "<?php\nheader(\"Content-Security-Policy: \");\n", []int{2}},
		{"php csp ancestors any", "index.php", lexctx.LangPHP, "<?php\nheader(\"Content-Security-Policy: frame-ancestors *\");\n", []int{2}},
		{"php xfo removed", "index.php", lexctx.LangPHP, "<?php\nheader_remove('X-Frame-Options');\n", []int{2}},
		{"ruby xfo allowall", "application_controller.rb", lexctx.LangRuby, "response.headers['X-Frame-Options'] = 'ALLOWALL'\n", []int{1}},
		{"rails default header deleted", "application.rb", lexctx.LangRuby, "config.action_dispatch.default_headers.delete('X-Frame-Options')\n", []int{1}},
		// Not reported.
		{"csp with a policy", "views.py", lexctx.LangPython, "response[\"Content-Security-Policy\"] = \"default-src 'self'\"\n", nil},
		{"csp compared with empty", "views.py", lexctx.LangPython, "if response[\"Content-Security-Policy\"] == \"\":\n    pass\n", nil},
		{"js csp compared with empty", "app.js", lexctx.LangJavaScript, "if (headers['Content-Security-Policy'] == '') {}\n", nil},
		{"csp blank built on", "app.js", lexctx.LangJavaScript, "res.setHeader('Content-Security-Policy', '' + policy);\n", nil},
		{"csp index blank built on", "views.py", lexctx.LangPython, "response[\"Content-Security-Policy\"] = \"\" + policy\n", nil},
		{"xfo blank built on", "app.js", lexctx.LangJavaScript, "res.setHeader('X-Frame-Options', '' + mode);\n", nil},
		{"xfo allowall extra arg", "Controller.php", lexctx.LangPHP, "<?php\nreturn $r->header('X-Frame-Options', 'ALLOWALL', true);\n", []int{2}},
		{"go xfo read", "main.go", lexctx.LangGo, "v := r.Header.Get(\"X-Frame-Options\")\n", nil},
		{"go xfo deny", "main.go", lexctx.LangGo, "w.Header().Set(\"X-Frame-Options\", \"DENY\")\n", nil},
		{"php xfo deny", "index.php", lexctx.LangPHP, "<?php\nheader('X-Frame-Options: DENY');\n", nil},
		{"php csp policy", "index.php", lexctx.LangPHP, "<?php\nheader(\"Content-Security-Policy: frame-ancestors 'none'\");\n", nil},
	} {
		if got := linesOf(RuleFramingOff, c.path, c.lang, c.src); !slices.Equal(got, c.want) {
			t.Errorf("%s: lines %v, want %v", c.name, got, c.want)
		}
	}
}

// Spring Security keeps the pre-login session id after authentication when
// session fixation protection is set to none.
func TestSessionFixationOff(t *testing.T) {
	for _, c := range []struct {
		name, path string
		lang       lexctx.Lang
		src        string
		want       []int
	}{
		{"lambda", "SecurityConfig.java", lexctx.LangJava, "http.sessionManagement(s -> s\n    .sessionFixation(fixation -> fixation.none()));\n", []int{2}},
		{"chained", "SecurityConfig.java", lexctx.LangJava, "http.sessionManagement().sessionFixation().none();\n", []int{1}},
		{"method reference", "SecurityConfig.java", lexctx.LangJava, "s.sessionFixation(SessionManagementConfigurer.SessionFixationConfigurer::none);\n", []int{1}},
		{"kotlin dsl", "SecurityConfig.kt", lexctx.LangKotlin, "sessionManagement {\n    sessionFixation { none() }\n}\n", []int{2}},
		// Not reported.
		{"migrate", "SecurityConfig.java", lexctx.LangJava, "s.sessionFixation(f -> f.migrateSession());\n", nil},
		{"change id", "SecurityConfig.java", lexctx.LangJava, "http.sessionManagement().sessionFixation().changeSessionId();\n", nil},
		{"commented", "SecurityConfig.java", lexctx.LangJava, "// s.sessionFixation(f -> f.none());\n", nil},
	} {
		if got := linesOf(RuleSessionFixationOff, c.path, c.lang, c.src); !slices.Equal(got, c.want) {
			t.Errorf("%s: lines %v, want %v", c.name, got, c.want)
		}
	}
}

// Follow-ups to the blanked-header patterns (#1387): a header read with an
// empty default is not a header set to empty, a PHP header whose value is
// concatenated is not empty, and a value that ends at a comment or with a
// policy that admits any ancestor after a quoted source is still read.
func TestFramingHeaderReadsAndTerminators(t *testing.T) {
	for _, c := range []struct {
		name, path string
		lang       lexctx.Lang
		src        string
		want       []int
	}{
		// A setter, whichever way the framework spells it, still counts.
		{"rails set_header blanked", "application_controller.rb", lexctx.LangRuby, "response.set_header('X-Frame-Options', '')\n", []int{1}},
		{"csharp append allowall", "Startup.cs", lexctx.LangCSharp, "context.Response.Headers.Append(\"X-Frame-Options\", \"ALLOWALL\");\n", []int{1}},
		{"csharp add csp blanked", "Startup.cs", lexctx.LangCSharp, "context.Response.Headers.Add(\"Content-Security-Policy\", \"\");\n", []int{1}},
		{"flask headers.add blanked", "app.py", lexctx.LangPython, "resp.headers.add('Content-Security-Policy', '')\n", []int{1}},
		{"java addHeader allowall", "Filter.java", lexctx.LangJava, "response.addHeader(\"X-Frame-Options\", \"ALLOWALL\");\n", []int{1}},
		{"java map put blanked", "Filter.java", lexctx.LangJava, "headers.put(\"Content-Security-Policy\", \"\");\n", []int{1}},
		{"python setdefault allowall", "mw.py", lexctx.LangPython, "response.headers.setdefault('X-Frame-Options', 'ALLOWALL')\n", []int{1}},
		// Setters outside any fixed list: every call that is not a read counts.
		{"csharp TryAdd blanked", "Startup.cs", lexctx.LangCSharp, "context.Response.Headers.TryAdd(\"X-Frame-Options\", \"\");\n", []int{1}},
		{"csharp TryAdd allowall", "Startup.cs", lexctx.LangCSharp, "context.Response.Headers.TryAdd(\"X-Frame-Options\", \"ALLOWALL\");\n", []int{1}},
		{"spring StaticHeadersWriter allowall", "SecurityConfig.java", lexctx.LangJava, "http.headers(h -> h.addHeaderWriter(new StaticHeadersWriter(\"X-Frame-Options\", \"ALLOWALL\")));\n", []int{1}},
		{"java putIfAbsent allowall", "Filter.java", lexctx.LangJava, "headers.putIfAbsent(\"X-Frame-Options\", \"ALLOWALL\");\n", []int{1}},
		{"setIfAbsent blanked", "Filter.java", lexctx.LangJava, "headers.setIfAbsent(\"Content-Security-Policy\", \"\");\n", []int{1}},
		{"replaceHeader allowall", "Filter.java", lexctx.LangJava, "response.replaceHeader(\"X-Frame-Options\", \"ALLOWALL\");\n", []int{1}},
		{"setResponseHeader blanked", "handler.js", lexctx.LangJavaScript, "setResponseHeader(event, 'Content-Security-Policy', '');\n", []int{1}},
		{"setResponseHeader name first", "handler.js", lexctx.LangJavaScript, "setResponseHeader('Content-Security-Policy', '');\n", []int{1}},
		{"project helper allowall", "web.py", lexctx.LangPython, "add_security_header('X-Frame-Options', 'ALLOWALL')\n", []int{1}},
		{"python pop with default removes", "mw.py", lexctx.LangPython, "response.headers.pop('X-Frame-Options', None)\n", []int{1}},
		// A getter's empty default is not a header set to empty.
		{"python get with empty default", "mw.py", lexctx.LangPython, "csp = resp.headers.get(\"Content-Security-Policy\", \"\")\n", nil},
		{"java getOrDefault empty", "Filter.java", lexctx.LangJava, "String xfo = headers.getOrDefault(\"X-Frame-Options\", \"\");\n", nil},
		{"ruby fetch empty default", "middleware.rb", lexctx.LangRuby, "csp = headers.fetch(\"Content-Security-Policy\", \"\")\n", nil},
		{"js get empty default", "mw.js", lexctx.LangJavaScript, "const xfo = headers.get('X-Frame-Options', '');\n", nil},
		{"python getheader allowall default", "mw.py", lexctx.LangPython, "v = resp.getheader('X-Frame-Options', 'ALLOWALL')\n", nil},
		// PHP: a value concatenated after the colon is not empty.
		{"php csp concatenated", "index.php", lexctx.LangPHP, "<?php\nheader('Content-Security-Policy: ' . $config['csp']);\n", nil},
		{"php xfo concatenated", "index.php", lexctx.LangPHP, "<?php\nheader('X-Frame-Options: ' . $mode);\n", nil},
		{"php xfo blanked", "index.php", lexctx.LangPHP, "<?php\nheader('X-Frame-Options: ');\n", []int{2}},
		{"php csp blanked replace flag", "index.php", lexctx.LangPHP, "<?php\nheader('Content-Security-Policy:', true);\n", []int{2}},
		// A trailing comment ends the value.
		{"python blanked then comment", "views.py", lexctx.LangPython, "r[\"Content-Security-Policy\"] = \"\"  # allow embedding\n", []int{1}},
		{"js blanked then comment", "app.js", lexctx.LangJavaScript, "h['X-Frame-Options'] = ''  // embedded in the portal\n", []int{1}},
		{"ruby blanked then comment", "application_controller.rb", lexctx.LangRuby, "response.headers['Content-Security-Policy'] = '' # iframe\n", []int{1}},
		{"js blanked no semicolon, next statement", "app.js", lexctx.LangJavaScript, "h['X-Frame-Options'] = ''\nnext()\n", []int{1}},
		{"js blanked, comment on the next line", "app.js", lexctx.LangJavaScript, "h['X-Frame-Options'] = ''\n// served inside the portal\n", []int{1}},
		{"blanked at end of file", "views.py", lexctx.LangPython, "r['X-Frame-Options'] = ''", []int{1}},
		// An empty string continued on the next line is built on.
		{"js blank continued with +", "app.js", lexctx.LangJavaScript, "h[\"Content-Security-Policy\"] = \"\"\n  + policy;\n", nil},
		{"php blank continued with .", "index.php", lexctx.LangPHP, "<?php\n$h['Content-Security-Policy'] = ''\n  . $policy;\n", nil},
		{"js blank continued with ternary", "app.js", lexctx.LangJavaScript, "h['X-Frame-Options'] = ''\n  || mode;\n", nil},
		// PHP: frame-ancestors * after a quoted source in a double-quoted header.
		{"php csp self then any ancestor", "index.php", lexctx.LangPHP, "<?php\nheader(\"Content-Security-Policy: default-src 'self'; frame-ancestors *\");\n", []int{2}},
		{"php csp self then none", "index.php", lexctx.LangPHP, "<?php\nheader(\"Content-Security-Policy: default-src 'self'; frame-ancestors 'none'\");\n", nil},
		// Reads: an empty or ALLOWALL default is not a value written.
		{"getHeader with default", "Filter.java", lexctx.LangJava, "String v = getHeader(\"X-Frame-Options\", \"\");\n", nil},
		{"csp read with an any-ancestor default", "mw.js", lexctx.LangJavaScript, "const csp = headers.get('Content-Security-Policy', 'frame-ancestors *');\n", nil},
		{"ruby dig", "mw.rb", lexctx.LangRuby, "v = headers.dig(\"X-Frame-Options\", \"\")\n", nil},
		{"assertHeader in a test", "FramingTest.php", lexctx.LangPHP, "<?php\n$response->assertHeader('X-Frame-Options', 'ALLOWALL');\n", nil},
		{"python pop of the value", "mw.py", lexctx.LangPython, "v = response.headers.pop('Content-Security-Policy', '')\n", nil},
		// frame-ancestors * only as a whole source: *.example.com restricts.
		{"php csp self then wildcard subdomain", "index.php", lexctx.LangPHP, "<?php\nheader(\"Content-Security-Policy: default-src 'self'; frame-ancestors *.example.com\");\n", nil},
		{"php csp wildcard subdomain", "index.php", lexctx.LangPHP, "<?php\nheader('Content-Security-Policy: frame-ancestors *.example.com');\n", nil},
		{"setHeader csp wildcard subdomain", "Filter.java", lexctx.LangJava, "response.setHeader(\"Content-Security-Policy\", \"frame-ancestors *.example.com\");\n", nil},
		{"setHeader csp any then semicolon", "Filter.java", lexctx.LangJava, "response.setHeader(\"Content-Security-Policy\", \"frame-ancestors *; default-src 'self'\");\n", []int{1}},
		{"setHeader csp any then quote", "app.js", lexctx.LangJavaScript, "res.setHeader('Content-Security-Policy', 'frame-ancestors *');\n", []int{1}},
		{"php csp any then semicolon", "index.php", lexctx.LangPHP, "<?php\nheader(\"Content-Security-Policy: frame-ancestors *; default-src 'self'\");\n", []int{2}},
		{"php csp any then quote", "index.php", lexctx.LangPHP, "<?php\nheader('Content-Security-Policy: frame-ancestors *');\n", []int{2}},
		{"csp any then another source", "app.js", lexctx.LangJavaScript, "res.setHeader('Content-Security-Policy', \"frame-ancestors * 'self'\");\n", []int{1}},
		// Ruby: delete without parentheses.
		{"ruby delete without parens", "application_controller.rb", lexctx.LangRuby, "response.headers.delete \"X-Frame-Options\"\n", []int{1}},
		{"ruby delete other header", "application_controller.rb", lexctx.LangRuby, "response.headers.delete \"X-Powered-By\"\n", nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			if got := linesOf(RuleFramingOff, c.path, c.lang, c.src); !slices.Equal(got, c.want) {
				t.Errorf("APPCFG-009 lines = %v, want %v", got, c.want)
			}
		})
	}
}
