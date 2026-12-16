package appconfig

import (
	"testing"

	"github.com/nox-hq/nox/core/lexctx"
)

// corsLines is the lines APPCFG-002 reports in src.
func corsLines(path string, lang lexctx.Lang, src string) []int {
	var out []int
	for _, f := range ScanFile(path, lang, []byte(src)) {
		if f.RuleID == RuleCORSAny {
			out = append(out, f.Location.StartLine)
		}
	}
	return out
}

func TestCORSOriginReflectedInEveryLanguage(t *testing.T) {
	for _, c := range []struct {
		name, path string
		lang       lexctx.Lang
		src        string
		line       int
	}{
		{"django via variable", "views.py", lexctx.LangPython,
			"def mirror(request):\n    origin = request.headers.get(\"origin\", \"*\")\n    response = JsonResponse({\"origin\": origin})\n    response[\"Access-Control-Allow-Origin\"] = origin\n    response[\"Access-Control-Allow-Credentials\"] = \"true\"\n    return response\n", 4},
		{"fastapi headers dict", "ops.py", lexctx.LangPython,
			"async def mirror(request: Request):\n    origin = request.headers.get(\"origin\", \"*\")\n    response = JSONResponse({})\n    response.headers[\"Access-Control-Allow-Origin\"] = origin\n    return response\n", 4},
		{"django META direct", "views.py", lexctx.LangPython,
			"def v(request):\n    r = HttpResponse()\n    r[\"Access-Control-Allow-Origin\"] = request.META.get(\"HTTP_ORIGIN\")\n    return r\n", 3},
		{"servlet via variable", "F.java", lexctx.LangJava,
			"String origin = request.getHeader(\"Origin\");\nif (origin != null) {\n    response.setHeader(\"Access-Control-Allow-Origin\", origin);\n    response.setHeader(\"Access-Control-Allow-Credentials\", \"true\");\n}\n", 3},
		{"servlet reassigned default", "F.java", lexctx.LangJava,
			"String origin = \"*\";\nif (!StringUtils.isBlank(request.getHeader(\"origin\"))) {\n    origin = request.getHeader(\"origin\");\n}\nresponse.setHeader(\"Access-Control-Allow-Origin\", origin);\n", 5},
		{"jax-rs filter", "F.java", lexctx.LangJava,
			"String origin = requestContext.getHeaderString(\"Origin\");\nif (origin == null || origin.isBlank()) return;\nresponseContext.getHeaders().putSingle(\"Access-Control-Allow-Origin\", origin);\n", 3},
		{"micronaut ternary", "C.java", lexctx.LangJava,
			"String origin = request.getHeaders().get(\"Origin\");\nreturn HttpResponse.ok(body)\n        .header(\"Access-Control-Allow-Origin\", origin != null ? origin : \"*\");\n", 3},
		{"micronaut query parameter", "F.java", lexctx.LangJava,
			"String origin = request.getParameters().get(\"origin\");\nif (origin != null && !origin.isBlank()) {\n    response.getHeaders().add(\"Access-Control-Allow-Origin\", origin);\n}\n", 3},
		{"spring request header parameter", "C.java", lexctx.LangJava,
			"public ResponseEntity<String> get(@RequestHeader(\"Origin\") String origin) {\n    return ResponseEntity.ok().header(\"Access-Control-Allow-Origin\", origin).body(\"x\");\n}\n", 2},
		{"kotlin", "F.kt", lexctx.LangKotlin,
			"val origin = request.getHeader(\"Origin\")\nresponse.setHeader(\"Access-Control-Allow-Origin\", origin)\n", 2},
		{"express direct", "app.js", lexctx.LangJavaScript,
			"app.use((req, res, next) => {\n  res.setHeader('Access-Control-Allow-Origin', req.headers.origin);\n  next();\n});\n", 2},
		{"express header object", "app.ts", lexctx.LangJavaScript,
			"const origin = req.get('origin');\nres.set({ 'Access-Control-Allow-Origin': origin, 'Access-Control-Allow-Credentials': 'true' });\n", 2},
		{"koa", "app.js", lexctx.LangJavaScript,
			"app.use(async (ctx, next) => {\n  ctx.set('Access-Control-Allow-Origin', ctx.request.header.origin);\n  await next();\n});\n", 2},
		{"go net/http", "cors.go", lexctx.LangGo,
			"func cors(w http.ResponseWriter, r *http.Request) {\n\torigin := r.Header.Get(\"Origin\")\n\tw.Header().Set(\"Access-Control-Allow-Origin\", origin)\n}\n", 3},
		{"php header line", "api.php", lexctx.LangPHP,
			"<?php\nheader(\"Access-Control-Allow-Origin: \" . $_SERVER['HTTP_ORIGIN']);\nheader('Access-Control-Allow-Credentials: true');\n", 2},
		{"php via variable", "api.php", lexctx.LangPHP,
			"<?php\n$origin = $_SERVER['HTTP_ORIGIN'] ?? '*';\nheader(\"Access-Control-Allow-Origin: $origin\");\n", 3},
		{"laravel header array", "CorsMiddleware.php", lexctx.LangPHP,
			"<?php\nreturn $next($request)->withHeaders([\n    'Access-Control-Allow-Origin' => $request->header('Origin'),\n]);\n", 3},
		{"rack response merge", "cors.rb", lexctx.LangRuby,
			"response.headers.merge!('Access-Control-Allow-Origin' => request.origin)\n", 1},
		{"js only tested for presence", "c.ts", lexctx.LangJavaScript,
			"const origin = req.headers.origin as string | undefined;\nif (origin !== undefined && origin != null && origin !== '') {\n  reply.header('Access-Control-Allow-Origin', origin);\n}\n", 3},
		{"rails", "application_controller.rb", lexctx.LangRuby,
			"def cors\n  headers['Access-Control-Allow-Origin'] = request.headers['Origin']\nend\n", 2},
		{"aspnet", "CorsFilter.cs", lexctx.LangCSharp,
			"var origin = context.Request.Headers[\"Origin\"];\ncontext.Response.Headers.Add(\"Access-Control-Allow-Origin\", origin);\n", 2},
	} {
		got := corsLines(c.path, c.lang, c.src)
		if len(got) != 1 || got[0] != c.line {
			t.Errorf("%s: APPCFG-002 lines = %v, want [%d]", c.name, got, c.line)
		}
	}
}

func TestCORSOriginCheckedOrNotFromTheRequest(t *testing.T) {
	for _, c := range []struct {
		name, path string
		lang       lexctx.Lang
		src        string
	}{
		{"python allowlist membership", "views.py", lexctx.LangPython,
			"def v(request):\n    origin = request.headers.get(\"origin\")\n    if origin in ALLOWED_ORIGINS:\n        response[\"Access-Control-Allow-Origin\"] = origin\n"},
		{"python equality", "views.py", lexctx.LangPython,
			"def v(request):\n    origin = request.headers.get(\"origin\")\n    if origin == \"https://app.example.com\":\n        response[\"Access-Control-Allow-Origin\"] = origin\n"},
		{"java set contains", "F.java", lexctx.LangJava,
			"String origin = request.getHeader(\"Origin\");\nif (allowed.contains(origin)) {\n    response.setHeader(\"Access-Control-Allow-Origin\", origin);\n}\n"},
		{"python membership in a neutral name", "views.py", lexctx.LangPython,
			"def v(request):\n    origin = request.headers.get(\"origin\")\n    if origin in ORIGINS:\n        response[\"Access-Control-Allow-Origin\"] = origin\n"},
		{"java contains on a neutral name", "F.java", lexctx.LangJava,
			"String origin = request.getHeader(\"Origin\");\nif (origins.contains(origin)) {\n    response.setHeader(\"Access-Control-Allow-Origin\", origin);\n}\n"},
		{"php in_array on a neutral name", "api.php", lexctx.LangPHP,
			"<?php\n$origin = $_SERVER['HTTP_ORIGIN'];\nif (in_array($origin, $list)) {\n  header(\"Access-Control-Allow-Origin: $origin\");\n}\n"},
		{"js equal to a template literal", "c.ts", lexctx.LangJavaScript,
			"const origin = req.headers.origin;\nif (p.domain && origin === `https://${p.domain}`) {\n  res.setHeader('Access-Control-Allow-Origin', origin);\n}\n"},
		{"js equal to a variable", "c.ts", lexctx.LangJavaScript,
			"const origin = req.headers.origin;\nif (origin === tenant.origin) {\n  res.setHeader('Access-Control-Allow-Origin', origin);\n}\n"},
		{"python value compared with the origin", "views.py", lexctx.LangPython,
			"def v(request):\n    origin = request.headers.get(\"origin\")\n    if partner.site == origin:\n        response[\"Access-Control-Allow-Origin\"] = origin\n"},
		{"js host parsed from the origin and compared", "c.ts", lexctx.LangJavaScript,
			"const requestOrigin = req.headers.origin;\nlet requestHost;\ntry {\n  requestHost = new URL(requestOrigin).host;\n} catch {\n  requestHost = '';\n}\nif (requestHost === domain) {\n  res.setHeader('Access-Control-Allow-Origin', requestOrigin);\n}\n"},
		{"js hostname suffix", "c.ts", lexctx.LangJavaScript,
			"const origin = req.headers.origin;\nconst hostname = new URL(origin).hostname.toLowerCase();\nif (hostname?.endsWith(`.${registered}`)) {\n  res.header('Access-Control-Allow-Origin', origin);\n}\n"},
		{"java helper named for the check", "F.java", lexctx.LangJava,
			"String origin = request.getHeader(\"Origin\");\nif (isTrustedOrigin(origin)) {\n    response.setHeader(\"Access-Control-Allow-Origin\", origin);\n}\n"},
		{"java suffix check", "F.java", lexctx.LangJava,
			"String origin = request.getHeader(\"Origin\");\nif (origin != null && origin.endsWith(\".example.com\")) {\n    response.setHeader(\"Access-Control-Allow-Origin\", origin);\n}\n"},
		{"js includes", "app.js", lexctx.LangJavaScript,
			"const origin = req.headers.origin;\nif (whitelist.includes(origin)) {\n  res.setHeader('Access-Control-Allow-Origin', origin);\n}\n"},
		{"go map lookup", "cors.go", lexctx.LangGo,
			"origin := r.Header.Get(\"Origin\")\nif _, ok := allowedOrigins[origin]; ok {\n\tw.Header().Set(\"Access-Control-Allow-Origin\", origin)\n}\n"},
		{"php in_array", "api.php", lexctx.LangPHP,
			"<?php\n$origin = $_SERVER['HTTP_ORIGIN'];\nif (in_array($origin, $permitted)) {\n  header(\"Access-Control-Allow-Origin: $origin\");\n}\n"},
		{"configured origin", "F.java", lexctx.LangJava,
			"String origin = config.get(\"origin\");\nresponse.setHeader(\"Access-Control-Allow-Origin\", origin);\n"},
		{"literal origin", "F.java", lexctx.LangJava,
			"response.setHeader(\"Access-Control-Allow-Origin\", \"https://app.example.com\");\n"},
		{"reading the header back", "F.java", lexctx.LangJava,
			"String v = response.getHeader(\"Access-Control-Allow-Origin\");\nString origin = request.getHeader(\"Origin\");\n"},
		{"header compared, not set", "views.py", lexctx.LangPython,
			"def v(request):\n    origin = request.headers.get(\"origin\")\n    if response[\"Access-Control-Allow-Origin\"] == origin:\n        pass\n"},
		{"php header line with a literal origin", "api.php", lexctx.LangPHP,
			"<?php\n$origin = $_SERVER['HTTP_ORIGIN'];\nheader('Access-Control-Allow-Origin: https://app.example.com');\n"},
		{"in a comment", "F.java", lexctx.LangJava,
			"String origin = request.getHeader(\"Origin\");\n// response.setHeader(\"Access-Control-Allow-Origin\", origin);\n"},
		{"assignment far above", "F.java", lexctx.LangJava,
			"String origin = request.getHeader(\"Origin\");\n" + repeatLine("log.debug(\"x\");\n", 40) + "response.setHeader(\"Access-Control-Allow-Origin\", origin);\n"},
	} {
		if got := corsLines(c.path, c.lang, c.src); len(got) != 0 {
			t.Errorf("%s: APPCFG-002 lines = %v, want none", c.name, got)
		}
	}
}

func TestCORSWildcardInEveryLanguage(t *testing.T) {
	for _, c := range []struct {
		name, path string
		lang       lexctx.Lang
		src        string
		want       bool
	}{
		{"spring originPatterns star with credentials", "C.java", lexctx.LangJava, "@CrossOrigin(originPatterns = \"*\", allowCredentials = \"true\")\n@GetMapping(\"/x\")\n", true},
		{"spring star after another attribute", "C.java", lexctx.LangJava, "@CrossOrigin(maxAge = 3600, origins = \"*\")\n", true},
		{"micronaut regex any", "C.java", lexctx.LangJava, "@CrossOrigin(allowedOriginsRegex = \".*\", allowCredentials = true)\n", true},
		{"spring originPatterns list", "C.java", lexctx.LangJava, "@CrossOrigin(originPatterns = \"https://*.example.com\")\n", false},
		{"go header star", "cors.go", lexctx.LangGo, "w.Header().Set(\"Access-Control-Allow-Origin\", \"*\")\n", true},
		{"go rs/cors allow all", "main.go", lexctx.LangGo, "handler := cors.AllowAll().Handler(mux)\n", true},
		{"go gin-contrib allow all", "main.go", lexctx.LangGo, "r.Use(cors.New(cors.Config{AllowAllOrigins: true}))\n", true},
		{"go origin func true", "main.go", lexctx.LangGo, "c := cors.New(cors.Options{AllowOriginFunc: func(origin string) bool { return true }})\n", true},
		{"go origins list", "main.go", lexctx.LangGo, "c := cors.New(cors.Options{AllowedOrigins: []string{\"https://app.example.com\"}})\n", false},
		{"aspnet AllowAnyOrigin", "Program.cs", lexctx.LangCSharp, "builder.Services.AddCors(o => o.AddDefaultPolicy(p => p.AllowAnyOrigin().AllowAnyHeader()));\n", true},
		{"aspnet any origin predicate", "Program.cs", lexctx.LangCSharp, "p.SetIsOriginAllowed(_ => true).AllowCredentials();\n", true},
		{"aspnet WithOrigins list", "Program.cs", lexctx.LangCSharp, "p.WithOrigins(\"https://app.example.com\");\n", false},
		{"php header star", "api.php", lexctx.LangPHP, "<?php\nheader('Access-Control-Allow-Origin: *');\n", true},
		{"laravel cors config", "config/cors.php", lexctx.LangPHP, "<?php\nreturn [\n    'allowed_origins' => ['*'],\n];\n", true},
		{"php header list", "api.php", lexctx.LangPHP, "<?php\nheader('Access-Control-Allow-Origin: https://app.example.com');\n", false},
		{"rack-cors star", "config/initializers/cors.rb", lexctx.LangRuby, "Rails.application.config.middleware.insert_before 0, Rack::Cors do\n  allow do\n    origins '*'\n    resource '*', headers: :any\n  end\nend\n", true},
		{"rails header star", "app.rb", lexctx.LangRuby, "headers['Access-Control-Allow-Origin'] = '*'\n", true},
		{"rack-cors list", "config/initializers/cors.rb", lexctx.LangRuby, "allow do\n  origins 'https://app.example.com'\nend\n", false},
	} {
		if got := len(corsLines(c.path, c.lang, c.src)) > 0; got != c.want {
			t.Errorf("%s: APPCFG-002 reported = %v, want %v", c.name, got, c.want)
		}
	}
}

func repeatLine(s string, n int) string {
	out := ""
	for range n {
		out += s
	}
	return out
}
