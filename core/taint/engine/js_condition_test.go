package engine

import (
	"slices"
	"testing"

	"github.com/nox-hq/nox/core/lexctx"
)

// A statement on the line of its condition is read like one on a line of its own (#1590).
func TestJavaScriptBehindACondition(t *testing.T) {
	const query = "db.query('a ' + req.query.c);"
	for line, want := range map[string]int{
		"if (w) " + query:                                               1,
		"if(w)" + query:                                                 1,
		"if (w) return " + query:                                        1,
		"if (w) { " + query + " }":                                      1,
		"if (w) if (f(y)) " + query:                                     1,
		"if (w) f(); else " + query:                                     1,
		"if (w) f();\n  else " + query:                                  1,
		"if (w) {\n    f();\n  } else " + query:                         1,
		"for (const y of ys) " + query:                                  1,
		"switch (w) {\n    case 'a': " + query + "\n  }":                1,
		"switch (w) {\n    case w ? 'a' : 'b': f(); " + query + "\n  }": 1,
		"try { " + query + " } catch (e) { f(); }":                      1,
		"try { f(); } catch (e) { " + query + " }":                      1,
		"do " + query + " while (w);":                                   1,
		"if (w) { " + query + "\n    f();\n  }":                         1,
		"if (w) { f();\n    " + query + "\n  }":                         1,
		"while (f(y)) " + query:                                         1,
		"if (w)\n    " + query:                                          1,
		"if (w) db.query('a');":                                         0,
		"if (req.query.c) db.query('a');":                               0,
		"if (w) return;\n  db.query('a');":                              0,
		"if (w) x = Number(x);\n  db.query('a ' + x);":                  1,
		"if (w) { x = Number(x); }\n  db.query('a ' + x);":              1,
		"if (w) y = x;\n  db.query('a ' + y);":                          1,
		"if (w) f(function () {\n    g();\n  });\n  " + query:           1,
		"if (w) { f({ a: 1 }); }\n  " + query:                           1,
		"if (!OK.includes(x)) return;\n  db.query('a ' + x);":           0,
		"elsewhere(1);\n  iffy(2);\n  " + query:                         1,
	} {
		n := 0
		for _, id := range analyzeRuleIDs(t, "a.js", lexctx.LangJavaScript, "const OK = ['a', 'b'];\napp.get('/a', (req, res) => {\n  let x = req.query.x, y;\n  "+line+"\n});\n") {
			if id == "TAINT-001" {
				n++
			}
		}
		if n != want {
			t.Errorf("%s: reported %d times, want %d", line, n, want)
		}
	}
}

// The same in Kotlin and Dart (#1591).
func TestKotlinAndDartBehindACondition(t *testing.T) {
	const (
		kotlin = "fun a(request: HttpServletRequest, st: Statement) {\n    var v = request.getParameter(\"v\")\n    "
		dart   = "void a(HttpRequest request) {\n  var v = request.uri.queryParameters[\"v\"];\n  "
	)
	for call, c := range map[string]struct {
		lang      lexctx.Lang
		src, rule string
		want      bool
	}{
		"if (w) st.executeQuery(\"SELECT $v\")":                {lexctx.LangKotlin, kotlin, "TAINT-001", true},
		"if (w) return st.executeQuery(\"SELECT $v\")":         {lexctx.LangKotlin, kotlin, "TAINT-001", true},
		"if (w) { st.executeQuery(\"SELECT $v\") }":            {lexctx.LangKotlin, kotlin, "TAINT-001", true},
		"if (w) f() else st.executeQuery(\"SELECT $v\")":       {lexctx.LangKotlin, kotlin, "TAINT-001", true},
		"for (y in ys) st.executeQuery(\"SELECT $v\")":         {lexctx.LangKotlin, kotlin, "TAINT-001", true},
		"if (w) v = \"a\"\n    st.executeQuery(\"SELECT $v\")": {lexctx.LangKotlin, kotlin, "TAINT-001", true},
		"if (w) st.executeQuery(\"SELECT 1\")":                 {lexctx.LangKotlin, kotlin, "TAINT-001", false},
		"if (v == \"a\") st.executeQuery(\"SELECT 1\")":        {lexctx.LangKotlin, kotlin, "TAINT-001", false},
		"v = \"a\"\n    if (w) st.executeQuery(\"SELECT $v\")": {lexctx.LangKotlin, kotlin, "TAINT-001", false},
		"if (w) Process.run(v, []);":                           {lexctx.LangDart, dart, "TAINT-002", true},
		"if (w) { Process.run(v, []); }":                       {lexctx.LangDart, dart, "TAINT-002", true},
		"if (w) return Process.run(v, []);":                    {lexctx.LangDart, dart, "TAINT-002", true},
		"if (w) f();\n  else Process.run(v, []);":              {lexctx.LangDart, dart, "TAINT-002", true},
		"if (w) v = 'a';\n  Process.run(v, []);":               {lexctx.LangDart, dart, "TAINT-002", true},
		"if (w) Process.run('a', []);":                         {lexctx.LangDart, dart, "TAINT-002", false},
		"v = 'a';\n  if (w) Process.run(v, []);":               {lexctx.LangDart, dart, "TAINT-002", false},
	} {
		if got := slices.Contains(analyzeRuleIDs(t, "a", c.lang, c.src+call+"\n}\n"), c.rule); got != c.want {
			t.Errorf("%s: reported = %v, want %v", call, got, c.want)
		}
	}
}
