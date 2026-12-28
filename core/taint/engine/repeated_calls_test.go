package engine

import (
	"slices"
	"strings"
	"testing"

	"github.com/nox-hq/nox/core/lexctx"
	"github.com/nox-hq/nox/core/taint"
	"github.com/nox-hq/nox/internal/testenv"
)

// A call that is reported on its own is also reported before a harmless one of the same
// function in the same statement.
func TestHarmlessCallBehindAnother(t *testing.T) {
	const (
		python = "import subprocess, sys\nfrom flask import request\n\ndef f(cursor):\n    v = request.args['v']\n    q = 'SELECT a FROM t WHERE b = ' + v\n    use(CALLS)\n"
		js     = "app.get('/a', async (req, res) => {\n  const q = 'SELECT a FROM t WHERE b = ' + req.query.v;\n  await Promise.all([CALLS]);\n});\n"
		golang = "package main\n\nimport \"net/http\"\n\nfunc h(w http.ResponseWriter, r *http.Request) {\n\tv := r.FormValue(\"v\")\n\tq := \"SELECT a FROM t WHERE b = \" + v\n\tuse(CALLS)\n}\n"
		java   = "public class A {\n  public void a(HttpServletRequest request, Statement st) throws Exception {\n    String v = request.getParameter(\"v\");\n    String q = \"SELECT a FROM t WHERE b = \" + v;\n    use(CALLS);\n  }\n}\n"
		csharp = "public class A : Controller {\n  public IActionResult Get() {\n    var v = Request.Query[\"v\"].ToString();\n    var type = System.Type.GetType(v);\n    Use(CALLS);\n    return Ok();\n  }\n}\n"
		kotlin = "import org.springframework.web.client.RestTemplate\n\nfun a(request: HttpServletRequest, rest: RestTemplate): String {\n    val v = request.getParameter(\"v\")\n    val fixed = \"https://a.example/\"\n    use(CALLS)\n    return \"\"\n}\n"
		ruby   = "def asks(t:, s:)\n  system(s)\nend\n\ndef h\n  v = params[:v]\n  use(CALLS)\nend\n"
		php    = "<?php\nfunction asks($t, $s) {\n  system($s);\n}\nfunction h() {\n  $v = $_GET[\"v\"];\n  show(CALLS);\n}\n"
	)
	for name, c := range map[string]struct {
		lang                          lexctx.Lang
		file, src, reported, harmless string
		rule                          string
	}{
		"python, sql":          {lexctx.LangPython, "a.py", python, "cursor.execute(q)", "cursor.execute('SELECT 1')", "TAINT-001"},
		"javascript, sql":      {lexctx.LangJavaScript, "a.js", js, "db.query(q)", "db.query('SELECT 1')", "TAINT-001"},
		"go, sql":              {lexctx.LangGo, "a.go", golang, "db.Query(q)", "db.Query(\"SELECT 1\")", "TAINT-001"},
		"java, sql":            {lexctx.LangJava, "A.java", java, "st.executeQuery(q)", "st.executeQuery(\"SELECT 1\")", "TAINT-001"},
		"c#, a path by name":   {lexctx.LangCSharp, "A.cs", csharp, "File.WriteAllText(v, \"a\")", "File.WriteAllText(contents: v, path: \"a\")", "TAINT-004"},
		"c#, a type":           {lexctx.LangCSharp, "A.cs", csharp, "JsonSerializer.Deserialize(v, type)", "JsonSerializer.Deserialize(v, typeof(A))", "TAINT-005"},
		"c#, a type by name":   {lexctx.LangCSharp, "A.cs", csharp, "JsonSerializer.Deserialize(returnType: type, json: \"a\")", "JsonSerializer.Deserialize(returnType: typeof(A), json: v)", "TAINT-005"},
		"kotlin, a request":    {lexctx.LangKotlin, "A.kt", kotlin, "rest.getForObject(v, String::class.java)", "rest.getForObject(fixed, String::class.java, v)", "TAINT-006"},
		"ruby, a helper":       {lexctx.LangRuby, "a.rb", ruby, "asks(t: \"a\", s: v)", "asks(s: \"a\", t: v)", "TAINT-002"},
		"php, a helper's name": {lexctx.LangPHP, "a.php", php, "asks(\"a\", $v)", "asks(s: \"a\", t: $v)", "TAINT-002"},
	} {
		t.Run(name, func(t *testing.T) {
			for calls, want := range map[string]bool{c.reported: true, c.harmless: false, c.reported + ", " + c.harmless: true} {
				src := strings.Replace(c.src, "CALLS", calls, 1)
				if got := slices.Contains(analyzeRuleIDs(t, c.file, c.lang, src), c.rule); got != want {
					t.Errorf("reported = %v, want %v\n%s", got, want, src)
				}
			}
		})
	}
}

// A cursor that is called cursor is called once, not once under each name.
func TestOneCallUnderItsOwnName(t *testing.T) {
	src := "import sqlite3, sys\ncursor = sqlite3.connect(sys.argv[1]).cursor()\nprint(cursor.execute('SELECT 1'), sys.argv[1])\n"
	if got := analyzeRuleIDs(t, "a.py", lexctx.LangPython, src); slices.Contains(got, "TAINT-001") {
		t.Errorf("a fixed query is reported: %v\n%s", got, src)
	}
}

// Many arguments for one parameter are put together once.
func TestManyArgumentsForOneParameter(t *testing.T) {
	testenv.Linear(t, 2000, func(n int) func() {
		info := taint.SinkArgInfo{}
		for range n {
			info.PositionalArgs, info.PositionalVars = append(info.PositionalArgs, "s: v"), append(info.PositionalVars, []string{"v"})
		}
		return func() { byParameter("csharp", info, &funcSummary{params: []string{"s"}}) }
	})
}
