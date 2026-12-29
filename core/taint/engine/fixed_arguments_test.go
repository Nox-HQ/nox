package engine

import (
	"slices"
	"testing"

	"github.com/nox-hq/nox/core/lexctx"
)

// A call is not judged by a value that stands elsewhere in its statement (#1582).
// That holds only for a call that is an argument, a value that is set, or the end of its
// statement. Any other stays with the whole statement: pool(v).query('SELECT 1') must be
// reported, and so [get('https://a.example/') for a in v] is.
func TestFixedArgumentsBesideAValue(t *testing.T) {
	const (
		python = "import os, requests\nfrom flask import request\n\ndef x(cursor):\n    v = request.args['v']\n    "
		js     = "app.get('/a', async (req, res) => {\n  const v = req.query.v;\n  "
		java   = "class A {\n  void a(HttpServletRequest request, Statement st) throws Exception {\n    String v = request.getParameter(\"v\");\n    "
		php    = "<?php\n$v = $_GET['v'];\n"
		ruby   = "def a\n  v = params[:v]\n  "
		csharp = "public class A : Controller\n{\n    public void X(string v)\n    {\n        "
		kotlin = "fun a(request: HttpServletRequest, st: Statement) {\n    val v = request.getParameter(\"v\")\n    "
	)
	for _, c := range []struct {
		lang                       lexctx.Lang
		src, fixed, value, end, id string
	}{
		{lexctx.LangPython, python, "use(requests.get('https://a.example/'), v)", "use(requests.get(f'https://{v}/'), 1)", "\n", "TAINT-006"},
		{lexctx.LangPython, python, "y = [v, requests.get('https://a.example/'), 1]", "y = [requests.get('https://%s/' % v) for a in b]", "\n", "TAINT-006"},
		{lexctx.LangPython, python, "use(cursor.execute('SELECT 1'), v)", "use(cursor.execute('SELECT ' + v), 1)", "\n", "TAINT-001"},
		{lexctx.LangPython, python, "use(open('a'), v)", "use(open(v), 1)", "\n", "TAINT-004"},
		{lexctx.LangJavaScript, js, "use(fetch(\"https://a.example/\"), v);", "use(fetch(`https://${v}/`), 1);", "\n});\n", "TAINT-006"},
		{lexctx.LangPython, python, "use(open('a', 'r'), v)", "Path(v).open('r')", "\n", "TAINT-004"},
		{lexctx.LangJavaScript, js, "use(db.query('SELECT 1'), v);", "pool(v).query('SELECT 1');", "\n});\n", "TAINT-001"},
		{lexctx.LangJavaScript, js, "use(db.query('SELECT 1'), db.query('SELECT 2'), v);", "use(db.query('SELECT 1').whereRaw(v), db.query('SELECT 2'));", "\n});\n", "TAINT-001"},
		{lexctx.LangJava, java, `use(st.executeQuery("SELECT 1"), v);`, `use(st.executeQuery("SELECT " + v), 1);`, "\n  }\n}\n", "TAINT-001"},
		{lexctx.LangCSharp, csharp, `Use(client.GetAsync("https://a.example/"), v);`, `Use(client.GetAsync($"https://{v}/"), 1);`, "\n    }\n}\n", "TAINT-006"},
		{lexctx.LangCSharp, csharp, "Use(cmd.ExecuteReader(1), v);", "cmd.CommandText = v;\n        cmd.ExecuteReader(1);", "\n    }\n}\n", "TAINT-001"},
		{lexctx.LangKotlin, kotlin, `use(st.executeQuery("SELECT 1"), v)`, `use(st.executeQuery("SELECT $v"), 1)`, "\n}\n", "TAINT-001"},
		{lexctx.LangJavaScript, js, "use(await db.query('SELECT 1'), v);", "(await db.query('SELECT 1')).whereRaw(v);", "\n});\n", "TAINT-001"},
	} {
		for call, want := range map[string]bool{c.fixed: false, c.value: true} {
			if got := slices.Contains(analyzeRuleIDs(t, "a", c.lang, c.src+call+c.end), c.id); got != want {
				t.Errorf("%s: reported = %v, want %v", call, got, want)
			}
		}
	}
}

// A process gets its input by what its start returns, so a command is always judged by the
// whole statement, also in use(os.popen('ls'), v).
func TestInputOfAStartedProcess(t *testing.T) {
	const (
		python = "import os\nfrom flask import request\n\ndef x():\n    v = request.args['v']\n    "
		ruby   = "def a\n  v = params[:v]\n  "
	)
	for call, c := range map[string]struct {
		lang     lexctx.Lang
		src, end string
	}{
		"os.popen('sh', 'w').write(v)":                     {lexctx.LangPython, python, "\n"},
		"print(v, file=os.popen('sh', 'w'))":               {lexctx.LangPython, python, "\n"},
		"fwrite(popen('sh', 'w'), $v);":                    {lexctx.LangPHP, "<?php\n$v = $_GET['v'];\n", "\n"},
		"use_(popen('sh', 'w'))->write($v);":               {lexctx.LangPHP, "<?php\n$v = $_GET['v'];\n", "\n"},
		"IO.popen('sh', 'w') << v":                         {lexctx.LangRuby, ruby, "\nend\n"},
		"IO.popen('sh', 'w') { |io| io.write(v) }":         {lexctx.LangRuby, ruby, "\nend\n"},
		"p = IO.popen('sh', 'w'); p << v":                  {lexctx.LangRuby, ruby, "\nend\n"},
		"[IO.popen('sh', 'w'), 1].first << v":              {lexctx.LangRuby, ruby, "\nend\n"},
		"use(IO.popen('sh', 'w') << v, IO.popen('ls'))":    {lexctx.LangRuby, ruby, "\nend\n"},
		"(new ProcessBuilder(\"sh\")).command(v).start();": {lexctx.LangJava, "class A {\n  void a(HttpServletRequest request) throws Exception {\n    String v = request.getParameter(\"v\");\n    ", "\n  }\n}\n"},
	} {
		if !slices.Contains(analyzeRuleIDs(t, "a", c.lang, c.src+call+c.end), "TAINT-002") {
			t.Errorf("%s: not reported", call)
		}
	}
}
