package engine

import (
	"slices"
	"testing"

	"github.com/nox-hq/nox/core/lexctx"
)

// A call is not judged by a value that stands elsewhere in its statement (#1582).
// That holds only for a call that is an argument, a value that is set, or the end of its
// statement. Any other stays with the whole statement, for os.popen('sh').write(v) and
// IO.popen('sh', 'w') << v must be reported, and so [get('https://a.example/') for a in v] is.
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
		{lexctx.LangJava, java, `use(st.executeQuery("SELECT 1"), v);`, `use(st.executeQuery("SELECT " + v), 1);`, "\n  }\n}\n", "TAINT-001"},
		{lexctx.LangPHP, php, `use_(system("ls"), $v);`, `use_(system("ls {$v}"), 1);`, "\n", "TAINT-002"},
		{lexctx.LangRuby, ruby, `use(system("ls"), v)`, `use(system("ls #{v}"), 1)`, "\nend\n", "TAINT-002"},
		{lexctx.LangCSharp, csharp, `Use(client.GetAsync("https://a.example/"), v);`, `Use(client.GetAsync($"https://{v}/"), 1);`, "\n    }\n}\n", "TAINT-006"},
		{lexctx.LangCSharp, csharp, "Use(cmd.ExecuteReader(1), v);", "cmd.CommandText = v;\n        cmd.ExecuteReader(1);", "\n    }\n}\n", "TAINT-001"},
		{lexctx.LangKotlin, kotlin, `use(st.executeQuery("SELECT 1"), v)`, `use(st.executeQuery("SELECT $v"), 1)`, "\n}\n", "TAINT-001"},
		{lexctx.LangPython, python, "use(os.popen('ls'), v)", "os.popen('sh').write(v)", "\n", "TAINT-002"},
		{lexctx.LangJava, java, `use(new ProcessBuilder("ls"), v);`, `new ProcessBuilder("sh").command(v).start();`, "\n  }\n}\n", "TAINT-002"},
		{lexctx.LangJava, java, `x = new ProcessBuilder("ls"); y = v;`, `(new ProcessBuilder("sh")).command(v).start();`, "\n  }\n}\n", "TAINT-002"},
		{lexctx.LangJavaScript, js, "use(await db.query('SELECT 1'), v);", "(await db.query('SELECT 1')).whereRaw(v);", "\n});\n", "TAINT-001"},
		{lexctx.LangRuby, ruby, "x = [IO.popen('ls'), v]", "IO.popen('sh', 'w') << v", "\nend\n", "TAINT-002"},
		{lexctx.LangRuby, ruby, "return IO.popen('ls'), v", "p = IO.popen('sh', 'w'); p << v", "\nend\n", "TAINT-002"},
		{lexctx.LangRuby, ruby, "use([IO.popen('ls'), 1], v)", "[IO.popen('sh', 'w')].first << v", "\nend\n", "TAINT-002"},
		{lexctx.LangRuby, ruby, "use IO.popen('ls'), v", "IO.popen('sh', 'w') { |io| io.write(v) }", "\nend\n", "TAINT-002"},
		{lexctx.LangRuby, ruby, "use(IO.popen('ls'), v)", "IO.popen('sh', 'w').write(v)", "\nend\n", "TAINT-002"},
		{lexctx.LangPHP, php, "use_(popen('ls', 'r'), $v);", "use_(popen('sh', 'w'))->write($v);", "\n", "TAINT-002"},
	} {
		for call, want := range map[string]bool{c.fixed: false, c.value: true} {
			if got := slices.Contains(analyzeRuleIDs(t, "a", c.lang, c.src+call+c.end), c.id); got != want {
				t.Errorf("%s: reported = %v, want %v", call, got, want)
			}
		}
	}
}
