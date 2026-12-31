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
		kotlin = "import org.springframework.web.client.RestTemplate\n\nfun a(request: HttpServletRequest, rest: RestTemplate): String {\n    val v = request.getParameter(\"v\")\n    val fixed = \"https://a.example/\"\n    use(CALLS)\n    return \"\"\n}\n"
	)
	for name, c := range map[string]struct {
		lang                          lexctx.Lang
		file, src, reported, harmless string
		rule                          string
	}{
		"python, sql":       {lexctx.LangPython, "a.py", python, "cursor.execute(q)", "cursor.execute('SELECT 1')", "TAINT-001"},
		"javascript, sql":   {lexctx.LangJavaScript, "a.js", js, "db.query(q)", "db.query('SELECT 1')", "TAINT-001"},
		"go, sql":           {lexctx.LangGo, "a.go", golang, "db.Query(q)", "db.Query(\"SELECT 1\")", "TAINT-001"},
		"java, sql":         {lexctx.LangJava, "A.java", java, "st.executeQuery(q)", "st.executeQuery(\"SELECT 1\")", "TAINT-001"},
		"kotlin, a request": {lexctx.LangKotlin, "A.kt", kotlin, "rest.getForObject(v, String::class.java)", "rest.getForObject(fixed, String::class.java, v)", "TAINT-006"},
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

// Every call of a statement is judged by its own arguments, wherever it stands (#1580).
func TestEveryCallOfAStatement(t *testing.T) {
	const (
		python = "import subprocess\nimport shlex\nimport requests\nfrom flask import request\n\ndef start(cmd, note=''):\n    subprocess.run(cmd, shell=True)\n\ndef same(a):\n    return a\n\ndef f():\n    v = request.args['v']\n    w = request.args['w']\n    CALLS\n"
		golang = "package main\n\nimport (\n\t\"net/http\"\n\t\"os/exec\"\n)\n\nfunc h(w http.ResponseWriter, r *http.Request) {\n\tv := r.FormValue(\"v\")\n\tuse(CALLS)\n}\n"
		csharp = "public class A : Controller\n{\n    public async Task X(string d)\n    {\n        await Task.WhenAll(CALLS);\n    }\n}\n"
		java   = "class A {\n  void a(HttpServletRequest request, Statement st, int n) throws Exception {\n    String v = request.getParameter(\"v\");\n    use(CALLS);\n  }\n}\n"
		js     = "app.get('/a', async (req, res) => {\n  const v = req.query.v;\n  await Promise.all([CALLS]);\n});\n"
		php    = "<?php\n$v = $_GET['v'];\nuse(CALLS);\n"
	)
	for _, c := range []struct {
		lang        lexctx.Lang
		file, src   string
		calls, rule string
		want        bool
	}{
		{lexctx.LangPython, "a.py", python, "print(subprocess.run(v), subprocess.run('ls'))", "TAINT-002", true},
		{lexctx.LangPython, "a.py", python, "print(subprocess.run(v), subprocess.run('ls'), subprocess.run('ps'))", "TAINT-002", true},
		{lexctx.LangPython, "a.py", python, "print(subprocess.run(v, shell=True), subprocess.run(['tool', v]))", "TAINT-002", true},
		{lexctx.LangPython, "a.py", python, "print(subprocess.run(['tool', v]), subprocess.run(['tool', w]))", "TAINT-002", false},
		{lexctx.LangPython, "a.py", python, "print(subprocess.run(v, shell=True), subprocess.run(shlex.quote(v), shell=True))", "TAINT-002", true},
		{lexctx.LangPython, "a.py", python, "print(subprocess.run(shlex.quote(v), shell=True), subprocess.run(shlex.quote(w), shell=True))", "TAINT-002", false},
		{lexctx.LangPython, "a.py", python, "print(requests.get(v), requests.get('https://a.example/', params=w))", "TAINT-006", true},
		{lexctx.LangPython, "a.py", python, "print(requests.get('https://a.example/', params=v), requests.get('https://b.example/', params=w))", "TAINT-006", false},
		{lexctx.LangPython, "a.py", python, "print(start(v), start('ls'))", "TAINT-002", true},
		{lexctx.LangPython, "a.py", python, "print(start(cmd=v), start(cmd='ls'))", "TAINT-002", true},
		{lexctx.LangPython, "a.py", python, "print(start('ls', note=v), start('ls', note=w))", "TAINT-002", false},
		{lexctx.LangPython, "a.py", python, "x = same(v) + same('ls')\n    subprocess.run(x, shell=True)", "TAINT-002", true},
		{lexctx.LangGo, "a.go", golang, `exec.Command("sh", "-c", v), exec.Command("ls")`, "TAINT-002", true},
		{lexctx.LangGo, "a.go", golang, `exec.Command("tool", v), exec.Command("tool", v)`, "TAINT-002", false},
		{lexctx.LangCSharp, "A.cs", csharp, `client.GetAsync(d), client.GetAsync("https://a.example/")`, "TAINT-006", true},
		{lexctx.LangCSharp, "A.cs", csharp, `client.PostAsync("https://a.example/", d), client.PostAsync("https://b.example/", d)`, "TAINT-006", false},
		{lexctx.LangJava, "A.java", java, `st.executeQuery("SELECT a WHERE b = " + v), st.executeQuery("SELECT a WHERE b = " + n)`, "TAINT-001", true},
		{lexctx.LangJava, "A.java", java, `st.executeQuery("SELECT a WHERE b = " + n), st.executeQuery("SELECT a WHERE b = " + n)`, "TAINT-001", false},
		{lexctx.LangPython, "a.py", python, "print(cursor.execute('SELECT 1'), cursor.execute('SELECT a WHERE b = %s', (v,)))", "TAINT-001", false},
		{lexctx.LangGo, "a.go", golang, `db.Query("SELECT 1"), db.Query("SELECT a WHERE b = $1", v)`, "TAINT-001", false},
		{lexctx.LangJavaScript, "a.js", js, `db.query("SELECT 1"), db.query("SELECT a WHERE b = $1", [v])`, "TAINT-001", false},
		{lexctx.LangJavaScript, "a.js", js, `fetch("https://a.example/"), fetch("https://a.example/", { body: v })`, "TAINT-006", false},
		{lexctx.LangJavaScript, "a.js", js, `fetch(v), fetch("https://a.example/", { body: v })`, "TAINT-006", true},
		{lexctx.LangPHP, "a.php", php, "system($v), system('ls')", "TAINT-002", true},
		{lexctx.LangPHP, "a.php", php, "system(escapeshellarg($v)), system('ls')", "TAINT-002", false},
	} {
		if got := slices.Contains(analyzeRuleIDs(t, c.file, c.lang, strings.Replace(c.src, "CALLS", c.calls, 1)), c.rule); got != c.want {
			t.Errorf("%s: %s: reported = %v, want %v", c.file, c.calls, got, c.want)
		}
	}
}

// Many calls of one function in a statement take no longer than their length.
func TestManyCallsInAStatement(t *testing.T) {
	for name, call := range map[string]string{"of a program": "subprocess.run(['a', v])", "that clean": "shlex.quote(v)", "of a helper": "same('a')"} {
		t.Run(name, func(t *testing.T) {
			testenv.Linear(t, 2000, func(n int) func() {
				src := "import shlex, subprocess\nfrom flask import request\n\ndef same(a):\n    return a\n\ndef f():\n    v = request.args['v']\n    x = use(" + strings.Repeat(call+", ", n) + "1)\n"
				return func() { analyzeRuleIDs(t, "a.py", lexctx.LangPython, src) }
			})
		})
	}
}

// Many arguments for one parameter are put together once.
func TestManyArgumentsForOneParameter(t *testing.T) {
	testenv.Linear(t, 2000, func(n int) func() {
		info := taint.SinkArgInfo{}
		info.PositionalArgs, info.PositionalVars = []string{"a"}, [][]string{nil}
		for range n {
			info.PositionalArgs, info.PositionalVars = append(info.PositionalArgs, "s: v"), append(info.PositionalVars, []string{"v"})
		}
		return func() { byParameter("csharp", info, &funcSummary{params: []string{"s"}}) }
	})
}

// What cleans one argument says nothing about another that is given by name.
func TestCleanArgumentBesideANamedOne(t *testing.T) {
	src := "<?php\nfunction asks($a, $b) {\n  system($b);\n}\nfunction h() {\n  $v = $_GET[\"v\"];\n  asks(b: CALL, a: escapeshellarg($v));\n}\n"
	for value, want := range map[string]bool{"$v": true, "escapeshellarg($v)": false} {
		if got := slices.Contains(analyzeRuleIDs(t, "a.php", lexctx.LangPHP, strings.Replace(src, "CALL", value, 1)), "TAINT-002"); got != want {
			t.Errorf("%s: reported = %v, want %v", value, got, want)
		}
	}
}

// Two clients under names of their own are one in the catalog. Each call is still judged by
// its own arguments, whichever stands first, and the same in every scan.
func TestTwoNamesForOneCall(t *testing.T) {
	const (
		java   = "import org.springframework.web.client.RestTemplate;\nclass A {\n  RestTemplate a;\n  RestTemplate b;\n  void x(HttpServletRequest request) {\n    String v = request.getParameter(\"v\");\n    use(CALLS);\n  }\n}\n"
		python = "import requests as a\nimport requests as b\nfrom flask import request\n\ndef x():\n    v = request.args['v']\n    use(CALLS)\n"
	)
	for _, c := range []struct {
		file         string
		lang         lexctx.Lang
		src          string
		first, other string
		want         bool
	}{
		{"A.java", lexctx.LangJava, java, `a.put(v, x)`, `b.put("https://a.example/", y)`, true},
		{"A.java", lexctx.LangJava, java, `b.put(v, x)`, `a.put("https://a.example/", y)`, true},
		{"A.java", lexctx.LangJava, java, `a.put("https://a.example/", v)`, `b.put("https://b.example/", y)`, false},
		{"a.py", lexctx.LangPython, python, `a.get(v)`, `b.get('https://a.example/', params=v)`, true},
		{"a.py", lexctx.LangPython, python, `b.get(v)`, `a.get('https://a.example/', params=v)`, true},
		{"a.py", lexctx.LangPython, python, `a.get('https://a.example/', params=v)`, `b.get('https://b.example/', timeout=y)`, false},
	} {
		for _, calls := range []string{c.first + ", " + c.other, c.other + ", " + c.first} {
			for range 50 {
				if got := slices.Contains(analyzeRuleIDs(t, c.file, c.lang, strings.Replace(c.src, "CALLS", calls, 1)), "TAINT-006"); got != c.want {
					t.Errorf("%s: reported = %v, want %v", calls, got, c.want)
					break
				}
			}
		}
	}
}
