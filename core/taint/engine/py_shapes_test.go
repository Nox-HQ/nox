package engine

import (
	"strings"
	"testing"

	"github.com/nox-hq/nox/core/lexctx"
)

func reports(t *testing.T, lang lexctx.Lang, src, rule string) bool {
	t.Helper()
	for _, f := range NewStructuralEngine(nil).AnalyzeFile(ExtractUnits("a", lang, []byte(src))) {
		if f.Sink.RuleID == rule {
			return true
		}
	}
	return false
}

const pyRequest = "import json, os, subprocess\nfrom flask import request\n\ndef handler():\n    v = request.args.get('v')\n"

// A program started from a list that begins with its fixed name, held in a variable or
// returned by a function (#1567, #1521).
func TestArgvLists(t *testing.T) {
	for name, tc := range map[string]struct {
		defs, call string
		want       bool
	}{
		"returned":              {"def cmd(v):\n    return ['tool', v]\n", "subprocess.run(cmd(v))", false},
		"returned in a local":   {"def cmd(v):\n    c = ['tool', '--x']\n    c.append(v)\n    return c\n", "subprocess.run(cmd(v))", false},
		"kept, then run":        {"def cmd(v):\n    return ['tool', v]\n", "c = cmd(v)\n    subprocess.run(c)", false},
		"kept, then changed":    {"def cmd(v):\n    return ['tool', v]\n", "c = cmd(v)\n    c = v\n    subprocess.run(c)", true},
		"kept, a text":          {"def cmd(v):\n    return v\n", "c = cmd(v)\n    subprocess.run(c)", true},
		"in a local":            {"", "c = ['tool', v]\n    c += ['-v']\n    print(c)\n    subprocess.check_output(c, text=True)", false},
		"more lists":            {"", "c = ['tool'] + [v]\n    subprocess.run(c)", false},
		"with a shell":          {"def cmd(v):\n    return ['tool', v]\n", "subprocess.run(cmd(v), shell=True)", true},
		"a shell":               {"def cmd(v):\n    return ['sh', '-c', v]\n", "subprocess.run(cmd(v))", true},
		"the program":           {"def cmd(v):\n    return [v, 'x']\n", "subprocess.run(cmd(v))", true},
		"a text":                {"def cmd(v):\n    return 'tool ' + v\n", "subprocess.run(cmd(v))", true},
		"a text at times":       {"def cmd(v):\n    if v:\n        return v\n    return ['tool', v]\n", "subprocess.run(cmd(v))", true},
		"nothing at times":      {"def cmd(v):\n    if v:\n        return\n    return ['tool', v]\n", "subprocess.run(cmd(v))", true},
		"two of the name":       {"class A:\n    def cmd(self, v):\n        return v\n\ndef cmd(v):\n    return ['tool', v]\n", "subprocess.run(cmd(v))", true},
		"another variable's":    {"def cmd(v):\n    return ['tool', v]\n", "subprocess.run(v + str(cmd(v)))", true},
		"set to it later":       {"", "c = ['tool', v]\n    c = v\n    subprocess.run(c)", true},
		"set in a loop":         {"", "c = ['tool', v]\n    for x in v:\n        subprocess.run(c)\n        c = x", true},
		"put in front":          {"def cmd(v):\n    c = ['tool']\n    c.insert(0, v)\n    return c\n", "subprocess.run(cmd(v))", true},
		"first one replaced":    {"def cmd(v):\n    c = ['tool']\n    c[0] = v\n    return c\n", "subprocess.run(cmd(v))", true},
		"handed on":             {"def cmd(v):\n    c = ['tool']\n    change(c, v)\n    return c\n", "subprocess.run(cmd(v))", true},
		"under another name":    {"def cmd(v):\n    c = ['tool']\n    d = c\n    d[0] = v\n    return c\n", "subprocess.run(cmd(v))", true},
		"unpacked":              {"def cmd(v):\n    c = ['tool']\n    c, d = v, 1\n    return c\n", "subprocess.run(cmd(v))", true},
		"a parameter":           {"def run(c):\n    if not c:\n        c = ['tool']\n    subprocess.run(c)\n", "run(v)", true},
		"another program":       {"", "c = ['tool', v]\n    subprocess.run(c, executable='/bin/sh')", true},
		"another one, written":  {"", "subprocess.run(['tool', '-c', v], executable='/bin/sh')", true},
		"another one, by place": {"", "c = ['tool', v]\n    subprocess.Popen(c, -1, '/bin/sh')", true},
		"a shell at times":      {"", "c = ['tool', v]\n    subprocess.run(c, shell=bool(v))", true},
		"no shell, said so":     {"", "c = ['tool', v]\n    subprocess.run(c, shell=False)", false},
		"a shell's script":      {"", "c = ['bash', v]\n    subprocess.run(c)", true},
		"a shell, spelled out":  {"", "c = ['\\x73h', v]\n    subprocess.run(c)", true},
		"a parameter's name":    {"def cmd(v):\n    return ['tool', v]\n\ndef go(cmd, v):\n    subprocess.run(cmd(v))\n", "go(other, v)", true},
		"a raw shell":           {"", "c = [r'/bin/sh', '-c', v]\n    subprocess.run(c)", true},
		"a raw shell, written":  {"", "subprocess.run([r'/bin/sh', '-c', v])", true},
		"a shell behind":        {"", "c = ['sudo', 'bash', '-c', v]\n    subprocess.run(c)", true},
		"a shell put behind":    {"", "c = ['sudo']\n    c += ['bash', '-c', v]\n    subprocess.run(c)", true},
		"a shell put behind 2":  {"", "c = ['sudo']\n    c.extend(['bash', '-c', v])\n    subprocess.run(c)", true},
		"a text to run":         {"", "c = ['python3', '-c', v]\n    subprocess.run(c)", true},
		"another print":         {"def print(c):\n    c[0] = X\n", "c = ['tool', v]\n    print(c)\n    subprocess.run(c)", true},
		"a shell added":         {"", "c = ['tool'] + ['bash', '-c', v]\n    subprocess.run(c)", true},
		"a program behind":      {"", "c = ['sudo', v]\n    subprocess.run(c)", true},
		"a script behind":       {"", "c = ['/usr/bin/python3', v]\n    subprocess.run(c)", true},
		"another of the name":   {"def cmd(v):\n    return ['tool', v]\n", "cmd = str\n    subprocess.run(cmd(v))", true},
		"returned, two names":   {"def cmd(v):\n    d = c = ['tool', v]\n    d[0] = v\n    return c\n", "subprocess.run(cmd(v))", true},
		"a python of a version": {"", "c = ['/usr/bin/python3.11', v]\n    subprocess.run(c)", true},
		"another machine":       {"", "c = ['/usr/bin/ssh', 'host', v]\n    subprocess.run(c)", true},
		"decorated":             {"@first\ndef cmd(v):\n    return ['tool', v]\n", "subprocess.run(cmd(v))", true},
		"with a value in name":  {"def cmd(v):\n    return [f'{v}', 'x']\n", "subprocess.run(cmd(v))", true},
		"os.system":             {"", "c = ['tool', v]\n    os.system(' '.join(c))", true},
	} {
		t.Run(name, func(t *testing.T) {
			src := strings.Replace(pyRequest, "def handler", tc.defs+"\ndef handler", 1) + "    " + tc.call + "\n"
			if got := reports(t, lexctx.LangPython, src, "TAINT-002"); got != tc.want {
				t.Errorf("reported = %v, want %v\n%s", got, tc.want, src)
			}
		})
	}
}

// The counter of enumerate is a number; what it counts is not (#1521).
func TestEnumerateCounter(t *testing.T) {
	for loop, want := range map[string]bool{
		"for n, x in enumerate(v):\n        os.system('ls %s' % n)":            false,
		"for n, x in enumerate(v.split(','), 1):\n        os.system(str(n))":   false,
		"for n, x in enumerate(v):\n        os.system(x)":                      true,
		"for n, (x, y) in enumerate(v):\n        os.system(y)":                 true,
		"for pair in enumerate(v):\n        os.system('ls %s' % pair)":         true,
		"for *n, in enumerate(v):\n        os.system(n[1])":                    true,
		"for n, x in v:\n        os.system(n)":                                 true,
		"for n, x in enumerate(v).items() or zip(v):\n        os.system(n)":    true,
		"n = v\n    for n, x in enumerate(v):\n        pass\n    os.system(n)": true,
	} {
		if got := reports(t, lexctx.LangPython, pyRequest+"    "+loop+"\n", "TAINT-002"); got != want {
			t.Errorf("reported = %v, want %v\n%s", got, want, loop)
		}
	}
	src := "enumerate = lambda v: [(v, 0)]\n" + pyRequest + "    for n, x in enumerate(v):\n        os.system(n)\n"
	if !reports(t, lexctx.LangPython, src, "TAINT-002") {
		t.Error("another enumerate: not reported")
	}
	src = strings.Replace(pyRequest, "def handler():", "def handler(enumerate):", 1) + "    for n, x in enumerate(v):\n        os.system(n)\n"
	if !reports(t, lexctx.LangPython, src, "TAINT-002") {
		t.Error("enumerate as a parameter: not reported")
	}
	src = "def enumerate(x):\n    return [(x, 0)]\n\n" + pyRequest + "    for n, x in enumerate(v):\n        os.system(n)\n"
	if !reports(t, lexctx.LangPython, src, "TAINT-002") {
		t.Error("a function enumerate: not reported")
	}
}

// JSON that is sent as JSON runs no script (#1564).
func TestJSONAnswers(t *testing.T) {
	const dump, plain = "a = json.dumps({'v': v}).encode()", "a = ('{' + v + '}').encode()"
	const header, html = "self.send_header('Content-Type', 'application/json; charset=utf-8')", "self.send_header('content-type', 'text/html')"
	for name, tc := range map[string]struct {
		body string
		want bool
	}{
		"json":                {dump + "\n" + header + "\nself.wfile.write(a)", false},
		"in the call":         {header + "\nself.wfile.write(json.dumps(v).encode('utf-8'))", false},
		"with other headers":  {"self.send_header('X-Content-Type-Options', 'nosniff')\n" + header + "\nself.wfile.write(json.dumps(v))", false},
		"html":                {dump + "\n" + html + "\nself.wfile.write(a)", true},
		"no type":             {dump + "\nself.wfile.write(a)", true},
		"both types":          {dump + "\n" + header + "\n" + html + "\nself.wfile.write(a)", true},
		"type at times":       {dump + "\nif v:\n    " + header + "\nself.wfile.write(a)", true},
		"type after it":       {dump + "\nself.wfile.write(a)\n" + header, true},
		"a type from outside": {dump + "\nself.send_header('Content-Type', v)\nself.wfile.write(a)", true},
		"a header by name":    {dump + "\n" + header + "\nself.send_header(k, 'text/html')\nself.wfile.write(a)", true},
		"encoded in place":    {"a = json.dumps(v)\na = a.encode()\n" + header + "\nself.wfile.write(a)", false},
		"in a ring":           {"a = json.dumps(v)\nb = a.encode()\na = b.encode()\n" + header + "\nself.wfile.write(a)", false},
		"another answer's":    {dump + "\nother.send_header('Content-Type', 'application/json')\nself.wfile.write(a)", true},
		"a late type":         {dump + "\nself.end_headers()\n" + header + "\nself.wfile.write(a)", true},
		"a raw one beside it": {header + "\nself.wfile.write(json.dumps(v)); self.wfile.write(v)", true},
		"a raw one below it":  {header + "\n[self.wfile.write(json.dumps(v)),\n    self.wfile.write(v)]", true},
		"a script":            {dump + "\nself.send_header('Content-Type', 'application/jsonp')\nself.wfile.write(a)", true},
		"another json":        {"json = v\n" + dump + "\n" + header + "\nself.wfile.write(a)", true},
		"text":                {plain + "\n" + header + "\nself.wfile.write(a)", true},
		"text at times":       {dump + "\nif v:\n    " + plain + "\n" + header + "\nself.wfile.write(a)", true},
		"more behind it":      {dump + "\na += v\n" + header + "\nself.wfile.write(a)", true},
		"beside it":           {header + "\nself.wfile.write(json.dumps(v) + v)", true},
	} {
		t.Run(name, func(t *testing.T) {
			src := pyRequest + "    " + strings.ReplaceAll(tc.body, "\n", "\n    ") + "\n"
			if got := reports(t, lexctx.LangPython, src, "TAINT-003"); got != tc.want {
				t.Errorf("reported = %v, want %v\n%s", got, tc.want, src)
			}
		})
	}
}

// The value that opened a database is not in the text of its queries (#1566).
func TestQueryOnAChosenDatabase(t *testing.T) {
	for _, tc := range []struct {
		lang lexctx.Lang
		src  string
		want bool
	}{
		{lexctx.LangPython, "import sqlite3, sys\ndef avg(conn):\n    return conn.execute('SELECT 1')\nconn = sqlite3.connect(sys.argv[1])\navg(conn)\n", false},
		{lexctx.LangPython, "import sqlite3, sys\nconn = sqlite3.connect(sys.argv[1])\nconn.execute('SELECT 1')\n", false},
		{lexctx.LangPython, "import sqlite3, sys\ndef avg(conn, c):\n    return conn.execute('SELECT ' + c)\nconn = sqlite3.connect(sys.argv[1])\navg(conn, sys.argv[2])\n", true},
		{lexctx.LangPython, "import sqlite3\nfrom flask import request\ndef f():\n    conn = sqlite3.connect('a')\n    conn.execute(request.args.get('q'))\n", true},
		{lexctx.LangJavaScript, "const db = new Database(process.argv[2]);\ndb.query('SELECT 1');\n", false},
		{lexctx.LangJavaScript, "const a = process.argv[2];\ndb.query(`SELECT ${a}`);\n", true},
		{lexctx.LangJavaScript, "const a = process.argv[2];\ndb.query('SELECT ' + a);\n", true},
		{lexctx.LangJavaScript, "app.get('/', (req, res) => {\n  const q = req.query.q;\n  db.query(q);\n});\n", true},
		{lexctx.LangJava, "class A {\n  void f(HttpServletRequest req, Statement st) throws Exception {\n    String q = req.getParameter(\"q\");\n    st.executeQuery(\"SELECT \" + q);\n  }\n}\n", true},
		{lexctx.LangGo, "package a\n\nfunc f(db *sql.DB, r *http.Request) {\n	q := r.FormValue(\"q\")\n	db.Query(\"SELECT \" + q)\n}\n", true},
		{lexctx.LangPython, "import sqlite3, sys\nconn = sqlite3.connect('a')\nconn.execute(f'SELECT {sys.argv[1]}')\n", true},
		{lexctx.LangPython, "import sqlite3, sys\nconn = sqlite3.connect('a')\nq = 'SELECT ' + sys.argv[1]\nconn.execute(q)\n", true},
	} {
		if got := reports(t, tc.lang, tc.src, "TAINT-001"); got != tc.want {
			t.Errorf("reported = %v, want %v\n%s", got, tc.want, tc.src)
		}
	}
}

// A value given to a parameter by its name (#1547).
func TestNamedArguments(t *testing.T) {
	for _, tc := range []struct {
		lang lexctx.Lang
		src  string
		want bool
	}{
		{lexctx.LangPython, "import os, shlex\nfrom flask import request\ndef f(s, t):\n    return shlex.quote(s) + t\ndef go():\n    v = request.args.get('v')\n    x = f(t=v, s='a')\n    os.system('ls ' + x)\n", true},
		{lexctx.LangPython, "import os, shlex\nfrom flask import request\ndef f(s, t):\n    return shlex.quote(s) + t\ndef go():\n    v = request.args.get('v')\n    x = f(t='a', s=v)\n    os.system('ls ' + x)\n", false},
		{lexctx.LangPython, "import os\nfrom flask import request\ndef run(quiet, cmd):\n    os.system(cmd)\ndef go():\n    run(cmd=request.args.get('v'), quiet=True)\n", true},
		{lexctx.LangPython, "import os\nfrom flask import request\ndef run(note, cmd):\n    os.system(cmd)\ndef go():\n    run(note=request.args.get('v'), cmd='ls')\n", false},
		{lexctx.LangPython, "import os\nfrom flask import request\ndef run(note, cmd):\n    os.system(cmd)\ndef go():\n    run(other=request.args.get('v'), cmd='ls')\n", false},
		{lexctx.LangKotlin, "fun run(quiet: Boolean, cmd: String) {\n    Runtime.getRuntime().exec(\"sh -c \" + cmd)\n}\nfun go(req: HttpServletRequest) {\n    val x = req.getParameter(\"x\")\n    run(cmd = x, quiet = true)\n}\n", true},
		{lexctx.LangKotlin, "fun run(note: String, cmd: String) {\n    Runtime.getRuntime().exec(\"sh -c \" + cmd)\n}\nfun go(req: HttpServletRequest) {\n    val x = req.getParameter(\"x\")\n    run(cmd = \"ls\", note = x)\n}\n", false},
		{lexctx.LangCSharp, "class A {\n  void Run(bool quiet, string cmd) {\n    Process.Start(\"sh\", \"-c \" + cmd);\n  }\n  void Go() {\n    var x = Request.Query[\"x\"];\n    Run(cmd: x, quiet: true);\n  }\n}\n", true},
		{lexctx.LangPHP, "<?php\nfunction run($quiet, $cmd) {\n  system($cmd);\n}\nfunction go() {\n  $x = $_GET['x'];\n  run(cmd: $x, quiet: true);\n}\n", true},
		// An object is one argument, whatever its fields are called.
		{lexctx.LangJavaScript, "const {exec} = require('child_process');\nfunction run(o, cmd) {\n  exec(cmd);\n}\napp.get('/', (req, res) => {\n  const x = req.query.x;\n  run({ cmd: x }, 'ls');\n});\n", false},
	} {
		if got := reports(t, tc.lang, tc.src, "TAINT-002"); got != tc.want {
			t.Errorf("%v: reported = %v, want %v\n%s", tc.lang, got, tc.want, tc.src)
		}
	}
}
