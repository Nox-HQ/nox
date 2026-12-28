package engine

import (
	"strings"
	"testing"

	"github.com/nox-hq/nox/core/lexctx"
	"github.com/nox-hq/nox/core/treesitter"
	"github.com/nox-hq/nox/internal/testenv"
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

// JSON that is sent as JSON runs no script (#1564).
func TestJSONAnswers(t *testing.T) {
	const (
		dump   = "a = json.dumps({'v': v}).encode()\n"
		start  = "self.send_response(200)\n"
		header = "self.send_header('Content-Type', 'application/json; charset=utf-8')\n"
		html   = "self.send_header('content-type', 'text/html')\n"
		end    = "self.end_headers()\n"
		write  = "self.wfile.write(a)\n"
		all    = dump + start + header + end + write
	)
	in := func(head, body string) string {
		return head + "\n    " + strings.TrimRight(strings.ReplaceAll(body, "\n", "\n    "), " ")
	}
	for name, tc := range map[string]struct {
		body string
		want bool
	}{
		"json":                        {all, false},
		"in the call":                 {start + header + end + "self.wfile.write(json.dumps(v).encode('utf-8'))", false},
		"with other headers":          {dump + start + "self.send_header('X-Content-Type-Options', 'nosniff')\n" + header + "self.send_header('Content-Length', str(len(a)))\n" + end + write, false},
		"made in between":             {start + header + end + dump + write, false},
		"encoded in place":            {"a = json.dumps(v)\na = a.encode()\n" + start + header + end + write, false},
		"in a ring":                   {"a = json.dumps(v)\nb = a.encode()\na = b.encode()\n" + start + header + end + write, false},
		"in a branch":                 {dump + in("if v:", start+header+end+write), false},
		"another answer before":       {dump + in("if x:", "self.html()\nreturn\n") + all, false},
		"a check before":              {"if not self.allowed():\n    return\n" + all, false},
		"a text for the status":       {dump + "self.send_response(200, 'OK\\r\\nContent-Type: text/html\\r\\n\\r\\n')\n" + header + end + write, true},
		"a line break in the type":    {dump + start + "self.send_header('Content-Type', 'application/json; charset=utf-8\\r\\nContent-Type: text/html')\n" + end + write, true},
		"written before the headers":  {dump + start + "self.flush_headers()\nself.wfile.write(b'x')\n" + header + end + write, true},
		"one before it goes on":       {dump + in("if x:", start+html+end) + all, true},
		"one before it returns":       {dump + in("if x:", start+html+end+"return\n") + all, false},
		"one in the other branch":     {dump + in("if x:", start+html+end) + in("else:", all), false},
		"an unpacked status":          {dump + "self.send_response(*(200, 'OK\\r\\n'))\n" + header + end + write, true},
		"a status by name":            {dump + "self.send_response(HTTPStatus.OK)\n" + header + end + write, false},
		"a status chosen":             {dump + "self.send_response(200 if ok else 400)\n" + header + end + write, false},
		"in a finally":                {dump + in("try:", start+html+end+"return\n") + "\n" + in("finally:", all), true},
		"started in a loop":           {in("for x in y:", all), true},
		"headers not sent":            {dump + start + header + write, true},
		"headers sent at times":       {dump + start + header + in("if x:", end) + write, true},
		"a value in another header":   {dump + start + "self.send_header('X-A', v)\n" + header + end + write, true},
		"a line break in a header":    {dump + start + "self.send_header('X-A', 'a\\r\\n\\r\\n')\n" + header + end + write, true},
		"its length":                  {dump + start + "self.send_header('Content-Length', str(len(a)))\n" + header + end + write, false},
		"the type after it in a loop": {dump + start + in("for x in y:", write+header), true},
		"in a loop":                   {dump + start + header + end + in("for x in y:", write), false},
		"html":                        {dump + start + html + end + write, true},
		"no type":                     {dump + start + end + write, true},
		"not started here":            {dump + header + end + write, true},
		"both types":                  {dump + start + header + html + end + write, true},
		"type at times":               {dump + start + in("if v:", header) + end + write, true},
		"started at times":            {dump + in("if v:", start+header+end) + write, true},
		"another type at times":       {dump + start + header + in("if v:", html) + end + write, true},
		"type after it":               {dump + start + end + write + header, true},
		"a late type":                 {dump + start + end + header + write, true},
		"a type from outside":         {dump + start + "self.send_header('Content-Type', v)\n" + end + write, true},
		"a header by name":            {dump + start + header + "self.send_header(k, 'text/html')\n" + end + write, true},
		"headers from a list":         {dump + start + "self.send_header(*extra)\n" + header + end + write, true},
		"a header in escapes":         {dump + start + header + "self.send_header('Content\\x2dType', 'text/html')\n" + end + write, true},
		"another answer's":            {dump + start + "other.send_header('Content-Type', 'application/json')\n" + end + write, true},
		"a method in between":         {dump + start + "self.html()\n" + header + end + write, true},
		"handed on":                   {dump + start + "html(self)\n" + header + end + write, true},
		"a function in between":       {"finish = self.html\n" + dump + start + "finish()\n" + header + end + write, true},
		"another name for it":         {dump + start + "put = self.send_header\n" + header + "put('Content-Type', 'text/html')\n" + end + write, true},
		"another self":                {dump + start + header + end + "self = other\n" + write, true},
		"another file":                {dump + start + header + end + "self.wfile = other.wfile\n" + write, true},
		"a function in it":            {dump + start + "def finish():\n    self.html()\n" + header + end + write, true},
		"the next one in a loop":      {dump + start + header + in("for x in y:", write+"self.html()\n"), true},
		"another answer beside it":    {start + header + end + "self.wfile.write(json.dumps(v)); other.wfile.write(json.dumps(v))", true},
		"a bare one beside it":        {start + header + end + "self.wfile.write(json.dumps(v)); wfile.write(v)", true},
		"a raw one beside it":         {start + header + end + "self.wfile.write(json.dumps(v)); self.wfile.write(v)", true},
		"a raw one below it":          {start + header + end + "[self.wfile.write(json.dumps(v)),\n    self.wfile.write(v)]", true},
		"a script":                    {dump + start + "self.send_header('Content-Type', 'application/jsonp')\n" + end + write, true},
		"another json":                {"json = v\n" + all, true},
		"text":                        {"a = ('{' + v + '}').encode()\n" + start + header + end + write, true},
		"text at times":               {dump + in("if v:", "a = v.encode()\n") + start + header + end + write, true},
		"more behind it":              {dump + "a += v\n" + start + header + end + write, true},
		"beside it":                   {start + header + end + "self.wfile.write(json.dumps(v) + v)", true},
	} {
		t.Run(name, func(t *testing.T) {
			src := strings.Replace(pyRequest, "handler()", "handler(self)", 1) + "    " + strings.ReplaceAll(strings.TrimRight(tc.body, "\n"), "\n", "\n    ") + "\n"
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
		{lexctx.LangRuby, "def run(quiet, cmd:)\n  system(\"ls \" + cmd)\nend\n\ndef go\n  cmd = params[:cmd]\n  run(true, cmd:)\nend\n", true},
		// The name before the value is the parameter's, not a variable.
		{lexctx.LangCSharp, "class A {\n  void Run(string note, string cmd) {\n    Process.Start(\"sh\", \"-c \" + cmd);\n  }\n  void Go(string safe) {\n    var cmd = Request.Query[\"x\"];\n    Run(cmd: safe, note: safe);\n  }\n}\n", false},
		{lexctx.LangCSharp, "class A {\n  void Run(string note, string cmd) {\n    Process.Start(\"sh\", \"-c \" + cmd);\n  }\n  void Go(string safe) {\n    var cmd = Request.Query[\"x\"];\n    Run(cmd: cmd, note: safe);\n  }\n}\n", true},
		{lexctx.LangCSharp, "class A {\n  void Run(string note, string cmd) {\n    Process.Start(\"sh\", \"-c \" + cmd);\n  }\n  void Go(string safe) {\n    var cmd = Request.Query[\"x\"];\n    Run(note: safe, cmd: \"ls\");\n  }\n}\n", false},
		// In C#, = in an argument sets a variable.
		{lexctx.LangCSharp, "class A {\n  void Run(string note, string cmd) {\n    Process.Start(\"sh\", \"-c \" + cmd);\n  }\n  void Go() {\n    string cmd;\n    var x = Request.Query[\"x\"];\n    Run(cmd = x, \"ls\");\n  }\n}\n", false},
		// An object is one argument, whatever its fields are called.
		{lexctx.LangJavaScript, "const {exec} = require('child_process');\nfunction run(o, cmd) {\n  exec(cmd);\n}\napp.get('/', (req, res) => {\n  const x = req.query.x;\n  run({ cmd: x }, 'ls');\n});\n", false},
	} {
		if got := reports(t, tc.lang, tc.src, "TAINT-002"); got != tc.want {
			t.Errorf("%v: reported = %v, want %v\n%s", tc.lang, got, tc.want, tc.src)
		}
	}
}

// Names outside a function, and many writes of one variable.
func TestJSONAnswersOfOddFiles(t *testing.T) {
	reports(t, lexctx.LangPython, "end_headers = 1\nx = lambda: end_headers\nself.wfile.write(x)\n", "TAINT-003")
	for _, write := range []string{"a", "a.encode()"} {
		testenv.Linear(t, 250, func(n int) func() {
			src := pyRequest + "    a = json.dumps(v)\n    self.send_response(200)\n    self.send_header('Content-Type', 'application/json')\n    self.end_headers()\n" + strings.Repeat("    self.wfile.write("+write+")\n", n)
			return func() {
				if reports(t, lexctx.LangPython, src, "TAINT-003") {
					t.Error("reported")
				}
			}
		})
	}
}

// Which function a node stands in takes no longer for one that stands deep in others.
func TestFunctionOfDeepNodes(t *testing.T) {
	testenv.Linear(t, 1000, func(n int) func() {
		nodes := make([]treesitter.Node, n)
		for i := range nodes {
			nodes[i] = treesitter.Node{Kind: "assignment", Parent: int32(i) - 1}
		}
		nodes[1].Kind = "function_definition"
		return func() {
			s := pyShapes{nodes: nodes}
			for i := range nodes {
				if got := s.function(int32(i)); i > 1 && got != 1 || i <= 1 && got != 0 {
					t.Fatalf("node %d stands in %d", i, got)
				}
			}
		}
	})
}
