package engine

import (
	"fmt"
	"go/ast"
	"go/parser"
	"slices"
	"strings"
	"testing"

	"github.com/nox-hq/nox/core/lexctx"
	"github.com/nox-hq/nox/core/taint"
)

// besideLang writes one program per form in a language. Perl, PowerShell and shell are
// missing: there the engine does not tie a value to a function's parameter at all. In
// Kotlin and C# a value in a text is lost before the engine sees it (#1455).
// In a program main hands a request value to
// run(to, o), whose body assigns an expression to q and runs q as a command.
type besideLang struct {
	name string
	lang lexctx.Lang
	// program holds two places: a statement before the assignment, and the expression.
	program string
	// row is the statement `row = o.find(to)`.
	row string
	// The expressions: to alone, beside a call before and after it, beside a plain
	// function's call, chosen against another object's value, in a text with places,
	// with the row beside it.
	control, before, after, plain, choice, inText, withRow string
	// Expressions in which the value stands only in a call, in an index, in a
	// comparison, or not at all but through the row.
	inCall, joinedCall, index, compared, rowOnly string
}

var besideLangs = []besideLang{
	{
		name: "python", lang: lexctx.LangPython,
		program: "from flask import request\nimport os\ndef go(o):\n    p = request.args.get('p')\n    run(p, o)\n\ndef run(to, o):\n    %s\n    q = %s\n    os.system(q)\n",
		row:     "row = o.find(to)", control: `"ls " + to`, before: `o.tool(1) + " " + to`, after: `to + " " + o.tool(1)`, plain: `tool(1) + " " + to`,
		choice: `to if to else o.saved(1)`, inText: `f"{o.tool(1)} {to}"`, withRow: `row.name + " " + to`,
		inCall: `o.find(to)`, joinedCall: `"ls " + o.find(to)`, index: `o.tool(1) + TABLE[to]`, compared: `o.a(1) if to == "x" else o.b(1)`, rowOnly: `o.tool(1) + row.name`,
	},
	{
		name: "javascript", lang: lexctx.LangJavaScript,
		program: "const cp = require('child_process');\nfunction go(req, o) {\n  const p = req.query.p;\n  run(p, o);\n}\nfunction run(to, o) {\n  %s\n  const q = %s;\n  cp.exec(q);\n}\n",
		row:     "const row = o.find(to);", control: `"ls " + to`, before: `o.tool(1) + " " + to`, after: `to + " " + o.tool(1)`, plain: `tool(1) + " " + to`,
		choice: `to ? to : o.saved(1)`, inText: "`${o.tool(1)} ${to}`", withRow: `row.name + " " + to`,
		inCall: `o.find(to)`, joinedCall: `"ls " + o.find(to)`, index: `o.tool(1) + TABLE[to]`, compared: `to === "x" ? o.a(1) : o.b(1)`, rowOnly: `o.tool(1) + row.name`,
	},
	{
		name: "java", lang: lexctx.LangJava,
		program: "class A {\n  void go(HttpServletRequest request, Obj o) {\n    String p = request.getParameter(\"p\");\n    run(p, o);\n  }\n  void run(String to, Obj o) {\n    %s\n    String q = %s;\n    Runtime.getRuntime().exec(q);\n  }\n}\n",
		row:     "Row row = o.find(to);", control: `"ls " + to`, before: `o.tool(1) + " " + to`, after: `to + " " + o.tool(1)`, plain: `tool(1) + " " + to`,
		choice: `to != null && !to.isBlank() ? to : o.saved(1)`, inText: `String.format("%%s %%s", o.tool(1), to)`, withRow: `row.name + " " + to`,
		inCall: `o.find(to)`, joinedCall: `"ls " + o.find(to)`, index: `o.tool(1) + TABLE[to]`, compared: `"x".equals(to) ? o.a(1) : o.b(1)`, rowOnly: `o.tool(1) + row.name`,
	},
	{
		name: "kotlin", lang: lexctx.LangKotlin,
		program: "fun go(request: HttpServletRequest, o: Obj) {\n  val p = request.getParameter(\"p\")\n  run(p, o)\n}\nfun run(to: String, o: Obj) {\n  %s\n  val q = %s\n  Runtime.getRuntime().exec(q)\n}\n",
		row:     "val row = o.find(to)", control: `"ls " + to`, before: `o.tool(1) + " " + to`, after: `to + " " + o.tool(1)`, plain: `tool(1) + " " + to`,
		choice: `to ?: o.saved(1)`, withRow: `row.name + " " + to`,
		inCall: `o.find(to)`, joinedCall: `"ls " + o.find(to)`, index: `o.tool(1) + TABLE[to]`, compared: `if (to == "x") o.a(1) else o.b(1)`, rowOnly: `o.tool(1) + row.name`,
	},
	{
		name: "go", lang: lexctx.LangGo,
		program: "package a\n\nfunc h(w http.ResponseWriter, r *http.Request) {\n\tp := r.URL.Query().Get(\"p\")\n\trun(p, obj)\n}\n\nfunc run(to string, o Obj) {\n\t%s\n\tq := %s\n\texec.Command(\"sh\", \"-c\", q).Run()\n}\n",
		row:     "row := o.Find(to)", control: `"ls " + to`, before: `o.Tool(k) + " " + to`, after: `to + " " + o.Tool(k)`, plain: `tool(k) + " " + to`,
		inText: `fmt.Sprintf("%%s %%s", o.Tool(k), to)`, withRow: `row.Name + " " + to`,
		inCall: `o.Find(to)`, joinedCall: `"ls " + o.Find(to)`, index: `o.Tool(k) + table[to]`, compared: `pick(to == "x", o.A(k), o.B(k))`, rowOnly: `o.Tool(k) + row.Name`,
	},
	{
		name: "php", lang: lexctx.LangPHP,
		program: "<?php\nfunction go($o) {\n  $p = $_GET['p'];\n  run($p, $o);\n}\nfunction run($to, $o) {\n  %s\n  $q = %s;\n  system($q);\n}\n",
		row:     "$row = $o->find($to);", control: `"ls " . $to`, before: `$o->tool(1) . " " . $to`, after: `$to . " " . $o->tool(1)`, plain: `tool(1) . " " . $to`,
		choice: `$to ? $to : $o->saved(1)`, inText: `"{$o->tool(1)} $to"`, withRow: `$row->name . " " . $to`,
		inCall: `$o->find($to)`, joinedCall: `"ls " . $o->find($to)`, index: `$o->tool(1) . $table[$to]`, compared: `$to === "x" ? $o->a(1) : $o->b(1)`, rowOnly: `$o->tool(1) . $row->name`,
	},
	{
		name: "ruby", lang: lexctx.LangRuby,
		program: "def go(o)\n  p = params[:p]\n  run(p, o)\nend\n\ndef run(to, o)\n  %s\n  q = %s\n  system(q)\nend\n",
		row:     "row = o.find(to)", control: `"ls " + to`, before: `o.tool(1) + " " + to`, after: `to + " " + o.tool(1)`, plain: `tool(1) + " " + to`,
		choice: `to ? to : o.saved(1)`, inText: `"#{o.tool(1)} #{to}"`, withRow: `row.name + " " + to`,
		inCall: `o.find(to)`, joinedCall: `"ls " + o.find(to)`, index: `o.tool(1) + TABLE[to]`, compared: `to == "x" ? o.a(1) : o.b(1)`, rowOnly: `o.tool(1) + row.name`,
	},
	{
		name: "csharp", lang: lexctx.LangCSharp,
		program: "class A {\n  void Go(Obj o) {\n    var p = Request.Form[\"p\"];\n    Run(p, o);\n  }\n  void Run(string to, Obj o) {\n    %s\n    var q = %s;\n    Process.Start(q);\n  }\n}\n",
		row:     "var row = o.Find(to);", control: `"ls " + to`, before: `o.Tool(1) + " " + to`, after: `to + " " + o.Tool(1)`, plain: `Tool(1) + " " + to`,
		choice: `to ?? o.Saved(1)`, withRow: `row.Name + " " + to`,
		inCall: `o.Find(to)`, joinedCall: `"ls " + o.Find(to)`, index: `o.Tool(1) + Table[to]`, compared: `to == "x" ? o.A(1) : o.B(1)`, rowOnly: `o.Tool(1) + row.Name`,
	},
	{
		name: "scala", lang: lexctx.LangScala,
		program: "object A {\n  def go(request: Request, o: Obj) = {\n    val p = request.getQueryString(\"p\")\n    run(p, o)\n  }\n  def run(to: String, o: Obj) = {\n    %s\n    val q = %s\n    Runtime.getRuntime().exec(q)\n  }\n}\n",
		row:     "val row = o.find(to)", control: `"ls " + to`, before: `o.tool(1) + " " + to`, after: `to + " " + o.tool(1)`, plain: `tool(1) + " " + to`,
		choice: `if (ok) to else o.saved(1)`, inText: `s"${o.tool(1)} $to"`, withRow: `row.name + " " + to`,
		inCall: `o.find(to)`, joinedCall: `"ls " + o.find(to)`, compared: `if (to == "x") o.a(1) else o.b(1)`, rowOnly: `o.tool(1) + row.name`,
	},
	{
		name: "swift", lang: lexctx.LangSwift,
		program: "func go(o: Obj) {\n  let p = CommandLine.arguments[1]\n  run(p, o)\n}\nfunc run(_ to: String, _ o: Obj) {\n  %s\n  let q = %s\n  system(q)\n}\n",
		row:     "let row = o.find(to)", control: `"ls " + to`, before: `o.tool(1) + " " + to`, after: `to + " " + o.tool(1)`, plain: `tool(1) + " " + to`,
		choice: `ok ? to : o.saved(1)`, inText: `"\(o.tool(1)) \(to)"`, withRow: `row.name + " " + to`,
		inCall: `o.find(to)`, joinedCall: `"ls " + o.find(to)`, index: `o.tool(1) + table[to]`, compared: `to == "x" ? o.a(1) : o.b(1)`, rowOnly: `o.tool(1) + row.name`,
	},
	{
		name: "rust", lang: lexctx.LangRust,
		program: "fn go(o: Obj) {\n    let p = std::env::var(\"P\");\n    run(p, o);\n}\nfn run(to: String, o: Obj) {\n    %s\n    let q = %s;\n    Command::new(\"sh\").arg(\"-c\").arg(q).output();\n}\n",
		row:     "let row = o.find(to);", control: `prefix + to`, before: `o.tool(1) + to`, after: `to + o.tool(1)`, plain: `tool(1) + to`,
		choice: `if ok { to } else { o.saved(1) }`, inText: `format!("{} {}", o.tool(1), to)`, withRow: `row.name + to`,
		inCall: `o.find(to)`, joinedCall: `prefix + o.find(to)`, index: `o.tool(1) + table[to]`, compared: `if to == x { o.a(1) } else { o.b(1) }`, rowOnly: `o.tool(1) + row.name`,
	},
	{
		name: "cpp", lang: lexctx.LangCPP,
		program: "void go(Obj o) {\n  std::string p = getenv(\"P\");\n  run(p, o);\n}\nvoid run(std::string to, Obj o) {\n  %s\n  std::string q = %s;\n  system(q);\n}\n",
		row:     "Row row = o.find(to);", control: `"ls " + to`, before: `o.tool(1) + " " + to`, after: `to + " " + o.tool(1)`, plain: `tool(1) + " " + to`,
		choice: `ok ? to : o.saved(1)`, withRow: `row.name + " " + to`,
		inCall: `o.find(to)`, joinedCall: `"ls " + o.find(to)`, index: `o.tool(1) + table[to]`, compared: `to == "x" ? o.a(1) : o.b(1)`, rowOnly: `o.tool(1) + row.name`,
	},
	{
		name: "groovy", lang: lexctx.LangGroovy,
		program: "def go(request, o) {\n  def p = request.getParameter('p')\n  run(p, o)\n}\ndef run(to, o) {\n  %s\n  def q = %s\n  Runtime.getRuntime().exec(q)\n}\n",
		row:     "def row = o.find(to)", control: `"ls " + to`, before: `o.tool(1) + " " + to`, after: `to + " " + o.tool(1)`, plain: `tool(1) + " " + to`,
		choice: `to ?: o.saved(1)`, inText: `"${o.tool(1)} ${to}"`, withRow: `row.name + " " + to`,
		inCall: `o.find(to)`, joinedCall: `"ls " + o.find(to)`, index: `o.tool(1) + table[to]`, compared: `to == "x" ? o.a(1) : o.b(1)`, rowOnly: `o.tool(1) + row.name`,
	},
	{
		name: "lua", lang: lexctx.LangLua,
		program: "function go(o)\n  local p = os.getenv(\"P\")\n  run(p, o)\nend\nfunction run(to, o)\n  %s\n  local q = %s\n  os.execute(q)\nend\n",
		row:     "local row = o.find(to)", control: `"ls " .. to`, before: `o.tool(1) .. " " .. to`, after: `to .. " " .. o.tool(1)`, plain: `tool(1) .. " " .. to`,
		choice: `to or o.saved(1)`, withRow: `row.name .. " " .. to`,
		inCall: `o.find(to)`, joinedCall: `"ls " .. o.find(to)`, index: `o.tool(1) .. tbl[to]`, compared: `to == "x" and o.a(1) or o.b(1)`, rowOnly: `o.tool(1) .. row.name`,
	},
	{
		name: "elixir", lang: lexctx.LangElixir,
		program: "defmodule A do\n  def go(o) do\n    p = System.get_env(\"P\")\n    run(p, o)\n  end\n\n  def run(to, o) do\n    %s\n    q = %s\n    :os.cmd(q)\n  end\nend\n",
		row:     "row = O.find(to)", control: `"ls " <> to`, before: `O.tool(1) <> " " <> to`, after: `to <> " " <> O.tool(1)`, plain: `tool(1) <> " " <> to`,
		choice: `to || O.saved(1)`, inText: `"#{O.tool(1)} #{to}"`, withRow: `row.name <> " " <> to`,
		inCall: `O.find(to)`, joinedCall: `"ls " <> O.find(to)`, index: `O.tool(1) <> table[to]`, compared: `if to == "x", do: O.a(1), else: O.b(1)`, rowOnly: `O.tool(1) <> row.name`,
	},
	{
		name: "dart", lang: lexctx.LangDart,
		program: "void go(Obj o) {\n  var p = Platform.environment['P'];\n  build(p, o);\n}\nvoid build(String to, Obj o) {\n  %s\n  var q = %s;\n  Process.start(q);\n}\n",
		row:     "var row = o.find(to);", control: `"ls " + to`, before: `o.tool(1) + " " + to`, after: `to + " " + o.tool(1)`, plain: `tool(1) + " " + to`,
		choice: `to ?? o.saved(1)`, inText: `"${o.tool(1)} $to"`, withRow: `row.name + " " + to`,
		inCall: `o.find(to)`, joinedCall: `"ls " + o.find(to)`, index: `o.tool(1) + table[to]`, compared: `to == "x" ? o.a(1) : o.b(1)`, rowOnly: `o.tool(1) + row.name`,
	},
	{
		name: "objc", lang: lexctx.LangObjC,
		program: "void go(Obj *o) {\n  char *p = getenv(\"P\");\n  run(p, o);\n}\nvoid run(char *to, Obj *o) {\n  %s\n  char *q = %s;\n  system(q);\n}\n",
		row:     "Row *row = find(to);", control: `prefix + to`, before: `tool(1) + to`, after: `to + tool(1)`, plain: `tool(1) + to`,
		choice: `to ? to : saved(1)`, withRow: `row->name + to`,
		inCall: `find(to)`, joinedCall: `prefix + find(to)`, index: `tool(1) + table[to]`, compared: `to == x ? a(1) : b(1)`, rowOnly: `tool(1) + row->name`,
	},
	{
		name: "clojure", lang: lexctx.LangClojure,
		program: "(defn run [to o]\n  (let [%s\n        q %s]\n    (eval q)))\n\n(defn go [req o]\n  (let [p (:params req)]\n    (run p o)))\n",
		row:     "row (find-row to)", control: `(str "ls " to)`, before: `(str (tool 1) " " to)`, after: `(str to " " (tool 1))`, plain: `(str (tool 1) to)`,
		choice: `(or to (saved 1))`, withRow: `(str (:name row) " " to)`,
		inCall: `(find-row to)`, joinedCall: `(str "ls " (find-row to))`, compared: `(if (= to "x") (a 1) (b 1))`, rowOnly: `(str (tool 1) (:name row))`,
	},
}

func (l besideLang) flows(t *testing.T, before, expr string) int {
	return len(analyzeFile(t, l.lang, fmt.Sprintf(l.program, before, expr)))
}

// A function's summary hands on the value a call's result is not: the value itself,
// wherever it stands beside the call (#1445).
func TestAValueBesideACallIsHandedOn(t *testing.T) {
	for _, l := range besideLangs {
		for _, f := range []struct {
			form, before, expr string
			want               bool
		}{
			{"control", "", l.control, true},
			{"before", "", l.before, true},
			{"after", "", l.after, true},
			{"plain function", "", l.plain, true},
			{"choice", "", l.choice, true},
			{"in a text", "", l.inText, true},
			{"with the row", l.row, l.withRow, true},
			{"only in the call", "", l.inCall, false},
			{"in a joined call", "", l.joinedCall, false},
			{"index", "", l.index, false},
			{"compared", "", l.compared, false},
			{"the row alone", l.row, l.rowOnly, false},
		} {
			if f.expr == "" {
				continue
			}
			t.Run(l.name+"/"+f.form, func(t *testing.T) {
				if got := l.flows(t, f.before, f.expr) > 0; got != f.want {
					t.Errorf("reported = %v, want %v", got, f.want)
				}
			})
		}
	}
}

func holdsIn(lang, expr string) bool {
	return newBesideView(lang, &taint.Statement{Expr: expr}).holds("to")
}

// The code view of single expressions: literals are blank.
func TestBesideInExpr(t *testing.T) {
	for expr, want := range map[string]bool{
		// The value goes in.
		"o.a(1) + to": true, "(to + o.a(1))": true, "o.a(1) + (x + to)": true, "[o.a(1), to]": true,
		"o.a(1) + to.strip()": true, "o.a(1) + to.strip().lower()": true, "o.a(1) + to.name": true, "o.a(1) + to[0]": true, "o.a(1) + to?.trim()": true,
		"o.a(1) + str(to)": true, "o.a(1) + new String(to)": true, "to ? to : o.a(1)": true, "to if to else o.a(1)": true, "o.a(1) if ok else to": true,
		"o.a(1) || to": true, "to || o.a(1)": true, "o.a(1) <> to": true, "s << o.a(1) << to": true, "if ok { to } else { o.a(1) }": true, "if o.ok(1) { to } else { x }": true,
		"{ k: o.a(1), p: to }": true, "    {o.a(1)}   {to}   ": true, "${o.a(1)} ${to}": true, "#{o.a(1)} #{to}": true, "\\(o.a(1)) \\(to)": true,
		"o.a(1) + (to +   ).strip()": true, "await o.a(1) + to": true, "o.a(1) .. to": true, "format (  , o.a(1), to)": true,
		// Only something made of it, or asked of it.
		"o.a(to)": false, "x + o.a(to)": false, "o.a(b + to)": false, "o.a((to))": false, "str(o.a(to))": false, "o.a(1)(to)": false, "a<T>(to)": false,
		"o.a(1) + T[to]": false, "o.a(1) + t.x[to]": false, "o.a(1) + t{to}": false, "o.a(1) + to.split()": false, "o.a(1) + to.strip().split()": false,
		"to == x ? o.a(1) : o.b(1)": false, "x == to ? o.a(1) : o.b(1)": false, "to ? o.a(1) : o.b(1)": false, "o.a(1) if to else o.b(1)": false,
		"o.a(1) if to in x else o.b(1)": false, "o.a(1) if x not in to else o.b(1)": false, "if (to) o.a(1) else o.b(1)": false, "if to { o.a(1) } else { o.b(1) }": false,
		"to && o.a(1)": false, "!to || o.a(1)": false, "to < 3 ? o.a(1) : 0": false, "to eq   ? o.a(1) : o.b(1)": false,
		"o.a(1) + x.to": false, "o.a(1) + x.to()": false, "to(1) + o.a(1)": false, "o.map { it + to }": false, "o.map(x => x + to)": false, "to -> o.a(to)": false,
		"   {to} .split()": false, "   {to}    {x} .split()": false, "   ${to}    ${x} .split()": false, "   #{to}    #{x} .split()": false, "(to + o.a(1)).split()": false, "[to, x].index(3)": false, "tool(1) + total": false, "o.a(1)": false, "": false,
		"o.a(1) + (if ok { to } else { x })": true, "   ${to}    ${x": true,
		"o.a(1) + :to": false, "to    x .split()": false, "o.a(1)[to]": false, "o.a(1) if ok else t{to}": false, "o.a(1) + (x => { to })": false,
		"o.a(1) + !(to)": false,
	} {
		if got := holdsIn("python", expr); got != want {
			t.Errorf("%q = %v, want %v", expr, got, want)
		}
	}
	for form, want := range map[string]bool{
		"(str (a 1) to)": true, "(str (a 1) (str/trim to))": true, "(or to (a 1))": true, "(if (= x 1) to (a 1))": true, "(if ok to (a 1))": true, "(when ok to)": true,
		"(a to)": false, "(str (a to))": false, "(a (str to))": false, "(if to (a 1) (b 1))": false, "(if (= to 1) (a 1) (b 1))": false, "(to 1)": false, "(str (a 1) :to)": false, "(get m to)": false, "(str (a 1) to-do)": false,
	} {
		if got := holdsIn("clojure", form); got != want {
			t.Errorf("%q = %v, want %v", form, got, want)
		}
	}
}

// A variable may have the name of a function that hands on; called, it is a function.
func TestBesideInFormAsksWhatIsCalled(t *testing.T) {
	for form, want := range map[string]bool{"(str 1)": false, "(str (a 1) str)": true} {
		if got := newBesideView("clojure", &taint.Statement{Expr: form}).holds("str"); got != want {
			t.Errorf("%q = %v, want %v", form, got, want)
		}
	}
}

// Several tainted values in one expression: the result is clean only of what all of
// them are clean of, whichever comes first by name (#1445).
func TestEveryValueInAnExpressionCounts(t *testing.T) {
	py := func(body string) string {
		return "from flask import request\nimport os, shlex\ndef go(o):\n    p = request.args.get('p')\n    r = request.args.get('r')\n" + body
	}
	for _, tc := range []struct {
		name, body string
		want       bool
	}{
		{"cleaned, then raw", "    a = shlex.quote(p)\n    q = a + r\n    os.system(q)\n", true},
		{"raw, then cleaned", "    z = shlex.quote(p)\n    q = z + r\n    os.system(q)\n", true},
		{"both cleaned", "    a = shlex.quote(p)\n    b = shlex.quote(r)\n    q = a + b\n    os.system(q)\n", false},
		{"raw only in the condition", "    a = shlex.quote(p)\n    q = a if r else ''\n    os.system(q)\n", false},
		{"cleaned, beside a row", "    row = o.find(r)\n    a = shlex.quote(p)\n    q = a + row.name\n    os.system(q)\n", false},
		{"cleaned, beside a row and raw", "    row = o.find(r)\n    a = shlex.quote(p)\n    q = a + row.name + r\n    os.system(q)\n", true},
		{"raw only as an index", "    a = shlex.quote(p)\n    q = a + TABLE[r]\n    os.system(q)\n", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := len(analyzeFile(t, lexctx.LangPython, py(tc.body))) > 0; got != tc.want {
				t.Errorf("reported = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestGoBeside(t *testing.T) {
	for expr, want := range map[string]bool{
		"o.A(k) + to": true, "(to) + o.A(k)": true, "o.A(k) + to.Name": true, "o.A(k) + to[0]": true, "o.A(k) + to[1:]": true, "o.A(k) + *to": true, "&to": true,
		"o.A(k) + string(to)": true, "[]byte(to)": true, "strings.TrimSpace(to) + o.A(k)": true, "to.(string) + o.A(k)": true, "T{Name: to, X: o.A(k)}": true, "[]string{o.A(k), to}": true,
		"o.A(to)": false, "o.A(k) + t[to]": false, "to == o.A(k)": false, "to != x && o.A(k)": false, "!to": false, "to(k)": false, "func() string { return to }": false, "to.Split(x)": false,
	} {
		e, err := parser.ParseExpr(expr)
		if err != nil {
			t.Fatal(err)
		}
		if got := slices.Contains(goBeside([]ast.Expr{e}), "to"); got != want {
			t.Errorf("%q = %v, want %v", expr, got, want)
		}
	}
}

// An expression longer than the limit is not read, and the value in it is lost to the
// callers as before.
func TestBesideStopsAtItsLimit(t *testing.T) {
	expr := "o.a(1) + to"
	for _, pad := range []int{0, besideLimit} {
		st := &taint.Statement{Expr: expr + strings.Repeat(" ", pad)}
		if got, want := newBesideView("python", st).holds("to"), pad == 0; got != want {
			t.Errorf("%d characters: %v, want %v", len(st.Expr), got, want)
		}
	}
}

// The scanned code decides how an expression looks. The work for one value grows with
// the length of the expression and not with its depth times its mentions: counted in
// steps, so that the test doesn't depend on the computer.
func TestBesideWorkGrowsWithTheLength(t *testing.T) {
	rep := strings.Repeat
	nest := func(open, inside, closing string) string {
		n := (besideLimit - len(inside)) / (len(open) + len(closing))
		return rep(open, n) + inside + rep(closing, n)
	}
	fill := func(s string) string { return rep(s, besideLimit/len(s)) }
	for _, tc := range []struct{ name, lang, expr string }{
		{"mentions deep in a call", "python", "o.a(" + rep("(", 500) + rep("to+", 900) + "x" + rep(")", 501)},
		{"deeper, fewer mentions", "python", "o.a(" + rep("(", 1000) + rep("to+", 400) + "x" + rep(")", 1001)},
		{"mentions deep in brackets never closed", "python", "o.a(" + rep("(", 2000) + rep("to+", 600)},
		{"a mention on every level", "python", nest("(to<", "x", ")")},
		{"lists behind each other", "python", fill("[to]")},
		{"indexes of a value asked something", "python", "to" + rep("[to]", 900) + ".split()"},
		{"arguments along a chain", "python", "x" + rep(".strip(to)", 390) + ".split()"},
		{"groups with long chains", "python", nest("(", "to", ").a")},
		{"places in a text", "python", rep(" {to}", 780) + " .split()"},
		{"places never closed", "python", fill(" ${to ")},
		{"words in a text", "python", rep("to ", 1300) + ".split()"},
		{"words between places", "python", rep(" to {x}", 550) + " .split()"},
		{"methods over lines", "python", fill("to\n .strip()\n ") + ".split()"},
		{"blocks in brackets", "python", nest("(", "x", ") y {to}")},
		{"blocks in blocks", "python", nest("x (y) {", "to", "}")},
		{"blocks behind brackets", "python", rep("(x)", 600) + rep(" y {to}", 250)},
		{"blanks", "python", rep("to"+rep(" ", 60), 60)},
		{"forms", "clojure", nest("(a ", rep("to ", 500), ")")},
		{"forms never closed", "clojure", fill("(if (a to ")},
		{"conditions without a blank", "clojure", fill("(if[to")},
		{"blanks before mentions", "clojure", "(" + rep(" ", 1500) + "a" + rep(" to", 800) + ")"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if len(tc.expr) > besideLimit {
				t.Fatalf("%d characters are not read at all", len(tc.expr))
			}
			b := newBesideView(tc.lang, &taint.Statement{Expr: tc.expr})
			b.holds("to")
			if most := 12 * len(tc.expr); b.steps > most {
				t.Errorf("%d steps for %d characters, want at most %d", b.steps, len(tc.expr), most)
			}
			first := b.steps
			b.holds("to")
			if most := 6 * len(tc.expr); b.steps-first > most {
				t.Errorf("%d steps to ask again, want at most %d", b.steps-first, most)
			}
		})
	}
}

func FuzzBeside(f *testing.F) {
	for _, s := range []string{"o.a(1) + to", "   {to} .split()", "if ok { to } else { x", "\\(to", "to.", "(((to", "to[", "$to #{", "(if to", "(to"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		holdsIn("python", s)
		holdsIn("clojure", s)
	})
}
