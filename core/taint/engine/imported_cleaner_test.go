package engine

import (
	"slices"
	"strings"
	"testing"

	"github.com/nox-hq/nox/core/lexctx"
	"github.com/nox-hq/nox/core/taint"
)

func TestImportedCleanerInArgument(t *testing.T) {
	for _, lang := range []struct {
		name, file                                  string
		base, renamedSource, alias, qualifiedImport string
		qualified, source, renamed, cut, joinedCut  string
		helper                                      string
		sink                                        string
	}{
		{
			"Python", "a.py", "import os\nimport sys\n", "import sys as s\n",
			"from shlex import quote as q\n", "import shlex\n",
			"shlex.quote", "sys.argv[1]", "s.argv[1]", "Q(C)[1:-1]", "(Q(C) + '')[1:-1]",
			"def run(c):\n    os.system(c)\n", "os.system",
		},
		{
			"JavaScript", "a.js", "const { exec } = require('child_process')\n", "const p = require('process')\n",
			"const { quote: q } = require('shell-quote')\n", "const shellQuote = require('shell-quote')\n",
			"shellQuote.quote", "[process.argv[2]]", "[p.argv[2]]", "Q(C).slice(1, -1)", "(Q(C) + '').slice(1, -1)",
			"function run(c) {\n    exec(c)\n}\n", "exec",
		},
	} {
		for _, tc := range []struct {
			name, arg string
			target    string
			reported  bool
		}{
			{"direct", "Q(C)", "", false},
			{"beside fixed text", "'ls ' + Q(C)", "", false},
			{"grouped beside fixed text", "('ls ' + Q(C))", "", false},
			{"renamed source", "Q(R)", "", false},
			{"raw source beside cleaned", "Q(C) + C", "", true},
			{"raw renamed source beside cleaned", "Q(C) + R", "", true},
			{"cut", lang.cut, "", true},
			{"cut after concatenation", lang.joinedCut, "", true},
			{"compared", "'text' == Q(C)", "", false},
			{"undone", "undo(Q(C))", "", true},
			{"undone by a call through an index", "tools[0]('ls ' + Q(C))", "", true},
			{"quoted variable", "Q(C)", "variable", false},
			{"cut variable", lang.cut, "variable", true},
			{"undone variable", "undo(Q(C))", "variable", true},
			{"quoted helper argument", "Q(C)", "helper", false},
			{"cut in helper argument", lang.cut, "helper", true},
			{"undone in helper argument", "undo(Q(C))", "helper", true},
		} {
			for _, form := range []struct{ name, imports, callee string }{
				{"qualified", lang.qualifiedImport, lang.qualified},
				{"renamed", lang.alias, "q"},
			} {
				t.Run(lang.name+"/"+tc.name+"/"+form.name, func(t *testing.T) {
					src := lang.base + lang.renamedSource + form.imports
					sink, source := lang.sink, lang.source
					if tc.target != "" {
						binding := "v = " + source + "\n"
						if lang.name == "JavaScript" {
							binding, source = "const v = process.argv[2]\n", "[v]"
						} else {
							source = "v"
						}
						src += binding
					}
					if tc.target == "helper" {
						src += lang.helper
						sink = "run"
					}
					arg := strings.NewReplacer("Q", form.callee, "C", source, "R", lang.renamed).Replace(tc.arg)
					assertCleanerFinding(t, lang.file, src+sink+"("+arg+")\n", tc.reported)
				})
			}
		}
	}
}

func TestImportedCleanerCommandForms(t *testing.T) {
	type spelling struct{ name, imports, call string }
	type commandForm struct {
		name, arg string
		reported  bool
	}
	for _, lang := range []struct {
		file, base, sink, inlineA, inlineB, varA, varB, assignments string
		spellings                                                   []spelling
		forms                                                       []commandForm
	}{
		{
			"a.py", "import os, sys\n", "os.system", "sys.argv[1]", "sys.argv[2]", "a", "b",
			"a = sys.argv[1]\nb = sys.argv[2]\n",
			[]spelling{
				{"qualified", "import shlex", "shlex.quote"},
				{"alias", "from shlex import quote as q", "q"},
				{"plain", "from shlex import quote", "quote"},
			},
			[]commandForm{
				{"direct", "Q(A)", false},
				{"concat", "'ls ' + Q(A) + ' x'", false},
				{"f-string", `f"ls {Q(A)}"`, false},
				{"modulo", "'ls %s' % Q(A)", false},
				{"modulo tuple", "'ls %s %s' % (Q(A), Q(A))", false},
				{"modulo precision", "'%.1s' % (Q(A) + '')", false},
				{"format", "'ls {}'.format(Q(A))", false},
				{"format of grouped string", "('ls {}').format(Q(A))", false},
				{"join", "' '.join([Q(A), 'x'])", false},
				{"list", "['sh', '-c', 'ls ' + Q(A)]", false},
				{"str", "str(Q(A))", false},
				{"encode", "Q(A).encode()", false},
				{"conditional", "Q(A) if on else ''", false},
				{"grouped conditional", "'' if on else (Q(A))", false},
				{"unknown receives formatted text", `undo(f"ls {Q(A)}")`, false},
				{"comparison", "'text' == Q(A)", false},
				{"raw f-string", `f"ls {Q(A)} {B}"`, true},
				{"raw modulo tuple", "'ls %s %s' % (Q(A), B)", true},
				{"raw format", "'ls {} {}'.format(Q(A), B)", true},
				{"raw join", "' '.join([Q(A), B])", true},
				{"raw list", "['sh', '-c', 'ls ' + Q(A) + B]", true},
				{"raw conditional", "Q(A) if on else B", true},
				{"same raw value", `f"ls {Q(A)} {A}"`, true},
				{"same raw modulo tuple", "'ls %s %s' % (Q(A), A)", true},
				{"same raw join", "' '.join([Q(A), A])", true},
				{"slice", "Q(A)[1:-1]", true},
				{"index", "Q(A)[0]", true},
				{"index after concat", "('ls ' + Q(A))[0]", true},
				{"index after concatenating quotes", "(Q(A) + Q(A))[0]", true},
				{"undo", "undo(Q(A))", true},
				{"undo after concat", "undo('ls ' + Q(A))", true},
				{"undo after concatenating quotes", "undo(Q(A) + Q(A))", true},
			},
		},
		{
			"a.js", "import { exec } from 'child_process'\n", "exec", "process.argv[2]", "process.argv[3]", "a", "b",
			"const a = process.argv[2]\nconst b = process.argv[3]\n",
			[]spelling{
				{"qualified", "const shellQuote = require('shell-quote')", "shellQuote.quote"},
				{"alias", "const { quote: q } = require('shell-quote')", "q"},
				{"plain", "const { quote } = require('shell-quote')", "quote"},
			},
			[]commandForm{
				{"direct", "Q([A])", false},
				{"concat", "'ls ' + Q([A]) + ' x'", false},
				{"template", "`ls ${Q([A])}`", false},
				{"join", "['ls', Q([A])].join(' ')", false},
				{"conditional", "on ? Q([A]) : ''", false},
				{"grouped conditional", "'' ? '' : (Q([A]))", false},
				{"comparison", "'text' == Q([A])", false},
				{"raw template", "`ls ${Q([A])} ${B}`", true},
				{"raw join", "['ls', Q([A]), B].join(' ')", true},
				{"raw conditional", "on ? Q([A]) : B", true},
				{"same raw value", "`ls ${Q([A])} ${A}`", true},
				{"same raw join", "['ls', Q([A]), A].join(' ')", true},
				{"index", "Q([A])[0]", true},
				{"index after concat", "('ls ' + Q([A]))[0]", true},
				{"index after concatenating quotes", "(Q([A]) + Q([A]))[0]", true},
				{"slice", "Q([A]).slice(1, -1)", true},
				{"undo", "undo(Q([A]))", true},
				{"undo after concat", "undo('ls ' + Q([A]))", true},
				{"undo after concatenating quotes", "undo(Q([A]) + Q([A]))", true},
			},
		},
	} {
		for _, form := range lang.forms {
			for _, spell := range lang.spellings {
				for _, input := range []struct{ name, a, b, binding string }{
					{"inline", lang.inlineA, lang.inlineB, ""},
					{"variable", lang.varA, lang.varB, lang.assignments},
				} {
					t.Run(lang.file+"/"+form.name+"/"+spell.name+"/"+input.name, func(t *testing.T) {
						arg := strings.NewReplacer("Q", spell.call, "A", input.a, "B", input.b).Replace(form.arg)
						src := lang.base + spell.imports + "\n" + input.binding + lang.sink + "(" + arg + ")\n"
						assertCleanerFinding(t, lang.file, src, form.reported)
					})
				}
			}
		}
	}
}

func TestQuotedVariableWithUnclearUse(t *testing.T) {
	for _, lang := range []struct {
		file, base, sink, quoted string
	}{
		{"a.py", "import os, shlex, sys\nv = sys.argv[1]\n", "os.system", "shlex.quote(v)"},
		{"a.js", "const { exec } = require('child_process')\nconst shlex = require('shell-quote')\nconst v = process.argv[2]\n", "exec", "shlex.quote([v])"},
	} {
		for _, form := range []struct {
			other    string
			reported bool
		}{
			{"transform(v)", false},
			{"v.unknown()", false},
			{"' ' + v", true},
			{"transform(Q)", true},
		} {
			t.Run(lang.file+"/"+form.other, func(t *testing.T) {
				arg := lang.quoted + " + " + strings.ReplaceAll(form.other, "Q", lang.quoted)
				assertCleanerFinding(t, lang.file, lang.base+lang.sink+"("+arg+")\n", form.reported)
			})
		}
	}
}

func TestCanonicalCleanerKeepsCatalogRecognition(t *testing.T) {
	assertCleanerFinding(t, "a.py", "import os, sys, shlex\nshlex = load()\nos.system(shlex.quote(sys.argv[1]))\n", false)
}

func TestImportedCleanerNeedsItsBinding(t *testing.T) {
	for _, tc := range []struct{ name, file, imports, code string }{
		{"Python reassigned", "a.py", "from shlex import quote as q\n", "q = load()\nos.system(q(sys.argv[1]))\n"},
		{"Python reassigned under an equivalent spelling", "a.py", "from shlex import quote as q\n", "ｑ = load()\nos.system(q(sys.argv[1]))\n"},
		{"Python conditional reassignment", "a.py", "from shlex import quote as q\n", "if on:\n    q = load()\nos.system(q(sys.argv[1]))\n"},
		{"Python wildcard import", "a.py", "from shlex import quote as q\nfrom app import *\n", "os.system(q(sys.argv[1]))\n"},
		{"Python parameter", "a.py", "from shlex import quote as q\n", "def f(q):\n    os.system(q(sys.argv[1]))\n"},
		{"Python conditional import", "a.py", "if on:\n    from shlex import quote as q\n", "os.system(q(sys.argv[1]))\n"},
		{"Python member of another value", "a.py", "from shlex import quote as q\n", "os.system(values[0].q(sys.argv[1]))\n"},
		{"Python different module", "a.py", "from app.shlex import quote as q\n", "os.system(q(sys.argv[1]))\n"},
		{"Python local str", "a.py", "from shlex import quote as q\n", "def str(v):\n    return v[1:-1]\nos.system(str(q(sys.argv[1])))\n"},
		{"Python local str qualified", "a.py", "import shlex\n", "def str(v):\n    return v[1:-1]\nos.system(str(shlex.quote(sys.argv[1])))\n"},
		{"JavaScript reassigned", "a.js", "let { quote: q } = require('shell-quote')\n", "q = load()\nexec(q([process.argv[2]]))\n"},
		{"JavaScript reassigned under an equivalent spelling", "a.js", "let { quote: q } = require('shell-quote')\n", "\\u0071 = load()\nexec(q([process.argv[2]]))\n"},
		{"JavaScript conditional reassignment", "a.js", "let { quote: q } = require('shell-quote')\n", "if (on) { q = load() }\nexec(q([process.argv[2]]))\n"},
		{"JavaScript parameter", "a.js", "const { quote: q } = require('shell-quote')\n", "function f(q) {\n    exec(q([process.argv[2]]))\n}\n"},
		{"JavaScript conditional require", "a.js", "if (on) {\nconst { quote: q } = require('shell-quote')\n}\n", "exec(q([process.argv[2]]))\n"},
		{"JavaScript own loader", "a.js", "const require = load()\nconst { quote: q } = require('shell-quote')\n", "exec(q([process.argv[2]]))\n"},
		{"JavaScript own loader qualified", "a.js", "const require = load()\nconst shellQuote = require('shell-quote')\n", "exec(shellQuote.quote([process.argv[2]]))\n"},
		{"JavaScript own destructured loader", "a.js", "const { require } = load()\nconst { quote: q } = require('shell-quote')\n", "exec(q([process.argv[2]]))\n"},
		{"JavaScript own loader parameter", "a.js", "const { quote: q } = require('shell-quote')\n", "function f(require) {\n    const { quote: q } = require('shell-quote')\n    exec(q([process.argv[2]]))\n}\n"},
		{"JavaScript member of another value", "a.js", "const { quote: q } = require('shell-quote')\n", "exec(values[0].q([process.argv[2]]))\n"},
		{"JavaScript member of this", "a.js", "const { quote: q } = require('shell-quote')\n", "exec(this.q([process.argv[2]]))\n"},
		{"JavaScript loader result changed", "a.js", "const { quote: q } = require('shell-quote').other\n", "exec(q([process.argv[2]]))\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			base := "import os, sys\n"
			if tc.file == "a.js" {
				base = "import { exec } from 'child_process'\n"
			}
			assertCleanerFinding(t, tc.file, base+tc.imports+tc.code, true)
		})
	}
}

func assertCleanerFinding(t *testing.T, file, src string, want bool) {
	t.Helper()
	lang := lexctx.LangPython
	if file == "a.js" {
		lang = lexctx.LangJavaScript
	}
	flows := NewStructuralEngine(nil).AnalyzeFile(ExtractUnits(file, lang, []byte(src)))
	if got := slices.ContainsFunc(flows, func(f taint.Flow) bool { return f.Sink.RuleID == "TAINT-002" }); got != want {
		t.Errorf("reported %v, want %v\n%s", got, want, src)
	}
}

// A method that takes something out of the quoted text takes the quoting away with it.
func TestQuotedTextThatIsCutAfterwards(t *testing.T) {
	for _, tc := range []struct {
		file, use string
		want      bool
	}{
		{"a.py", `Q(V).replace("'", "")`, true},
		{"a.py", `Q(V).strip("'")`, true},
		{"a.py", `Q(V).encode()[1:-1]`, true},
		{"a.py", `Q(V).encode().strip(b"'")`, true},
		{"a.py", `str(Q(V))[1:-1]`, true},
		{"a.py", `"ls " + str(Q(V)).replace("'", "")`, true},
		{"a.py", `"ls {}".format(Q(V)).replace("'", "")`, true},
		{"a.py", `Q(V).split("'")[1]`, true},
		{"a.py", `undo(str(Q(V)))`, true},
		{"a.py", `undo("ls " + str(Q(V)))`, true},
		{"a.py", `"".join([Q(V)])[1:-1]`, true},
		{"a.py", `" ".join(["ls", Q(V)]).replace("'", "")`, true},
		{"a.py", `(Q(V).strip())[1:-1]`, true},
		{"a.py", `f"ls {Q(V)} {x}"[4:-1]`, true},
		{"a.py", `("ls %s" % Q(V))[4:-1]`, true},
		{"a.py", `(Q(V) if ready else "")[1:-1]`, true},
		{"a.py", `f"ls {Q(V)} {x}"`, false},
		{"a.py", `f"ls {Q(V)} " + name.replace("a", "b")`, false},
		{"a.py", `f"ls {Q(V)} " + dirs[0]`, false},
		{"a.py", `f"ls {Q(V)}[0] {Q(V)}.replace(1)"`, false},
		{"a.py", `(f"ls {Q(V)}" + " -l")`, false},
		{"a.py", `undo(Q(V).encode())`, true},
		{"a.py", `"ls " + (V if "/" in V else Q(V))`, true},
		{"a.py", `"ls " + (Q(V) if ready else V)`, true},
		{"a.py", `Q(V).strip()`, false},
		{"a.py", `str(Q(V).strip()).encode()`, false},
		{"a.py", `" ".join(["ls", Q(V)])`, false},
		{"a.py", `" ".join(sorted(["ls", Q(V)]))`, false},
		{"a.py", `str(str(Q(V)))`, false},
		{"a.py", `("ls " + str(Q(V)))`, false},
		{"a.py", `Q(V).encode()`, false},
		{"a.py", `str(Q(V)).encode()`, false},
		{"a.py", `"ls {}".format(Q(V)).strip()`, false},
		{"a.js", `Q([V]).replace(/'/g, '')`, true},
		{"a.js", `Q([V]).trim().slice(1, -1)`, true},
		{"a.js", `Q([V]).split("'")[1]`, true},
		{"a.js", `Q([V])?.slice(1, -1)`, true},
		{"a.js", `Q([V])?.[0]`, true},
		{"a.js", `"ls " + (V.includes("/") ? V : Q([V]))`, true},
		{"a.js", `"ls " + (ready ? Q([V]) : V)`, true},
		{"a.js", "`ls ${Q([V])}`.slice(4, -1)", true},
		{"a.js", "`ls ${Q([V])} ${x}`", false},
		{"a.js", `Q([V]).trim()`, false},
		{"a.js", `Q([V]).toString()`, false},
	} {
		head, forms := "import os, sys\nv = sys.argv[1]\n", [][2]string{
			{"from shlex import quote as q\n", "q"}, {"from shlex import quote\n", "quote"}, {"import shlex\n", "shlex.quote"},
		}
		call, source := "os.system(%s)\n", "sys.argv[1]"
		if tc.file == "a.js" {
			head, forms = "const { exec } = require('child_process')\nconst v = process.argv[2]\n", [][2]string{
				{"const { quote: q } = require('shell-quote')\n", "q"}, {"const { quote } = require('shell-quote')\n", "quote"},
			}
			call, source = "exec(%s)\n", "process.argv[2]"
		}
		for _, form := range forms {
			for _, value := range []string{"v", source} {
				use := strings.NewReplacer("Q", form[1], "V", value).Replace(tc.use)
				t.Run(use, func(t *testing.T) {
					assertCleanerFinding(t, tc.file, form[0]+head+strings.Replace(call, "%s", use, 1), tc.want)
				})
			}
		}
	}
}

// A quoted value stays quoted where the import can't be proven: what is not known
// about the usual name is no reason to report correctly quoted code.
func TestUsualQuoteWithoutProvenImport(t *testing.T) {
	const py = "\nv = sys.argv[1]\nos.system('ls ' + quote(v))\n"
	for _, tc := range []struct{ name, file, src string }{
		{"imported in the function", "a.py", "import os, sys\ndef f():\n    from shlex import quote\n    v = sys.argv[1]\n    os.system('ls ' + quote(v))\n"},
		{"passed to map as well", "a.py", "import os, sys\nfrom shlex import quote\nx = map(quote, ['a'])" + py},
		{"beside a wildcard import", "a.py", "import os, sys\nfrom shlex import quote\nfrom helpers import *" + py},
		{"beside another spelling", "a.py", "import os, sys\nfrom shlex import quote\ngröße = 1" + py},
		{"given by keyword", "a.py", "import os, sys, shlex\nv = sys.argv[1]\nos.system('ls {v}'.format(v=shlex.quote(v)))\n"},
		{"as a property", "a.js", "const { exec } = require('child_process')\nconst { quote } = require('shell-quote')\nconst v = process.argv[2]\nexec(({ v: quote([v]) }).v)\n"},
		{"asked in a condition", "a.py", "import os, sys, shlex\nv = sys.argv[1]\nos.system('ls ' + (shlex.quote(v) if '/' in v else shlex.quote('./' + v)))\n"},
		{"asked in JavaScript", "a.js", "const { exec } = require('child_process')\nconst { quote } = require('shell-quote')\nconst v = process.argv[2]\nexec('ls ' + (v?.includes('/') ? quote([v]) : quote(['./' + v])))\n"},
		{"str as a default", "a.py", "import os, sys, shlex\ndef g(x, conv=str, y: type = str):\n    return conv if x else str\nos.system(str(shlex.quote(sys.argv[1])))\n"},
		{"str in a signature", "a.py", "import os, sys, shlex\ndef g(x: str) -> str:\n    return x\nv = sys.argv[1]\nos.system('ls ' + str(shlex.quote(v)))\n"},
		{"str in a check", "a.py", "import os, sys\nfrom shlex import quote as q\nv = sys.argv[1]\nif isinstance(v, (str, bytes)):\n    os.system('ls ' + str(q(v)))\n"},
		{"required in the function", "a.js", "const { exec } = require('child_process')\nfunction f() {\n  const { quote } = require('shell-quote')\n  const v = process.argv[2]\n  exec('ls ' + quote([v]))\n}\n"},
		{"passed to map in JavaScript", "a.js", "const { exec } = require('child_process')\nconst { quote } = require('shell-quote')\nconst v = process.argv[2]\nconst x = ['a'].map(quote)\nexec('ls ' + quote([v]))\n"},
	} {
		t.Run(tc.name, func(t *testing.T) { assertCleanerFinding(t, tc.file, tc.src, false) })
	}
}
