package engine

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/nox-hq/nox/core/lexctx"
	"github.com/nox-hq/nox/core/taint"
	"github.com/nox-hq/nox/internal/testenv"
)

// A name from an import means the same inside an argument (#1617). What stays silent because
// the name means something else has to be reported without that line.
func TestImportedNamesInArguments(t *testing.T) {
	const (
		py = "import os\n"
		js = "const { exec } = require('child_process')\n"
	)
	for _, c := range []struct {
		name, file, src string
		without         string // the line that keeps it silent
		reported        bool
	}{
		{"a module", "a.py", "import sys as s\n" + py + "os.system(s.argv[1])\n", "", true},
		{"beside another", "a.py", "import json, sys as s, os  # all\nos.system(s.argv[1])\n", "", true},
		{"a member", "a.py", "from sys import argv as a\n" + py + "os.system(a[1])\n", "", true},
		{"a member by its name", "a.py", "from os import environ\n" + py + "os.system(environ['X'])\n", "", true},
		{"a request", "a.py", "from flask import request as r\n" + py + "def show():\n    os.system(r.args['c'])\n", "", true},
		{"its method", "a.py", "from flask import request as r\n" + py + "def show():\n    os.system(r.args.get('c'))\n", "", true},
		{"a function that is called", "a.py", "from builtins import input as ask\n" + py + "os.system(ask('x'))\n", "", true},
		{"one that is handed on", "a.py", "import builtins as b\n" + py + "os.system(next(map(b.input, ['x'])))\n", "", true},
		{"and by its own name", "a.py", "from six.moves import input as ask\n" + py + "os.system(next(map(ask, ['x'])))\n", "", true},
		{"and kept first", "a.py", "from builtins import input as ask\n" + py + "c = next(map(ask, ['x']))\nos.system(c)\n", "", true},
		{"a sink inside another call", "a.py", "import sys\nfrom os import system as run\nprint(run(sys.argv[1]))\n", "", true},
		{"a module in JavaScript", "a.js", "const p = require('process')\n" + js + "exec(p.argv[2])\n", "", true},
		{"a whole module in JavaScript", "a.mjs", "import * as p from 'process'\nimport { exec } from 'child_process'\nexec(p.argv[2])\n", "", true},
		{"a member in JavaScript", "a.js", "const { argv: a } = require('process')\n" + js + "exec(a[2])\n", "", true},

		{"beside a condition on one line", "a.js", "const p = require('process')\n" + js + "if (p) { log(1) }\nwhile (p) { stop() }\nexec(p.argv[2])\n", "", true},
		{"the second of two on one line", "a.js", "const p = require('process')\n" + js + "f((a) => { log(a) }, (p) => { exec(p.argv[2]) })\n", "", false},
		{"a parameter of catch", "a.js", "const p = require('process')\n" + js + "try { run() } catch (p) { exec(p.argv[2]) }\n", "", false},
		{"a module whose name begins like the function", "a.py", "from input_helpers import input as ask\n" + py + "os.system(ask('x'))\n", "", false},
		{"one that ends like it", "a.py", "from my.six.moves import input as ask\n" + py + "os.system(ask('x'))\n", "", false},
		{"one with the name of its member", "a.py", "import sys, shlex\n" + py + "def run(c):\n    os.system(c)\nquote = sys.argv[1]\nrun(shlex.quote(quote))\n", "", false},
		{"one that is asked for something else", "a.py", "import sys, shlex\n" + py + "def run(c):\n    os.system(c)\nv = sys.argv[1]\nrun(v.strip(shlex.quote(v)))\n", "", true},
		{"by the require that Node makes", "a.mjs", "import { createRequire } from 'module'\nconst require = createRequire(import.meta.url)\nconst p = require('process')\n" + js + "exec(p.argv[2])\n", "", true},
		{"and by its ordinary name", "a.py", "import sys, shlex\n" + py + "os.system(shlex.quote(sys.argv[1]) + sys.argv[2])\n", "", true},
		{"a function that another one imports", "a.py", py + "def ask():\n    from builtins import input as id\n    return id('x')\ndef run(a):\n    os.system(id(a))\n", "", false},
		{"beside a module of a like path", "a.js", "const p = require('process')\nconst dep = require('./p')\n" + js + "exec(p.argv[2])\n", "", true},
		{"beside a file that is opened", "a.py", "import sys as s\n" + py + "with open(s.argv[1]) as f:\n    f.read()\ntry:\n    run()\nexcept s.Bad as e:\n    pass\nos.system(s.argv[2])\n", "", true},
		{"what is opened has the name", "a.py", "import sys as s\n" + py + "with settings() as s:\n    os.system(s.argv[1])\n", "", false},
		{"what is opened second has the name", "a.py", "import sys as s\n" + py + "with a() as b, settings() as s:\n    os.system(s.argv[1])\n", "", false},
		{"one or another module", "a.js", "const p = require('process') && settings\n" + js + "exec(p.argv[2])\n", "", false},
		{"with node:", "a.mjs", "import * as p from 'node:process'\nimport { exec } from 'node:child_process'\nexec(p.argv[2])\n", "", true},
		{"beside another import from a module of that name", "a.py", "import sys as s\n" + py + "from helpers import s as other\nos.system(s.argv[1])\n", "", true},
		{"and in JavaScript", "a.mjs", "import * as p from 'process'\nimport { p as other } from './a.js'\nimport { exec } from 'child_process'\nexec(p.argv[2])\n", "", true},
		{"and beside a module that is loaded by it", "a.js", "const p = require('process')\nconst own = require(p.argv[2])\n" + js + "exec(p.argv[3])\n", "", true},
		{"another import by the same name later", "a.py", "import sys as s\n" + py + "from settings import all as s\nos.system(s.argv[1])\n", "", false},
		{"a function that imports something else by it", "a.py", "import sys as s\n" + py + "def f():\n    from settings import all as s\n    os.system(s.argv[1])\n", "", false},
		{"a method of a value", "a.py", "from builtins import input as ask\n" + py + "os.system(all[0].ask('x'))\n", "", false},

		{"cleaned by a renamed function", "a.py", "import sys\n" + py + "from shlex import quote as q\nos.system(q(sys.argv[1]))\n", "", false},
		{"and cut", "a.py", "import sys\n" + py + "from shlex import quote as q\nos.system(q(sys.argv[1])[1:-1])\n", "", true},
		{"and handed to a function", "a.py", "import sys\n" + py + "from shlex import quote as q\ndef run(c):\n    os.system(c)\nv = sys.argv[1]\nrun(undo(q(v)))\n", "", true},
		{"and in JavaScript", "a.js", js + "const { quote: q } = require('shell-quote')\nexec(q([process.argv[2]]))\n", "", false},
		{"cleaned by its ordinary name", "a.py", "import sys as s, shlex\n" + py + "os.system(shlex.quote(s.argv[1]))\n", "", false},
		{"both mentions cleaned", "a.py", "import sys\n" + py + "import shlex\ndef run(c):\n    os.system(c)\nv = sys.argv[1]\nrun(shlex.quote(v) + ' ' + shlex.quote(v))\n", "", false},
		{"cleaned inside another call", "a.py", "import sys\n" + py + "import shlex\ndef run(c):\n    os.system(c)\nv = sys.argv[1]\nrun(str(shlex.quote(v)))\n", "", false},
		{"cleaned in a dict with its name", "a.py", "import sys, shlex\n" + py + "def run(c=None, v=None):\n    os.system(c)\nv = sys.argv[1]\nrun(dict(v=shlex.quote(v)))\n", "", false},
		{"and beside it raw", "a.py", "import sys, shlex\n" + py + "def run(c=None, v=None):\n    os.system(c)\nv = sys.argv[1]\nrun(dict(v=shlex.quote(v), a=v))\n", "", true},
		{"compared first", "a.py", "import sys, shlex\n" + py + "def run(c=None, v=None):\n    os.system(c)\nv = sys.argv[1]\nrun(shlex.quote(v) if v == 'x' else v)\n", "", true},
		{"set again", "a.py", "import sys as s\n" + py + "s = load()\nos.system(s.argv[1])\n", "s = load()\n", false},
		{"set in the function", "a.py", "import sys as s\n" + py + "def f():\n    s = load()\n    os.system(s.argv[1])\n", "    s = load()\n", false},
		{"a parameter", "a.py", "import sys as s\n" + py + "def f(s):\n    os.system(s.argv[1])\n", "", false},
		{"a function of the file", "a.py", "from builtins import input as ask\n" + py + "def ask(x):\n    return 'a'\nos.system(ask('x'))\n", "def ask(x):\n    return 'a'\n", false},
		{"a parameter of a lambda", "a.py", "import sys as s\n" + py + "run = lambda s: os.system(s.argv[1])\n", "", false},
		{"one of a list", "a.py", "import sys as s\n" + py + "def f(all):\n    [os.system(s.argv[1]) for s in all]\n", "", false},
		{"a module of the project", "a.py", "from app.sys import argv as a\n" + py + "os.system(a[1])\n", "", false},
		{"a request of the project", "a.py", "from app.ctx import request as r\n" + py + "def show():\n    os.system(r.args['c'])\n", "", false},
		{"set again in JavaScript", "a.js", "let p = require('process')\n" + js + "p = load()\nexec(p.argv[2])\n", "p = load()\n", false},
		{"a parameter in JavaScript", "a.js", "const p = require('process')\n" + js + "function f(p) {\n  exec(p.argv[2])\n}\n", "", false},
		{"on one line", "a.js", "const p = require('process')\n" + js + "function f(p) { exec(p.argv[2]) }\n", "", false},
		{"of an arrow function", "a.js", "const p = require('process')\n" + js + "const f = p => exec(p.argv[2])\n", "", false},
		{"of a callback", "a.js", "const p = require('process')\n" + js + "all.forEach((p, i) => { exec(p.argv[2]) })\n", "", false},
		{"a module of the project in JavaScript", "a.js", "const p = require('./process')\n" + js + "exec(p.argv[2])\n", "", false},
	} {
		found := func(src string) bool {
			lang := lexctx.LangPython
			if !strings.HasSuffix(c.file, ".py") {
				lang = lexctx.LangJavaScript
			}
			return slices.ContainsFunc(NewStructuralEngine(nil).AnalyzeFile(ExtractUnits(c.file, lang, []byte(src))), func(f taint.Flow) bool {
				return f.Sink.RuleID == "TAINT-002"
			})
		}
		if got := found(c.src); got != c.reported {
			t.Errorf("%s: reported %v, want %v\n%s", c.name, got, c.reported, c.src)
		}
		if c.without != "" && !found(strings.Replace(c.src, c.without, "", 1)) {
			t.Errorf("%s: not reported without %q either", c.name, c.without)
		}
	}
}

// Many functions and many imports in one file cost no more than each by itself.
func TestImportedNamesAreLinear(t *testing.T) {
	testenv.Linear(t, 100, func(n int) func() {
		src := []byte(strings.Repeat("import json as j\nfrom os import environ as e, path as p\n", n) + strings.Repeat("def f(a):\n    b = [x for x in a]\n    print(b)\n\n", n))
		return func() { ExtractUnits("a.py", lexctx.LangPython, src) }
	})
	testenv.Linear(t, 100, func(n int) func() {
		var src strings.Builder
		for i := range 4 * n {
			fmt.Fprintf(&src, "import json as j%d\ndef f%d(j%d):\n    print(j%d)\n\n", i, i, i, i)
		}
		units := ExtractUnits("a.py", lexctx.LangPython, []byte(src.String()))
		return func() { attachImported(units, lexctx.LangPython, []byte(src.String())) }
	})
	testenv.Linear(t, 100, func(n int) func() {
		var src strings.Builder
		src.WriteString("const { a0: b0")
		for i := range 20 * n {
			fmt.Fprintf(&src, ", a%d: b%d", i+1, i+1)
		}
		src.WriteString(" } = require('m')\n")
		units := []taint.Unit{{}}
		return func() { attachImported(units, lexctx.LangJavaScript, []byte(src.String())) }
	})
	testenv.Linear(t, 100, func(n int) func() {
		units, src := []taint.Unit{{}}, []byte("import sys as s\ns"+strings.Repeat(".s", 100*n)+"\n")
		return func() { attachImported(units, lexctx.LangPython, src) }
	})
	testenv.Linear(t, 100, func(n int) func() {
		src := []byte("const p = require('process')\n" + strings.Repeat("f((a, b", n) + strings.Repeat("))", n) + "\n" + strings.Repeat("(((a ", n))
		return func() { boundOnOneLine(lexctx.LangJavaScript, src) }
	})
}

// A name that only stands for a part of something else is no mention, and none is not clean.
func TestNoMentionIsNotClean(t *testing.T) {
	e := NewStructuralEngine(nil)
	for code, want := range map[string]bool{
		"shlex.quote(v)":             true,
		"shlex.quote(v) + v":         false,
		"shlex.v(v)":                 false,
		"x.v.lower()":                false,
		"x.v()":                      false,
		"str(x.v.lower())":           false,
		"shlex.quote(x.v())":         true,
		"v.strip()":                  false,
		"x.v.lower(shlex.quote(v))":  true,
		"shlex.quote(v) + x.v.end()": true,
	} {
		if got := e.everyMentionCleaned("python", code, "v", taint.VulnCommandInjection, quoteArgument{}); got != want {
			t.Errorf("%s: clean %v, want %v", code, got, want)
		}
	}
}

// The name of an argument and the key of an object are no mention of a variable of that name.
func TestANameBeforeItsValueIsNoMention(t *testing.T) {
	e := NewStructuralEngine(nil)
	for _, c := range []struct {
		lang, code string
		class      taint.VulnClass
		clean      bool
	}{
		{"python", "dict(v=shlex.quote(v))", taint.VulnCommandInjection, true},
		{"python", "dict(a=1, v = shlex.quote(v))", taint.VulnCommandInjection, true},
		{"python", "v=shlex.quote(v)", taint.VulnCommandInjection, true},
		{"ruby", "v: Shellwords.escape(v)", taint.VulnCommandInjection, true},
		{"ruby", "{ v: Shellwords.escape(v) }", taint.VulnCommandInjection, true},
		{"ruby", "{ a: 1, v: Shellwords.escape(v) }", taint.VulnCommandInjection, true},
		{"ruby", "{ :v => Shellwords.escape(v) }", taint.VulnCommandInjection, true},
		{"javascript", "{ v: DOMPurify.sanitize(v) }", taint.VulnXSS, true},
		{"javascript", "{ a: 1,\n  v : DOMPurify.sanitize(v) }", taint.VulnXSS, true},
		{"csharp", "new { v = HttpUtility.HtmlEncode(v) }", taint.VulnXSS, true},
		{"csharp", "v: HttpUtility.HtmlEncode(v)", taint.VulnXSS, true},
		{"go", "options{v: html.EscapeString(v)}", taint.VulnXSS, false}, // it may be a map

		{"python", "dict(v=v, a=shlex.quote(v))", taint.VulnCommandInjection, false},
		{"python", "dict(a=v, b=shlex.quote(v))", taint.VulnCommandInjection, false},
		{"python", "shlex.quote(v) if v == a else b", taint.VulnCommandInjection, false},
		{"python", "f(shlex.quote(v), vv, a_v)", taint.VulnCommandInjection, true},
		{"python", "f(shlex.quote(v), v == a)", taint.VulnCommandInjection, false},
		{"python", "{ v: shlex.quote(v) }", taint.VulnCommandInjection, false},       // the value is the key
		{"python", "f' {shlex.quote(v)} {v:>9}'", taint.VulnCommandInjection, false}, // a width
		{"python", "f' {shlex.quote(v)} {v=}'", taint.VulnCommandInjection, false},   // with its name
		{"python", "f' {shlex.quote(v)} {a, v=}'", taint.VulnCommandInjection, false},
		{"python", "a[v:] + shlex.quote(v)", taint.VulnCommandInjection, false},
		{"javascript", "{ v, a: DOMPurify.sanitize(v) }", taint.VulnXSS, false},
		{"javascript", "x ? v : DOMPurify.sanitize(v)", taint.VulnXSS, false},
		{"javascript", "f(x ? v : a, DOMPurify.sanitize(v))", taint.VulnXSS, false},
		{"javascript", "{ v: v, a: DOMPurify.sanitize(v) }", taint.VulnXSS, false},
		{"ruby", "x ? v : Shellwords.escape(v)", taint.VulnCommandInjection, false},
		{"ruby", "{ v => Shellwords.escape(v) }", taint.VulnCommandInjection, false},
		{"go", "map[string]string{v: html.EscapeString(v)}", taint.VulnXSS, false}, // a map has its value as the key
		{"go", "[]map[string]string{{v: html.EscapeString(v)}}", taint.VulnXSS, false},
		{"dart", "{v: htmlEscape.convert(v)}", taint.VulnXSS, false},
		{"csharp", "$\" {HttpUtility.HtmlEncode(v)} {v:x}\"", taint.VulnXSS, false},
	} {
		if got := e.everyMentionCleaned(c.lang, c.code, "v", c.class, quoteArgument{}); got != c.clean {
			t.Errorf("%s: %s: clean %v, want %v", c.lang, c.code, got, c.clean)
		}
	}
	// In the arguments of a call, a key in Go counts for nothing.
	for code, clean := range map[string]bool{"options{a: 1, v: html.EscapeString(v)}": true, "options{v: html.EscapeString(v), a: v}": false} {
		if got := e.slotSanitizes("go", code, "v", taint.VulnXSS); got != clean {
			t.Errorf("%s in an argument: clean %v, want %v", code, got, clean)
		}
	}
}
