package engine

import (
	"strings"
	"testing"

	"github.com/nox-hq/nox/core/lexctx"
)

// A method of a value is no function that the file imports under the same name (#1626).
func TestAMethodOfAValueIsNoImport(t *testing.T) {
	for _, c := range []struct {
		name, file, src string
		reported        bool
	}{
		{"the text of a list", "a.js", "import { join } from 'path'\nconst a = process.env.A\nconst b = ['x', a].join('; ')\n", false},
		{"of a list over lines", "a.js", "import { join } from 'path'\nconst a = process.env.A\nconst b = [\n  'x',\n  a,\n]\n  .join('; ')\n", false},
		{"a regular expression", "a.js", "import { exec } from 'child_process'\nconst a = process.env.A\nconst m = /x/.exec(a)\n", false},
		{"one in brackets", "a.js", "import { exec } from 'child_process'\nconst a = process.env.A\nconst m = (/x/).exec(a)\n", false},
		{"one of a list", "a.js", "import { exec } from 'child_process'\nconst a = process.env.A\nconst m = all[0].exec(a)\n", false},
		{"one that may be missing", "a.js", "import { exec } from 'child_process'\nconst a = process.env.A\nconst m = one?.exec(a)\n", false},
		{"what a call gives, in the next line", "a.js", "import { exec } from 'child_process'\nconst a = process.env.A\nconst m = make('x')\n  .exec(a)\n", false},
		{"in an argument", "a.js", "import { exec } from 'child_process'\nconst a = process.env.A\nlog(/x/.exec(a))\n", false},
		{"in Python", "a.py", "from os.path import join\nimport os\na = os.environ['A']\nb = ', '.join(['x', a])\nopen('y')\n", false},
		{"of a list in Python", "a.py", "from os import system\nimport os\na = os.environ['A']\nb = all[0].system(a)\n", false},

		{"the function itself", "a.js", "import { join } from 'path'\nconst a = process.env.A\nconst b = join('x', a)\n", true},
		{"behind three dots", "a.js", "import { execSync } from 'child_process'\nconst a = process.env.A\nconst b = [...execSync(a)]\n", true},
		{"in the argument of a method", "a.js", "import { join } from 'path'\nconst a = process.env.A\nconst b = [1].concat(join('x', a))\n", true},
		{"of the module", "a.js", "import cp from 'child_process'\nconst a = process.env.A\nconst b = cp.execSync(a)\n", true},
		{"itself in Python", "a.py", "from os import system\nimport os\na = os.environ['A']\nsystem(a)\n", true},
	} {
		lang := lexctx.LangPython
		if strings.HasSuffix(c.file, ".js") {
			lang = lexctx.LangJavaScript
		}
		if got := len(NewStructuralEngine(nil).AnalyzeFile(ExtractUnits(c.file, lang, []byte(c.src)))) > 0; got != c.reported {
			t.Errorf("%s: reported %v, want %v\n%s", c.name, got, c.reported, c.src)
		}
	}
}

// What a call gives keeps the name of that call: catalog and imports know it by that.
func TestAMethodOfACallKeepsItsName(t *testing.T) {
	calls := extractCalls(langJavaScript, "make(1).run(a)", "make(1).run(a)")
	if len(calls) != 2 || calls[1].callee != "make.run" {
		t.Errorf("got %+v, want make and make.run", calls)
	}
}
