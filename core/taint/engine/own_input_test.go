package engine

import (
	"testing"

	"github.com/nox-hq/nox/core/lexctx"
)

// Own input is what nothing but the program's command line went into (#1565). core holds
// the severity that follows from it.
func TestOwnInput(t *testing.T) {
	for name, tc := range map[string]struct {
		file, src string
		own       bool
	}{
		"joined with a request":    {"a.py", "import os, sys\nfrom flask import request\ndef handler():\n    base = sys.argv[1]\n    name = request.args.get('p')\n    open(os.path.join(base, name))\n", false},
		"in one variable":          {"a.py", "import os, sys\nfrom flask import request\ndef handler():\n    base = sys.argv[1]\n    name = request.args.get('p')\n    full = base + name\n    open(full)\n", false},
		"either one":               {"a.py", "import os, sys\nfrom flask import request\ndef handler():\n    p = sys.argv[1]\n    if p:\n        p = request.args.get('p')\n    open(p)\n", false},
		"joined in a helper":       {"a.py", "import sys\nfrom flask import request\ndef combine(base, name):\n    return base + name\ndef handler():\n    base = sys.argv[1]\n    name = request.args.get('p')\n    full = combine(base, name)\n    open(full)\n", false},
		"opened in a helper":       {"a.py", "import sys\nfrom flask import request\ndef show(base, name):\n    open(base + name)\ndef handler():\n    base = sys.argv[1]\n    name = request.args.get('p')\n    show(base, name)\n", false},
		"helper adds a request":    {"a.py", "import sys\nfrom flask import request\ndef full(base):\n    return base + request.args.get('p')\ndef handler():\n    base = sys.argv[1]\n    p = full(base)\n    open(p)\n", false},
		"helper opens both":        {"a.py", "import sys\nfrom flask import request\ndef show(base):\n    open(base + request.args.get('p'))\ndef handler():\n    base = sys.argv[1]\n    show(base)\n", false},
		"in one line":              {"a.py", "import sys\nfrom flask import request\ndef handler():\n    open(sys.argv[1] + request.args.get('p'))\n", false},
		"one line, kept":           {"a.py", "import sys\nfrom flask import request\ndef handler():\n    p = sys.argv[1] + request.args.get('p')\n    open(p)\n", false},
		"read in a helper":         {"a.py", "import sys\ndef read(p):\n    return open(p).read()\nname = read(sys.argv[1])\nopen(name)\n", false},
		"own, by argparse":         {"a.py", "import argparse, os\nfrom pathlib import Path\np = argparse.ArgumentParser()\np.add_argument('--db')\nargs = p.parse_args()\nbase = os.path.abspath(args.db)\nopen(os.path.join(base, 'a.txt'))\nopen(Path(args.db))\n", true},
		"in one line, by name":     {"a.py", "import sys\nfrom flask import request\ndef handler():\n    open(sys.argv[1] + request.args['p'])\n", false},
		"mixed, or own":            {"a.py", "import sys\nfrom flask import request\ndef handler():\n    base = sys.argv[1]\n    name = request.args.get('p')\n    full = base + name\n    if name:\n        full = sys.argv[2]\n    open(full)\n", false},
		"given, or own":            {"a.py", "import sys\nfrom flask import request\ndef show(path):\n    if not path:\n        path = sys.argv[1]\n    open(path)\ndef handler():\n    show(request.args.get('p'))\n", false},
		"behind a request":         {"a.py", "import sys\nfrom flask import request\ndef handler():\n    v = request.args.get('p')\n    n = sys.argv[1]\n    print(open(v), open(n))\n", false},
		"behind it, in a helper":   {"a.py", "import sys\nfrom flask import request\ndef show(p):\n    open(p)\ndef handler():\n    v = request.args.get('p')\n    n = sys.argv[1]\n    print(show(v), show(n))\n", false},
		"behind a request, go":     {"a.go", "package main\n\nimport (\n\t\"net/http\"\n\t\"os\"\n)\n\nfunc h(w http.ResponseWriter, r *http.Request) {\n\tv := r.FormValue(\"p\")\n\tn := os.Args[1]\n\tuse(os.ReadFile(v), os.ReadFile(n))\n}\n", false},
		"a parameter, or fixed":    {"a.py", "import sys\ndef f(name):\n    base = sys.argv[1]\n    if not name:\n        name = 'a.txt'\n    open(base + name)\n", false},
		"what a table says":        {"a.py", "import sys\nfrom store import registry\ndef f():\n    n = sys.argv[1]\n    open(registry.resolve(n))\n", false},
		"what a table says, kept":  {"a.py", "import sys\nfrom store import registry\ndef f():\n    n = sys.argv[1]\n    p = registry.resolve(n)\n    open(p)\n", false},
		"own, by its own method":   {"a.py", "import sys\nfrom pathlib import Path\ndef f():\n    n = Path(sys.argv[1])\n    p = n.resolve()\n    open(p)\n", true},
		"own, by os.path":          {"a.py", "import os, sys\ndef f():\n    n = sys.argv[1]\n    open(os.path.abspath(n))\n", true},
		"own, go":                  {"a.go", "package main\n\nimport \"os\"\n\nfunc main() {\n\tp := os.Args[1]\n\tos.ReadFile(p)\n}\n", true},
		"in one line, go":          {"a.go", "package main\n\nimport (\n\t\"net/http\"\n\t\"os\"\n)\n\nfunc h(w http.ResponseWriter, r *http.Request) {\n\tos.ReadFile(os.Args[1] + r.FormValue(\"p\"))\n}\n", false},
		"what the file says":       {"a.py", "import sys\np = sys.argv[1]\ninner = open(p).read()\nopen(inner)\n", false},
		"helper picks one":         {"a.py", "import sys\nfrom flask import request\ndef pick(base, web):\n    if web:\n        return request.args.get('p')\n    return base\np = pick(sys.argv[1], True)\nopen(p)\n", false},
		"in one line, go, by name": {"a.go", "package main\n\nimport (\n\t\"net/http\"\n\t\"os\"\n)\n\nfunc h(w http.ResponseWriter, r *http.Request) {\n\tos.ReadFile(os.Args[1] + r.URL.Path)\n}\n", false},
		"beside an unknown name":   {"a.py", "import os, sys\ndef handler(z):\n    out = sys.argv[1]\n    for name in z.namelist():\n        open(os.path.join(out, name), 'wb')\n", false},
		"beside a field":           {"a.py", "import os, sys\ndef handler():\n    out = sys.argv[1]\n    open(os.path.join(out, cfg.name), 'wb')\n", false},
		"beside a parameter":       {"a.py", "import sys\ndef extract(name):\n    base = sys.argv[1]\n    open(base + name, 'wb')\n", false},
		"a helper without any":     {"a.py", "import sys\nfrom flask import request\ndef suffix():\n    if x:\n        return request.args.get('p')\n    return 'a'\nbase = sys.argv[1]\nopen(base + suffix())\n", false},
		"both own, in a helper":    {"a.py", "import sys\ndef show(base, name):\n    open(base + name)\na = sys.argv[1]\nb = sys.argv[2]\nshow(a, b)\n", true},
		"unknown the second time":  {"a.py", "import os, sys\ndef show(p):\n    open(p)\ndef all(base, z):\n    show(base)\n    for n in z.namelist():\n        show(base + n)\na = sys.argv[1]\nall(a, 1)\n", false},
		"beside a fixed name":      {"a.py", "import os, sys\nout = sys.argv[1]\nname = 'a.txt'\nopen(os.path.join(out, name), 'wb')\n", true},
		"unknown, in a helper":     {"a.py", "import os, sys\ndef put(out, z):\n    for name in z.namelist():\n        open(os.path.join(out, name), 'wb')\nout = sys.argv[1]\nput(out, sys.argv[2])\n", false},
		"unknown, by a helper":     {"a.py", "import os, sys\ndef full(out):\n    name = load()\n    return os.path.join(out, name)\np = full(sys.argv[1])\nopen(p)\n", false},
	} {
		t.Run(name, func(t *testing.T) {
			lang := lexctx.LangPython
			if tc.file == "a.go" {
				lang = lexctx.LangGo
			}
			own, found := true, false
			at := map[int]bool{}
			for _, f := range NewStructuralEngine(nil).AnalyzeFile(ExtractUnits(tc.file, lang, []byte(tc.src))) {
				if f.Sink.RuleID == "TAINT-004" {
					found = true
					if at[f.SinkLine] {
						t.Errorf("line %d is reported twice", f.SinkLine)
					}
					at[f.SinkLine] = true
					own = own && f.OwnInput
				}
			}
			if !found || own != tc.own {
				t.Errorf("found %v, own %v, want %v\n%s", found, own, tc.own, tc.src)
			}
		})
	}
}
