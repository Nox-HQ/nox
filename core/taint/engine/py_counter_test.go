package engine

import (
	"slices"
	"testing"

	"github.com/nox-hq/nox/core/lexctx"
)

// What Python's enumerate counts with is a number; what it counts is not (#1521). A file can
// have an enumerate of its own, which gives back anything.
func TestCounterOfEnumerate(t *testing.T) {
	const loop = "for n, x in enumerate(v):\n        os.system('ls %s' % n)"
	for _, c := range []struct {
		before, body string
		want         bool
	}{
		{"", loop, false},
		{"", "for n, x in enumerate(v.split(','), 1):\n        os.system(str(n))", false},
		{"", "for n, (x, y) in enumerate(zip(v, w)):\n        os.system(n)", false},
		{"", "for (n, x) in enumerate(v):\n        os.system(n)", false},
		{"def run(d):\n    c = ['tool', d]\n    return subprocess.run(c, check=False)", "for n, x in enumerate(v, 1):\n        run(f'out/{n}')", false},
		{"def all_of(a):\n    return list(enumerate(a))", loop, false},

		{"", "for n, x in enumerate(v):\n        os.system(x)", true},
		{"", "for n, (x, y) in enumerate(v):\n        os.system(y)", true},
		{"", "for pair in enumerate(v):\n        os.system('ls %s' % pair)", true},
		{"", "for *n, x in enumerate(v):\n        os.system(n)", true},
		{"", "for (n, a), x in enumerate(v):\n        os.system(n)", true},
		{"", "for n, x in enumerate(v):\n        n = x\n        os.system(n)", true},
		{"", "n = v\n    for n, x in enumerate(w):\n        pass\n    os.system(n)", true},
		{"", "for n, x in zip(v, enumerate(v)):\n        os.system(n)", true},
		{"", "for n, x in enumerate(v) or v:\n        os.system(n)", true},
		{"", "for n, x in enumerate(v)[0], v:\n        os.system(n)", true},
		{"", "for n, x in tools.enumerate(v):\n        os.system(n)", true},
		{"", "for n, x in v.items():\n        os.system(n)", true},
		{"def enumerate(a):\n    return a", loop, true},
		{"class enumerate(list):\n    pass", loop, true},
		{"def enumerate[T](a: T):\n    return a", loop, true},
		{"enumerate = zip", loop, true},
		{"from tools import enumerate", loop, true},
		{"from tools import pairs as enumerate", loop, true},
		{"from tools import *", loop, true},
		{"for enumerate in w: pass", loop, true},
		{"globals()['enumerate'] = zip", loop, true},
		{"def f(a, enumerate=zip):\n    pass", loop, true},
	} {
		src := "import os, subprocess\nfrom flask import request\n\n" + c.before + "\n\ndef h(w):\n    v = request.args['v']\n    " + c.body + "\n"
		if got := slices.Contains(analyzeRuleIDs(t, "a.py", lexctx.LangPython, src), "TAINT-002"); got != c.want {
			t.Errorf("reported = %v, want %v\n%s\n%s", got, c.want, c.before, c.body)
		}
	}
}
