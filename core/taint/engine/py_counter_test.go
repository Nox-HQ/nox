package engine

import (
	"strings"
	"testing"

	"github.com/nox-hq/nox/core/lexctx"
)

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
