package engine

import (
	"fmt"
	"strings"
	"testing"

	"github.com/nox-hq/nox/core/internal/workcount"
	"github.com/nox-hq/nox/core/lexctx"
)

// linear fails when four times the input is more than five times the work.
func linear(t *testing.T, what string, n int, work func(n int) int64) {
	t.Helper()
	short, long := work(n), work(4*n)
	if short == 0 || long > 5*short {
		t.Errorf("%s: %d units of work for %d, %d for %d", what, short, n, long, 4*n)
	}
}

func counted(do func()) int64 {
	stop := workcount.Start()
	do()
	return stop()[workcount.Rescan]
}

// A file controls how many merges an expression holds, how deep its spreads
// nest and how many names a pattern binds.
func TestTheCopyFormsAreLinear(t *testing.T) {
	linear(t, "merges in one expression", 500, func(n int) int64 {
		e := "f(" + strings.Repeat("Object.assign({}, a, b), ", n) + "c)"
		want := "f(" + strings.Repeat("{ ...a, ...b }, ", n) + "c)"
		return counted(func() {
			if got := mergeAsSpread(e); got != want {
				t.Fatalf("merged: %.80s", got)
			}
		})
	})
	linear(t, "spreads inside spreads", 500, func(n int) int64 {
		e := strings.Repeat("{ ...", n) + "a" + strings.Repeat(" }", n)
		return counted(func() { spreadParts(e) })
	})
	linear(t, "names of one pattern", 500, func(n int) int64 {
		var names []string
		for i := range n {
			names = append(names, fmt.Sprintf("n%d", i))
		}
		src := []byte("function f(req) {\n  const { " + strings.Join(names, ", ") + " } = req.body;\n}\n")
		return counted(func() { extractUnits(lexctx.LangJavaScript, src) })
	})
}

// A merge is read the same way wherever it stands.
func TestMergeAsSpread(t *testing.T) {
	for in, want := range map[string]string{
		"Object.assign({}, a, b)":                      "{ ...a, ...b }",
		"Object.assign( {} , req.body )":               "{ ...req.body }",
		"Object.assign(Object.assign({}, a), f(b, c))": "{ ...{ ...a }, ...f(b, c) }",
		"x(Object.assign(a, b)) + y":                   "x({ ...a, ...b }) + y",
		"Object.assign(a, b":                           "Object.assign(a, b",
	} {
		if got := mergeAsSpread(in); got != want {
			t.Errorf("%s: %s, want %s", in, got, want)
		}
	}
}
