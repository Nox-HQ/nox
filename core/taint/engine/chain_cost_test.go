package engine

import (
	"fmt"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/nox-hq/nox/core/lexctx"
	"github.com/nox-hq/nox/core/taint"
)

// callingChain is n functions, each with a sink of its own, that call the next twice.
func callingChain(n int, last string) []taint.Unit {
	var b strings.Builder
	b.WriteString("package a\n\n")
	for i := range n {
		fmt.Fprintf(&b, "func f%d(a string) {\n\tos.ReadFile(a)\n\tf%d(a)\n\tf%d(a)\n}\n\n", i, i+1, i+1)
	}
	b.WriteString(last)
	return ExtractUnits("a.go", lexctx.LangGo, []byte(b.String()))
}

// A summary shares the way to a sink with the function it calls: written out in every
// round, a chain of calls took most of a minute.
func TestLongCallChainIsCheap(t *testing.T) {
	e := NewStructuralEngine(taint.MustDefault())
	units := callingChain(150, "")
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	e.AnalyzeFile(units)
	runtime.ReadMemStats(&after)
	perUnit := (after.TotalAlloc - before.TotalAlloc) / uint64(len(units))
	t.Logf("%d KB for each function", perUnit>>10)
	if perUnit > 1500<<10 {
		t.Errorf("%d KB for each function, want at most 1500", perUnit>>10)
	}
}

// The sinks a summary holds end 64 calls away; those nearer are all found.
func TestCallChainReach(t *testing.T) {
	e := NewStructuralEngine(taint.MustDefault())
	units := callingChain(80, "func h(w http.ResponseWriter, r *http.Request) {\n\tf0(r.FormValue(\"p\"))\n}\n")
	got := map[string]bool{}
	for _, f := range e.AnalyzeFile(units) {
		got[f.FuncName] = true
	}
	for i := range 64 {
		if !got[fmt.Sprint("f", i)] {
			t.Errorf("nothing reported in f%d", i)
		}
	}
}

// What is reported still carries its whole way.
func TestCallChainIsWrittenOut(t *testing.T) {
	e := NewStructuralEngine(taint.MustDefault())
	units := callingChain(4, "func f4(a string) {\n\tos.Remove(a)\n}\n\nfunc h(w http.ResponseWriter, r *http.Request) {\n\tf0(r.FormValue(\"p\"))\n}\n")
	for _, f := range e.AnalyzeFile(units) {
		if f.FuncName != "f4" {
			continue
		}
		if !slices.Equal(f.Via, []string{"f0", "f1", "f2", "f3", "f4"}) || len(f.Path) != 5 || f.Path[0].Func != "h" || f.Path[4].Func != "f3" {
			t.Errorf("via %v, path %v", f.Via, f.Path)
		}
		return
	}
	t.Error("nothing reported in f4")
}
