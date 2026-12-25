package engine

import (
	"fmt"
	"maps"
	"math/rand/v2"
	"strings"
	"testing"

	"github.com/nox-hq/nox/core/lexctx"
)

// All names are read in one walk. Each must get the answer it gets alone.
func TestPassedItselfReadsNamesIndependently(t *testing.T) {
	rng := rand.New(rand.NewPCG(1, 413)) //nolint:gosec // a fixed seed, so a failure repeats
	words := []string{"a", "b", "ab", "é", "(", "(", ")", ")", "[", "]", "{", "}", ".", ",", " + ", " ", "?.", "!!", "f(", "x.g(", ".toString()", ".toChar()",
		"String.valueOf(", `String.format("%d", `, `"%c"`, `"a"`, `"${a}"`, `"$b"`, `")"`, "\n", "(char)"}
	clean := map[string]bool{"a": true, "b": true, "ab": true}
	seen := map[string]int{}
	for range 100000 {
		var b strings.Builder
		for range rng.IntN(9) {
			b.WriteString(words[rng.IntN(len(words))])
			if rng.IntN(3) > 0 {
				b.WriteString(" + ")
			}
		}
		raw := b.String()
		code := blankLiterals(raw)
		want := map[string]bool{}
		for name := range clean {
			one, _, _ := passedItself(false, code, raw, map[string]bool{name: true})
			maps.Copy(want, one)
		}
		got, _, _ := passedItself(false, code, raw, clean)
		if len(got) != len(want) || len(want) > 0 && !maps.Equal(got, want) {
			t.Fatalf("%q: got %v, want %v", raw, got, want)
		}
		seen[fmt.Sprint(len(want))]++
	}
	for _, n := range []string{"0", "1", "2", "3"} {
		if seen[n] < 20 {
			t.Errorf("only %d texts pass %s names: %v", seen[n], n, seen)
		}
	}
}

// The text of a Go call's arguments holds that of every call in them, so it is made
// only where a name counts as a number (#1413).
func TestGoArgumentsRenderedOnlyForNumbers(t *testing.T) {
	src := func(typ string) []byte {
		const deep = 200
		return []byte("package a\n\nfunc run(n " + typ + ", s string) {\n\tf(" + strings.Repeat("g(", deep) + "s" + strings.Repeat(")", deep) + ")\n\tos.ReadFile(fmt.Sprint(n))\n}\n")
	}
	size := func(typ string) (n int) {
		for _, u := range extractUnitsAt("a.go", lexctx.LangGo, src(typ)) {
			for i := range u.stmts {
				for _, info := range u.stmts[i].sinkArgs {
					n += len(info.argsRaw)
				}
			}
		}
		return n
	}
	if got := size("string"); got != 0 {
		t.Errorf("%d bytes for a function without a number", got)
	}
	if got := size("int"); got == 0 || got > 100 {
		t.Errorf("%d bytes, want those of the calls that are given the number", got)
	}
}
