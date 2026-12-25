package engine

import (
	"fmt"
	"maps"
	"math/rand/v2"
	"strings"
	"testing"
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
			one, _ := passedItself(false, code, raw, map[string]bool{name: true})
			maps.Copy(want, one)
		}
		got, _ := passedItself(false, code, raw, clean)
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
