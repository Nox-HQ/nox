package engine

import (
	"fmt"
	"maps"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"
)

// passedItself reads the arguments once for all names. The version that read
// them once per name stays here as the yardstick.
func TestPassedItselfAgreesWithOneNameAtATime(t *testing.T) {
	rng := rand.New(rand.NewPCG(1, 413)) //nolint:gosec // a fixed seed, so a failure repeats
	words := []string{"a", "b", "ab", "é", "(", "(", ")", ")", ".", ",", " + ", "f(", "x.g(", "String.valueOf(", "fmt.Sprint(", "\"a\""}
	text := func() string {
		var b strings.Builder
		for range rng.IntN(12) {
			b.WriteString(words[rng.IntN(len(words))])
		}
		return b.String()
	}
	clean := map[string]bool{"a": true, "b": true, "ab": true}
	seen := map[string]int{}
	for range 50000 {
		info := sinkArgDraft{positionalArgs: []string{text(), text()}, goArgs: []string{text()}, keywordArgs: map[string]string{"k": text()}}
		want := map[string]bool{}
		for name := range clean {
			if passedItselfOne(info, name) {
				want[name] = true
			}
		}
		if got := passedItself(info, clean); !maps.Equal(got, want) {
			t.Fatalf("%+v: got %v, want %v", info, got, want)
		}
		seen[fmt.Sprint(len(want))]++
	}
	for _, n := range []string{"0", "1", "2", "3"} {
		if seen[n] < 100 {
			t.Errorf("only %d texts pass %s names: %v", seen[n], n, seen)
		}
	}
}

func passedItselfOne(info sinkArgDraft, name string) bool {
	found := false
	for _, arg := range slices.Concat(slices.Collect(maps.Values(info.keywordArgs)), info.positionalArgs, info.goArgs) {
		here, passed := namedIn(arg, name)
		if passed {
			return false
		}
		found = found || here
	}
	return found
}

// namedIn reports whether arg names the value, and whether it hands it to
// another call, whose result is then what arg holds.
func namedIn(arg, name string) (here, passed bool) {
	var calls []bool // for each open parenthesis, whether it is such a call
	for i := 0; i < len(arg); i++ {
		switch c := arg[i]; {
		case c == '(':
			start := i
			for start > 0 && (isIdentByte(arg[start-1]) || arg[start-1] == '.') {
				start--
			}
			callee := arg[start:i]
			calls = append(calls, callee != "" && !writesOut[callee])
		case c == ')' && len(calls) > 0:
			calls = calls[:len(calls)-1]
		case isIdentByte(c):
			end := i
			for end < len(arg) && isIdentByte(arg[end]) {
				end++
			}
			if arg[i:end] == name {
				here, passed = true, passed || slices.Contains(calls, true)
			}
			i = end - 1
		}
	}
	return here, passed
}
