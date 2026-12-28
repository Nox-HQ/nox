package engine

import (
	"slices"
	"strings"
	"testing"

	"github.com/nox-hq/nox/internal/testenv"
)

// Parameters that wait for the end of their brackets are not looked at again and again.
func TestManyWaitingParameters(t *testing.T) {
	testenv.Linear(t, 1000, func(n int) func() {
		code := []byte("class A { void f(" + strings.Repeat("RestTemplate r, ", n) + "(" + strings.Repeat("; ", n) + strings.Repeat("a = b ", n))
		var declared []declaredName
		for at := range len(code) {
			if code[at] == 'r' && code[at+1] == ',' {
				declared = append(declared, declaredName{name: "r", kind: "rest", at: at})
			}
		}
		return func() { scopesOf(code, slices.Clone(declared)) }
	})
}
