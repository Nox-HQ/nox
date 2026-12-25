package hardening

import (
	"math/rand/v2"
	"regexp"
	"strings"
	"testing"
)

var slowCalleeRe = regexp.MustCompile(`([\w.]+)\s*$`)

// slowCallee is the definition: it walks back from off each time (#1407).
func slowCallee(code string, off int) (string, bool) {
	depth := 0
	for i := off - 1; i >= 0; i-- {
		switch code[i] {
		case ')', ']', '}':
			depth++
		case '[', '{':
			if depth == 0 {
				return "", false
			}
			depth--
		case '(':
			if depth > 0 {
				depth--
				continue
			}
			m := slowCalleeRe.FindStringSubmatch(code[:i])
			if m == nil {
				return "", false
			}
			return m[1], true
		}
	}
	return "", false
}

// text strings random pieces together; the seed is fixed.
func text(r *rand.Rand, pieces []string, n int) string {
	var b strings.Builder
	for range n {
		b.WriteString(pieces[r.IntN(len(pieces))])
	}
	return b.String()
}

func TestCalleesFindWhatWalkingBackFinds(t *testing.T) {
	r := rand.New(rand.NewPCG(1407, 1))
	named := 0
	for range 5000 {
		code := text(r, []string{"(", "(", ")", "[", "]", "{", "}", "a.get", "s_1", " ", "\n", ",", "+", "\v", "é"}, 25)
		c := callees{code: code}
		for off := 0; off <= len(code); off += 1 + r.IntN(4) {
			got, ok := c.enclosing(off)
			want, wantOK := slowCallee(code, off)
			if got != want || ok != wantOK {
				t.Fatalf("%q at %d: %q %v, want %q %v", code, off, got, ok, want, wantOK)
			}
			if ok {
				named++
			}
		}
	}
	if named < 1000 {
		t.Errorf("only %d places inside a call: the texts are too thin", named)
	}
}
