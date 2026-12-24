package authz

import (
	"math/rand/v2"
	"strings"
	"testing"
)

// slowRubyDef is the definition: it reads the file up to at each time (#1407).
func slowRubyDef(view string, at int) (name string, end int, ok bool) {
	ms := cvRbDefRe.FindAllStringSubmatchIndex(view[:at], -1)
	if len(ms) == 0 {
		return "", 0, false
	}
	m := ms[len(ms)-1]
	indent := m[3] - m[2]
	for pos := m[1]; pos < len(view); {
		nl := strings.IndexByte(view[pos:], '\n')
		if nl < 0 {
			break
		}
		pos += nl + 1
		lineEnd := strings.IndexByte(view[pos:], '\n')
		if lineEnd < 0 {
			lineEnd = len(view) - pos
		}
		line := view[pos : pos+lineEnd]
		if strings.HasPrefix(strings.TrimSpace(line), "end") && leadingSpace(line) == indent {
			if pos > at {
				return view[m[4]:m[5]], pos, true
			}
			return "", 0, false
		}
	}
	return view[m[4]:m[5]], len(view), true
}

func TestRubyDefFindsWhatReadingUpToThePlaceFinds(t *testing.T) {
	r := rand.New(rand.NewPCG(1407, 2))
	pieces := []string{"def a\n", "def self.b?(x)\n", "  def c\n", "end\n", "  end\n", "x = 1\n", "  y\n", "\n", "ending\n", "def ", "end"}
	inside := 0
	for range 5000 {
		var b strings.Builder
		for range 12 {
			b.WriteString(pieces[r.IntN(len(pieces))])
		}
		s := &cvScan{view: b.String()}
		for at := range len(s.view) + 1 {
			if inDefLine(s.view, at) {
				continue // no caller asks about a place in the name of a def
			}
			name, end, ok := s.rubyDef(at)
			wantName, wantEnd, wantOK := slowRubyDef(s.view, at)
			if name != wantName || end != wantEnd || ok != wantOK {
				t.Fatalf("%q at %d: %q %d %v, want %q %d %v", s.view, at, name, end, ok, wantName, wantEnd, wantOK)
			}
			if ok {
				inside++
			}
		}
	}
	if inside < 1000 {
		t.Errorf("only %d places inside a def: the texts are too thin", inside)
	}
}

func inDefLine(view string, at int) bool {
	for _, m := range cvRbDefRe.FindAllStringIndex(view, -1) {
		if m[0] < at && at < m[1] {
			return true
		}
	}
	return false
}
