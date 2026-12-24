package depimports

import (
	"fmt"
	"math/rand/v2"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/nox-hq/nox/core/internal/workcount"
)

// slowPlaces and slowPatterns search the file for one name. They are plain to
// follow and too slow for a file full of imports, so they are the yardstick.
func slowPlaces(m, name string, skip [][2]int) []int {
	var out []int
	for _, at := range identOccurrences(m, name) {
		if !inSpans(skip, at) {
			out = append(out, at)
		}
	}
	return out
}

func slowPatterns(m, name string) [][2]int {
	re := regexp.MustCompile(`(?:^|[^\w$.])(\{[^{}]*\})\s*=\s*` + regexp.QuoteMeta(name) + `(?:[^\w$]|$)`)
	var out [][2]int
	for from := 0; ; {
		loc := re.FindStringSubmatchIndex(m[from:])
		if loc == nil {
			return out
		}
		out = append(out, [2]int{from + loc[2], from + loc[3]})
		from += loc[3] // what stands behind the name may begin the next pattern
	}
}

// identOccurrences finds name as a whole identifier that is not a property of
// something else.
func identOccurrences(m, name string) []int {
	var out []int
	for from := 0; ; {
		i := strings.Index(m[from:], name)
		if i < 0 {
			return out
		}
		at := from + i
		from = at + len(name)
		if at > 0 && (isIdentByte(m[at-1]) || m[at-1] == '.') {
			continue
		}
		if at+len(name) < len(m) && isIdentByte(m[at+len(name)]) {
			continue
		}
		out = append(out, at)
	}
}

func inSpans(spans [][2]int, off int) bool {
	for _, s := range spans {
		if off >= s[0] && off < s[1] {
			return true
		}
	}
	return false
}

func TestNamesMatchSearching(t *testing.T) {
	parts := []string{"a", "b", "ab", "$a", "a$", "_a", ".", "?.", " ", " ", "\n", "(", "{", "}", "{ a }", "{a, b}", "{ a } = b", "{b}=a", "=", " = ", ",", ";", "1"}
	r := rand.New(rand.NewPCG(1, 2)) //nolint:gosec // the same texts in every run
	asked := map[string]bool{"a": true, "b": true, "ab": true, "$a": true, "a$": true, "_a": true}
	found, patterns := 0, 0
	for range 20_000 {
		var b strings.Builder
		for range r.IntN(25) {
			b.WriteString(parts[r.IntN(len(parts))])
		}
		m := b.String()
		var skip [][2]int
		for range r.IntN(4) {
			from := r.IntN(len(m) + 1)
			skip = append(skip, [2]int{from, from + r.IntN(8)})
		}
		places, unpacked := placesOf(asked, m, skip), destructured(m)
		for _, name := range []string{"a", "b", "ab", "$a", "a$", "_a"} {
			if got, want := places[name], slowPlaces(m, name, skip); !slices.Equal(got, want) {
				t.Fatalf("%s in %q without %v: got %v, want %v", name, m, skip, got, want)
			}
			want := slowPatterns(m, name)
			if got := unpacked[name]; !slices.Equal(got, want) {
				t.Fatalf("patterns of %s in %q: got %v, want %v", name, m, got, want)
			}
			found, patterns = found+len(places[name]), patterns+len(want)
		}
	}
	if found < 10_000 || patterns < 5_000 {
		t.Errorf("compared only %d places and %d patterns", found, patterns)
	}
}

// A file four times as long may take four times the work, not sixteen times.
func TestUsesWorkIsLinear(t *testing.T) {
	for _, tc := range []struct{ name, path, line string }{
		{"python, many imports", "a.py", "import mod%d\nmod%[1]d.run()\n"},
		{"python, one import", "a.py", "import mod\nmod.run()\n"},
		{"python, from", "a.py", "from mod%d import run%[1]d\nrun%[1]d()\n"},
		{"js, many imports", "a.js", "import * as m%d from 'mod%[1]d';\nconst { run } = m%[1]d;\n"},
		{"js, one import", "a.js", "const m = require('mod');\nm.run();\n"},
	} {
		work := func(lines int) (int64, *Index) {
			var b strings.Builder
			for i := range lines {
				if strings.Contains(tc.line, "%") {
					fmt.Fprintf(&b, tc.line, i)
				} else {
					b.WriteString(tc.line)
				}
			}
			ix := &Index{}
			stop := workcount.Start()
			if strings.HasSuffix(tc.path, ".py") {
				ix.addPyUses(tc.path, []byte(b.String()))
			} else {
				ix.addJSUses(tc.path, []byte(b.String()))
			}
			return stop()[workcount.UseScan], ix
		}
		small, _ := work(200)
		large, ix := work(800)
		if len(ix.pyUses)+len(ix.jsUses) == 0 {
			t.Errorf("%s: no use found", tc.name)
		}
		if small == 0 || large > 5*small {
			t.Errorf("%s: work grew from %d to %d", tc.name, small, large)
		}
	}
}

// A module is still read as a whole when a named import follows it.
func TestWholeModuleBesideNamedImport(t *testing.T) {
	ix := &Index{}
	ix.addJSUses("a.js", []byte("import * as mod from 'mod';\nconst { x } = require('other');\nconst { run } = mod;\nx();\n"))
	if _, ok := ix.JSSymbolUse("mod", "run"); !ok {
		t.Error("the use of run is missing")
	}
	if _, ok := ix.JSSymbolUse("other", "x"); !ok {
		t.Error("the use of x is missing")
	}
}

// Two patterns with no space between them are both read. The search per name
// took the comma for the end of the first one and overlooked the second.
func TestPatternsWithoutSpace(t *testing.T) {
	ix := &Index{}
	ix.addJSUses("a.js", []byte("import * as mod from 'mod';\nlet a,b;({a}=mod,{b}=mod);\n"))
	for _, name := range []string{"a", "b"} {
		if _, ok := ix.JSSymbolUse("mod", name); !ok {
			t.Errorf("the use of %s is missing", name)
		}
	}
}
