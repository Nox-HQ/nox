package loopbound

import (
	"math/rand/v2"
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/nox-hq/nox/core/lexctx"
)

// The slow versions are the definitions: a search of the file per name, and of
// every read per loop (#1407).
func slowZodCapped(s, name string) bool {
	return regexp.MustCompile(`\b` + regexp.QuoteMeta(name) + `\s*:\s*z\s*\.[^,}\n]*\.\s*(?:max|lte|lt)\s*\(`).MatchString(s)
}

func slowNamesOneOf(code string, names map[string]bool) bool {
	for src := range names {
		if regexp.MustCompile(`(?:^|[^\w$])\$?` + regexp.QuoteMeta(src) + `\b`).MatchString(code) {
			return true
		}
	}
	return false
}

func slowNearestBefore(s string, ts []taint, sink int) (best taint, found bool) {
	for _, t := range ts {
		if t.at >= sink || strings.Count(s[t.at:sink], "\n") > window {
			continue
		}
		if !found || t.at > best.at {
			best, found = t, true
		}
	}
	return best, found
}

// text strings random pieces together; the seed is fixed.
func text(r *rand.Rand, pieces []string, n int) string {
	var b strings.Builder
	for range n {
		b.WriteString(pieces[r.IntN(len(pieces))])
	}
	return b.String()
}

func TestNamesAreFoundAsASearchPerNameFindsThem(t *testing.T) {
	r := rand.New(rand.NewPCG(1407, 4))
	yes := map[bool]int{}
	for range 5000 {
		s := text(r, []string{"n", "m", "$", ": ", "z", ".", "z.number()", ".max(", ".\nlt(", ",", "}", "\n", " ", "n: z", "m: z."}, 14)
		capped := zodCapped(s)
		for _, name := range []string{"n", "m", "z"} {
			if got, want := capped[name], slowZodCapped(s, name); got != want {
				t.Fatalf("%q: %s capped = %v, want %v", s, name, got, want)
			}
			yes[capped[name]]++
		}
		code := text(r, []string{"n", "m", "k", " ", "(", "+", ".", " $"}, 5)
		names := map[string]bool{"n": true, "nm": true}
		if got, want := namesOneOf(code, names), slowNamesOneOf(code, names); got != want {
			t.Fatalf("%q uses one of the names = %v, want %v", code, got, want)
		}
	}
	if yes[true] < 300 {
		t.Errorf("only %d fields capped: the texts are too thin", yes[true])
	}
}

func TestNearestBeforeIsTheNearestOfAll(t *testing.T) {
	r := rand.New(rand.NewPCG(1407, 5))
	for range 5000 {
		s := text(r, []string{"\n", "\n", "a", "b c"}, 4*window)
		var ts []taint
		for i := range r.IntN(5) {
			ts = append(ts, taint{at: r.IntN(len(s)) / 3 * 3, end: i})
		}
		sort.SliceStable(ts, func(i, j int) bool { return ts[i].at < ts[j].at })
		sink := r.IntN(len(s))
		got, ok := nearestBefore(s, ts, sink)
		want, wantOK := slowNearestBefore(s, ts, sink)
		if got != want || ok != wantOK {
			t.Fatalf("%v before %d: %v %v, want %v %v", ts, sink, got, ok, want, wantOK)
		}
	}
}

// A name read twice, first by a conversion of another name: the loop goes with
// the read nearest to it, though conversions are collected after plain reads.
func TestLoopGoesWithTheNearestRead(t *testing.T) {
	src := "app.get('/a', (req, res) => {\n  const raw = req.query.raw;\n  const n = parseInt(raw);\n" + strings.Repeat("  work();\n", 2*window) +
		"  const n = req.query.n;\n  for (let i = 0; i < n; i++) { work(); }\n});\n"
	if got := ScanFile("routes/a.ts", lexctx.LangJavaScript, []byte(src)); len(got) != 1 || got[0].Location.StartLine != 5+2*window {
		t.Errorf("findings = %v, want one at the loop", got)
	}
}
