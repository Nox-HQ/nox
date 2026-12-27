package engine

import (
	"fmt"
	"strings"
	"testing"

	"github.com/nox-hq/nox/core/lexctx"
)

const checkedPath = "    real = os.path.realpath(p)\n    if os.path.commonpath([real, '/srv']) != '/srv':\n        raise SystemExit('outside')\n    return real\n"

// f returns its own check, or what a chain of n functions further down returns.
func chainedHelper(n int, end string) string {
	var b strings.Builder
	b.WriteString("def f(p, strict):\n    if not strict:\n        out = s1(p)\n        return out\n" + checkedPath)
	for i := 1; i < n; i++ {
		fmt.Fprintf(&b, "\ndef s%d(p):\n    t = s%d(p)\n    return t\n", i, i+1)
	}
	fmt.Fprintf(&b, "\ndef s%d(p):\n%s", n, end)
	return b.String()
}

const rawEnd = "    t = p\n    return t\n"

// Refinement stops after a fixed number of rounds. A function whose answer has not
// settled by then is not taken for a check, nor is one that calls it (#1408).
func TestAnUnsettledHelperClearsNothing(t *testing.T) {
	const use = "\ndef main(strict):\n    p = request.args.get('p')\n    open(f(p, strict))\n"
	const other = "\ndef main(strict):\n    p = request.args.get('p')\n    open(own(p))\n\ndef own(p):\n" + checkedPath
	const inner = "def main(strict):\n    p = request.args.get('p')\n    deep(p, strict)\n\ndef deep(p, strict):\n    outer(p, strict)\n\ndef outer(p, strict):\n    path = f(p, strict)\n    open(path)\n\n"
	for _, tc := range []struct {
		name, src string
		want      bool
	}{
		{"short chain, raw", chainedHelper(3, rawEnd) + use, true},
		{"short chain, checked", chainedHelper(3, checkedPath) + use, false},
		{"one below the bound, checked", chainedHelper(maxFixpointIterations-2, checkedPath) + use, false},
		{"at the bound, raw", chainedHelper(maxFixpointIterations, rawEnd) + use, true},
		{"far beyond the bound, raw", chainedHelper(3*maxFixpointIterations, rawEnd) + use, true},
		{"beyond the bound, opened in a caller further up", inner + chainedHelper(maxFixpointIterations+20, rawEnd), true},
		{"beyond the bound, a check that calls none of them", chainedHelper(maxFixpointIterations+20, rawEnd) + other, false},
		{"two of one name, the last checks", "def f(p, strict):\n    return None\n\ndef f(p, strict):\n" + checkedPath + use, false},
		{"two of one name, the last is raw", "def f(p, strict):\n" + checkedPath + "\ndef f(p, strict):\n    return p\n" + use, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			flows := NewStructuralEngine(nil).AnalyzeFile(ExtractUnits("a.py", lexctx.LangPython, []byte(tc.src)))
			if (len(flows) > 0) != tc.want {
				t.Errorf("reported = %v, want %v", len(flows) > 0, tc.want)
			}
		})
	}
}

// The same with every function in a file of its own: a raw value is found however
// long the chain, a checked one is accepted as far as the rounds reach.
func TestAHelperChainAcrossFiles(t *testing.T) {
	file := func(i int, reversed bool) string {
		if reversed {
			i = 50 - i
		}
		return fmt.Sprintf("m%02d.py", i)
	}
	for _, tc := range []struct {
		n    int
		end  string
		want bool
	}{{1, rawEnd, true}, {3, rawEnd, true}, {8, rawEnd, true}, {1, checkedPath, false}, {3, checkedPath, false}} {
		for _, reversed := range []bool{false, true} {
			t.Run(fmt.Sprintf("%d files, raw %v, reversed %v", tc.n, tc.want, reversed), func(t *testing.T) {
				var files []CrossFile
				add := func(src, callee string) {
					i := len(files)
					cf := CrossFile{Path: file(i, reversed), Units: ExtractUnits(file(i, reversed), lexctx.LangPython, []byte(src)), Callees: map[string]CalleeRef{}}
					if callee != "" {
						cf.Callees[callee] = CalleeRef{File: file(i+1, reversed), Func: callee}
					}
					files = append(files, cf)
				}
				add("def main():\n    p = request.args.get('p')\n    g(p, 1)\n", "g")
				add("def f(p, strict):\n    if not strict:\n        out = s1(p)\n        return out\n"+checkedPath+"\ndef g(p, strict):\n    path = f(p, strict)\n    open(path)\n", "s1")
				for i := 1; i < tc.n; i++ {
					add(fmt.Sprintf("def s%d(p):\n    t = s%d(p)\n    return t\n", i, i+1), fmt.Sprintf("s%d", i+1))
				}
				add(fmt.Sprintf("def s%d(p):\n%s", tc.n, tc.end), "")
				flows, _ := NewStructuralEngine(nil).AnalyzeCrossFile(files)
				if got := len(flows) > 0; got != tc.want {
					t.Errorf("reported = %v, want %v", got, tc.want)
				}
			})
		}
	}
}
