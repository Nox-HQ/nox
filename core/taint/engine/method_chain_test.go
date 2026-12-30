package engine

import (
	"slices"
	"strings"
	"testing"

	"github.com/nox-hq/nox/core/internal/workcount"
	"github.com/nox-hq/nox/core/lexctx"
	"github.com/nox-hq/nox/core/taint"
)

// methodChain is a function with one statement: first, then n calls, then last.
func methodChain(first string, n int, last string) []taint.Unit {
	return ExtractUnits("a.py", lexctx.LangPython, []byte("def h():\n    q = "+first+strings.Repeat(".a(1)", n)+last+"\n    os.system(q)\n"))
}

// #1525: every call of a chain was looked up under every ending of its name, so
// three times the chain was twenty-seven times the work. This counts the bytes of the keys
// that are looked up. Finding where a key may begin still reads each name in full, which is
// quadratic over a chain: 0.3 to 0.5 s for 8,000 calls.
func TestTheKeysOfALongMethodChainAreLinear(t *testing.T) {
	work := func(n int) int64 {
		units := methodChain("b", n, "")
		stop := workcount.Start()
		NewStructuralEngine(taint.MustDefault()).AnalyzeFile(units)
		return stop()[workcount.NameLookup]
	}
	short, long := work(100), work(300)
	if short == 0 || long > 4*short {
		t.Errorf("%d bytes looked up for 100 calls, %d for 300: want about three times", short, long)
	}
}

// Nothing the catalog holds is missed: wherever a source, a sink or a sanitizer
// stands in a long chain, the answer is that of trying every ending in full.
func TestALongChainIsLookedUpAsIfInFull(t *testing.T) {
	cat := taint.MustDefault()
	e := NewStructuralEngine(cat)
	everyEnding := func(chain string) (out []string) {
		for {
			out = append(out, chain)
			_, rest, more := strings.Cut(chain, ".")
			if !more {
				return out
			}
			chain = rest
		}
	}
	source := func(lang, chain string) string {
		for _, key := range everyEnding(chain) {
			if s, ok := cat.Source(lang, key); ok {
				return s.Call
			}
			for names := strings.Split(key, "."); len(names) > 2; {
				names = names[:len(names)-1]
				if s, ok := cat.Source(lang, strings.Join(names, ".")); ok {
					return s.Call
				}
			}
		}
		return ""
	}
	exact := func(chain string, hit func(key string) bool) string {
		for _, key := range everyEnding(chain) {
			if hit(key) {
				return key
			}
		}
		return ""
	}
	found := 0
	for _, lang := range []string{"python", "javascript", "java", "go"} {
		var calls []string
		for _, s := range cat.Sources(lang) {
			calls = append(calls, s.Call)
		}
		for _, s := range cat.Sinks(lang) {
			calls = append(calls, s.Call)
		}
		for _, call := range calls {
			for _, at := range []int{0, 1, 9, 20, 39, 40} {
				chain := strings.Repeat("zz.", at) + call + strings.Repeat(".zz", 40-at)
				want := source(lang, chain)
				got, _ := e.sourceForChain(lang, chain)
				if got.Call != want {
					t.Errorf("%s: %s after %d names: source %q, want %q", lang, call, at, got.Call, want)
				}
				isSink := func(key string) bool { _, ok := cat.IsSink(lang, key); return ok }
				wantSink, gotSink := exact(chain, isSink), ""
				for _, key := range suffixKeys(chain) {
					if isSink(key) {
						gotSink = key
						break
					}
				}
				if gotSink != wantSink {
					t.Errorf("%s: %s after %d names: sink %q, want %q", lang, call, at, gotSink, wantSink)
				}
				if want != "" {
					found++
				}
				if wantSink != "" {
					found++
				}
			}
		}
	}
	if found < 1000 {
		t.Errorf("only %d chains held something: the comparison says little", found)
	}
}

// What people write is looked up as before.
func TestSuffixKeysOfAShortChain(t *testing.T) {
	for chain, want := range map[string][]string{"a.b.c": {"a.b.c", "b.c", "c"}, "a": {"a"}, "": {""}, "a..b": {"a..b", ".b", "b"}} {
		if got := suffixKeys(chain); !slices.Equal(got, want) {
			t.Errorf("%q: %q, want %q", chain, got, want)
		}
	}
}
