package engine

import (
	"strings"
	"testing"

	"github.com/nox-hq/nox/core/internal/workcount"
	"github.com/nox-hq/nox/core/lexctx"
)

// Many copy loops in one function must not cost them times the file: the lines
// are counted once and the statements are written once.
func TestManyCopyLoopsAreReadOnce(t *testing.T) {
	work := func(n int) int64 {
		content := []byte("function f(s, d) {\n" + strings.Repeat("  for (const k in s) { d[k] = s[k] }\n", n) + "}\n")
		drafts := extractUnits(lexctx.LangJavaScript, content)
		stop := workcount.Start()
		jsCopyLoops(drafts, content)
		read := stop()[workcount.Rescan]
		added := 0
		for i := range drafts {
			for _, st := range drafts[i].stmts {
				if st.adds {
					added++
				}
			}
		}
		if added != n {
			t.Fatalf("copies read: %d, want %d", added, n)
		}
		return read
	}
	short, long := work(1_000), work(4_000)
	if short == 0 || long > 5*short {
		t.Errorf("%d units of work for 1,000 loops, %d for 4,000: want about four times", short, long)
	}
}
