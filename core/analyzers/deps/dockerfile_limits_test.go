package deps

import (
	"fmt"
	"strings"
	"testing"
)

// A Dockerfile over the size limit is not parsed, and says so.
func TestOversizedDockerfileIsNotRead(t *testing.T) {
	big := golangFrom + strings.Repeat("# padding\n", maxDockerfileBytes/10+1)
	r := scanPinned(t, []byte(big), golangBookwormStatus)
	if len(r.vulns) != 0 || !degradationMentions(r.deg, "byte limit for a Dockerfile", "NOT inventoried") {
		t.Errorf("oversized Dockerfile: %d findings, degradations %v", len(r.vulns), r.deg.Items())
	}
}

// 32k pins in one step: pins are indexed by binary, and dpkg's binaries by
// name, so this is linear (review of #1322 measured 2.4 s when it was not).
func BenchmarkManyPins(b *testing.B) {
	var df strings.Builder
	df.WriteString(golangFrom + "RUN apt-get install -y")
	for i := 0; i < 32000; i++ {
		fmt.Fprintf(&df, " pkg%d=1.0-%d", i, i)
	}
	df.WriteString(" libexpat1=2.5.0-1+deb12u6\n")
	for b.Loop() {
		_ = scanPinned(b, []byte(df.String()), golangBookwormStatus)
	}
}
