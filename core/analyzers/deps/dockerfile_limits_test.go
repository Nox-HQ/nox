package deps

import (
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
