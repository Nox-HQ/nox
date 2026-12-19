package iso27001

import (
	"testing"

	"github.com/nox-hq/nox/core/findings"
)

// A finding may claim several weaknesses ("CWE-89, CWE-327"); the findings
// model splits the list on commas. A source selecting by CWE must find a
// finding that names one of its CWEs anywhere in that list, not only when the
// list is that one CWE.
func TestSourceMatchesACWEInAList(t *testing.T) {
	s := source{cwes: []string{"CWE-327"}}
	for _, c := range []struct {
		cwe  string
		want bool
	}{
		{"CWE-327", true},
		{"CWE-89, CWE-327", true},
		{"CWE-327;CWE-89", true},
		{"CWE-89", false},
		{"CWE-3270", false},
		{"", false},
	} {
		f := findings.Finding{RuleID: "TAINT-001", Metadata: map[string]string{"cwe": c.cwe}}
		if got := s.matches(f); got != c.want {
			t.Errorf("matches(cwe=%q) = %v, want %v", c.cwe, got, c.want)
		}
	}
}
