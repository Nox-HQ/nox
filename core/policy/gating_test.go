package policy

import (
	"slices"
	"testing"

	"github.com/nox-hq/nox/core/findings"
)

// Gating names the findings a failed policy failed on: a report that shows only
// those must not leave one out, nor add one that did not matter.
func TestEvaluate_Gating(t *testing.T) {
	f := func(id string, sev findings.Severity, st findings.Status) findings.Finding {
		return findings.Finding{RuleID: id, Severity: sev, Status: st}
	}
	all := []findings.Finding{
		f("high", findings.SeverityHigh, ""),
		f("medium", findings.SeverityMedium, ""),
		f("info", findings.SeverityInfo, ""),
		f("odd", findings.Severity("Critical"), ""),
		f("old-high", findings.SeverityHigh, findings.StatusBaselined),
		f("old-info", findings.SeverityInfo, findings.StatusBaselined),
		f("waived", findings.SeverityHigh, findings.StatusSuppressed),
	}
	for _, tc := range []struct {
		name string
		cfg  Config
		in   []findings.Finding
		want []string
	}{
		{"fail_on high", Config{FailOn: findings.SeverityHigh}, all, []string{"high", "odd"}},
		{"no threshold", Config{}, all, []string{"high", "medium", "info", "odd"}},
		{"within its budget", Config{FailOn: findings.SeverityMedium, Budget: map[findings.Severity]int{findings.SeverityMedium: 1}}, all, []string{"high", "odd"}},
		{"strict baseline", Config{FailOn: findings.SeverityHigh, BaselineMode: BaselineModeStrict}, all, []string{"high", "odd", "old-high"}},
		{"strict baseline, no threshold", Config{BaselineMode: BaselineModeStrict}, all[4:], []string{"old-high", "old-info"}},
		{"passed", Config{FailOn: findings.SeverityHigh}, all[1:3], nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := Evaluate(tc.cfg, tc.in)
			var got []string
			for i := range r.Gating {
				got = append(got, r.Gating[i].RuleID)
			}
			if !slices.Equal(got, tc.want) {
				t.Errorf("Gating = %v, want %v", got, tc.want)
			}
			if r.Pass != (len(r.Gating) == 0) {
				t.Errorf("Pass = %v with %d gating findings", r.Pass, len(r.Gating))
			}
		})
	}
}
