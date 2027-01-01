package taintflow

import (
	"context"
	"strings"
	"testing"

	"github.com/nox-hq/nox/core/discovery"
)

// The finding and its rule say what is certain: the client chooses what
// selects records. Neither speaks of an injection or a sanitizer.
func TestCallerFilterSaysWhatIsCertain(t *testing.T) {
	art := writeArtifact(t, t.TempDir(), "a.ts", "app.post('/s', async (req, res) => {\n  await prisma.user.findMany({ where: req.body });\n});\n")
	a := NewAnalyzer()
	fs, err := a.ScanArtifacts(context.Background(), []discovery.Artifact{art})
	if err != nil {
		t.Fatal(err)
	}
	got := fs.Findings()
	if len(got) != 1 || got[0].RuleID != "TAINT-016" {
		t.Fatalf("findings: %+v", got)
	}
	if msg := got[0].Message; !strings.Contains(msg, "the client chooses which fields and values select records") || strings.Contains(msg, "record_filter") {
		t.Errorf("message: %q", msg)
	}
	rule, ok := a.Rules().ByID("TAINT-016")
	if !ok {
		t.Fatal("TAINT-016 is not listed")
	}
	for _, text := range []string{rule.Description, rule.Remediation, strings.Join(rule.Tags, " "), strings.Join(rule.References, " ")} {
		if lower := strings.ToLower(text); strings.Contains(lower, "saniti") || strings.Contains(lower, "injection") {
			t.Errorf("rule text speaks of another flaw: %q", text)
		}
	}
}
