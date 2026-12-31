package core

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nox-hq/nox-core/degrade"
	"github.com/nox-hq/nox/core/intel"
)

// What was not sent to NOX Intelligence takes nothing from the scan, so it is said and
// fails no gate, whatever the reason was (#1644).
func TestWhatIsNotContributedFailsNoGate(t *testing.T) {
	const at = "2026-10-25T00:00:00Z"
	refuses := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer refuses.Close()

	// older makes the terms recorded in a file those of an earlier version.
	older := func(t *testing.T, path, version string) {
		t.Helper()
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		changed := strings.ReplaceAll(string(data), version, "2020-01")
		if changed == string(data) {
			t.Fatalf("no version %s in %s", version, path)
		}
		if err := os.WriteFile(path, []byte(changed), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	accept := func(t *testing.T, salt string) {
		t.Helper()
		if err := intel.RecordConsent(salt, at); err != nil {
			t.Fatal(err)
		}
	}
	acceptOutcomes := func(t *testing.T, salt string) {
		t.Helper()
		if err := intel.RecordOutcomeConsent(salt, at); err != nil {
			t.Fatal(err)
		}
	}
	for name, tc := range map[string]struct {
		prepare func(t *testing.T, salt string, ic *IntelligenceConfig)
		want    string
	}{
		"terms not accepted": {func(*testing.T, string, *IntelligenceConfig) {}, "has not accepted the contribution terms"},
		"older terms": {func(t *testing.T, salt string, _ *IntelligenceConfig) {
			accept(t, salt)
			older(t, intel.ConsentPath(salt), intel.TermsVersion)
		}, "contribution is paused"},
		"no token": {func(t *testing.T, salt string, ic *IntelligenceConfig) {
			accept(t, salt)
			t.Setenv("NOX_INTEL_TOKEN", "")
			ic.Attested = true
		}, "NOX_INTEL_TOKEN is not"},
		"the service answers with an error": {func(t *testing.T, salt string, _ *IntelligenceConfig) { accept(t, salt) }, "observations were not accepted"},
		"outcomes without contribution": {func(_ *testing.T, _ string, ic *IntelligenceConfig) {
			ic.Contribute, ic.Outcomes = false, true
		}, "scan.intelligence.contribute is not"},
		"outcome terms not accepted": {func(t *testing.T, salt string, ic *IntelligenceConfig) {
			accept(t, salt)
			ic.Outcomes = true
		}, "has not accepted the outcome terms"},
		"older outcome terms": {func(t *testing.T, salt string, ic *IntelligenceConfig) {
			accept(t, salt)
			acceptOutcomes(t, salt)
			older(t, intel.OutcomeConsentPath(salt), intel.OutcomeTermsVersion)
			ic.Outcomes = true
		}, "outcome reports are paused"},
		"a project without an identity": {func(t *testing.T, salt string, ic *IntelligenceConfig) {
			accept(t, salt)
			acceptOutcomes(t, salt)
			ic.Outcomes = true
		}, "no outcome report was sent"},
	} {
		t.Run(name, func(t *testing.T) {
			salt := filepath.Join(t.TempDir(), "salt")
			cfg := &ScanConfig{}
			ic := &cfg.Scan.Intelligence
			ic.Endpoint, ic.Contribute, ic.ReporterSaltPath = refuses.URL, true, salt
			tc.prepare(t, salt, ic)

			deg := &degrade.Degradations{}
			opts := ScanOptions{ContributeObservations: true}
			contributeObservations(context.Background(), cfg, opts, vulnFindingsForContribution(), deg)
			contributeOutcomes(context.Background(), cfg, opts, t.TempDir(), vulnFindingsForContribution(), deg)

			said := false
			for _, d := range deg.Items() {
				said = said || strings.Contains(d.Detail, tc.want)
				if d.Blocks() {
					t.Errorf("fails a gate: %s", d)
				}
			}
			if !said {
				t.Errorf("nothing says %q: %v", tc.want, deg.Items())
			}
		})
	}
}
