package threatmodel

import (
	"strings"
	"testing"

	"github.com/nox-hq/nox/core/analyzers/authz"
)

// #1263: the model's "what nox cannot see" listed Go as "net/http, Gin, Echo
// and Chi" and said gorilla/mux was not enumerated, while the same scan's
// lead_checks (authz.Coverage) named gorilla/mux, and actix-web was missing
// from the model altogether. Both now come from authz.RouteReaders.
func TestEntryPointLimitNamesEveryRouteReader(t *testing.T) {
	var entry string
	for _, l := range fixedLimits {
		if strings.HasPrefix(l, "Entry points.") {
			entry = l
		}
	}
	if entry == "" {
		t.Fatal("no Entry points limit")
	}
	for _, r := range authz.RouteReaders {
		if !strings.Contains(entry, r.Name) {
			t.Errorf("Entry points limit does not name %q: %s", r.Name, entry)
		}
		if r.Detail != "" && r.Language == r.Name && !strings.Contains(entry, r.Detail) {
			t.Errorf("Entry points limit does not name %s's %q: %s", r.Name, r.Detail, entry)
		}
	}
	if strings.Contains(entry, "gorilla/mux among them") {
		t.Errorf("gorilla/mux is read; the limit says it is not: %s", entry)
	}
	// lead_checks reads the same list.
	if authz.Coverage != authz.CoverageText() {
		t.Errorf("authz.Coverage %q is not built from RouteReaders (%q)", authz.Coverage, authz.CoverageText())
	}
}
