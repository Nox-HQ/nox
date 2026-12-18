package authz

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/nox-hq/nox/core/discovery"
)

func inventoryAuthn(t *testing.T, dir, method, path string) (string, bool) {
	t.Helper()
	arts, err := discovery.NewWalker(dir).Walk()
	if err != nil {
		t.Fatal(err)
	}
	a := NewAnalyzer()
	if _, err := a.ScanArtifacts(context.Background(), arts); err != nil {
		t.Fatal(err)
	}
	for _, r := range a.Routes() {
		if r.Method == method && r.Path == path {
			return r.Authn, true
		}
	}
	return "", false
}

// An app-wide hook that authenticates unless the path is an exception makes
// the API's object lookups AUTHZ-001 candidates, but it does not tell the route
// inventory that any one route authenticates: the login route it exempts must
// stay unauthenticated there, or AUTHN-002 loses it.
func TestConditionalHookAuthenticatesNoInventoryRoute(t *testing.T) {
	dir := filepath.Join("testdata", "hooks", "conditional_hook_login")
	authn, ok := inventoryAuthn(t, dir, "POST", "/api/auth/login")
	if !ok {
		t.Fatal("login route not in the inventory")
	}
	if authn != "" {
		t.Errorf("login route recorded as authenticated by %q", authn)
	}
	var bruteForce bool
	for _, f := range scanRoot(t, dir, true) {
		bruteForce = bruteForce || f.RuleID == "AUTHN-002" && f.Location.FilePath == "src/routes/auth.ts"
	}
	if !bruteForce {
		t.Error("AUTHN-002 lost on the login route the hook exempts")
	}
}

// A hook that calls authenticate(request, reply) on every request does
// authenticate every route, in the inventory as well.
func TestUnconditionalHookAuthenticatesTheInventory(t *testing.T) {
	dir := filepath.Join("testdata", "vulnerable", "fastify_inline_hook_calls_authenticate")
	authn, ok := inventoryAuthn(t, dir, "GET", "/tickets/:ticketId")
	if !ok {
		t.Fatal("ticket route not in the inventory")
	}
	if authn == "" {
		t.Error("route behind an unconditional authenticate hook recorded as unauthenticated")
	}
}
