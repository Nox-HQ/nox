package cli

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nox-hq/nox/registry"
)

// serveBrokenRegistry always answers 503, the local test registry from #1470.
func serveBrokenRegistry(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	t.Cleanup(srv.Close)
	return srv
}

// setupBrokenRegistryState points NOX_HOME at a fresh state carrying one
// working registry and one that always fails.
func setupBrokenRegistryState(t *testing.T, working *httptest.Server) string {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("NOX_HOME", dir)
	st := &State{
		Sources: []registry.Source{
			{Name: "official", URL: working.URL},
			{Name: "local", URL: serveBrokenRegistry(t).URL},
		},
	}
	if err := SaveState(filepath.Join(dir, "state.json"), st); err != nil {
		t.Fatal(err)
	}
	return dir
}

// The failing registry is named on stderr with its error although the other
// one answered, and the results from the one that answered still print.
func TestPluginSearchNamesFailedRegistryWhenAnotherAnswered(t *testing.T) {
	srv := serveTestIndex(t)
	defer srv.Close()
	setupBrokenRegistryState(t, srv)

	code, stdout, stderr := captureSplit(t, func() int {
		return runPlugin([]string{"search", "dast"})
	})
	if code != 0 {
		t.Fatalf("search: exit %d, want 0\nstderr:\n%s", code, stderr)
	}
	if !strings.Contains(stdout, "nox/dast") {
		t.Errorf("the plugin from the registry that answered is missing:\n%s", stdout)
	}
	if !strings.Contains(stderr, `could not read registry "local"`) {
		t.Errorf("stderr does not name the failed registry:\n%s", stderr)
	}
	if !strings.Contains(stderr, "503") {
		t.Errorf("stderr does not carry the registry's error:\n%s", stderr)
	}
}

// Nothing found while a registry failed is not a plain "no plugins found":
// the plugin may be in the registry that could not be read.
func TestPluginSearchNotFoundWhenARegistryFailedSaysIncomplete(t *testing.T) {
	srv := serveTestIndex(t)
	defer srv.Close()
	setupBrokenRegistryState(t, srv)

	code, _, stderr := captureSplit(t, func() int {
		return runPlugin([]string{"search", "test/one"})
	})
	if code == 0 {
		t.Errorf("search with a failed registry found nothing, yet exited 0\nstderr:\n%s", stderr)
	}
	if !strings.Contains(stderr, "incomplete") {
		t.Errorf("stderr does not say the answer is incomplete:\n%s", stderr)
	}
	if !strings.Contains(stderr, `could not read registry "local"`) {
		t.Errorf("stderr does not name the failed registry:\n%s", stderr)
	}
}

func TestPluginInfoNotFoundWhenARegistryFailedSaysIncomplete(t *testing.T) {
	srv := serveTestIndex(t)
	defer srv.Close()
	setupBrokenRegistryState(t, srv)

	code, _, stderr := captureSplit(t, func() int {
		return runPlugin([]string{"info", "test/one"})
	})
	if code != 2 {
		t.Fatalf("info: exit %d, want 2\nstderr:\n%s", code, stderr)
	}
	if !strings.Contains(stderr, "incomplete") {
		t.Errorf("stderr does not say the answer is incomplete:\n%s", stderr)
	}
	if !strings.Contains(stderr, `could not read registry "local"`) {
		t.Errorf("stderr does not name the failed registry:\n%s", stderr)
	}
}

// install fails with the incomplete reason instead of claiming no version
// matches, because the version may be in the registry that could not be read.
func TestPluginInstallFailsWithIncompleteWhenARegistryFailed(t *testing.T) {
	srv := serveTestIndex(t)
	defer srv.Close()
	setupBrokenRegistryState(t, srv)
	t.Setenv(pluginTrustPolicyEnv, "permissive")
	t.Chdir(t.TempDir())

	code, _, stderr := captureSplit(t, func() int {
		return runPlugin([]string{"install", "test/one"})
	})
	if code != 2 {
		t.Fatalf("install: exit %d, want 2\nstderr:\n%s", code, stderr)
	}
	if !strings.Contains(stderr, "incomplete") {
		t.Errorf("the install failure does not say the answer is incomplete:\n%s", stderr)
	}
	// The reason comes from the resolver's own error here, which names the
	// source as `source "local"`.
	if !strings.Contains(stderr, `"local"`) || !strings.Contains(stderr, "503") {
		t.Errorf("the install failure does not name the failed registry and its error:\n%s", stderr)
	}
}

// A plugin that a working registry holds still installs while another registry
// fails; the gap is reported and the install goes through.
func TestPluginInstallStillWorksWhenAnotherRegistryFailed(t *testing.T) {
	working := servePluginArtifact(t)
	dir := setupBrokenRegistryState(t, working)
	t.Setenv(pluginTrustPolicyEnv, "permissive")
	t.Chdir(t.TempDir())

	code, stdout, stderr := captureSplit(t, func() int {
		return runPlugin([]string{"install", "nox/threat-model@0.2.2"})
	})
	if code != 0 {
		t.Fatalf("install: exit %d, want 0\nstdout:\n%s\nstderr:\n%s", code, stdout, stderr)
	}
	st, err := LoadState(filepath.Join(dir, "state.json"))
	if err != nil {
		t.Fatalf("load state: %v", err)
	}
	if ip := st.FindPlugin("nox/threat-model"); ip == nil || ip.Version != "0.2.2" {
		t.Fatalf("plugin not installed: %+v", ip)
	}
	if !strings.Contains(stderr, `could not read registry "local"`) {
		t.Errorf("the successful install did not report the failed registry:\n%s", stderr)
	}
}

// The scan-time auto-install path resolves the same way: a resolved version
// installs even though another registry could not be read.
func TestInstallOneInstallsWhenAnotherRegistryFailed(t *testing.T) {
	working := servePluginArtifact(t)
	setupBrokenRegistryState(t, working)
	t.Setenv(pluginTrustPolicyEnv, "permissive")

	st, err := LoadState(DefaultStatePath())
	if err != nil {
		t.Fatalf("load state: %v", err)
	}
	if err := installOne("nox/threat-model", "0.2.2", st); err != nil {
		t.Fatalf("installOne: %v", err)
	}
	if ip := st.FindPlugin("nox/threat-model"); ip == nil || ip.Version != "0.2.2" {
		t.Fatalf("plugin not installed: %+v", ip)
	}
}

// update goes through Resolve as well: a version found in the registry that
// answered is used, and the gap is reported once.
func TestPluginUpdateWhenAnotherRegistryFailed(t *testing.T) {
	working := servePluginArtifact(t)
	dir := setupBrokenRegistryState(t, working)
	t.Setenv(pluginTrustPolicyEnv, "permissive")
	t.Chdir(t.TempDir())

	st, err := LoadState(filepath.Join(dir, "state.json"))
	if err != nil {
		t.Fatalf("load state: %v", err)
	}
	st.AddPlugin(&InstalledPlugin{Name: "nox/threat-model", Version: "0.1.0", Digest: "sha256:old"})
	if err := SaveState(filepath.Join(dir, "state.json"), st); err != nil {
		t.Fatal(err)
	}

	code, _, stderr := captureSplit(t, func() int {
		return runPlugin([]string{"update", "nox/threat-model"})
	})
	if code != 0 {
		t.Fatalf("update: exit %d, want 0\nstderr:\n%s", code, stderr)
	}
	if !strings.Contains(stderr, `could not read registry "local"`) {
		t.Errorf("update did not report the failed registry:\n%s", stderr)
	}
	st, err = LoadState(filepath.Join(dir, "state.json"))
	if err != nil {
		t.Fatalf("load state: %v", err)
	}
	if ip := st.FindPlugin("nox/threat-model"); ip == nil || ip.Version != "0.2.2" {
		t.Errorf("update did not move to the resolved version: %+v", ip)
	}
}

// With every registry healthy the commands stay quiet about registry gaps.
func TestPluginSearchAllRegistriesHealthyIsQuiet(t *testing.T) {
	srv := serveTestIndex(t)
	defer srv.Close()
	setupPluginTestState(t, srv)

	code, stdout, stderr := captureSplit(t, func() int {
		return runPlugin([]string{"search", "dast"})
	})
	if code != 0 {
		t.Fatalf("search: exit %d, want 0\nstderr:\n%s", code, stderr)
	}
	if !strings.Contains(stdout, "nox/dast") {
		t.Errorf("search did not list the plugin:\n%s", stdout)
	}
	if strings.Contains(stderr, "incomplete") || strings.Contains(stderr, "could not read registry") {
		t.Errorf("a healthy registry search reported a gap:\n%s", stderr)
	}

	code, _, stderr = captureSplit(t, func() int {
		return runPlugin([]string{"search", "test/one"})
	})
	if code != 0 {
		t.Fatalf("search with no match: exit %d, want 0\nstderr:\n%s", code, stderr)
	}
	if strings.Contains(stderr, "incomplete") {
		t.Errorf("a healthy registry with no match was called incomplete:\n%s", stderr)
	}
}

// While a registry cannot be read, a lower version in another one does not
// replace the installed one, whose registry may be the one that is missing.
func TestPluginUpdateKeepsANewerVersionWhenARegistryFailed(t *testing.T) {
	dir := setupBrokenRegistryState(t, servePluginArtifact(t))
	t.Setenv(pluginTrustPolicyEnv, "permissive")
	t.Chdir(t.TempDir())
	path := filepath.Join(dir, "state.json")
	st, err := LoadState(path)
	if err != nil {
		t.Fatal(err)
	}
	st.AddPlugin(&InstalledPlugin{Name: "nox/threat-model", Version: "0.3.0", Digest: "sha256:new"})
	if err := SaveState(path, st); err != nil {
		t.Fatal(err)
	}

	code, stdout, stderr := captureSplit(t, func() int {
		return runPlugin([]string{"update", "nox/threat-model"})
	})
	if code != 0 || !strings.Contains(stdout, "nox/threat-model@0.3.0 stays") || !strings.Contains(stderr, `could not read registry "local"`) {
		t.Errorf("exit %d\nstdout:\n%s\nstderr:\n%s", code, stdout, stderr)
	}
	if !strings.Contains(stderr, "run the update again once the registry can be read") {
		t.Errorf("the missing binary is not mentioned:\n%s", stderr)
	}
	st, err = LoadState(path)
	if err != nil {
		t.Fatal(err)
	}
	if ip := st.FindPlugin("nox/threat-model"); ip == nil || ip.Version != "0.3.0" {
		t.Errorf("installed version changed: %+v", ip)
	}
}
