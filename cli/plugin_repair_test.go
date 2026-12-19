package cli

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/nox-hq/nox/registry"
)

// servePluginArtifact serves a registry index with one plugin version and its
// tar.gz artifact for this platform.
func servePluginArtifact(t *testing.T) *httptest.Server {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	body := []byte("#!/bin/sh\necho plugin\n")
	// Named exactly after the plugin, the one name findPluginBinary resolves
	// on every OS: Windows reports no execute bits, so its executable search
	// finds nothing there.
	_ = tw.WriteHeader(&tar.Header{Name: "threat-model", Mode: 0o755, Size: int64(len(body)), Typeflag: tar.TypeReg})
	_, _ = tw.Write(body)
	_ = tw.Close()
	_ = gz.Close()
	art := buf.Bytes()
	sum := sha256.Sum256(art)
	digest := "sha256:" + hex.EncodeToString(sum[:])

	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/artifact.tar.gz" {
			_, _ = w.Write(art)
			return
		}
		idx := registry.Index{SchemaVersion: "1", GeneratedAt: time.Date(2026, 12, 19, 0, 0, 0, 0, time.UTC),
			Plugins: []registry.PluginEntry{{Name: "nox/threat-model", Versions: []registry.VersionEntry{{
				Version: "0.2.2", APIVersion: "v1", Digest: digest, RiskClass: "passive",
				Artifacts: []registry.PlatformArtifact{{OS: runtime.GOOS, Arch: runtime.GOARCH,
					URL: srv.URL + "/artifact.tar.gz", Size: int64(len(art)), Digest: digest}},
			}}}}}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(idx)
	}))
	t.Cleanup(srv.Close)
	return srv
}

// #1271: a cache cleanup removed an installed plugin's extracted artifact.
// `plugin update` said "up to date" and changed nothing; only remove and
// install brought it back. Now list flags the install as broken, and update
// re-fetches the version it has.
func TestPluginUpdateRestoresAMissingBinary(t *testing.T) {
	srv := servePluginArtifact(t)
	dir := setupPluginTestState(t, srv)
	work := t.TempDir()
	if err := os.WriteFile(filepath.Join(work, ".nox.yaml"), []byte("plugins:\n  trust_policy: permissive\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Chdir(work)

	if code := runPlugin([]string{"install", "nox/threat-model@0.2.2"}); code != 0 {
		t.Fatalf("install: exit %d", code)
	}
	st, _ := LoadState(filepath.Join(dir, "state.json"))
	bin := st.FindPlugin("nox/threat-model").BinaryPath
	if _, err := os.Stat(bin); err != nil {
		t.Fatalf("installed binary: %v", err)
	}
	// The cache cleanup.
	if err := os.RemoveAll(filepath.Dir(bin)); err != nil {
		t.Fatal(err)
	}

	list := captureStdout(t, func() { runPlugin([]string{"list"}) })
	if !strings.Contains(list, "binary missing") {
		t.Errorf("plugin list should flag the broken install:\n%s", list)
	}

	out := captureStdout(t, func() {
		if code := runPlugin([]string{"update", "nox/threat-model"}); code != 0 {
			t.Errorf("update: exit %d", code)
		}
	})
	if strings.Contains(out, "up to date") {
		t.Errorf("update called a plugin with no binary up to date:\n%s", out)
	}
	st, _ = LoadState(filepath.Join(dir, "state.json"))
	ip := st.FindPlugin("nox/threat-model")
	if _, err := os.Stat(ip.BinaryPath); err != nil {
		t.Fatalf("update did not restore the binary: %v\n%s", err, out)
	}
	if ip.Version != "0.2.2" || ip.BinaryDigest == "" {
		t.Errorf("restored install: version %q, binary digest %q", ip.Version, ip.BinaryDigest)
	}
	if list := captureStdout(t, func() { runPlugin([]string{"list"}) }); strings.Contains(list, "binary missing") {
		t.Errorf("still flagged after the repair:\n%s", list)
	}
}

// A binary changed since install (the scan refuses to run it) is broken too.
func TestPluginListFlagsAChangedBinary(t *testing.T) {
	srv := servePluginArtifact(t)
	setupPluginTestState(t, srv)
	work := t.TempDir()
	_ = os.WriteFile(filepath.Join(work, ".nox.yaml"), []byte("plugins:\n  trust_policy: permissive\n"), 0o600)
	t.Chdir(work)
	if code := runPlugin([]string{"install", "nox/threat-model@0.2.2"}); code != 0 {
		t.Fatalf("install: exit %d", code)
	}
	st, _ := LoadState(DefaultStatePath())
	if err := os.WriteFile(st.FindPlugin("nox/threat-model").BinaryPath, []byte("#!/bin/sh\necho changed\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if list := captureStdout(t, func() { runPlugin([]string{"list"}) }); !strings.Contains(list, "binary changed") {
		t.Errorf("plugin list should flag a changed binary:\n%s", list)
	}
	// update replaces it with the registry's bytes, not the changed file.
	captureStdout(t, func() { runPlugin([]string{"update", "nox/threat-model"}) })
	st, _ = LoadState(DefaultStatePath())
	if p := st.FindPlugin("nox/threat-model"); p.BinaryProblem() != "" {
		t.Errorf("after update: %s", p.BinaryProblem())
	}
	if b, _ := os.ReadFile(st.FindPlugin("nox/threat-model").BinaryPath); strings.Contains(string(b), "changed") {
		t.Error("update kept the changed binary")
	}
}
