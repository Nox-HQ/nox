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
	"sync"
	"testing"
	"time"

	"github.com/nox-hq/nox/registry"
	"github.com/nox-hq/nox/registry/oci"
)

// servePluginArtifact serves a registry index with one plugin version and its
// tar.gz artifact for this platform.
func servePluginArtifact(t *testing.T) *httptest.Server {
	srv, _ := servePluginArtifactMutable(t)
	return srv
}

// pluginArchive builds a tar.gz holding one executable with the given body.
func pluginArchive(body []byte) []byte {
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	// Named exactly after the plugin. The archive has no .exe, so on Windows
	// findPluginBinary finds no program and falls back to this name, which
	// is the file the test then reads.
	_ = tw.WriteHeader(&tar.Header{Name: "threat-model", Mode: 0o755, Size: int64(len(body)), Typeflag: tar.TypeReg})
	_, _ = tw.Write(body)
	_ = tw.Close()
	_ = gz.Close()
	return buf.Bytes()
}

// servePluginArtifactMutable is servePluginArtifact with a setter that
// replaces the artifact (and the digest the index lists) for the same version.
func servePluginArtifactMutable(t *testing.T) (srv *httptest.Server, setArtifact func(body []byte)) {
	t.Helper()
	var mu sync.Mutex
	art := pluginArchive([]byte("#!/bin/sh\necho plugin\n"))
	setArtifact = func(body []byte) { mu.Lock(); art = pluginArchive(body); mu.Unlock() }

	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		art := art
		mu.Unlock()
		sum := sha256.Sum256(art)
		digest := "sha256:" + hex.EncodeToString(sum[:])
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
	return srv, setArtifact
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

// A restore brings back the installed bytes. If the registry now lists other
// bytes under the same version, update refuses and names `plugin install`
// rather than taking them silently.
func TestPluginRestoreRefusesChangedRegistryBytes(t *testing.T) {
	srv, setArtifact := servePluginArtifactMutable(t)
	dir := setupPluginTestState(t, srv)
	work := t.TempDir()
	_ = os.WriteFile(filepath.Join(work, ".nox.yaml"), []byte("plugins:\n  trust_policy: permissive\n"), 0o600)
	t.Chdir(work)
	if code := runPlugin([]string{"install", "nox/threat-model@0.2.2"}); code != 0 {
		t.Fatalf("install: exit %d", code)
	}
	st, _ := LoadState(filepath.Join(dir, "state.json"))
	before := *st.FindPlugin("nox/threat-model")
	if err := os.RemoveAll(filepath.Dir(before.BinaryPath)); err != nil {
		t.Fatal(err)
	}
	setArtifact([]byte("#!/bin/sh\necho republished\n"))
	// The index cache has expired (its TTL is an hour): update reads the
	// registry's current listing.
	if err := os.RemoveAll(filepath.Join(dir, "cache", "registry")); err != nil {
		t.Fatal(err)
	}

	errOut := captureStderr(t, func() {
		captureStdout(t, func() { runPlugin([]string{"update", "nox/threat-model"}) })
	})
	if !strings.Contains(errOut, "changed this version's bytes") || !strings.Contains(errOut, "nox plugin install nox/threat-model@0.2.2") {
		t.Errorf("update should refuse and name plugin install:\n%s", errOut)
	}
	st, _ = LoadState(filepath.Join(dir, "state.json"))
	after := st.FindPlugin("nox/threat-model")
	if after.Digest != before.Digest {
		t.Errorf("installed digest moved %s -> %s", before.Digest, after.Digest)
	}
	if _, err := os.Stat(after.BinaryPath); err == nil {
		t.Error("the republished bytes were installed")
	}
}

// An install recorded before artifact digests has nothing to pin to: it is
// restored from a fresh fetch, with a warning, instead of failing.
func TestPluginRestoreOfALegacyInstallWarnsAndFetches(t *testing.T) {
	srv := servePluginArtifact(t)
	dir := setupPluginTestState(t, srv)
	work := t.TempDir()
	_ = os.WriteFile(filepath.Join(work, ".nox.yaml"), []byte("plugins:\n  trust_policy: permissive\n"), 0o600)
	t.Chdir(work)
	if code := runPlugin([]string{"install", "nox/threat-model@0.2.2"}); code != 0 {
		t.Fatalf("install: exit %d", code)
	}
	path := filepath.Join(dir, "state.json")
	st, _ := LoadState(path)
	ip := st.FindPlugin("nox/threat-model")
	ip.Digest = "sha256:aaa"
	_ = SaveState(path, st)
	if err := os.RemoveAll(filepath.Dir(ip.BinaryPath)); err != nil {
		t.Fatal(err)
	}
	errOut := captureStderr(t, func() {
		captureStdout(t, func() { runPlugin([]string{"update", "nox/threat-model"}) })
	})
	if !strings.Contains(errOut, "no artifact digest recorded") {
		t.Errorf("expected a warning about the unpinned restore:\n%s", errOut)
	}
	st, _ = LoadState(path)
	if p := st.FindPlugin("nox/threat-model"); p.BinaryProblem() != "" || !oci.IsDigest(p.Digest) {
		t.Errorf("legacy install not restored: %q, digest %q", p.BinaryProblem(), p.Digest)
	}
}
