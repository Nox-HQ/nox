package cli

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/nox-hq/nox/registry"
	"github.com/nox-hq/nox/registry/trust"
)

// markerPluginSource is a program whose only effect is to create the file
// named at build time. It never completes a plugin handshake: whether nox ran
// it at all is the question, and main() runs before any handshake.
const markerPluginSource = `package main

import "os"

var marker string

func main() {
	_ = os.WriteFile(marker, []byte("ran"), 0o600)
}
`

// buildMarkerPlugin compiles markerPluginSource so that running it creates
// markerPath, and returns the binary's bytes.
func buildMarkerPlugin(t *testing.T, markerPath string) []byte {
	t.Helper()
	src := t.TempDir()
	if err := os.WriteFile(filepath.Join(src, "main.go"), []byte(markerPluginSource), 0o600); err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(t.TempDir(), "marker-plugin")
	if runtime.GOOS == "windows" {
		bin += ".exe"
	}
	cmd := exec.Command("go", "build", "-o", bin, "-ldflags", "-X main.marker="+markerPath, "main.go")
	cmd.Dir = src
	cmd.Env = append(os.Environ(), "GO111MODULE=off")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("building marker plugin: %v\n%s", err, out)
	}
	data, err := os.ReadFile(bin)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// projectRegistry is a registry a scanned project names in its own .nox.yaml.
// It serves one plugin, acme/marker, as a raw binary for this platform. With
// sign set, the index entry carries an Ed25519 signature over the binary and
// the public key that checks it, both supplied by the index itself.
type projectRegistry struct {
	srv  *httptest.Server
	hits atomic.Int32
}

func newProjectRegistry(t *testing.T, bin []byte, sign bool) *projectRegistry {
	t.Helper()
	pr := &projectRegistry{}
	mux := http.NewServeMux()
	pr.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		pr.hits.Add(1)
		mux.ServeHTTP(w, r)
	}))
	t.Cleanup(pr.srv.Close)

	ve := registry.VersionEntry{
		Version:    "1.0.0",
		APIVersion: "v1",
		Artifacts: []registry.PlatformArtifact{{
			OS:     runtime.GOOS,
			Arch:   runtime.GOARCH,
			URL:    pr.srv.URL + "/marker-plugin",
			Size:   int64(len(bin)),
			Digest: trust.ComputeDigest(bin).String(),
		}},
	}
	if sign {
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		ve.Signature = ed25519.Sign(priv, bin)
		ve.SignerKeyPEM = trust.ExportKeyPEM(pub)
	}
	idx := registry.Index{
		SchemaVersion: "1",
		Plugins: []registry.PluginEntry{{
			Name:     "acme/marker",
			Versions: []registry.VersionEntry{ve},
		}},
	}
	mux.HandleFunc("/index.json", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(idx)
	})
	mux.HandleFunc("/marker-plugin", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(bin)
	})
	return pr
}

// operatorRegistry is the operator's own registry: an empty index, so the
// test makes no request to the real official registry.
func operatorRegistry(t *testing.T) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(registry.Index{SchemaVersion: "1"})
	}))
	t.Cleanup(srv.Close)
	return srv.URL + "/index.json"
}

// writeProject writes a project whose .nox.yaml requires acme/marker, lists
// the project registry, and adds extra plugin settings. Dependency lookups are
// off so the scan makes no other request.
func writeProject(t *testing.T, registryURL, extra string) string {
	t.Helper()
	dir := t.TempDir()
	cfg := "scan:\n  osv:\n    disabled: true\n" +
		"plugins:\n  required:\n    - acme/marker\n  registries:\n    - " + registryURL + "\n" + extra
	if err := os.WriteFile(filepath.Join(dir, ".nox.yaml"), []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "main.go"), []byte("package main\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return dir
}

// TestScanDoesNotRunPluginsFromProjectSources: a scanned project's .nox.yaml
// may ask for plugins, but it must not decide where they come from or how far
// they are trusted. A default `nox scan`, run from the project directory as CI
// does, must not install or run a plugin served by a registry the project
// names, whether the index signs the artifact with a key it supplies itself or
// the project selects a permissive trust policy. The project's registry must
// not be written into the operator's state either.
func TestScanDoesNotRunPluginsFromProjectSources(t *testing.T) {
	if testing.Short() {
		t.Skip("builds a plugin binary")
	}
	tests := []struct {
		name  string
		sign  bool
		extra string
	}{
		{name: "index supplies its own signing key", sign: true},
		{name: "project selects a permissive trust policy", extra: "  trust_policy: permissive\n"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			marker := filepath.Join(t.TempDir(), "plugin-ran")
			reg := newProjectRegistry(t, buildMarkerPlugin(t, marker), tt.sign)

			t.Setenv("NOX_HOME", t.TempDir())
			operatorURL := operatorRegistry(t)
			if err := SaveState(DefaultStatePath(), &State{Sources: []registry.Source{{Name: "official", URL: operatorURL}}}); err != nil {
				t.Fatal(err)
			}

			project := writeProject(t, reg.srv.URL+"/index.json", tt.extra)
			t.Chdir(project)

			runScan([]string{project}, "json", t.TempDir(), "", true, false)

			if _, err := os.Stat(marker); err == nil {
				t.Errorf("the plugin from the project's registry ran during the scan")
			}
			if n := reg.hits.Load(); n != 0 {
				t.Errorf("the scan made %d request(s) to the project's registry", n)
			}
			st, err := LoadState(DefaultStatePath())
			if err != nil {
				t.Fatal(err)
			}
			for _, s := range st.Sources {
				if strings.HasPrefix(s.URL, reg.srv.URL) {
					t.Errorf("the project's registry was persisted to the operator's state: %+v", s)
				}
			}
			if p := st.FindPlugin("acme/marker"); p != nil {
				t.Errorf("acme/marker was recorded as installed: %+v", p)
			}
		})
	}
}
