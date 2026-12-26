package deps

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/nox-hq/nox-core/vulnsource"
	"github.com/nox-hq/nox/core/reach"
)

// The go command follows go.mod and go.work to the release they name: it fetches that
// release and runs it. A scan answers with the installed one, whatever the repository
// says and the environment allows, and says when that is too old.
func TestAScannedProjectDoesNotChooseTheGoRelease(t *testing.T) {
	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("go toolchain not available")
	}
	const mod, main = "module example.test/a\n\ngo 1.21\n", "package main\n\nfunc main() {}\n"
	for name, tc := range map[string]struct {
		files map[string]string
		known bool
		why   reach.Limitation
	}{
		"go line":        {map[string]string{"go.mod": "module example.test/a\n\ngo 1.99.7\n"}, false, reach.ToolchainTooOld},
		"toolchain line": {map[string]string{"go.mod": mod + "\ntoolchain go1.99.7\n"}, true, ""},
		"go.work":        {map[string]string{"go.mod": mod, "go.work": "go 1.99.7\n\nuse .\n"}, false, reach.ToolchainTooOld},
		"neither":        {map[string]string{"go.mod": mod}, true, ""},
	} {
		for _, setting := range []string{"", "auto", "go1.99.7+auto"} {
			t.Run(name+" with "+setting, func(t *testing.T) {
				var mu sync.Mutex
				var asked []string
				proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					mu.Lock()
					defer mu.Unlock()
					asked = append(asked, r.URL.Path)
					http.NotFound(w, r)
				}))
				defer proxy.Close()
				t.Setenv("GOENV", "off")
				t.Setenv("GOFLAGS", "")
				t.Setenv("GOPROXY", proxy.URL)
				t.Setenv("GOTOOLCHAIN", setting) // empty is the default
				dir := t.TempDir()
				tc.files["main.go"] = main
				for f, content := range tc.files {
					if err := os.WriteFile(filepath.Join(dir, f), []byte(content), 0o600); err != nil {
						t.Fatal(err)
					}
				}

				_, known, fetchedVia, why := goImportedPackages(context.Background(), dir)
				if known != tc.known || why != tc.why {
					t.Errorf("known = %v, why = %q; want %v, %q", known, why, tc.known, tc.why)
				}
				if len(fetchedVia) > 0 {
					t.Errorf("says it fetched from %v, and nothing was", fetchedVia)
				}
				if got := goEnv(context.Background(), dir, "GOPROXY"); got != proxy.URL {
					t.Errorf("go env GOPROXY = %q, want %q", got, proxy.URL)
				}
				if len(asked) > 0 {
					t.Errorf("the go command asked for %v", asked)
				}
			})
		}
	}
}

func TestAnInstalledGoThatIsTooOldIsNamed(t *testing.T) {
	r, ok := goSymbolReferenced([]string{"net/http"}, nil, false, reach.ToolchainTooOld)
	if ok || r.Outcome != reach.Undetermined {
		t.Fatalf("outcome %q (%v), want undetermined", r.Outcome, ok)
	}
	if !slices.Equal(r.Scope.Limitations, []reach.Limitation{reach.ToolchainTooOld}) || !strings.Contains(r.Scope.Describe(), "newer toolchain than the installed one") {
		t.Errorf("limitations %v: %s", r.Scope.Limitations, r.Scope.Describe())
	}
}

// Through the analyzer: the finding stays as it is and says why it isn't narrowed.
func TestAFindingSaysTheInstalledGoIsTooOld(t *testing.T) {
	t.Setenv("GOENV", "off")
	t.Setenv("GOPROXY", "off")
	artifacts := goModuleWithDep(t, "golang.org/x/text", "v0.3.7")
	content, err := os.ReadFile(artifacts[0].AbsPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(artifacts[0].AbsPath, []byte(strings.Replace(string(content), "go 1.21", "go 1.99.7", 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	src := &stubSource{name: "stub", records: map[string][]vulnsource.Record{"golang.org/x/text": {{
		ID: "STUB-WITH-IMPORTS", Summary: "advisory naming an affected import",
		Affected: []vulnsource.Affected{{
			Package:           vulnsource.Package{Name: "golang.org/x/text", Ecosystem: "Go"},
			EcosystemSpecific: vulnsource.EcosystemSpecific{Imports: []vulnsource.Import{{Path: "golang.org/x/text/language"}}},
		}},
	}}}}
	_, fs, err := NewAnalyzer(WithSource(src)).ScanArtifacts(context.Background(), artifacts)
	if err != nil {
		t.Fatal(err)
	}
	f := vulnFinding(t, fs)
	if f.Metadata["reach_outcome"] != string(reach.Undetermined) || f.Metadata["reach_limitations"] != string(reach.ToolchainTooOld) {
		t.Errorf("reach_outcome %q, reach_limitations %q", f.Metadata["reach_outcome"], f.Metadata["reach_limitations"])
	}
}
