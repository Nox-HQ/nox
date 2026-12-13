package deps

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nox-hq/nox-core/vulnsource"
	"github.com/nox-hq/nox/core/discovery"
	"github.com/nox-hq/nox/core/findings"
)

// The standard library a module builds with is named in go.mod by the
// toolchain directive, or failing that the go directive. Both are read, the
// toolchain winning, and the version is the one the Go vulnerability database
// uses for stdlib ("1.26.11", not "go1.26.11").
func TestGoModStdlib(t *testing.T) {
	tests := []struct {
		name, gomod   string
		version, from string
		line          int
		ok            bool
	}{
		{"toolchain wins", "module m\n\ngo 1.26.3\n\ntoolchain go1.26.11\n", "1.26.11", OriginGoToolchain, 5, true},
		{"go directive alone", "module m\n\ngo 1.26.3\n", "1.26.3", OriginGoDirective, 3, true},
		{"a language version names the .0 release", "module m\n\ngo 1.22\n", "1.22.0", OriginGoDirective, 3, true},
		{"a comment is not part of the version", "module m\ngo 1.24.1 // pinned\n", "1.24.1", OriginGoDirective, 2, true},
		{"a release candidate matches no stdlib range", "module m\n\ngo 1.27rc1\n", "", "", 0, false},
		{"toolchain default defers to the go line", "module m\ngo 1.25.2\ntoolchain default\n", "1.25.2", OriginGoDirective, 2, true},
		{"no directive", "module m\n", "", "", 0, false},
		{"a require named go is not the directive", "module m\nrequire (\n\tgo.example.com/go v1.0.0\n)\n", "", "", 0, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p, line, ok := goModStdlib([]byte(tt.gomod))
			if ok != tt.ok {
				t.Fatalf("ok = %v, want %v (%+v)", ok, tt.ok, p)
			}
			if !ok {
				return
			}
			want := Package{Name: "stdlib", Version: tt.version, Ecosystem: "go", Origin: tt.from}
			if p != want || line != tt.line {
				t.Errorf("got %+v at line %d, want %+v at line %d", p, line, want, tt.line)
			}
		})
	}
}

func stdlibRecord(id, fixed string, imports ...string) vulnsource.Record {
	var im []vulnsource.Import
	for _, p := range imports {
		im = append(im, vulnsource.Import{Path: p})
	}
	return vulnsource.Record{
		ID:       id,
		Summary:  "net/http flaw",
		Severity: []vulnsource.Severity{{Type: "CVSS_V3", Score: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H"}},
		Affected: []vulnsource.Affected{{
			Package:           vulnsource.Package{Name: "stdlib", Ecosystem: "Go"},
			Ranges:            []vulnsource.Range{{Type: "SEMVER", Events: []vulnsource.Event{{Introduced: "0"}, {Fixed: fixed}}}},
			EcosystemSpecific: vulnsource.EcosystemSpecific{Imports: im},
		}},
	}
}

// #1270: a module whose go.mod says `toolchain go1.26.11` builds with that
// standard library, and the advisories against it are reported, located at the
// toolchain line, with the fix being a toolchain bump rather than a module one.
func TestToolchainStdlibAdvisoriesAreReported(t *testing.T) {
	dir := t.TempDir()
	gomod := "module example.com/svc\n\ngo 1.26.3\n\ntoolchain go1.26.11\n"
	mod := filepath.Join(dir, "go.mod")
	if err := os.WriteFile(mod, []byte(gomod), 0o644); err != nil {
		t.Fatal(err)
	}
	src := &stubSource{name: "stub", records: map[string][]vulnsource.Record{"stdlib": {
		stdlibRecord("GO-2026-7049", "1.26.12", "net/http"),
		stdlibRecord("GO-2026-7051", "1.26.12", "net/http"),
		stdlibRecord("GO-2026-7052", "1.26.12", "net/http"),
	}}}
	arts := []discovery.Artifact{{Path: "go.mod", AbsPath: mod, Type: discovery.Lockfile}}
	inv, fs, err := NewAnalyzer(WithSource(src)).ScanArtifacts(context.Background(), arts)
	if err != nil {
		t.Fatal(err)
	}
	var inventoried bool
	for _, p := range inv.Packages() {
		if p.Name == "stdlib" && p.Version == "1.26.11" && p.Ecosystem == "go" {
			inventoried = true
		}
	}
	if !inventoried {
		t.Errorf("stdlib@1.26.11 not inventoried: %+v", inv.Packages())
	}
	got := map[string]findings.Finding{}
	for _, f := range fs.Findings() {
		if f.RuleID == "VULN-001" && f.Metadata["package"] == "stdlib" {
			got[f.Metadata["vuln_id"]] = f
		}
	}
	for _, id := range []string{"GO-2026-7049", "GO-2026-7051", "GO-2026-7052"} {
		f, ok := got[id]
		if !ok {
			t.Errorf("%s: no finding against the standard library", id)
			continue
		}
		if f.Location.FilePath != "go.mod" || f.Location.StartLine != 5 {
			t.Errorf("%s located at %s:%d, want go.mod:5 (the toolchain line)", id, f.Location.FilePath, f.Location.StartLine)
		}
		if f.Metadata["fixed_in"] != "1.26.12" {
			t.Errorf("%s fixed_in %q, want 1.26.12", id, f.Metadata["fixed_in"])
		}
		if c := f.Metadata["remediation_command"]; c != "go get toolchain@go1.26.12" {
			t.Errorf("%s remediation_command %q, want a toolchain bump", id, c)
		}
		if f.Metadata["stdlib_version_source"] != "toolchain" {
			t.Errorf("%s stdlib_version_source %q", id, f.Metadata["stdlib_version_source"])
		}
		if !strings.Contains(f.Message, "Go 1.26.12") {
			t.Errorf("%s message does not name the fixed Go release: %q", id, f.Message)
		}
	}
}

// Without a toolchain line the go directive is a minimum, not the release the
// build uses: the finding says so, so a reader does not take it for a pin.
func TestGoDirectiveStdlibSaysItIsAMinimum(t *testing.T) {
	dir := t.TempDir()
	mod := filepath.Join(dir, "go.mod")
	if err := os.WriteFile(mod, []byte("module example.com/svc\n\ngo 1.26.3\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	src := &stubSource{name: "stub", records: map[string][]vulnsource.Record{"stdlib": {
		stdlibRecord("GO-2026-7049", "1.26.12", "net/http"),
	}}}
	arts := []discovery.Artifact{{Path: "go.mod", AbsPath: mod, Type: discovery.Lockfile}}
	_, fs, err := NewAnalyzer(WithSource(src)).ScanArtifacts(context.Background(), arts)
	if err != nil {
		t.Fatal(err)
	}
	var f *findings.Finding
	for _, x := range fs.Findings() {
		if x.Metadata["package"] == "stdlib" {
			f = &x
		}
	}
	if f == nil {
		t.Fatal("no stdlib finding from the go directive")
	}
	if f.Location.StartLine != 3 || f.Metadata["stdlib_version_source"] != "go_directive" {
		t.Errorf("line %d source %q", f.Location.StartLine, f.Metadata["stdlib_version_source"])
	}
	if f.Confidence != findings.ConfidenceMedium {
		t.Errorf("confidence %s: a minimum is matched like a range's lower bound, at medium", f.Confidence)
	}
	if !strings.Contains(f.Message, "minimum") {
		t.Errorf("message does not say the go directive is a minimum: %q", f.Message)
	}
}

// A binary's standard library is fixed by rebuilding it, which nox cannot do;
// `go get stdlib@v…` is not a command that exists.
func TestBinaryStdlibRemediationIsManual(t *testing.T) {
	meta := map[string]string{"remediation_command": "go get stdlib@v1.26.12", "remediation_action": "upgrade"}
	addStdlibRemediation(meta, Package{Name: "stdlib", Version: "1.26.11", Ecosystem: "go", Origin: OriginGoBinary}, "1.26.12")
	if _, ok := meta["remediation_command"]; ok || meta["remediation_action"] != "manual" ||
		!strings.Contains(meta["remediation_note"], "1.26.12") {
		t.Errorf("binary stdlib remediation: %+v", meta)
	}
}
