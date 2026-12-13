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
		{"toolchain above go", "module m\n\ngo 1.26.3\n\ntoolchain go1.26.11\n", "1.26.11", OriginGoToolchain, 5, true},
		// The go command never builds below the go line, whatever toolchain says.
		{"toolchain below go: the go line wins", "module m\n\ngo 1.26.11\n\ntoolchain go1.26.3\n", "1.26.11", OriginGoToolchain, 3, true},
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
		if f.Confidence != findings.ConfidenceMedium || f.Severity == findings.SeverityInfo {
			t.Errorf("%s confidence %s severity %s: a toolchain line is a minimum, matched at medium, severity kept", id, f.Confidence, f.Severity)
		}
		if !strings.Contains(f.Message, "Go 1.26.12") || !strings.Contains(f.Message, "minimum") {
			t.Errorf("%s message does not name the fixed Go release: %q", id, f.Message)
		}
	}
}

// Without a toolchain line, the go directive is only a minimum, and for a
// library it says nothing about the toolchain its consumers build with. Before
// Go 1.21 it is a language version and constrains no toolchain at all. So a
// bare go line is read only for a module that builds a program (a package
// main), and its findings are info: visible, never gating (#1273 review).
func TestGoDirectiveStdlib(t *testing.T) {
	tests := []struct {
		name, gomod string
		main        bool
		want        bool
	}{
		{"main module", "module example.com/svc\n\ngo 1.26.3\n", true, true},
		{"library", "module example.com/lib\n\ngo 1.26.3\n", false, false},
		{"pre-1.21 main module", "module example.com/old\n\ngo 1.20\n", true, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			mod := filepath.Join(dir, "go.mod")
			if err := os.WriteFile(mod, []byte(tt.gomod), 0o644); err != nil {
				t.Fatal(err)
			}
			pkg := "package lib\n\nfunc F() {}\n"
			if tt.main {
				pkg = "package main\n\nfunc main() {}\n"
			}
			src := filepath.Join(dir, "main.go")
			if err := os.WriteFile(src, []byte(pkg), 0o644); err != nil {
				t.Fatal(err)
			}
			stub := &stubSource{name: "stub", records: map[string][]vulnsource.Record{"stdlib": {
				stdlibRecord("GO-2026-7049", "1.26.12", "net/http"),
			}}}
			arts := []discovery.Artifact{
				{Path: "go.mod", AbsPath: mod, Type: discovery.Lockfile},
				{Path: "main.go", AbsPath: src, Type: discovery.Source},
			}
			_, fs, err := NewAnalyzer(WithSource(stub)).ScanArtifacts(context.Background(), arts)
			if err != nil {
				t.Fatal(err)
			}
			var f *findings.Finding
			for _, x := range fs.Findings() {
				if x.Metadata["package"] == "stdlib" {
					f = &x
				}
			}
			if (f != nil) != tt.want {
				t.Fatalf("stdlib finding = %v, want %v", f != nil, tt.want)
			}
			if f == nil {
				return
			}
			if f.Severity != findings.SeverityInfo || f.Metadata["stdlib_version_source"] != "go_directive" {
				t.Errorf("severity %s source %q: a bare go line is info", f.Severity, f.Metadata["stdlib_version_source"])
			}
			if !strings.Contains(f.Message, "minimum") {
				t.Errorf("message does not say the go directive is a minimum: %q", f.Message)
			}
		})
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

// A bare go line is a minimum, not the release that builds the module: no
// toolchain line pins one, so nox fix must not add one (#1273 review). The
// dependency-CVE audit failed main on 119 such findings that the planner
// turned into `go get toolchain@go…` for example modules.
func TestGoDirectiveStdlibRemediationIsManual(t *testing.T) {
	meta := map[string]string{"remediation_command": "go get stdlib@v1.26.12", "remediation_action": "upgrade"}
	addStdlibRemediation(meta, Package{Name: "stdlib", Version: "1.25.0", Ecosystem: "go", Origin: OriginGoDirective}, "1.26.12")
	if _, ok := meta["remediation_command"]; ok || meta["remediation_action"] != "manual" ||
		!strings.Contains(meta["remediation_note"], "1.26.12") || !strings.Contains(meta["remediation_note"], "toolchain") {
		t.Errorf("go directive stdlib remediation: %+v", meta)
	}
	// A toolchain line is the module's own pin: moving it stays automatic.
	meta = map[string]string{}
	addStdlibRemediation(meta, Package{Name: "stdlib", Version: "1.26.11", Ecosystem: "go", Origin: OriginGoToolchain}, "1.26.12")
	if meta["remediation_action"] != "upgrade" || meta["remediation_command"] != "go get toolchain@go1.26.12" {
		t.Errorf("toolchain stdlib remediation: %+v", meta)
	}
}

// A bare go line is a minimum, so its advisories are one info finding per
// module listing them, not one alert each (#1273: ~100 Code Scanning alerts
// on two example go.mod files). A toolchain line makes the release real, so
// each advisory stays its own finding.
func TestGoDirectiveStdlibCollapsesPerModule(t *testing.T) {
	scan := func(t *testing.T, gomod string, recs ...vulnsource.Record) []findings.Finding {
		t.Helper()
		dir := t.TempDir()
		mod := filepath.Join(dir, "go.mod")
		src := filepath.Join(dir, "main.go")
		if err := os.WriteFile(mod, []byte(gomod), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(src, []byte("package main\n\nfunc main() {}\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		stub := &stubSource{name: "stub", records: map[string][]vulnsource.Record{"stdlib": recs}}
		arts := []discovery.Artifact{
			{Path: "go.mod", AbsPath: mod, Type: discovery.Lockfile},
			{Path: "main.go", AbsPath: src, Type: discovery.Source},
		}
		_, fs, err := NewAnalyzer(WithSource(stub)).ScanArtifacts(context.Background(), arts)
		if err != nil {
			t.Fatal(err)
		}
		var out []findings.Finding
		for _, f := range fs.Findings() {
			if f.RuleID == "VULN-001" && f.Metadata["package"] == "stdlib" {
				out = append(out, f)
			}
		}
		return out
	}
	recs := []vulnsource.Record{
		stdlibRecord("GO-2026-7049", "1.25.12", "net/http"),
		stdlibRecord("GO-2025-4010", "1.25.2", "net/url"),
		stdlibRecord("GO-2026-4337", "1.25.7", "crypto/tls"),
	}
	const bare = "module example.com/svc\n\ngo 1.25.0\n"

	t.Run("a bare go line: one finding per module", func(t *testing.T) {
		got := scan(t, bare, recs...)
		if len(got) != 1 {
			t.Fatalf("%d stdlib findings, want 1: %+v", len(got), got)
		}
		f := got[0]
		if f.Severity != findings.SeverityInfo || f.Location.FilePath != "go.mod" || f.Location.StartLine != 3 {
			t.Errorf("severity %s at %s:%d", f.Severity, f.Location.FilePath, f.Location.StartLine)
		}
		m := f.Metadata
		if m["vuln_ids"] != "GO-2025-4010,GO-2026-4337,GO-2026-7049" || m["advisory_count"] != "3" {
			t.Errorf("vuln_ids %q advisory_count %q", m["vuln_ids"], m["advisory_count"])
		}
		if m["vuln_id"] != "" {
			t.Errorf("a collapsed finding names no single advisory, got vuln_id %q", m["vuln_id"])
		}
		if m["fixed_in"] != "1.25.12" || m["remediation_action"] != "manual" || m["stdlib_version_source"] != "go_directive" {
			t.Errorf("fixed_in %q action %q source %q", m["fixed_in"], m["remediation_action"], m["stdlib_version_source"])
		}
		for _, id := range []string{"GO-2025-4010", "GO-2026-4337", "GO-2026-7049", "1.25.0", "minimum", "1.25.12"} {
			if !strings.Contains(f.Message, id) {
				t.Errorf("message lacks %q: %s", id, f.Message)
			}
		}
	})

	t.Run("the fingerprint does not move as advisories are published", func(t *testing.T) {
		a, b := scan(t, bare, recs[:2]...), scan(t, bare, recs...)
		if len(a) != 1 || len(b) != 1 || a[0].Fingerprint != b[0].Fingerprint {
			t.Errorf("fingerprints differ: %v vs %v", a, b)
		}
	})

	t.Run("a toolchain line: one finding per advisory", func(t *testing.T) {
		got := scan(t, bare+"\ntoolchain go1.25.1\n", recs...)
		if len(got) != 3 {
			t.Fatalf("%d stdlib findings, want 3", len(got))
		}
		for _, f := range got {
			if f.Metadata["vuln_id"] == "" || f.Metadata["vuln_ids"] != "" {
				t.Errorf("toolchain finding collapsed: %+v", f.Metadata)
			}
		}
	})
}
