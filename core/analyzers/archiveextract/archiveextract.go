// Package archiveextract reports archive extraction that can write an entry
// outside its destination directory.
//
// Two shapes are reported, in the function that writes:
//
//   - ARCHIVE-001 (CWE-22): a file, directory or link is created at a path
//     built from an entry's name, and nothing checks that the path stays
//     inside the destination.
//   - ARCHIVE-002 (CWE-59): the extraction checks entry paths as text
//     (filepath.Join then strings.HasPrefix, filepath.Rel, filepath.IsLocal,
//     a ".." test) and also creates symbolic or hard links from the archive.
//     A textual check describes the path, not what the file system resolves
//     it to once the archive's own links exist, so it does not confine the
//     write.
//
// Not reported: extraction through an *os.Root (Go 1.24+), whose methods the
// kernel confines; a name reduced to its base name; a join that resolves
// links (securejoin); a textual check where the extraction creates no links;
// test files.
package archiveextract

import (
	"context"
	"os"

	"github.com/nox-hq/nox/core/discovery"
	"github.com/nox-hq/nox/core/findings"
	"github.com/nox-hq/nox/core/lexctx"
	"github.com/nox-hq/nox/core/rules"
	"github.com/nox-hq/nox/core/srcfile"
)

// Rule IDs.
const (
	RuleNoContainment    = "ARCHIVE-001"
	RuleTextualWithLinks = "ARCHIVE-002"
)

// Analyzer reports archive extraction that can write outside its destination.
type Analyzer struct{}

// NewAnalyzer constructs the archive-extraction analyzer.
func NewAnalyzer() *Analyzer { return &Analyzer{} }

var references = []string{
	"https://cwe.mitre.org/data/definitions/22.html",
	"https://cwe.mitre.org/data/definitions/59.html",
	"https://pkg.go.dev/os#Root",
}

// Rules returns the rules this analyzer can emit, for the rule catalogue.
func (a *Analyzer) Rules() *rules.RuleSet {
	rs := rules.NewRuleSet()
	rs.Add(&rules.Rule{
		ID:          RuleNoContainment,
		Version:     "1.0",
		Description: "Archive entry written to a path built from its name with no check that the path stays inside the destination",
		Severity:    findings.SeverityHigh,
		// Medium: whether an attacker supplies the archive is outside what
		// one file shows.
		Confidence: findings.ConfidenceMedium,
		Tags:       []string{"archive", "path-traversal", "zip-slip", "owasp-a01"},
		Remediation: "Extract through a handle confined to the destination: os.OpenRoot(dst) and the Root's Create, OpenFile, MkdirAll and Symlink (Go 1.24+). " +
			"Otherwise reject any entry whose cleaned name is absolute or not local (filepath.IsLocal), and do not create links from the archive.",
		References: references,
		Metadata:   map[string]string{"cwe": "CWE-22"},
	})
	rs.Add(&rules.Rule{
		ID:          RuleTextualWithLinks,
		Version:     "1.0",
		Description: "Archive extraction confines entry paths by their text while also creating links from the archive",
		Severity:    findings.SeverityHigh,
		Confidence:  findings.ConfidenceMedium,
		Tags:        []string{"archive", "path-traversal", "symlink", "owasp-a01"},
		Remediation: "A check on the path's text does not account for links the archive has already created under the destination. " +
			"Extract through os.OpenRoot(dst) and the Root's methods (Go 1.24+), which resolve every component inside the root, or refuse link entries.",
		References: references,
		Metadata:   map[string]string{"cwe": "CWE-59"},
	})
	return rs
}

// ScanArtifacts reports archive extraction across discovered sources.
func (a *Analyzer) ScanArtifacts(ctx context.Context, artifacts []discovery.Artifact) (*findings.FindingSet, error) {
	return a.ScanArtifactsInContext(ctx, artifacts, artifacts)
}

// ScanArtifactsInContext reports on artifacts and looks for path checks in the
// packages of the whole tree, which a scan of changed files (--changed-since)
// does not report on.
func (a *Analyzer) ScanArtifactsInContext(ctx context.Context, artifacts, all []discovery.Artifact) (*findings.FindingSet, error) {
	fs := findings.NewFindingSet()
	var files srcfile.Reader
	defer files.Close()
	tree := newGoTree(all, os.ReadFile)
	for _, art := range artifacts {
		if err := ctx.Err(); err != nil {
			return fs, err
		}
		lang := lexctx.LangFromPath(art.Path)
		if lang != lexctx.LangGo && specs[lang] == nil {
			continue
		}
		content, err := files.Next(art.AbsPath)
		if err != nil {
			continue
		}
		found := ScanFile(art.Path, lang, content)
		if lang == lexctx.LangGo {
			found = scanGo(art.Path, content, tree)
		}
		for _, f := range found {
			fs.Add(f)
		}
	}
	return fs, nil
}

func newFinding(rule, msg, cwe, path string, line int, lang string) findings.Finding {
	return findings.Finding{
		RuleID:     rule,
		Severity:   findings.SeverityHigh,
		Confidence: findings.ConfidenceMedium,
		Message:    msg,
		Location:   findings.Location{FilePath: path, StartLine: line, EndLine: line},
		Metadata:   map[string]string{"cwe": cwe, "language": lang},
	}
}
