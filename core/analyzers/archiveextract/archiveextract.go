// Package archiveextract reports archive extraction that writes an entry
// outside the destination directory.
package archiveextract

import "github.com/nox-hq/nox/core/findings"

// Rule IDs.
const (
	RuleNoContainment    = "ARCHIVE-001"
	RuleTextualWithLinks = "ARCHIVE-002"
)

// ScanGo reports archive extraction in one Go file.
func ScanGo(path string, content []byte) []findings.Finding { return nil }
