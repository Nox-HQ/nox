package authz

import (
	"os"
	"strings"
	"testing"
)

// Coverage is a constant for its callers; the list it is made from is RouteReaders.
func TestCoverageIsBuiltFromRouteReaders(t *testing.T) {
	if Coverage != CoverageText() {
		t.Errorf("Coverage %q is not built from RouteReaders (%q)", Coverage, CoverageText())
	}
}

// docs/threat-model.md names the frameworks whose routes are read in two places. Each has to hold
// the whole list as it is built from RouteReaders: a reader that is added, renamed or taken out
// without the docs fails here (#1334).
func TestThreatModelDocsNameEveryRouteReader(t *testing.T) {
	content, err := os.ReadFile("../../../docs/threat-model.md")
	if err != nil {
		t.Fatal(err)
	}
	docs := strings.Join(strings.Fields(string(content)), " ") // a sentence goes over several lines
	for place, c := range map[string]struct{ before, list, after string }{
		"the row Entry points (routes) of the System elements table": {"for every framework in `authz.RouteReaders`: ", ReadersByLanguage(), " |"},
		"the note on the authorization leads":                        {"authorization leads come from the ", strings.TrimSuffix(CoverageText(), " routes"), " "},
	} {
		if !strings.Contains(docs, c.before+c.list+c.after) {
			t.Errorf("docs/threat-model.md, %s, does not say %q", place, c.before+c.list)
		}
	}
}
