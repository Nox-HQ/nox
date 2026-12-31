package sqltext

import (
	"reflect"
	"testing"

	"github.com/nox-hq/nox/core/findings"
	"github.com/nox-hq/nox/core/lexctx"
)

func TestTextProofOnlyRemovesFindings(t *testing.T) {
	// Run the existing tables through their normal entry points. The wrapper
	// sees the exact source each test assembled, including any neighbor files.
	original := scanFile
	t.Cleanup(func() { scanFile = original })
	scans := 0
	for _, suite := range []struct {
		name string
		run  func(*testing.T)
	}{
		{"queries", TestSplicedSQLRunAsAQuery},
		{"nonqueries", TestNotSplicedOrNotRun},
		{"message", TestMessageNamesTheValue},
		{"bound values", TestBoundValues},
		{"Go constants", TestGoConstants},
		{"Go fixed parts", TestFixedPartsInGo},
		{"Go query changes", TestAGoQueryThatChangesLater},
		{"Go query result", TestWhereTheResultGoesInGo},
		{"Go stored result", TestAResultInAVariableInGo},
		{"Go request values", TestGoRequestInQuery},
		{"Go query forms", TestGoQueryForms},
		{"Go query depth", TestGoOneLevel},
		{"Go separate queries", TestGoOneFindingForEachQuery},
		{"Go work limit", TestGoWorkHasALimit},
		{"Go fixed query work", TestGoFixedQueriesTime},
		{"Go unread file", TestGoFileThatIsTooMuch},
		{"Python fixed parts", TestFixedPartsInPython},
		{"Python query changes", TestAPythonQueryThatChangesLater},
		{"Python query result", TestWhereTheResultGoesInPython},
		{"Python stored result", TestAResultInAVariableInPython},
		{"JavaScript fixed parts", TestFixedPartsInJavaScript},
		{"JavaScript query result", TestWhereTheResultGoesInJavaScript},
		{"JavaScript stored result", TestAResultInAVariableInJavaScript},
		{"JavaScript fixed query work", TestFixedPartsInJavaScriptTime},
		{"Python fixed query work", TestFixedPartsTime},
		{"cut-off files", TestAFileThatEndsAnywhere},
		{"query chain work", TestAChainOfQueriesIsLinearWork},
	} {
		t.Run(suite.name, func(t *testing.T) {
			previous := scans
			scanFile = func(path string, lang lexctx.Lang, src []byte, neighbors func(file, pkg string) goNames) ([]findings.Finding, bool) {
				before, allBefore := scanWithTextProof(path, lang, src, neighbors, false)
				after, allAfter := scanWithTextProof(path, lang, src, neighbors, true)
				scans++
				if allBefore != allAfter {
					t.Errorf("%s: enabling the proof changed scan completeness", path)
				}
				for _, got := range after {
					for len(before) > 0 && !reflect.DeepEqual(before[0], got) {
						before = before[1:]
					}
					if len(before) == 0 {
						t.Errorf("%s:%d: added or changed a finding: %s\n%s", path, got.Location.StartLine, got.Message, src)
						break
					}
					before = before[1:]
				}
				return after, allAfter
			}
			t.Cleanup(func() { scanFile = original })
			suite.run(t)
			if scans == previous {
				t.Fatal("the test did not scan a file")
			}
		})
	}
	t.Logf("compared %d scans with the proof off and on", scans)
}

func TestSameLineKeepsUnprovenCandidate(t *testing.T) {
	const src = "const name = 'sample';\ndb.raw(`name = '${name}'`); db.query('SELECT price FROM ' + requested);\n"
	before, _ := scanWithTextProof("store.ts", lexctx.LangJavaScript, []byte(src), nil, false)
	after, _ := scanWithTextProof("store.ts", lexctx.LangJavaScript, []byte(src), nil, true)
	if len(before) != 1 || !reflect.DeepEqual(before, after) {
		t.Fatalf("want the original finding, got %v before and %v after", before, after)
	}
}
