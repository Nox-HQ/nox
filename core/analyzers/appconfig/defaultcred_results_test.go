package appconfig

import (
	"strings"
	"testing"
)

// A const block in which every name is a result named by its value is a list
// of results; one of them being "pass" is no password (#1665).
func TestAPassingResultIsNoPassword(t *testing.T) {
	for name, block := range map[string]string{
		"pass and skip":  "const (\n\tOutcomePass = \"pass\"\n\tOutcomeSkip = \"skip\"\n)\n",
		"typed":          "type Status string\n\nconst (\n\tStatusPass Status = \"pass\"\n\tStatusFail Status = \"fail\"\n\t// what could not run\n\tStatusError   Status = \"error\"\n\tStatusUnknown Status = \"unknown\"\n)\n",
		"no prefix":      "const (\n\tPass = \"pass\"\n\tFail = \"fail\"\n)\n",
		"capitals apart": "const (\n\tpass    = \"PASS\"\n\tfailed  = \"FAILED\"\n\tskipped = \"SKIPPED\"\n)\n",
	} {
		if got := scanDefaultCredFile("report/outcome.go", []byte("package report\n\n"+block)); len(got) != 0 {
			t.Errorf("%s: %s", name, got[0].Message)
		}
	}
	for name, src := range map[string]string{
		"alone":                   "const dbPass = \"pass\"\n",
		"alone in a block":        "const (\n\tAdminPass = \"pass\"\n)\n",
		"beside a user":           "const (\n\tdbUser = \"user\"\n\tdbPass = \"pass\"\n\tdbSkip = \"skip\"\n)\n",
		"beside a host":           "const (\n\tdbHost = \"localhost\"\n\tdbPass = \"pass\"\n\tdbFail = \"fail\"\n)\n",
		"beside another password": "const (\n\tOutcomePass = \"pass\"\n\tOutcomeSkip = \"skip\"\n\tAdminPass   = \"admin\"\n)\n",
		"only an error beside":    "const (\n\tsmtpPass  = \"pass\"\n\tsmtpError = \"error\"\n)\n",
		"another prefix":          "const (\n\tdbPass      = \"pass\"\n\tOutcomeSkip = \"skip\"\n)\n",
		"another value":           "const (\n\tOutcomePass = \"password\"\n\tOutcomeSkip = \"skip\"\n)\n",
		"variables":               "var (\n\tOutcomePass = \"pass\"\n\tOutcomeSkip = \"skip\"\n)\n",
		"not one block":           "const OutcomePass = \"pass\"\n\nconst OutcomeSkip = \"skip\"\n",
		"a second block":          "const (\n\tOutcomeFail = \"fail\"\n\tOutcomeSkip = \"skip\"\n)\n\nconst (\n\tdbPass = \"pass\"\n)\n",
		"a sibling is no literal": "const (\n\tOutcomePass = \"pass\"\n\tOutcomeSkip = \"skip\"\n\tOutcomeAll  = OutcomePass + OutcomeSkip\n)\n",
		"in a function body too":  "const (\n\tOutcomePass = \"pass\"\n\tOutcomeSkip = \"skip\"\n)\n\nfunc f() { dbPass := \"pass\"; _ = dbPass }\n",
	} {
		got := scanDefaultCredFile("report/outcome.go", []byte("package report\n\n"+src))
		if len(got) == 0 || strings.Contains(got[0].Message, "Outcome") && name == "in a function body too" {
			t.Errorf("%s: %v", name, got)
		}
	}
}
