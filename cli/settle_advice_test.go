package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nox-hq/nox/core/catalog"
	"github.com/nox-hq/nox/core/detail"
	"github.com/nox-hq/nox/core/findings"
)

// Every place that shows a finding's advice names the form nox reads as safe and the line to write.
func TestWhereTheAdviceIsShown(t *testing.T) {
	dir := t.TempDir()
	src := "package shop\n\nimport \"database/sql\"\n\nfunc find(db *sql.DB, v string) {\n\tdb.Query(\"SELECT a FROM t WHERE id = \" + v)\n}\n"
	if err := os.WriteFile(filepath.Join(dir, "a.go"), []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("NOX_HOME", t.TempDir())
	t.Setenv("NOX_NO_DEFAULT_REGISTRY", "1")
	const form, mark = `pgx.Identifier{schema, "orders"}.Sanitize()`, "nox:ignore SQLI-001 -- <why it is safe>"

	_, why, _ := runNox(t, "why", dir, "SQLI-001", "--offline")
	settle, todo := strings.Index(why, "How to settle it"), strings.Index(why, "What to do")
	if todo < 0 || settle < todo || strings.Index(why, form) < settle || strings.Index(why, "// "+mark) < strings.Index(why, form) {
		t.Errorf("nox why does not show the repair, the form and the mark in this order:\n%s", why)
	}
	_, why, _ = runNox(t, "why", dir, "SQLI-001", "--offline", "--json")
	var answers []struct {
		Settle struct {
			Forms []struct{ Code string } `json:"safe_forms"`
			Mark  string                  `json:"mark"`
		} `json:"how_to_settle"`
	}
	if err := json.Unmarshal([]byte(why), &answers); err != nil || len(answers) != 1 || len(answers[0].Settle.Forms) != 2 || answers[0].Settle.Mark != "// "+mark {
		t.Errorf("nox why --json: %v %+v", err, answers)
	}

	_, out, _ := runNox(t, "scan", dir, "--offline", "--format", "json,sarif", "--output", dir)
	if !strings.Contains(out, "the line to write: nox why ") {
		t.Errorf("the scan does not say where the advice is:\n%s", out)
	}
	sarif, err := os.ReadFile(filepath.Join(dir, "results.sarif"))
	if err != nil || !strings.Contains(string(sarif), "What nox reads as safe") || !strings.Contains(string(sarif), "nox:ignore SQLI-001 -- ") {
		t.Errorf("the SARIF help does not hold the advice: %v", err)
	}

	f := findings.Finding{RuleID: "SQLI-001", Location: findings.Location{FilePath: "a.go", StartLine: 6}}
	if d := detail.Enrich(&f, dir, nil, catalog.Catalog(), 1); d.Settle == nil || d.Settle.Mark != "// "+mark {
		t.Errorf("the finding's detail does not hold the advice: %+v", d.Settle)
	}
}
