package core

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// CODEINJ-001 reports evaluated text once: where TAINT-005 traces a request
// value to the eval (CWE-95), CODEINJ-001 yields and the flow -- the finding
// that names the source -- stays; where no flow reaches the eval (a stored
// formula in a service function), CODEINJ-001 stands.
func TestCodeInjectionYieldsToTheTaintFlow(t *testing.T) {
	dir := t.TempDir()
	files := map[string]string{
		"app.py": "import flask\napp = flask.Flask(__name__)\n@app.route('/x')\ndef x():\n    return str(eval(flask.request.args['e']))\n",
		"svc.py": "def run(formula):\n    return eval(formula)\n",
	}
	for name, content := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	result, err := RunScanWithOptions(dir, ScanOptions{Offline: true, DisableOSV: true})
	if err != nil {
		t.Fatalf("scan: %v", err)
	}
	byLine := map[string][]string{}
	for _, f := range result.Findings.Findings() {
		k := filepath.Base(f.Location.FilePath)
		if f.Location.StartLine == 5 && k == "app.py" || f.Location.StartLine == 2 && k == "svc.py" {
			byLine[k] = append(byLine[k], f.RuleID)
		}
	}
	if app := byLine["app.py"]; !slices.Contains(app, "TAINT-005") || slices.Contains(app, "CODEINJ-001") {
		t.Fatalf("app.py line 5: want TAINT-005 kept and CODEINJ-001 withheld, got %v", app)
	}
	if !slices.Contains(byLine["svc.py"], "CODEINJ-001") {
		t.Fatalf("svc.py line 2: want CODEINJ-001 where no flow reaches the eval, got %v", byLine["svc.py"])
	}
}
