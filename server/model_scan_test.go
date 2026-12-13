package server

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func TestModelToolsSelectMCPScanByWorkspace(t *testing.T) {
	workspace := t.TempDir()
	project := filepath.Join(workspace, "project")
	if err := os.Mkdir(project, 0o750); err != nil {
		t.Fatal(err)
	}
	other := t.TempDir()
	s := New("test", []string{workspace, other})
	srv := registeredServer(t, s)
	sep := string(os.PathSeparator)
	scanPath := workspace + sep + "." + sep + "project"
	writeFile(t, project, "app.py", "from flask import Flask\napp = Flask(__name__)\n@app.get('/chosen-project')\ndef status():\n    return 'ok'\n")
	for _, path := range []string{scanPath, other} {
		result := executeTool(t, srv, "scan", payload(t, scanInput{Path: path, Only: []string{"code"}}))
		if result.isError {
			t.Fatalf("scan %q: %s", path, result.text)
		}
	}

	canonical, err := filepath.EvalSymlinks(project)
	if err != nil {
		t.Fatal(err)
	}
	check := func(t *testing.T, path string) {
		t.Helper()
		input := payload(t, map[string]string{"path": path})
		plan := executeTool(t, srv, "attack_plan", input)
		if plan.isError || !strings.Contains(plan.text, payload(t, canonical)) {
			t.Errorf("attack_plan for %q did not select %q: %s", path, canonical, plan.text)
		}
		model := executeTool(t, srv, "threat_model", input)
		if model.isError || !strings.Contains(model.text, "/chosen-project") {
			t.Errorf("threat_model for %q did not select the route from the requested workspace (isError=%t)", path, model.isError)
		}
	}
	check(t, project+sep)
	t.Run("symlink", func(t *testing.T) {
		alias := filepath.Join(workspace, "alias")
		if err := os.Symlink(project, alias); err != nil {
			t.Skipf("cannot create symlink: %v", err)
		}
		check(t, alias)
	})
}

func TestModelToolsExplainCLIReportsRequireMCPScan(t *testing.T) {
	dir := t.TempDir()
	reports := filepath.Join(dir, ".nox", "reports")
	if err := os.MkdirAll(reports, 0o750); err != nil {
		t.Fatal(err)
	}
	writeFile(t, reports, "findings.json", `{"meta":{"tool_name":"nox"},"findings":[]}`)

	srv := registeredServer(t, New("test", []string{dir}))
	canonical, err := filepath.EvalSymlinks(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"attack_plan", "threat_model"} {
		got := executeTool(t, srv, name, payload(t, map[string]string{"path": dir + string(os.PathSeparator)}))
		if !got.isError {
			t.Errorf("%s unexpectedly accepted CLI scan reports", name)
		}
		for _, want := range []string{strconv.Quote(canonical), "MCP scan", "CLI", "server session", "scan tool"} {
			if !strings.Contains(got.text, want) {
				t.Errorf("%s error lacks %q: %s", name, want, got.text)
			}
		}
	}
}
