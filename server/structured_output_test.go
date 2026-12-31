package server

import (
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nox-hq/nox/core/report"
	"github.com/nox-hq/nox/plugin"
	"github.com/santhosh-tekuri/jsonschema/v6"
	mcp "go.klarlabs.de/mcp"
)

// textOf concatenates the text content blocks of a StructuredResult. The
// converted tool handlers put their JSON rendering (or an "Error: ..." message)
// in text content, so tests can assert on it exactly as they did when the
// handlers returned a plain string.
func textOf(r mcp.StructuredResult) string {
	var b strings.Builder
	for _, c := range r.Content {
		if c.Type == "text" {
			b.WriteString(c.Text)
		}
	}
	return b.String()
}

// Exercise the registered tools with the same schema and JSON values a client
// receives. Looking up the registered schemas also catches newly added tools
// that need arguments to produce a successful result.
func TestStructuredOutputSchemas(t *testing.T) {
	for _, populated := range []bool{false, true} {
		name := "empty"
		if populated {
			name = "populated"
		}
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			runTestGit(t, dir, "init", "-b", "main")
			runTestGit(t, dir, "commit", "--allow-empty", "-m", "base")
			s := New("test", []string{dir}, WithPluginHost(plugin.NewHost()))
			srv := registeredServer(t, s)
			pathInput := map[string]any{"path": dir}
			scanArgs := map[string]any{"path": dir, "only": []string{"secrets", "code"}}
			validateToolOutput(t, srv, "scan", scanArgs)
			previous := writePreviousModel(t, s, dir)

			if populated {
				writeFile(t, dir, "new.env", changeTestNewKey)
				writeFile(t, dir, "app.py", "from flask import Flask\napp = Flask(__name__)\n@app.get('/status')\ndef status():\n    return 'ok'\n")
				runTestGit(t, dir, "add", "new.env", "app.py")
			}
			runTestGit(t, dir, "commit", "--allow-empty", "-m", "head")
			vexPath := filepath.Join(dir, "vex.json")
			writeFile(t, dir, "vex.json", `{"statements":[{"vulnerability":"CVE-2024-0001","status":"fixed"}]}`)
			validateToolOutput(t, srv, "scan", scanArgs)

			if !populated {
				// A full empty scan has no questions about omitted scopes. Keep the
				// scoped scan above to exercise a model with no STRIDE rows.
				t.Run("threat_model_without_questions", func(t *testing.T) {
					writeFile(t, dir, ".nox.yaml", "scan:\n  osv: {disabled: true}\n  intelligence: {disabled: true}\n  slop: {disabled: true}\n  mcp_feed: {disabled: true}\n")
					full := registeredServer(t, New("test", []string{dir}))
					validateToolOutput(t, full, "scan", pathInput)
					model := validateToolOutput(t, full, "threat_model", nil)["model"].(map[string]any)
					if questions, ok := model["questions"].([]any); !ok || len(questions) != 0 {
						t.Fatalf("full empty scan questions = %v, want []", model["questions"])
					}
				})
			}

			var findingID, fingerprint string
			if populated {
				fs := s.getCache("").result.Findings.ActiveFindings()
				if len(fs) == 0 {
					t.Fatal("populated fixture has no active findings")
				}
				findingID, fingerprint = fs[0].ID, fs[0].Fingerprint
			}
			for _, info := range srv.Tools() {
				if info.OutputSchema == nil {
					continue
				}
				t.Run(info.Name, func(t *testing.T) {
					switch info.Name {
					case "scan":
						// The first and repeated scan were validated above.
					case "diff":
						validateToolOutput(t, srv, info.Name, map[string]any{"path": dir, "base": "HEAD~1", "offline": true})
					case "baseline_status":
						validateToolOutput(t, srv, info.Name, pathInput)
					case "vex_status":
						validateToolOutput(t, srv, info.Name, map[string]any{"path": vexPath})
					case "get_finding_detail":
						if populated {
							validateToolOutput(t, srv, info.Name, map[string]any{"finding_id": findingID})
						}
					case "get_finding_by_fingerprint":
						validateToolOutput(t, srv, info.Name, map[string]any{"fingerprint": fingerprint + "-missing"})
						if populated {
							validateToolOutput(t, srv, info.Name, map[string]any{"fingerprint": fingerprint})
						}
					case "why":
						if populated {
							validateToolOutput(t, srv, info.Name, map[string]any{"fingerprint": fingerprint})
						}
					case "threat_model":
						t.Run("current", func(t *testing.T) { validateToolOutput(t, srv, info.Name, nil) })
						t.Run("previous", func(t *testing.T) {
							validateToolOutput(t, srv, info.Name, map[string]any{"previous": previous})
						})
					default:
						validateToolOutput(t, srv, info.Name, nil)
					}
				})
			}
		})
	}
}

func validateToolOutput(t *testing.T, srv *mcp.Server, name string, input map[string]any) map[string]any {
	t.Helper()
	tool, ok := srv.GetTool(name)
	if !ok || tool.OutputSchema() == nil {
		t.Fatalf("%s has no registered output schema", name)
	}
	if input == nil {
		input = map[string]any{}
	}
	raw, err := tool.Execute(t.Context(), json.RawMessage(payload(t, input)))
	if err != nil {
		t.Fatal(err)
	}
	out, ok := raw.(mcp.StructuredResult)
	if !ok || out.IsError || out.StructuredContent == nil {
		t.Fatalf("%s did not return successful structured content: %v", name, raw)
	}
	const schemaURL = "https://nox.test/output-schema.json"
	doc, err := jsonschema.UnmarshalJSON(strings.NewReader(payload(t, tool.OutputSchema())))
	if err != nil {
		t.Fatal(err)
	}
	compiler := jsonschema.NewCompiler()
	if err := compiler.AddResource(schemaURL, doc); err != nil {
		t.Fatal(err)
	}
	validator, err := compiler.Compile(schemaURL)
	if err != nil {
		t.Fatal(err)
	}
	if err := validator.Validate(out.StructuredContent); err != nil {
		t.Error(err)
	}
	return out.StructuredContent
}

// TestStructuredResultCarriesTypedContent confirms the structured() helper
// emits both a JSON text rendering and structuredContent, and that toolError
// flags isError while preserving the "Error: " text prefix the tests rely on.
func TestStructuredResultCarriesTypedContent(t *testing.T) {
	res, err := structured(summaryOutput{ActiveFindings: 3, BySeverity: map[string]int{"high": 3}})
	if err != nil {
		t.Fatalf("structured: %v", err)
	}
	if res.IsError {
		t.Error("structured result unexpectedly flagged isError")
	}
	if res.StructuredContent == nil {
		t.Fatal("structuredContent must be populated for a structured tool")
	}
	if got, ok := res.StructuredContent["active_findings"].(float64); !ok || got != 3 {
		t.Errorf("structuredContent[active_findings] = %v, want 3", res.StructuredContent["active_findings"])
	}
	if !strings.Contains(textOf(res), `"active_findings": 3`) {
		t.Errorf("text content missing JSON rendering: %s", textOf(res))
	}

	e := toolError("no scan results available")
	if !e.IsError {
		t.Error("toolError must flag isError")
	}
	if !strings.HasPrefix(textOf(e), "Error:") {
		t.Errorf("toolError text = %q, want an \"Error:\" prefix", textOf(e))
	}
}

func TestScanToolReportsFileOmissions(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, ".noxignore", "private.py\n")
	writeFile(t, dir, ".gitignore", "untracked.py\n")
	writeFile(t, dir, "private.py", "x = 1")
	writeFile(t, dir, "untracked.py", "x = 1")
	s := New("test", []string{dir})
	out := validateToolOutput(t, registeredServer(t, s), "scan", map[string]any{"path": dir, "only": []string{"secrets"}})
	raw, err := json.Marshal(out["file_omissions"])
	if err != nil {
		t.Fatal(err)
	}
	var omitted report.FileOmissions
	if err := json.Unmarshal(raw, &omitted); err != nil {
		t.Fatal(err)
	}
	if len(omitted) != 2 || omitted[0].Source != ".noxignore" || omitted[1].Source != ".gitignore" ||
		omitted[0].Files != 1 || omitted[1].Files != 1 {
		t.Fatalf("structured scan omissions = %+v", omitted)
	}
	msg, err := s.handleScan(context.Background(), scanInput{Path: dir, Only: []string{"secrets"}})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range append(omitted.Lines(), omitted.Notice()) {
		if !strings.Contains(msg, want) {
			t.Errorf("scan text missing %q in %s", want, msg)
		}
	}
}
