package server

import (
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func TestWorkspaceErrorNamesResolvedAllowedRoots(t *testing.T) {
	roots := []string{t.TempDir(), t.TempDir()}
	outside := filepath.Join(t.TempDir(), "outside.json")
	srv := registeredServer(t, New("test", roots, WithAllowedPathsSource("the --allowed-paths flag")))
	scan := executeTool(t, srv, "scan", payload(t, scanInput{Path: roots[0], Only: []string{"secrets"}}))
	if scan.isError {
		t.Fatalf("fixture scan: %s", scan.text)
	}
	for name, args := range map[string]map[string]string{
		"scan":            {"path": outside},
		"baseline_status": {"path": outside},
		"vex_status":      {"path": outside},
		"threat_model":    {"previous": outside},
	} {
		t.Run(name, func(t *testing.T) {
			result := executeTool(t, srv, name, payload(t, args))
			if !result.isError {
				t.Fatal("workspace refusal did not set isError")
			}
			for _, root := range roots {
				resolved, err := filepath.EvalSymlinks(root)
				if err != nil {
					t.Fatal(err)
				}
				if !strings.Contains(result.text, strconv.Quote(resolved)) {
					t.Errorf("error does not name allowed workspace %q: %s", resolved, result.text)
				}
			}
			for _, want := range []string{strconv.Quote(outside), "outside allowed workspaces", "from the --allowed-paths flag", "when starting nox serve"} {
				if !strings.Contains(result.text, want) {
					t.Errorf("error lacks %q: %s", want, result.text)
				}
			}
		})
	}
}

func TestWorkspaceErrorNamesWorkingDirectoryDefault(t *testing.T) {
	srv := registeredServer(t, New("test", []string{t.TempDir()}, WithAllowedPathsSource("the server working directory (default)")))
	got := executeTool(t, srv, "scan", payload(t, scanInput{Path: t.TempDir()}))
	if !got.isError || !strings.Contains(got.text, "from the server working directory (default)") || !strings.Contains(got.text, "--allowed-paths") {
		t.Fatalf("unexpected workspace refusal: %s", got.text)
	}
}
