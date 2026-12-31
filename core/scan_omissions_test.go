package core

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/nox-hq/nox/core/discovery"
	"github.com/nox-hq/nox/core/report"
)

func TestScanReportsUnreadableGitignoredFolder(t *testing.T) {
	root := t.TempDir()
	mustWrite(t, filepath.Join(root, ".gitignore"), "locked/\n")
	mustWrite(t, filepath.Join(root, ".noxignore"), "!locked/keep.py\n")
	mustWrite(t, filepath.Join(root, "main.py"), "x = 1\n")
	locked := filepath.Join(root, "locked")
	if err := os.Mkdir(locked, 0o755); err != nil {
		t.Fatal(err)
	}
	mustWrite(t, filepath.Join(locked, "keep.py"), "x = 1\n")
	if err := os.Chmod(locked, 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.Chmod(locked, 0o755); err != nil {
			t.Error(err)
		}
	})
	if _, err := os.ReadDir(locked); !errors.Is(err, os.ErrPermission) {
		t.Skipf("cannot create an unreadable directory: %v", err)
	}
	result, err := RunScanWithOptions(root, ScanOptions{Offline: true})
	if err != nil {
		t.Fatal(err)
	}
	if result.SourceFiles["python"] != 1 {
		t.Errorf("scanned %d source files, want 1", result.SourceFiles["python"])
	}
	wantOmissions := report.FileOmissions{{Source: ".gitignore", Reason: "cannot be read", Git: true, Folders: []string{"locked"}}}
	if !reflect.DeepEqual(result.FileOmissions, wantOmissions) {
		t.Errorf("omissions %+v, want %+v", result.FileOmissions, wantOmissions)
	}
	for name, reporter := range map[string]report.Reporter{
		"json": result.JSONReporter("test"), "sarif": result.SARIFReporter("test"), "html": result.HTMLReporter("test"),
	} {
		data, err := reporter.Generate(result.Findings)
		if err != nil {
			t.Fatal(err)
		}
		for _, want := range []string{"locked", ".gitignore", "cannot be read"} {
			if !strings.Contains(string(data), want) {
				t.Errorf("%s missing %q", name, want)
			}
		}
	}

	if err := os.Remove(filepath.Join(root, ".gitignore")); err != nil {
		t.Fatal(err)
	}
	if _, err := RunScanWithOptions(root, ScanOptions{Offline: true}); !errors.Is(err, os.ErrPermission) {
		t.Errorf("scan with an unreadable folder outside Git ignores: got %v, want permission error", err)
	}
}

func TestScanReportsOmissions(t *testing.T) {
	root := t.TempDir()
	for path, content := range map[string]string{
		".gitignore": "build/\n", ".noxignore": "private/\nold.json\n",
		".nox.yaml":      "scan:\n  exclude: [excluded.py, excluded-dir/, findings.json]\n  include: ['*.py']\n",
		"private/run.py": "x = 1", "build/generated.py": "x = 1",
		"excluded.py": "x = 1", "excluded-dir/nested.py": "x = 1", "main.py": "x = 1", "notes.txt": "notes",
		"sub/.gitignore": "temp/\n", "sub/temp/temp.py": "x = 1",
		"old.json":      `{"meta":{"tool_name":"nox","schema_version":"1"}}`,
		"findings.json": "old output",
	} {
		full := filepath.Join(root, path)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	result, err := RunScanWithOptions(root, ScanOptions{Offline: true, OutputDir: root})
	if err != nil {
		t.Fatal(err)
	}
	for name, reporter := range map[string]report.Reporter{
		"json": result.JSONReporter("test"), "sarif": result.SARIFReporter("test"), "html": result.HTMLReporter("test"),
	} {
		data, err := reporter.Generate(result.Findings)
		if err != nil {
			t.Fatal(err)
		}
		if name == "json" {
			var doc report.JSONReport
			if err := json.Unmarshal(data, &doc); err != nil {
				t.Fatal(err)
			}
			want := report.FileOmissions{
				{Source: ".noxignore", Folders: []string{"private"}},
				{Source: "scan.exclude", Files: 1, Folders: []string{"excluded-dir"}},
				{Source: "scan.include", Files: 5},
				{Source: ".gitignore", Git: true, Folders: []string{"build"}},
				{Source: "sub/.gitignore", Git: true, Folders: []string{"sub/temp"}},
			}
			if !reflect.DeepEqual(doc.Meta.FileOmissions, want) {
				t.Errorf("omissions %+v, want %+v", doc.Meta.FileOmissions, want)
			}
		}
		for _, want := range []string{".noxignore", "private", "scan.exclude", "scan.include", "sub/.gitignore", "sub/temp", "build"} {
			if !strings.Contains(string(data), want) {
				t.Errorf("%s missing %q", name, want)
			}
		}
	}
}

func TestScanNoxignoreAcrossCheckouts(t *testing.T) {
	root := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(root, "xdg"))
	repo := filepath.Join(root, "main")
	if err := os.Mkdir(repo, 0o755); err != nil {
		t.Fatal(err)
	}
	gitIn(t, repo, "init", "-q")
	commit := func(message string) {
		gitIn(t, repo, "-c", "user.name=Nox Test", "-c", "user.email=test@nox.dev", "-c", "commit.gpgsign=false",
			"commit", "-qm", message, "--allow-empty")
	}
	commit("base")
	for path, content := range map[string]string{
		".gitignore": "git-only/\n", ".noxignore": "private/\n!private/keep.py\n",
		"private/keep.py": "x = 1", "private/drop.py": "x = 1", "private/sub/drop.py": "x = 1",
		"git-only/keep.py": "x = 1",
	} {
		full := filepath.Join(repo, path)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	gitIn(t, repo, "add", "-f", ".")
	commit("project")
	worktree := filepath.Join(root, "linked")
	gitIn(t, repo, "worktree", "add", "-q", "--detach", worktree)
	for _, target := range []string{repo, worktree} {
		for _, ref := range []string{"", "HEAD^"} {
			var omissions []discovery.Omission
			artifacts, err := walkArtifacts(target, &ScanConfig{}, ScanOptions{ChangedSince: ref}, &omissions)
			if err != nil {
				t.Fatal(err)
			}
			var python []string
			for _, art := range artifacts {
				if art.Type == discovery.Source {
					python = append(python, art.Path)
				}
			}
			if !slices.Equal(python, []string{"git-only/keep.py", "private/keep.py"}) {
				t.Errorf("%s ref=%q: scanned %v", target, ref, python)
			}
			want := []discovery.Omission{{Source: ".noxignore", Files: 1, Folders: []string{"private/sub"}}}
			if !reflect.DeepEqual(omissions, want) {
				t.Errorf("%s ref=%q: omissions %+v, want %+v", target, ref, omissions, want)
			}
		}
	}
}
