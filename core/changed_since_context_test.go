package core

import (
	"path/filepath"
	"testing"
)

func TestChangedSinceWithinSubdirectory(t *testing.T) {
	dir := initGitRepo(t, map[string]string{
		"app/main.py": "x = 1\n",
		"outside.py":  "x = 1\n",
	})
	target := filepath.Join(dir, "app")
	for _, tt := range []struct {
		changed string
		files   int
	}{
		{"outside.py", 0},
		{"app/main.py", 1},
	} {
		t.Run(tt.changed, func(t *testing.T) {
			addCommit(t, dir, "edit "+tt.changed, map[string]string{tt.changed: "x = 2\n"})
			result, err := RunScanWithOptions(target, ScanOptions{ChangedSince: "HEAD^", Offline: true})
			if err != nil {
				t.Fatal(err)
			}
			if result.SourceFiles["python"] != tt.files {
				t.Errorf("scanned %d source files, want %d", result.SourceFiles["python"], tt.files)
			}
		})
	}
}

// A PR-scoped scan reports on the files the PR changed, but judges them
// against the tree: the requirements.txt that declares flask was not changed
// by the PR that edited the flask import, and SLOP-001 reported flask as
// undeclared on PR #1082. The second import is genuinely undeclared and must
// still be reported, so the test cannot pass by silencing the rule.
func TestChangedSinceReadsDeclarationsFromTheTree(t *testing.T) {
	dir := initGitRepo(t, map[string]string{
		"app/requirements.txt": "flask\n",
		"app/safe.py":          "from flask import Flask\n",
	})
	addCommit(t, dir, "edit the import", map[string]string{
		"app/safe.py": "from flask import Flask, jsonify\nimport flaskk_utils\n",
	})

	result, err := RunScanWithOptions(dir, ScanOptions{ChangedSince: "HEAD~1", Offline: true})
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, f := range result.Findings.Findings() {
		if f.RuleID == "SLOP-001" {
			got = append(got, f.Location.FilePath+":"+f.Metadata["package"])
		}
	}
	if len(got) != 1 || got[0] != "app/safe.py:flaskk_utils" {
		t.Fatalf("SLOP-001 = %q, want only app/safe.py:flaskk_utils", got)
	}
}

// The path check of an extraction may stand in a package that the change did
// not touch.
func TestChangedSinceReadsPathChecksFromTheTree(t *testing.T) {
	const unzip = "package main\n\nimport (\n\t\"archive/zip\"\n\t\"errors\"\n\t\"io\"\n\t\"os\"\n\t\"path/filepath\"\n\n\t\"example.test/a/box\"\n)\n\n" +
		"func unzip(r *zip.ReadCloser, dir string) error {\n\tfor _, f := range r.File {\n\t\tp := filepath.Join(dir, f.Name)\n\t\tif !box.Inside(dir, p) {\n\t\t\treturn errors.New(\"outside\")\n\t\t}\n" +
		"\t\tin, err := f.Open()\n\t\tif err != nil {\n\t\t\treturn err\n\t\t}\n\t\tout, err := os.Create(p)\n\t\tif err != nil {\n\t\t\treturn err\n\t\t}\n\t\tif _, err := io.Copy(out, in); err != nil {\n\t\t\treturn err\n\t\t}\n\t}\n\treturn nil\n}\n"
	dir := initGitRepo(t, map[string]string{
		"go.mod":     "module example.test/a\n\ngo 1.24\n",
		"box/box.go": "package box\n\nimport \"strings\"\n\nfunc Inside(base, p string) bool { return strings.HasPrefix(p, base+\"/\") }\n",
		"unzip.go":   unzip,
	})
	addCommit(t, dir, "edit the extraction", map[string]string{"unzip.go": unzip + "\n// edited\n"})
	result, err := RunScanWithOptions(dir, ScanOptions{ChangedSince: "HEAD~1", Offline: true})
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range result.Findings.Findings() {
		if f.RuleID == "ARCHIVE-001" {
			t.Errorf("ARCHIVE-001 at %s:%d, but box.Inside checks the path", f.Location.FilePath, f.Location.StartLine)
		}
	}
}
