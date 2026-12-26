package archiveextract

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/nox-hq/nox/core/discovery"
)

// Helpers and checks in another package of the same module are read through
// their imports, as the issue #1505 shape: the extraction in one package, the
// containment check in another.
func writeTree(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for rel, body := range files {
		p := filepath.Join(dir, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func scanTree(t *testing.T, dir string) []hit {
	t.Helper()
	fs, err := NewAnalyzer().ScanArtifacts(context.Background(),
		[]discovery.Artifact{
			{Path: "unzip.go", AbsPath: filepath.Join(dir, "unzip.go")},
			{Path: "box/box.go", AbsPath: filepath.Join(dir, "box/box.go")},
			{Path: "box/other.go", AbsPath: filepath.Join(dir, "box/other.go")},
		})
	if err != nil {
		t.Fatal(err)
	}
	var out []hit
	for _, f := range fs.Findings() {
		out = append(out, hit{f.RuleID, f.Location.StartLine})
	}
	return out
}

// A check in another package of the same module, whose code the scan reads.
const issueBox = `package box

import (
	"path/filepath"
	"strings"
)

// Inside reports whether path lies in base.
func Inside(base, path string) bool {
	rel, err := filepath.Rel(base, path)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}
`

const issueUnzip = `package main

import (
	"archive/zip"
	"errors"
	"io"
	"os"
	"path/filepath"

	"example.test/a/box"
)

func unzip(r *zip.ReadCloser, dir string) error {
	for _, f := range r.File {
		p := filepath.Join(dir, f.Name)
		if !box.Inside(dir, p) {
			return errors.New("outside")
		}
		in, err := f.Open()
		if err != nil {
			return err
		}
		out, err := os.Create(p)
		if err != nil {
			return err
		}
		if _, err := io.Copy(out, in); err != nil {
			return err
		}
	}
	return nil
}
`

// A package outside the scanned tree: its code is not read, so the call
// cannot be judged a check, and the finding stays.
const outsideUnzip = `package main

import (
	"archive/zip"
	"errors"
	"io"
	"os"
	"path/filepath"

	"example.test/a/box"
)

func unzip(r *zip.ReadCloser, dir string) error {
	for _, f := range r.File {
		p := filepath.Join(dir, f.Name)
		if !box.Inside(dir, p) {
			return errors.New("outside")
		}
		in, err := f.Open()
		if err != nil {
			return err
		}
		out, err := os.Create(p)
		if err != nil {
			return err
		}
		if _, err := io.Copy(out, in); err != nil {
			return err
		}
	}
	return nil
}
`

func TestCrossPackageCheck(t *testing.T) {
	t.Run("check in another package of the scanned tree", func(t *testing.T) {
		dir := writeTree(t, map[string]string{
			"unzip.go":   issueUnzip,
			"box/box.go": issueBox,
			"box/other.go": `package box

func other() {}
`,
		})
		if got := scanTree(t, dir); len(got) != 0 {
			t.Errorf("got %v, want no findings", got)
		}
	})

	t.Run("package not in the scanned tree stays reported", func(t *testing.T) {
		dir := writeTree(t, map[string]string{
			"unzip.go": outsideUnzip,
		})
		got := scanTree(t, dir)
		if !slices.Contains(got, hit{RuleNoContainment, 23}) {
			t.Errorf("got %v, want ARCHIVE-001 at line 23", got)
		}
	})

	t.Run("helper named Inside that checks something else stays reported", func(t *testing.T) {
		dir := writeTree(t, map[string]string{
			"unzip.go": issueUnzip,
			"box/box.go": `package box

// Inside only checks non-empty strings, not path containment.
func Inside(base, path string) bool {
	return base != "" && path != ""
}
`,
		})
		got := scanTree(t, dir)
		if !slices.Contains(got, hit{RuleNoContainment, 23}) {
			t.Errorf("got %v, want ARCHIVE-001 at line 23", got)
		}
	})

	t.Run("cross-package check whose result is ignored stays reported", func(t *testing.T) {
		ignoredUnzip := `package main

import (
	"archive/zip"
	"io"
	"os"
	"path/filepath"

	"example.test/a/box"
)

func unzip(r *zip.ReadCloser, dir string) error {
	for _, f := range r.File {
		p := filepath.Join(dir, f.Name)
		box.Inside(dir, p)
		in, err := f.Open()
		if err != nil {
			return err
		}
		out, err := os.Create(p)
		if err != nil {
			return err
		}
		if _, err := io.Copy(out, in); err != nil {
			return err
		}
	}
	return nil
}
`
		dir := writeTree(t, map[string]string{
			"unzip.go":   ignoredUnzip,
			"box/box.go": issueBox,
		})
		got := scanTree(t, dir)
		if !slices.Contains(got, hit{RuleNoContainment, 20}) {
			t.Errorf("got %v, want ARCHIVE-001 at line 20", got)
		}
	})
}
