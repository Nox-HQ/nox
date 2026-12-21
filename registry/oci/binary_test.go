package oci

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func writeExec(t *testing.T, dir, name string) string {
	t.Helper()
	return writeMode(t, dir, name, 0o755)
}

func writeMode(t *testing.T, dir, name string, mode os.FileMode) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte("#!/bin/sh\n"), mode); err != nil {
		t.Fatalf("write %s: %v", name, err)
	}
	return p
}

func TestFindPluginBinary(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("executable-bit resolution is POSIX-specific")
	}

	t.Run("repo-named binary (the taint-analysis case)", func(t *testing.T) {
		dir := t.TempDir()
		writeMode(t, dir, "LICENSE", 0o644)
		writeMode(t, dir, "README.md", 0o644)
		writeMode(t, dir, "plugin.yaml", 0o644)
		want := writeExec(t, dir, "nox-plugin-taint-analysis")

		if got := findPluginBinary(dir, "nox/taint-analysis"); got != want {
			t.Errorf("got %q, want %q", got, want)
		}
	})

	t.Run("short-name binary (exact match)", func(t *testing.T) {
		dir := t.TempDir()
		want := writeExec(t, dir, "taint-analysis")
		writeExec(t, dir, "nox-plugin-taint-analysis") // also present; exact wins
		if got := findPluginBinary(dir, "nox/taint-analysis"); got != want {
			t.Errorf("got %q, want %q", got, want)
		}
	})

	t.Run("sole executable, unrelated name", func(t *testing.T) {
		dir := t.TempDir()
		writeMode(t, dir, "CHANGELOG.md", 0o644)
		want := writeExec(t, dir, "scanner")
		if got := findPluginBinary(dir, "nox/whatever"); got != want {
			t.Errorf("got %q, want %q", got, want)
		}
	})

	t.Run("metadata not chosen as binary", func(t *testing.T) {
		dir := t.TempDir()
		// An executable-bit metadata file is never picked; with only
		// metadata present there is no binary.
		writeMode(t, dir, "LICENSE", 0o755)
		writeMode(t, dir, "README.md", 0o755)
		if got := findPluginBinary(dir, "nox/taint-analysis"); got != "" {
			t.Errorf("got %q, want none", got)
		}
	})
}

// Windows reports no execute bits (os.Stat gives 0444 or 0666), so there a
// regular file is a program by its extension, and the short name is matched
// without it. GoReleaser's Windows archive of an official plugin holds
// nox-plugin-taint-analysis.exe next to LICENSE, README.md and plugin.yaml
// (#1333).
func TestFindPluginBinaryOnWindows(t *testing.T) {
	defer func(g string) { goos = g }(goos)
	goos = "windows"

	cases := []struct {
		name  string
		files []string
		want  string // "" = no binary
	}{
		{"repo-named .exe (the release archive)", []string{"LICENSE", "README.md", "plugin.yaml", "nox-plugin-taint-analysis.exe"}, "nox-plugin-taint-analysis.exe"},
		{"short name with .exe wins", []string{"nox-plugin-taint-analysis.exe", "taint-analysis.exe"}, "taint-analysis.exe"},
		{"case does not matter", []string{"README.md", "Nox-Plugin-Taint-Analysis.EXE", "updater.exe"}, "Nox-Plugin-Taint-Analysis.EXE"},
		{"sole .exe, unrelated name", []string{"CHANGELOG.md", "scanner.exe"}, "scanner.exe"},
		{"a .com program", []string{"LICENSE", "taint-analysis.com"}, "taint-analysis.com"},
		{"a library is not a program", []string{"helper.dll", "nox-plugin-taint-analysis.exe"}, "nox-plugin-taint-analysis.exe"},
		{"scripts are not run directly", []string{"install.bat", "setup.ps1", "run.cmd"}, ""},
		// One script alone must not be taken as the sole program (#1367 review).
		{"a lone .bat named for the plugin", []string{"LICENSE", "taint-analysis.bat"}, ""},
		{"a lone .cmd named for the repository", []string{"nox-plugin-taint-analysis.cmd"}, ""},
		{"no extension is not a program", []string{"taint-analysis-data"}, ""},
		{"two unrelated programs are ambiguous", []string{"a.exe", "b.exe"}, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			for _, f := range c.files {
				writeMode(t, dir, f, 0o644)
			}
			want := ""
			if c.want != "" {
				want = filepath.Join(dir, c.want)
			}
			if got := findPluginBinary(dir, "nox/taint-analysis"); got != want {
				t.Errorf("got %q, want %q", got, want)
			}
		})
	}
}

// Off Windows an .exe without execute bits is not a program: the extension
// rule is Windows's alone.
func TestFindPluginBinaryExtensionIsWindowsOnly(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("execute bits are POSIX-specific")
	}
	defer func(g string) { goos = g }(goos)
	goos = "linux"
	dir := t.TempDir()
	writeMode(t, dir, "nox-plugin-taint-analysis.exe", 0o644)
	if got, want := findPluginBinary(dir, "nox/taint-analysis"), ""; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}

// A symbolic link is never taken as the plugin: the extension check reads the
// link's name while the system runs its target, so nox-plugin-x.exe pointing
// at install.bat would run a script (#1367 review).
func TestFindPluginBinaryRefusesASymlink(t *testing.T) {
	for _, g := range []string{"windows", "linux"} {
		t.Run(g, func(t *testing.T) {
			defer func(old string) { goos = old }(goos)
			goos = g
			dir := t.TempDir()
			target := "install.bat"
			mode := os.FileMode(0o644)
			if g == "linux" {
				target, mode = "install.sh", 0o755
			}
			writeMode(t, dir, target, mode)
			link := "nox-plugin-taint-analysis"
			if g == "windows" {
				link += ".exe"
			}
			if err := os.Symlink(target, filepath.Join(dir, link)); err != nil {
				t.Skipf("symlinks unavailable: %v", err)
			}
			got := findPluginBinary(dir, "nox/taint-analysis")
			if filepath.Base(got) == link {
				t.Errorf("chose the symlink %q", got)
			}
		})
	}
}

// Among programs whose names hold the short name, the one named for the
// repository or the plugin wins, then the shortest: a helper that sorts first
// is not the plugin (#1367 review).
func TestFindPluginBinaryPrefersTheExactStem(t *testing.T) {
	cases := []struct {
		goos  string
		mode  os.FileMode
		files []string
		want  string
	}{
		{"windows", 0o644, []string{"Nox-Plugin-Taint-Analysis-Updater.exe", "nox-plugin-taint-analysis.exe"}, "nox-plugin-taint-analysis.exe"},
		{"windows", 0o644, []string{"a-taint-analysis-helper.exe", "NOX-PLUGIN-TAINT-ANALYSIS.EXE"}, "NOX-PLUGIN-TAINT-ANALYSIS.EXE"},
		{"windows", 0o644, []string{"a-taint-analysis-helper.exe", "x-taint-analysis.exe"}, "x-taint-analysis.exe"},
		{"linux", 0o755, []string{"a-taint-analysis-updater", "nox-plugin-taint-analysis"}, "nox-plugin-taint-analysis"},
		{"linux", 0o755, []string{"a-taint-analysis-helper", "x-taint-analysis"}, "x-taint-analysis"},
		// A shorter name that is not the stem does not beat the stem.
		{"windows", 0o644, []string{"nox-plugin-taint-analysis.exe", "taint-analysis-cli.exe"}, "nox-plugin-taint-analysis.exe"},
		{"linux", 0o755, []string{"nox-plugin-taint-analysis", "taint-analysis-cli"}, "nox-plugin-taint-analysis"},
	}
	for _, c := range cases {
		t.Run(c.goos+"/"+c.want, func(t *testing.T) {
			if c.goos == "linux" && runtime.GOOS == "windows" {
				t.Skip("execute bits are POSIX-specific")
			}
			defer func(old string) { goos = old }(goos)
			goos = c.goos
			dir := t.TempDir()
			for _, f := range c.files {
				writeMode(t, dir, f, c.mode)
			}
			if got, want := findPluginBinary(dir, "nox/taint-analysis"), filepath.Join(dir, c.want); got != want {
				t.Errorf("got %q, want %q", got, want)
			}
		})
	}
}

// The short-name path is the binary only when it is a regular file there: a
// link of that name, wherever it points, is not (#1367 review).
func TestFindPluginBinaryFallbackIsARegularFile(t *testing.T) {
	outside := filepath.Join(t.TempDir(), "elsewhere")
	writeMode(t, filepath.Dir(outside), "elsewhere", 0o644)
	for _, g := range []string{"windows", "linux"} {
		t.Run(g, func(t *testing.T) {
			defer func(old string) { goos = old }(goos)
			goos = g
			dir := t.TempDir()
			if err := os.Symlink(outside, filepath.Join(dir, "taint-analysis")); err != nil {
				t.Skipf("symlinks unavailable: %v", err)
			}
			if got := findPluginBinary(dir, "nox/taint-analysis"); got != "" {
				t.Errorf("got %q, want none", got)
			}
		})
	}
	t.Run("a regular file of that name", func(t *testing.T) {
		defer func(old string) { goos = old }(goos)
		goos = "windows"
		dir := t.TempDir()
		want := writeMode(t, dir, "taint-analysis", 0o644)
		if got := findPluginBinary(dir, "nox/taint-analysis"); got != want {
			t.Errorf("got %q, want %q", got, want)
		}
	})
}
