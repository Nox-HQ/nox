package cli

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// The runner takes lines of a step's output for commands. What nox prints quotes the
// scanned repository, so the action has the runner take nothing from it, on either
// stream, and then goes on reading its own.
func TestActionOutputIsText(t *testing.T) {
	dir := t.TempDir()
	nox := `#!/usr/bin/env bash
case "$*" in
"scan -h") echo '  -sarif-gating-only' >&2; exit 2 ;;
esac
echo '::warning::from stdout'
echo '::warning::from stderr' >&2
printf '::warning::no line end'
exit 2
`
	if err := os.WriteFile(filepath.Join(dir, "nox"), []byte(nox), 0o700); err != nil { //nolint:gosec // the stand-in has to be executable
		t.Fatal(err)
	}
	var tokens []string
	for range 2 {
		code, log := runAction(t, dir, "INPUT_PATH=.", "INPUT_FORMAT=json")
		if code != 2 {
			t.Errorf("exit %d, want 2\n%s", code, log)
		}
		stopped, seen := "", 0
		for line := range strings.Lines(log) {
			line = strings.TrimSpace(line)
			if m := regexp.MustCompile(`^::stop-commands::([0-9a-f]{32})$`).FindStringSubmatch(line); m != nil {
				stopped = m[1]
				tokens = append(tokens, stopped)
				continue
			}
			if stopped != "" && line == "::"+stopped+"::" {
				stopped = ""
				continue
			}
			if strings.HasPrefix(line, "::warning::") {
				seen++
				if stopped == "" {
					t.Errorf("taken for a command: %q", line)
				}
			}
			if strings.HasPrefix(line, "::error::Nox") && stopped != "" {
				t.Error("the action's own error is not read")
			}
		}
		if seen < 3 || stopped != "" {
			t.Errorf("%d lines of nox, still stopped by %q\n%s", seen, stopped, log)
		}
	}
	if len(tokens) < 2 || tokens[0] == tokens[1] {
		t.Errorf("tokens %v: they must differ", tokens)
	}
}

// Without the action, too: a line of nox's own is one line, whatever a file is called.
func TestScanOutputInOneLine(t *testing.T) {
	skipActionOnWindows(t) // such a name is not allowed there
	dir := t.TempDir()
	const name = "a\n::warning::name\nb"
	odd := filepath.Join(dir, name)
	if err := os.MkdirAll(odd, 0o750); err != nil {
		t.Fatal(err)
	}
	for file, src := range map[string]string{"package-lock.json": `{"packages": {`, "x.py": "import hashlib\nh = hashlib.md5(password).hexdigest()\n"} {
		if err := os.WriteFile(filepath.Join(odd, file), []byte(src), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	out := t.TempDir()
	for _, args := range [][]string{
		{"--output", out, "scan", "--offline", "--verbose", dir},
		{"-q", "--output", out, "scan", "--offline", dir},
		{"ci-gate", "--github", "--input", filepath.Join(out, "findings.json")},
	} {
		_, log := captureCLI(t, func() int { return run(args) })
		if !strings.Contains(log, `::warning::name\n`) {
			t.Errorf("%v does not name the file:\n%s", args, log)
		}
		for line := range strings.Lines(log) {
			if strings.HasPrefix(line, "::warning::name") {
				t.Errorf("%v: %q stands on a line of its own", args, line)
			}
		}
	}
}
