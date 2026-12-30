package ci_test

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
)

// repo is a throwaway git repository to ask the scripts about.
type repo struct {
	t   *testing.T
	dir string
}

func newRepo(t *testing.T) repo {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("the question is asked before a change reaches Windows, on macOS or Linux")
	}
	r := repo{t, t.TempDir()}
	r.git("init", "-q", "-b", "main")
	return r
}

func (r repo) git(args ...string) {
	r.t.Helper()
	base := []string{"-c", "user.name=t", "-c", "user.email=t@invalid", "-c", "commit.gpgsign=false", "-c", "core.hooksPath=/dev/null"}
	cmd := exec.Command("git", append(base, args...)...)
	cmd.Dir = r.dir
	if out, err := cmd.CombinedOutput(); err != nil {
		r.t.Fatalf("git %v: %v\n%s", args, err, out)
	}
}

func (r repo) write(path, content string) {
	r.t.Helper()
	full := filepath.Join(r.dir, path)
	if err := os.MkdirAll(filepath.Dir(full), 0o750); err != nil {
		r.t.Fatal(err)
	}
	if err := os.WriteFile(full, []byte(content), 0o600); err != nil {
		r.t.Fatal(err)
	}
}

func (r repo) commit() {
	r.git("add", "-A")
	r.git("commit", "-q", "--allow-empty", "-m", "c")
}

// exit runs one of this directory's scripts inside the repository.
func (r repo) exit(script string, args ...string) int {
	r.t.Helper()
	abs, err := filepath.Abs(script)
	if err != nil {
		r.t.Fatal(err)
	}
	cmd := exec.Command(abs, args...)
	cmd.Dir = r.dir
	out, err := cmd.CombinedOutput()
	var exit *exec.ExitError
	switch {
	case err == nil:
		return 0
	case errors.As(err, &exit):
		r.t.Logf("%s", out)
		return exit.ExitCode()
	}
	r.t.Fatal(err)
	return -1
}

func TestWindowsRelevant(t *testing.T) {
	const plain = "package a\n\nfunc F() int { return 1 }\n"
	const relevant, not = 0, 1
	for _, tc := range []struct {
		name          string
		before, after map[string]string
		want          int
	}{
		{"documentation", nil, map[string]string{"docs/x.md": "x", "README.md": "y"}, not},
		{"nothing changed", nil, nil, not},
		{"arithmetic in Go", map[string]string{"a.go": plain}, map[string]string{"a.go": "package a\n\nfunc F() int { return 2 }\n"}, not},
		{"newline in a message", map[string]string{"a.go": plain}, map[string]string{"a.go": plain + "\nconst m = \"done\\n\"\n"}, not},
		{"windows file", nil, map[string]string{"a_windows.go": plain}, relevant},
		{"windows test file", nil, map[string]string{"a_windows_test.go": plain}, relevant},
		{"other platform file", nil, map[string]string{"a_unix.go": plain}, relevant},
		{"build tag", nil, map[string]string{"a.go": "//go:build !windows\n\n" + plain}, relevant},
		{"file with a build tag", map[string]string{"a.go": "//go:build linux\n\n" + plain}, map[string]string{"a.go": "//go:build linux\n\n" + plain + "\nconst n = 2\n"}, relevant},
		{"go.mod", nil, map[string]string{"go.mod": "module a\n"}, relevant},
		{"go.sum", nil, map[string]string{"go.sum": "x\n"}, relevant},
		{"workflow", nil, map[string]string{".github/workflows/a.yml": "x"}, relevant},
		{"check script", nil, map[string]string{"scripts/ci/a.sh": "x"}, relevant},
		{"line ending rules", nil, map[string]string{".gitattributes": "x"}, relevant},
		{"files", nil, map[string]string{"a.go": "package a\n\nimport \"os\"\n\nvar _ = os.Args\n"}, relevant},
		{"paths", nil, map[string]string{"a.go": "package a\n\nvar x = filepath.Join(a, b)\n"}, relevant},
		{"processes", nil, map[string]string{"a.go": "package a\n\nvar x = exec.Command(\"ls\")\n"}, relevant},
		{"signals", nil, map[string]string{"a.go": "package a\n\nvar x = syscall.SIGINT\n"}, relevant},
		{"users", nil, map[string]string{"a.go": "package a\n\nvar x, _ = user.Current()\n"}, relevant},
		{"permissions", nil, map[string]string{"a.go": "package a\n\nconst m = 0o755\n"}, relevant},
		{"splitting lines", nil, map[string]string{"a.go": "package a\n\nvar x = strings.Split(s, \"\\n\")\n"}, relevant},
		{"carriage return", nil, map[string]string{"a.go": "package a\n\nconst c = \"\\r\\n\"\n"}, relevant},
		{"a call written inside a string", nil, map[string]string{"a.go": "package a\n\nconst s = \"os.system(x); exec.Command(y)\"\n"}, not},
		{"a call named in a comment", nil, map[string]string{"a.go": "package a\n\n// like os.Open, but not\n"}, not},
		{"a call after a quote rune", nil, map[string]string{"a.go": "package a\n\nvar x = c == '\"' && os.Args[0] == \"\"\n"}, relevant},
		{"a variable called fs", nil, map[string]string{"a.go": "package a\n\nvar x = fs.Findings()\n"}, not},
		{"walking a file system", nil, map[string]string{"a.go": "package a\n\nvar x = fs.WalkDir\n"}, relevant},
		{"line ending in test input", nil, map[string]string{"a_test.go": "package a\n\nvar x = []string{\"\\n\", \"\\r\\n\"}\n"}, not},
		{"removed line", map[string]string{"a.go": "package a\n\nvar x = filepath.Clean(y)\n"}, map[string]string{"a.go": "package a\n"}, relevant},
		{"new testdata", nil, map[string]string{"core/testdata/x.md": "x"}, relevant},
		{"changed testdata", map[string]string{"core/testdata/x.txt": "x"}, map[string]string{"core/testdata/x.txt": "y"}, not},
		{"a kind of file nobody listed", nil, map[string]string{"rules/a.yaml": "x"}, relevant},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newRepo(t)
			r.write("keep", "k")
			for p, c := range tc.before {
				r.write(p, c)
			}
			r.commit()
			r.git("branch", "base")
			for p, c := range tc.after {
				r.write(p, c)
			}
			r.commit()
			if got := r.exit("windows-relevant.sh", "base", "HEAD"); got != tc.want {
				t.Errorf("exit %d, want %d", got, tc.want)
			}
		})
	}
}

func TestWindowsRelevantWhenItCannotTell(t *testing.T) {
	r := newRepo(t)
	r.commit()
	for _, args := range [][]string{{"no-such-commit", "HEAD"}, {"HEAD"}, {}} {
		if got := r.exit("windows-relevant.sh", args...); got != 0 {
			t.Errorf("%q: exit %d, want 0", args, got)
		}
	}
}

func TestTriggered(t *testing.T) {
	const flow = "on:\n  pull_request:\n    paths:\n      - 'go.mod'\n      - 'core/x/**'\n  push:\n    paths:\n      - 'other'\n\njobs: {}\n"
	const yes, no = 0, 1
	for _, tc := range []struct {
		changed string
		want    int
	}{
		{"go.mod", yes},
		{"core/x/deep/a.go", yes},
		{"core/y/a.go", no},
		{"sub/go.mod", no},
		{"other", no}, // listed for push only
	} {
		t.Run(tc.changed, func(t *testing.T) {
			r := newRepo(t)
			r.write(".github/workflows/w.yml", flow)
			r.commit()
			r.git("branch", "base")
			r.write(tc.changed, "x")
			r.commit()
			if got := r.exit("triggered.sh", "w.yml", "base"); got != tc.want {
				t.Errorf("exit %d, want %d", got, tc.want)
			}
		})
	}
	t.Run("cannot tell", func(t *testing.T) {
		r := newRepo(t)
		r.commit()
		if got := r.exit("triggered.sh", "missing.yml", "HEAD"); got != yes {
			t.Errorf("exit %d, want %d", got, yes)
		}
	})
}
