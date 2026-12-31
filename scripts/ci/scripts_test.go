package ci_test

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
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

// attributes pin line endings the way this repository does.
const attributes = "* text=auto\n*.go text eol=lf\n*.json text eol=lf\n*.yaml text eol=lf\n*.yml text eol=lf\n*.sh text eol=lf\n*.env text eol=lf\n*.md text eol=lf\n*.svg binary\n"

// windowsFlow is shaped like ci.yml: the test job takes its systems from the job
// before it, and another job never runs on Windows.
const windowsFlow = `on: pull_request
jobs:
  pick:
    runs-on: ubuntu-latest
    steps:
      - run: echo '["ubuntu-latest","windows-latest"]'
  test:
    needs: pick
    runs-on: ${{ matrix.os }}
    strategy:
      matrix:
        os: ${{ fromJSON(needs.pick.outputs.os) }}
    steps:
      - run: scripts/ci/test.sh
  lint:
    runs-on: ubuntu-latest
    steps:
      - run: scripts/ci/lint.sh
`

func TestWindowsRelevant(t *testing.T) {
	const plain = "package a\n\nfunc F() int { return 1 }\n"
	const relevant, not = 0, 1
	type files = map[string]string
	// src is a Go file that imports the packages and declares body.
	src := func(body string, imports ...string) string {
		out := "package a\n\n"
		for _, i := range imports {
			out += "import \"" + i + "\"\n"
		}
		return out + "\n" + body + "\n"
	}
	ci := files{
		".github/workflows/ci.yml": windowsFlow,
		"scripts/ci/test.sh":       ". \"$(dirname \"$0\")/lib.sh\"\ngo test ./...\n",
		"scripts/ci/lib.sh":        "set -u\n",
		"scripts/ci/lint.sh":       "lint\n",
	}
	edit := func(file, from, to string) files {
		return files{file: strings.Replace(ci[file], from, to, 1)}
	}
	for _, tc := range []struct {
		name          string
		before, after files
		want          int
	}{
		{"documentation", nil, files{"docs/x.md": "x", "README.md": "y", "CHANGELOG.md": "z"}, not},
		{"nothing changed", nil, nil, not},
		{"planning state", nil, files{".roady/state.json": "{}", ".roady/events.jsonl": "{}"}, not},
		{"pictures and badges", nil, files{".github/nox-badge.svg": "<svg/>", "site/a.png": "p"}, not},
		{"embedded data", nil, files{"core/catalog/catalog.json": "{}", "core/rules/a.yaml": "a: 1\n"}, not},
		{"a file whose line endings are not pinned", nil, files{"core/a/words.txt": "x\n"}, relevant},
		{"arithmetic in Go", files{"a.go": plain}, files{"a.go": src("func F() int { return 2 }")}, not},
		{"only comments", files{"a.go": plain}, files{"a.go": plain + "\n// os.Open(filepath.Join(a, b))\n/*\nexec.Command(x)\n*/\n"}, not},
		{"a call written inside a raw string", nil, files{"a.go": src("const s = `\nos.system(x)\nexec.Command(y)\n`", "os")}, relevant},
		{"a sample in a test", nil, files{"a_test.go": src("const s = `\nos.system(x)\nexec.Command(y)\n`")}, not},

		{"line endings in code that reads text", nil, files{"core/taint/a.go": src("var x = strings.Split(s, \"\\n\")\nvar y = strings.TrimSuffix(s, \"\\r\")", "strings")}, not},
		{"a regular expression", nil, files{"a.go": src("var x = regexp.MustCompile(`a/b\\r?\\n`)", "regexp")}, not},

		{"windows file", nil, files{"a_windows.go": plain}, relevant},
		{"windows test file", nil, files{"a_windows_test.go": plain}, relevant},
		{"other platform file", nil, files{"a_unix.go": plain}, relevant},
		{"build tag", nil, files{"a.go": "//go:build !windows\n\n" + plain}, relevant},
		{"file with a build tag", files{"a.go": "//go:build linux\n\n" + plain}, files{"a.go": "//go:build linux\n\n" + plain + "\nconst n = 2\n"}, relevant},
		{"runtime.GOOS in a test", nil, files{"a_test.go": src("var x = runtime.GOOS", "runtime")}, relevant},
		{"other use of runtime", nil, files{"a.go": src("var x = runtime.NumCPU()", "runtime")}, not},
		{"go.mod", nil, files{"go.mod": "module a\n"}, relevant},
		{"go.sum", nil, files{"go.sum": "x\n"}, relevant},
		{"line ending rules", nil, files{".gitattributes": "* text\n"}, relevant},
		{"a name Windows cannot check out", nil, files{"docs/a:b.md": "x"}, relevant},

		{"files", nil, files{"a.go": src("var x = os.Args", "os")}, relevant},
		{"paths", nil, files{"a.go": src("var x = filepath.Join(a, b)", "path/filepath")}, relevant},
		{"processes", nil, files{"a.go": src("var x = exec.Command(\"ls\")", "os/exec")}, relevant},
		{"a renamed import", nil, files{"a.go": "package a\n\nimport run \"os/exec\"\n\nvar x = run.Command(\"ls\")\n"}, relevant},
		{"signals", nil, files{"a.go": src("var x = syscall.SIGINT", "syscall")}, relevant},
		{"users", nil, files{"a.go": src("var x, _ = user.Current()", "os/user")}, relevant},
		{"a variable called user", nil, files{"a.go": src("var x = user.Name")}, not},
		{"permissions", nil, files{"a.go": src("const m = 0o755")}, relevant},
		{"temporary folders", nil, files{"a.go": src("func f(t testing.TB) string { return t.TempDir() }", "testing")}, relevant},
		{"removed line", files{"a.go": src("var x = filepath.Clean(y)", "path/filepath")}, files{"a.go": src("", "path/filepath")}, relevant},

		{"a test writing into its temporary folder", nil, files{"a_test.go": src("func f(t *testing.T) { _ = os.WriteFile(filepath.Join(t.TempDir(), \"a\"), nil, 0o600) }", "os", "path/filepath", "testing")}, not},
		{"a test running a program", nil, files{"a_test.go": src("var x = exec.Command(\"go\")", "os/exec")}, relevant},
		{"a test of permissions", nil, files{"a_test.go": src("func f() { _ = os.Chmod(p, 0) }", "os")}, relevant},
		{"a test checking a path built with a slash", nil, files{"a_test.go": src("func f() { if got != dir+\"/sub/a.go\" {} }\nvar _ = filepath.Base", "path/filepath")}, relevant},
		{"a test giving an analyzer a path", nil, files{"a_test.go": src("var x = scan(\"src/a.py\", code)")}, not},
		{"a test with a time bound", nil, files{"a_test.go": src("var x = time.Since(start)", "time")}, not},
		{"the helper that judges timings", nil, files{"internal/testenv/growth.go": plain}, relevant},
		{"editor extensions", nil, files{"editors/a/plugin.xml": "<x/>"}, not},
		{"a variable called cases", nil, files{"a_test.go": src("func f() { cases[kind+\"/\"+name] = 1 }\nvar _ = filepath.Base", "path/filepath")}, not},

		{"a path compared as text", nil, files{"a.go": src("func f(name string) bool { return strings.HasPrefix(name, \"vendor/\") }\nvar _ = filepath.WalkDir", "path/filepath", "strings")}, relevant},
		{"a path field compared as text", nil, files{"a.go": src("func f() bool { return strings.Contains(a.Path, \"/node_modules/\") }", "strings")}, relevant},
		{"a comment marker", files{"a.go": src("var _ = filepath.Base", "path/filepath", "strings")}, files{"a.go": src("var _ = filepath.Base\nfunc f() bool { return strings.HasPrefix(line, \"//\") }", "path/filepath", "strings")}, not},
		{"a media type", files{"a.go": src("var _ = filepath.Base", "path/filepath")}, files{"a.go": src("var _ = filepath.Base\nfunc f() bool { return contentType == \"application/json\" }", "path/filepath")}, not},

		{"new testdata", nil, files{"core/testdata/x.py": "x"}, relevant},
		{"new testdata with pinned line endings", nil, files{"core/testdata/x.json": "{}"}, not},
		{"changed testdata", files{"core/testdata/x.py": "x"}, files{"core/testdata/x.py": "y"}, not},

		{"a workflow that cannot be read", nil, files{".github/workflows/a.yml": "\tx: ["}, relevant},
		{"the job that tests on Windows", ci, edit(".github/workflows/ci.yml", "run: scripts/ci/test.sh", "run: scripts/ci/test.sh --plain"), relevant},
		{"the job that picks the systems", ci, edit(".github/workflows/ci.yml", `"ubuntu-latest",`, ""), relevant},
		{"another job of that workflow", ci, edit(".github/workflows/ci.yml", "run: scripts/ci/lint.sh", "run: scripts/ci/lint.sh -v"), not},
		{"a comment in that job", ci, edit(".github/workflows/ci.yml", "    needs: pick", "    needs: pick # why"), not},
		{"a script the Windows job calls", ci, files{"scripts/ci/test.sh": ci["scripts/ci/test.sh"] + "echo\n"}, relevant},
		{"a script that script sources", ci, files{"scripts/ci/lib.sh": "set -eu\n"}, relevant},
		{"a comment in such a script", ci, files{"scripts/ci/lib.sh": "# why\nset -u\n"}, not},
		{"a script no Windows job calls", ci, files{"scripts/ci/lint.sh": "lint -v\n"}, not},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newRepo(t)
			r.write(".gitattributes", attributes)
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

// The answer does not depend on the folder it is asked in.
func TestWindowsRelevantFromAFolderBelow(t *testing.T) {
	r := newRepo(t)
	r.write("go.mod", "module x\n")
	r.write("a/x.go", "package a\n")
	r.commit()
	r.git("branch", "base")
	r.git("config", "color.ui", "always") // a setting of the person asking
	r.write("a/x.go", "package a\n\nimport \"os/exec\"\n\nvar C = exec.Command(\"x\")\n")
	r.commit()
	below := repo{t, filepath.Join(r.dir, "a")}
	if got := below.exit("windows-relevant.sh", "base", "HEAD"); got != 0 {
		t.Errorf("exit %d, want 0", got)
	}
}

// A package is seen behind a name, too: a parameter, a field or a variable of its type.
func TestWindowsRelevantForAType(t *testing.T) {
	for _, code := range []string{"func F(p os.Process) {}", "type T struct {\n\tp os.Process\n}", "var P os.Process", "func F(a, p os.Process) {}"} {
		r := newRepo(t)
		r.write("go.mod", "module x\n")
		r.write("a/x.go", "package a\n\nimport \"os\"\n\nvar A = os.Args\n")
		r.commit()
		r.git("branch", "base")
		r.write("a/x.go", "package a\n\nimport \"os\"\n\nvar A = os.Args\n\n"+code+"\n")
		r.commit()
		if got := r.exit("windows-relevant.sh", "base", "HEAD"); got != 0 {
			t.Errorf("%s: exit %d, want 0", code, got)
		}
	}
}

// A file that loses its platform in a rename compiles on Windows from then on.
func TestWindowsRelevantForARename(t *testing.T) {
	for _, name := range []string{"x_linux.go", "x_freebsd.go", "x_amd64.go", "x_js_wasm.go", "x_openbsd_test.go"} {
		r := newRepo(t)
		r.write("go.mod", "module x\n")
		r.write("a/"+name, "package a\n\nconst Limit = 3 // enough text for git to see a rename\n")
		r.commit()
		r.git("branch", "base")
		r.git("mv", "a/"+name, "a/x.go")
		r.commit()
		if got := r.exit("windows-relevant.sh", "base", "HEAD"); got != 0 {
			t.Errorf("%s: exit %d, want 0", name, got)
		}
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

// Settings of the shell that started the run do not reach the macOS suite.
func TestMacSuiteDropsTheCallersSettings(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("test-mac.sh needs macOS")
	}
	r := newRepo(t)
	m := mergeRepo{repo: r}
	for _, f := range []string{"test-mac.sh", "lib.sh", "versions.env"} {
		m.copy(f, "scripts/ci/"+f)
	}
	m.executable("scripts/ci/test.sh", "#!/usr/bin/env bash\nenv\n")
	bin := t.TempDir()
	if err := os.WriteFile(filepath.Join(bin, "pnpm"), []byte("#!/bin/sh\necho "+pinned(t, "PNPM_VERSION")+"\n"), 0o700); err != nil { // #nosec G306 -- a stand-in program has to be executable
		t.Fatal(err)
	}
	cmd := exec.Command(filepath.Join(r.dir, "scripts", "ci", "test-mac.sh")) // #nosec G204 -- a copy of the repository's own script
	cmd.Env = append(os.Environ(), "PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"),
		"NOX_OFFLINE=1", "GITHUB_TOKEN=x", "ANTHROPIC_API_KEY=x", "CLAUDECODE=1", "CLAUDE_CODE_X=1")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	for _, line := range strings.Split(string(out), "\n") {
		for _, prefix := range []string{"NOX_OFFLINE=", "GITHUB_", "ANTHROPIC", "CLAUDE"} {
			if strings.HasPrefix(line, prefix) {
				t.Errorf("reached the tests: %s", strings.SplitN(line, "=", 2)[0])
			}
		}
	}
	if !strings.Contains(string(out), "CI=true") {
		t.Errorf("CI is not set:\n%d bytes", len(out))
	}
}

// The clone and the build of the signing check are gone when it ends; each run
// used to leave hundreds of megabytes behind.
func TestHardenedRuntimeRemovesItsFolder(t *testing.T) {
	if runtime.GOOS != "darwin" || runtime.GOARCH != "arm64" {
		t.Skip("macos-hardened-runtime.sh needs macOS; the stand-ins are pinned for arm64")
	}
	r := newRepo(t)
	m := mergeRepo{repo: r}
	for _, f := range []string{"macos-hardened-runtime.sh", "lib.sh", "versions.env"} {
		m.copy(f, "scripts/ci/"+f)
	}
	m.write(".goreleaser.yaml", "version: 2\n")
	where := filepath.Join(t.TempDir(), "where")
	m.executable("scripts/throwaway-signing-cert.sh", "#!/bin/sh\n: >\"$1\"\n")
	m.executable("scripts/macos-signed-smoke.sh", "#!/bin/sh\n[ -f \"$1\" ]\n")
	cache := t.TempDir()
	for name, stub := range map[string]string{
		"yq":         "#!/bin/sh\necho '{}'\n",
		"goreleaser": "#!/bin/sh\npwd >\"$WHERE\"\nmkdir -p dist/x_darwin_arm64 && : >dist/x_darwin_arm64/nox\n",
	} {
		dir := filepath.Join(cache, name+"-"+pinned(t, "SHA256_"+name+"_darwin_arm64"))
		if err := os.MkdirAll(dir, 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, name), []byte(stub), 0o700); err != nil { // #nosec G306 -- a stand-in program has to be executable
			t.Fatal(err)
		}
	}
	r.commit()
	cmd := exec.Command(filepath.Join(r.dir, "scripts", "ci", "macos-hardened-runtime.sh")) // #nosec G204 -- a copy of the repository's own script
	cmd.Env = append(os.Environ(), "NOX_CI_CACHE="+cache, "WHERE="+where, "RUNNER_TEMP=", "GITHUB_ACTIONS=")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	data, err := os.ReadFile(where)
	if err != nil {
		t.Fatal(err)
	}
	src := strings.TrimSpace(string(data))
	if _, err := os.Stat(filepath.Dir(src)); !os.IsNotExist(err) {
		t.Errorf("left behind: %s", filepath.Dir(src))
		_ = os.RemoveAll(filepath.Dir(src))
	}
}
