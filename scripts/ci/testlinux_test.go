package ci_test

import (
	"crypto/sha256"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// runningDocker runs what the container would run, here.
const runningDocker = `#!/usr/bin/env bash
[ "$1" = run ] || exit 0
echo "${MSYS_NO_PATHCONV-unset}" >"$OUT/pathconv"
while [ "$1" != -euc ]; do shift; done
script="${2//\/tmp\/src/$OUT/src}"
shift 2
exec bash -euc "$script" "$@"
`

// fingerprintOf is what fingerprint.sh prints, worked out here. An entry is "TEXT", "x TEXT" for a
// program or "-> TARGET" for a link.
func fingerprintOf(files map[string]string) string {
	var paths []string
	for p := range files {
		paths = append(paths, p)
	}
	slices.Sort(paths)
	list := ""
	for _, p := range paths {
		value, mode := files[p], "0"
		if target, ok := strings.CutPrefix(value, "-> "); ok {
			list += fmt.Sprintf("link %x %s\n", sha256.Sum256([]byte(target)), p)
			continue
		}
		if text, ok := strings.CutPrefix(value, "x "); ok {
			value, mode = text, "1"
		}
		list += fmt.Sprintf("%x %s %s\n", sha256.Sum256([]byte(value)), mode, p)
	}
	return fmt.Sprintf("%d files, fingerprint %x", len(files), sha256.Sum256([]byte(list)))
}

// The container gets the same bytes whatever git is set to on the host, and says which, at the start
// and with the result.
func TestLinuxSuiteTestsTheSameBytesEverywhere(t *testing.T) {
	for _, tt := range []struct {
		name, config, result string
		exit                 int
	}{
		{name: "as it is", result: "passed"},
		{name: "a host that writes CRLF", config: "core.autocrlf=true", result: "passed"},
		{name: "a host whose own ending is CRLF", config: "core.eol=crlf", result: "passed"},
		{name: "the tests fail", result: "failed (exit 3)", exit: 3},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			r := newRepo(t)
			m := mergeRepo{repo: r}
			files := map[string]string{}
			for _, f := range []string{"test-linux.sh", "lib.sh", "versions.env", "linux/Dockerfile", "linux/fingerprint.sh"} {
				m.copy(f, "scripts/ci/"+f)
				data, err := os.ReadFile(f)
				if err != nil {
					t.Fatal(err)
				}
				files["scripts/ci/"+f] = "x " + string(data)
			}
			stub := fmt.Sprintf("#!/usr/bin/env bash\necho \"$*\" >\"$OUT/args\"\ngit status --porcelain >\"$OUT/status\"\nexit %d\n", tt.exit)
			m.executable("scripts/ci/test.sh", stub)
			files["scripts/ci/test.sh"] = "x " + stub
			for name, content := range map[string]string{
				".gitattributes": "* text=auto\n*.go text eol=lf\n*.ps1 text eol=crlf\n", "data.txt": "a\nb\n", "a.go": "package a\n",
				"run.ps1": "b\n", "a b/two  blanks.txt": "c\n", "a-b": "d\n", "a.b/c": "e\n", "empty": "",
			} {
				m.write(name, content)
				files[name] = content
			}
			files["run.ps1"] = "b\r\n" // .gitattributes says so, on every system
			if err := os.Symlink("data.txt", filepath.Join(r.dir, "link")); err != nil {
				t.Fatal(err)
			}
			files["link"] = "-> data.txt"
			r.commit()
			if name, value, ok := strings.Cut(tt.config, "="); ok {
				r.git("config", name, value)
			}
			out := t.TempDir()
			if err := os.WriteFile(filepath.Join(out, "docker"), []byte(runningDocker), 0o700); err != nil { // #nosec G306 -- a stand-in program has to be executable
				t.Fatal(err)
			}
			cmd := exec.Command(filepath.Join(r.dir, "scripts", "ci", "test-linux.sh"), "--race", "./a b/...")
			cmd.Dir = r.dir
			cmd.Env = append(os.Environ(), "OUT="+out, "HOME="+out, "PATH="+out+string(os.PathListSeparator)+os.Getenv("PATH"))
			said, err := cmd.Output()
			if code := cmd.ProcessState.ExitCode(); code != tt.exit {
				t.Fatalf("exit %d, want %d (%v)\n%s", code, tt.exit, err, said)
			}
			read := func(name string) string {
				data, _ := os.ReadFile(filepath.Join(out, name))
				return string(data)
			}
			tested := m.head()[:7] + ", " + fingerprintOf(files)
			if want := "test-linux: " + tested + "\ntest-linux: " + tt.result + ", " + tested + "\n"; string(said) != want {
				t.Errorf("it says\n%swant\n%s", said, want)
			}
			if got := read("args"); got != "./a b/...\n" {
				t.Errorf("arguments %q", got)
			}
			if got := read("status"); got != "" {
				t.Errorf("the tree is not clean in the container: %s", got)
			}
			if got := read("pathconv"); got != "1\n" {
				t.Errorf("MSYS_NO_PATHCONV is %q: Git Bash rewrites the container's paths", got)
			}
		})
	}
}
