package ci_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// standIns are the checks before-merge.sh calls. Each writes its call to
// $CALLS and fails when the file $BROKEN names it.
var standIns = []string{
	"lint.sh", "build-and-scan.sh", "precision-gates.sh", "changelog.sh", "pr-gate.sh",
	"vscode.sh", "windows-build.sh", "metamorphic.sh", "rule-diff.sh", "treesitter.sh",
	"macos-hardened-runtime.sh", "test-mac.sh", "test-linux.sh",
}

const standIn = `#!/usr/bin/env bash
call="$(basename "$0") $*"
call="${call% }"
echo "$call" >>"$CALLS"
listed() { [ -f "$1" ] && grep -qxF "$call" "$1"; }
# The self-scan writes reports, into the tree unless told otherwise.
if [ "$call" = "build-and-scan.sh self-scan" ]; then
  mkdir -p "${NOX_RESULTS_DIR:-nox-results}" && : >"${NOX_RESULTS_DIR:-nox-results}/report"
fi
case "$call" in test-*) echo "$(basename "$0") ${NOX_TEST_P-unset} ${GOMAXPROCS-unset}" >>"$OUT/settings" ;; esac
# Where the macOS suite runs, and whether a file git ignores is there.
case "$call" in test-mac*)
  top="$(cd "$(dirname "$0")/../.." && pwd -P)"
  echo "$top" >"$OUT/where"
  git -C "$top" rev-parse HEAD 'HEAD^{tree}' >>"$OUT/where"
  [ ! -e "$top/left-behind" ] || echo ignored-file >>"$OUT/where"
  ;;
esac
# A check listed in "together" passes only while all the others listed run too.
if listed "$OUT/together"; then
  : >"$OUT/met.$(basename "$0")"
  for _ in $(seq 100); do
    [ "$(ls "$OUT"/met.* | wc -l)" -ge "$(wc -l <"$OUT/together")" ] && break
    sleep 0.1
  done
  [ "$(ls "$OUT"/met.* | wc -l)" -ge "$(wc -l <"$OUT/together")" ] || exit 1
fi
# A check listed in "hangs" leaves a process running until it is stopped.
if listed "$OUT/hangs"; then
  sleep 60 &
  echo $! >>"$OUT/pids"
  wait
fi
# A failing check waits until the hanging ones are under way.
if listed "$BROKEN" && [ -f "$OUT/hangs" ]; then
  for _ in $(seq 100); do [ -s "$OUT/pids" ] && break; sleep 0.1; done
fi
if [ -f "$BROKEN" ] && grep -qxF "$call" "$BROKEN"; then exit 1; fi
if [ -f "$DIRTIES" ] && grep -qxF "$call" "$DIRTIES"; then echo changed >>keep; fi
`

type mergeRepo struct {
	repo
	results, calls, broken, dirties string
}

// newMergeRepo is a repository with the real before-merge.sh and stand-ins for
// everything it runs, on a branch one commit ahead of its base.
func newMergeRepo(t *testing.T) mergeRepo {
	t.Helper()
	r := newRepo(t)
	outside := t.TempDir()
	m := mergeRepo{
		repo:    r,
		results: filepath.Join(outside, "results.tsv"),
		calls:   filepath.Join(outside, "calls"),
		broken:  filepath.Join(outside, "broken"),
		dirties: filepath.Join(outside, "dirties"),
	}
	for _, f := range []string{"before-merge.sh", "lib.sh", "versions.env", "triggered.sh"} {
		m.copy(f, "scripts/ci/"+f)
	}
	for _, s := range standIns {
		m.executable("scripts/ci/"+s, standIn)
	}
	// The real classifier is a Go program of this module; here a change under
	// core/ is the one that matters on Windows.
	m.executable("scripts/ci/windows-relevant.sh", "#!/usr/bin/env bash\n[ -z \"$(git diff --name-only \"$1\" \"$2\" -- core)\" ] && exit 1\nexit 0\n")
	// Each path-filtered workflow watches a directory named after it.
	for _, w := range []string{"rule-diff", "treesitter", "macos-hardened-runtime"} {
		m.write(".github/workflows/"+w+".yml", "on:\n  pull_request:\n    paths:\n      - '"+w+"/**'\njobs: {}\n")
	}
	m.write("keep", "k\n")
	m.commit()
	m.git("branch", "base")
	m.write("README.md", "change\n")
	m.commit()
	return m
}

func (m mergeRepo) copy(from, to string) {
	m.t.Helper()
	data, err := os.ReadFile(from)
	if err != nil {
		m.t.Fatal(err)
	}
	m.executable(to, string(data))
}

func (m mergeRepo) executable(path, content string) {
	m.t.Helper()
	m.write(path, content)
	if err := os.Chmod(filepath.Join(m.dir, path), 0o700); err != nil {
		m.t.Fatal(err)
	}
}

func (m mergeRepo) head() string {
	m.t.Helper()
	cmd := exec.Command("git", "rev-parse", "HEAD")
	cmd.Dir = m.dir
	out, err := cmd.Output()
	if err != nil {
		m.t.Fatal(err)
	}
	return strings.TrimSpace(string(out))
}

// run calls before-merge.sh and returns its exit status, its output and the
// checks it started.
func (m mergeRepo) run(args ...string) (code int, output string, calls []string) {
	m.t.Helper()
	if err := os.WriteFile(m.calls, nil, 0o600); err != nil {
		m.t.Fatal(err)
	}
	cmd := m.command(args...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		exit, ok := err.(*exec.ExitError)
		if !ok {
			m.t.Fatal(err)
		}
		code = exit.ExitCode()
	}
	data, err := os.ReadFile(m.calls)
	if err != nil {
		m.t.Fatal(err)
	}
	if s := strings.TrimSpace(string(data)); s != "" {
		calls = strings.Split(s, "\n")
	}
	return code, string(out), calls
}

func (m mergeRepo) command(args ...string) *exec.Cmd {
	cmd := exec.Command(filepath.Join(m.dir, "scripts", "ci", "before-merge.sh"), args...)
	cmd.Dir = m.dir
	cmd.Env = append(os.Environ(),
		"NOX_MERGE_RESULTS="+m.results, "NOX_MERGE_BASE=base",
		"CALLS="+m.calls, "BROKEN="+m.broken, "DIRTIES="+m.dirties,
		"OUT="+filepath.Dir(m.results))
	return cmd
}

func (m mergeRepo) set(file, line string) {
	m.t.Helper()
	if err := os.WriteFile(file, []byte(line+"\n"), 0o600); err != nil {
		m.t.Fatal(err)
	}
}

func (m mergeRepo) lines() []string {
	data, _ := os.ReadFile(m.results)
	if len(data) == 0 {
		return nil
	}
	return strings.Split(strings.TrimSpace(string(data)), "\n")
}

func TestBeforeMergeRefuses(t *testing.T) {
	for _, tc := range []struct {
		name string
		args func(*mergeRepo) []string
	}{
		{"no commit", func(*mergeRepo) []string { return nil }},
		{"a name instead of a hash", func(*mergeRepo) []string { return []string{"HEAD"} }},
		{"a commit git does not know", func(*mergeRepo) []string { return []string{"0123456789012345678901234567890123456789"} }},
		{"another commit than the one checked out", func(m *mergeRepo) []string {
			old := m.head()
			m.write("more", "x")
			m.commit()
			return []string{old}
		}},
		{"a changed file", func(m *mergeRepo) []string {
			m.write("keep", "changed\n")
			return []string{m.head()}
		}},
		{"an untracked file", func(m *mergeRepo) []string {
			m.write("new", "x")
			return []string{m.head()}
		}},
		{"a branch behind its base", func(m *mergeRepo) []string {
			head := m.head()
			m.git("checkout", "-q", "base")
			m.write("onbase", "x")
			m.commit()
			m.git("checkout", "-q", "main")
			return []string{head}
		}},
		{"results inside the tree", func(m *mergeRepo) []string {
			m.results = filepath.Join(m.dir, "results.tsv")
			return []string{m.head()}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := newMergeRepo(t)
			args := tc.args(&m)
			code, out, calls := m.run(args...)
			if code != 2 || len(calls) != 0 || len(m.lines()) != 0 {
				t.Errorf("exit %d, ran %q, wrote %q\n%s", code, calls, m.lines(), out)
			}
		})
	}
}

func TestBeforeMergeRunsEverythingAndResumes(t *testing.T) {
	m := newMergeRepo(t)
	head := m.head()

	m.set(m.broken, "metamorphic.sh")
	code, out, first := m.run(head)
	if code != 1 || first[len(first)-1] != "metamorphic.sh" {
		t.Fatalf("exit %d, ran %q; it has to stop at the failing check\n%s", code, first, out)
	}
	lines := m.lines()
	last := strings.Split(lines[len(lines)-1], "\t")
	if len(last) != 7 || last[0] != head || last[2] != "metamorphic" || last[3] != "fail" {
		t.Errorf("result line %q", last)
	}

	if err := os.Remove(m.broken); err != nil {
		t.Fatal(err)
	}
	code, out, second := m.run(head)
	if code != 0 || second[0] != "metamorphic.sh" {
		t.Fatalf("exit %d, ran %q; it has to go on at the failed check\n%s", code, second, out)
	}
	if !slices.Contains(first, "test-linux.sh --race") || !slices.Contains(first, "test-mac.sh --race -count=1 ./...") {
		t.Errorf("the strict test runs are missing: %q", first)
	}
	if slices.Contains(second, "test-linux.sh --race") {
		t.Errorf("a passed suite ran again: %q", second)
	}
	// Nothing watched changed, so the path-filtered checks did not start.
	if slices.Contains(second, "treesitter.sh") {
		t.Errorf("treesitter ran: %q", second)
	}
	if !strings.Contains(out, "Windows: can wait until after the merge") {
		t.Errorf("no word on Windows:\n%s", out)
	}

	code, out, third := m.run(head)
	if code != 0 || len(third) != 0 {
		t.Errorf("exit %d, ran %q again\n%s", code, third, out)
	}
}

// The Linux suite can be left to GitHub. That is written down as skipped, and counts only as long
// as the caller says so.
func TestBeforeMergeLeavesLinuxToGitHub(t *testing.T) {
	m := newMergeRepo(t)
	head := m.head()
	const linux, word = "test-linux.sh --race", "Linux: wait for the Linux test on GitHub before the merge"

	t.Setenv("NOX_LINUX_ON_GITHUB", "yes")
	if code, out, calls := m.run(head); code != 2 || len(calls) != 0 || !strings.Contains(out, "NOX_LINUX_ON_GITHUB") {
		t.Errorf("exit %d, ran %q; only 1 switches it on\n%s", code, calls, out)
	}

	t.Setenv("NOX_LINUX_ON_GITHUB", "1")
	code, out, calls := m.run(head)
	if code != 0 || slices.Contains(calls, linux) || !slices.Contains(calls, "test-mac.sh --race -count=1 ./...") {
		t.Fatalf("exit %d, ran %q\n%s", code, calls, out)
	}
	if got := m.status("test-linux"); got != "skip" {
		t.Errorf("recorded as %q", got)
	}
	if !strings.Contains(out, word) || strings.Contains(out, "every check passed") {
		t.Errorf("it does not say that Linux is still open:\n%s", out)
	}
	if code, out, calls := m.run(head); code != 0 || len(calls) != 0 || !strings.Contains(out, word) {
		t.Errorf("again: exit %d, ran %q\n%s", code, calls, out)
	}

	t.Setenv("NOX_LINUX_ON_GITHUB", "")
	if code, out, calls := m.run(head); code != 0 || !slices.Equal(calls, []string{linux}) || strings.Contains(out, word) {
		t.Errorf("without the setting: exit %d, ran %q\n%s", code, calls, out)
	}
	// What passed here stays passed.
	t.Setenv("NOX_LINUX_ON_GITHUB", "1")
	if code, out, calls := m.run(head); code != 0 || len(calls) != 0 || m.status("test-linux") != "pass" || strings.Contains(out, word) {
		t.Errorf("after a pass: exit %d, ran %q, %s\n%s", code, calls, m.status("test-linux"), out)
	}
}

func TestBeforeMergeDoesNotCountAnotherCommit(t *testing.T) {
	m := newMergeRepo(t)
	_, _, first := m.run(m.head())
	m.write("core/x.yaml", "a\n")
	m.write("treesitter/x", "a\n")
	m.commit()
	code, out, second := m.run(m.head())
	if code != 0 || len(second) != len(first)+1 {
		t.Fatalf("exit %d, ran %d checks, first time %d\n%s", code, len(second), len(first), out)
	}
	if !slices.Contains(second, "treesitter.sh") {
		t.Errorf("treesitter did not run for a path it watches: %q", second)
	}
	if !strings.Contains(out, "Windows: wait for the Windows test on GitHub") {
		t.Errorf("no word on Windows:\n%s", out)
	}
}

// A check that changes the tree has not checked the commit.
func TestBeforeMergeStopsWhenTheTreeChanges(t *testing.T) {
	m := newMergeRepo(t)
	m.set(m.dirties, "changelog.sh")
	code, out, calls := m.run(m.head())
	if code != 1 || len(calls) != 1 {
		t.Fatalf("exit %d, ran %q\n%s", code, calls, out)
	}
	for _, l := range m.lines() {
		if strings.Contains(l, "\tpass\t") {
			t.Errorf("counted as passed: %q", l)
		}
	}
}

func (m mergeRepo) list(name string, lines ...string) {
	m.t.Helper()
	m.set(filepath.Join(filepath.Dir(m.results), name), strings.Join(lines, "\n"))
}

// status is the last word on a check in the results file.
func (m mergeRepo) status(check string) string {
	last := ""
	for _, l := range m.lines() {
		if f := strings.Split(l, "\t"); len(f) == 7 && f[2] == check {
			last = f[3]
		}
	}
	return last
}

// stopped fails the test unless every process a hanging check left is gone.
func (m mergeRepo) stopped(want int) {
	m.t.Helper()
	data, err := os.ReadFile(filepath.Join(filepath.Dir(m.results), "pids"))
	if err != nil {
		m.t.Fatal(err)
	}
	pids := strings.Fields(string(data))
	if len(pids) != want {
		m.t.Fatalf("%d processes started, want %d", len(pids), want)
	}
	for _, p := range pids {
		pid, err := strconv.Atoi(p)
		if err != nil {
			m.t.Fatal(err)
		}
		if !gone(pid) {
			m.t.Errorf("process %d is still running", pid)
		}
	}
}

func gone(pid int) bool {
	proc, err := os.FindProcess(pid)
	for range 50 {
		if err != nil || proc.Signal(syscall.Signal(0)) != nil {
			return true
		}
		time.Sleep(100 * time.Millisecond)
	}
	return false
}

func TestBeforeMergeRunsPairsAtTheSameTime(t *testing.T) {
	for _, pair := range [][]string{
		{"test-linux.sh --race", "test-mac.sh --race -count=1 ./..."},
		{"metamorphic.sh", "rule-diff.sh"},
	} {
		t.Run(pair[0], func(t *testing.T) {
			m := newMergeRepo(t)
			m.write("rule-diff/x", "a\n")
			m.commit()
			m.list("together", pair...)
			if code, out, _ := m.run(m.head()); code != 0 {
				t.Errorf("exit %d\n%s", code, out)
			}
		})
	}
}

func TestBeforeMergeStopsTheOtherCheckAtAFailure(t *testing.T) {
	m := newMergeRepo(t)
	m.list("hangs", "test-mac.sh --race -count=1 ./...")
	m.set(m.broken, "test-linux.sh --race")
	start := time.Now()
	code, out, calls := m.run(m.head())
	if code != 1 || time.Since(start) > 40*time.Second {
		t.Fatalf("exit %d after %s\n%s", code, time.Since(start), out)
	}
	m.stopped(1)
	if mac, linux := m.status("test-mac"), m.status("test-linux"); mac != "cancelled" || linux != "fail" {
		t.Errorf("test-mac %q, test-linux %q", mac, linux)
	}
	if slices.Contains(calls, "metamorphic.sh") {
		t.Errorf("went on after a failure: %q", calls)
	}
}

func TestBeforeMergeStopsItsChecksWhenItIsStopped(t *testing.T) {
	m := newMergeRepo(t)
	m.list("hangs", "test-mac.sh --race -count=1 ./...", "test-linux.sh --race")
	pids := filepath.Join(filepath.Dir(m.results), "pids")
	cmd := m.command(m.head())
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	for range 200 {
		data, _ := os.ReadFile(pids)
		if len(strings.Fields(string(data))) == 2 {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	_ = cmd.Wait()
	m.stopped(2)
}

// Inside the queue slot the suites run three packages at once, and a core limit
// of the caller's shell does not reach them.
func TestBeforeMergeSetsUpTheSuites(t *testing.T) {
	t.Setenv("GOMAXPROCS", "2")
	t.Setenv("NOX_TEST_P", "")
	m := newMergeRepo(t)
	if code, out, _ := m.run(m.head()); code != 0 {
		t.Fatalf("exit %d\n%s", code, out)
	}
	data, err := os.ReadFile(filepath.Join(filepath.Dir(m.results), "settings"))
	if err != nil {
		t.Fatal(err)
	}
	got := strings.Split(strings.TrimSpace(string(data)), "\n")
	slices.Sort(got)
	if want := []string{"test-linux.sh 3 unset", "test-mac.sh 3 unset"}; !slices.Equal(got, want) {
		t.Errorf("%q, want %q", got, want)
	}
}

// The macOS suite runs on a fresh clone of the commit, so nothing git ignores in
// the tree can help it pass, and the result names the tree it passed on.
func TestBeforeMergeTestsMacOnExactlyTheCommit(t *testing.T) {
	m := newMergeRepo(t)
	m.write(".git/info/exclude", "left-behind\n")
	m.write("left-behind", "x")
	head := m.head()
	code, out, _ := m.run(head)
	if code != 0 {
		t.Fatalf("exit %d\n%s", code, out)
	}
	data, err := os.ReadFile(filepath.Join(filepath.Dir(m.results), "where"))
	if err != nil {
		t.Fatal(err)
	}
	got := strings.Fields(string(data))
	if len(got) != 3 || got[1] != head {
		t.Fatalf("ran in, on, tree: %q, head %s", got, head)
	}
	if tree, err := filepath.EvalSymlinks(m.dir); err != nil || got[0] == tree {
		t.Errorf("ran in the tree itself: %s %v", got[0], err)
	}
	if _, err := os.Stat(got[0]); !os.IsNotExist(err) {
		t.Errorf("the clone is left behind: %s %v", got[0], err)
	}
	for _, line := range m.lines() {
		if f := strings.Split(line, "\t"); len(f) != 7 || f[6] != got[2] {
			t.Errorf("no tree %s in %q", got[2], line)
		}
	}
}

// The folder of the macOS suite is the same every run, one run at a time.
func TestBeforeMergeSharesOneSuiteFolder(t *testing.T) {
	m := newMergeRepo(t)
	suite := filepath.Join(filepath.Dir(m.results), "suite")
	owner := filepath.Join(suite, "owner")
	if err := os.MkdirAll(suite, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(owner, []byte(strconv.Itoa(os.Getpid())), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, out, _ := m.run(m.head()); code != 2 || !strings.Contains(out, "another run") {
		t.Fatalf("beside a running one: exit %d\n%s", code, out)
	}
	if _, err := os.Stat(owner); err != nil {
		t.Fatalf("the other run's folder is gone: %v", err)
	}
	// What a killed run left is taken over.
	if err := os.WriteFile(owner, []byte("999999999"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, out, _ := m.run(m.head()); code != 0 {
		t.Fatalf("after a killed one: exit %d\n%s", code, out)
	}
	data, err := os.ReadFile(filepath.Join(filepath.Dir(m.results), "where"))
	if err != nil {
		t.Fatal(err)
	}
	resolved, err := filepath.EvalSymlinks(filepath.Dir(m.results))
	if where, _, _ := strings.Cut(string(data), "\n"); err != nil || where != filepath.Join(resolved, "suite", "nox") {
		t.Errorf("ran in %s %v", where, err)
	}
}

// A stopped container run removes its container.
func TestLinuxSuiteRemovesItsContainer(t *testing.T) {
	r := newRepo(t)
	m := mergeRepo{repo: r}
	for _, f := range []string{"test-linux.sh", "lib.sh", "versions.env", "linux/Dockerfile"} {
		m.copy(f, "scripts/ci/"+f)
	}
	r.commit()
	outside := t.TempDir()
	log := filepath.Join(outside, "docker.log")
	stub := filepath.Join(outside, "docker")
	if err := os.WriteFile(stub, []byte("#!/usr/bin/env bash\necho \"$*\" >>\"$LOG\"\n[ \"$1\" != run ] || exec sleep 30\n"), 0o700); err != nil { // #nosec G306 -- a stand-in program has to be executable
		t.Fatal(err)
	}
	cmd := exec.Command(filepath.Join(r.dir, "scripts", "ci", "test-linux.sh"))
	cmd.Dir = r.dir
	cmd.Env = append(os.Environ(), "LOG="+log, "PATH="+outside+string(os.PathListSeparator)+os.Getenv("PATH"))
	cmd.WaitDelay = time.Second
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	var name string
	for range 200 {
		data, _ := os.ReadFile(log)
		if _, after, found := strings.Cut(string(data), "run --rm -i --name "); found {
			name, _, _ = strings.Cut(after, " ")
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	start := time.Now()
	if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	_ = cmd.Wait()
	data, err := os.ReadFile(log)
	if err != nil {
		t.Fatal(err)
	}
	if first, _, _ := strings.Cut(string(data), "\n"); !strings.HasSuffix(first, "-pnpm"+pinned(t, "PNPM_VERSION")) {
		t.Errorf("the pinned pnpm is not in the image's name: %s", first)
	}
	if name == "" || !strings.Contains(string(data), "rm -f "+name+"\n") || time.Since(start) > 10*time.Second {
		t.Errorf("container %q, %s to stop, docker was told:\n%s", name, time.Since(start), data)
	}
}

// Every script the workflows call is part of the run before a merge.
func TestBeforeMergeCoversTheTable(t *testing.T) {
	data, err := os.ReadFile("before-merge.sh")
	if err != nil {
		t.Fatal(err)
	}
	// test.sh runs inside test-mac.sh and test-linux.sh, those two check for
	// pnpm themselves, and GitHub treats the coverage steps as advisory.
	left := []string{"test.sh", "install-pnpm.sh", "coverage.sh"}
	for _, jobs := range readTable(t).Workflows {
		for _, e := range jobs {
			for _, s := range append(slices.Clone(e.Runs), e.Local...) {
				if !slices.Contains(left, s) && !strings.Contains(string(data), "scripts/ci/"+s) {
					t.Errorf("before-merge.sh does not run %s", s)
				}
			}
		}
	}
}

// pinned reads one pin of versions.env.
func pinned(t *testing.T, name string) string {
	t.Helper()
	data, err := os.ReadFile("versions.env")
	if err != nil {
		t.Fatal(err)
	}
	for line := range strings.Lines(string(data)) {
		if value, ok := strings.CutPrefix(strings.TrimSpace(line), name+"="); ok {
			return value
		}
	}
	t.Fatalf("no pin %s", name)
	return ""
}
