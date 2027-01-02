package ci_test

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// fakeGh answers `gh api PATH --jq FILTER` from the file $GH_ANSWERS, one JSON
// document by path, through the real jq.
const fakeGh = `#!/usr/bin/env bash
answer="$(jq -ec --arg p "$2" '.[$p]' "$GH_ANSWERS")" || { echo "HTTP 502" >&2; exit 1; }
jq -r "$4" <<<"$answer"
`

const (
	pullPath    = "repos/Nox-HQ/nox/pulls/7"
	mainPath    = "repos/Nox-HQ/nox/commits/main"
	mainRunPath = "repos/Nox-HQ/nox/actions/workflows/ci.yml/runs?branch=main&event=push&status=completed&per_page=1"
)

type obj = map[string]any

// Every reason to say no is one row: the state in which the answer is yes, with
// one thing changed.
func TestMayMerge(t *testing.T) {
	if _, err := exec.LookPath("jq"); err != nil {
		t.Skip("jq is not installed")
	}
	type state struct {
		pull, main, run, windows, linux any
		results                         string
		args                            []string
		inCore                          bool
	}
	const pass = "HEAD\tBASE\tlint\tpass\tx\t1\nHEAD\tBASE\tcomplete\tpass\tx\t9\n"
	run := func(conclusion string) any {
		return obj{"workflow_runs": []obj{{"conclusion": conclusion, "head_sha": "abc"}}}
	}
	const onGitHub = "HEAD\tBASE\ttest-linux\tskip\tx\t0\nHEAD\tBASE\tcomplete\tpass\tx\t9\n"
	test := func(status string, conclusion any) any {
		return obj{"check_runs": []obj{{"app": obj{"slug": "github-actions"}, "status": status, "conclusion": conclusion}}}
	}
	pull := func(state, repo, sha, base string) any {
		return obj{"state": state, "head": obj{"sha": sha, "repo": obj{"full_name": repo}}, "base": obj{"ref": base}}
	}
	for _, tt := range []struct {
		name   string
		change func(*state)
		want   string // part of the refusal, "" for yes
	}{
		{"all in order", func(*state) {}, ""},
		{"closed", func(s *state) { s.pull = pull("closed", "Nox-HQ/nox", "HEAD", "main") }, "not an open pull request"},
		{"from a fork", func(s *state) { s.pull = pull("open", "someone/nox", "HEAD", "main") }, "not an open pull request"},
		{"a deleted fork", func(s *state) {
			s.pull = obj{"state": "open", "head": obj{"sha": "HEAD", "repo": nil}, "base": obj{"ref": "main"}}
		}, "not an open pull request"},
		{"another head", func(s *state) { s.pull = pull("open", "Nox-HQ/nox", strings.Repeat("a", 40), "main") }, "not an open pull request"},
		{"into another branch", func(s *state) { s.pull = pull("open", "Nox-HQ/nox", "HEAD", "release") }, "not an open pull request"},
		{"GitHub is down", func(s *state) { s.pull = nil }, "does not answer"},
		{"main moved on", func(s *state) { s.main = obj{"sha": strings.Repeat("b", 40)} }, "does not contain main"},
		{"never checked", func(s *state) { s.results = "" }, "before-merge.sh"},
		{"checked for another commit", func(s *state) { s.results = strings.ReplaceAll(pass, "HEAD", "OTHER") }, "did not finish"},
		{"checked on another main", func(s *state) { s.results = strings.ReplaceAll(pass, "BASE", "OTHER") }, "did not finish"},
		{"stopped halfway", func(s *state) { s.results = "HEAD\tBASE\tlint\tpass\tx\t1\n" }, "did not finish"},
		{"failed later", func(s *state) { s.results = pass + "HEAD\tBASE\ttest-mac\tfail\tx\t1\n" }, "did not finish"},
		{"main is red", func(s *state) { s.run = run("failure") }, "main is red"},
		{"main was cancelled", func(s *state) { s.run = run("cancelled") }, "main is red"},
		{"repairs main", func(s *state) { s.run = run("failure"); s.args = []string{"--fixes-main"} }, ""},
		{"main has no run", func(s *state) { s.run = obj{"workflow_runs": []obj{}} }, "has nothing"},
		{"Windows passed", func(s *state) { s.inCore = true; s.windows = test("completed", "success") }, ""},
		{"Windows failed", func(s *state) { s.inCore = true; s.windows = test("completed", "failure") }, "Windows test is: failure"},
		{"Windows still runs", func(s *state) { s.inCore = true; s.windows = test("in_progress", nil) }, "Windows test is: in_progress"},
		{"Windows did not start", func(s *state) { s.inCore = true; s.windows = obj{"check_runs": []obj{}} }, "Windows test is: missing"},
		{"Windows by another app", func(s *state) {
			s.inCore = true
			s.windows = obj{"check_runs": []obj{{"app": obj{"slug": "x"}, "status": "completed", "conclusion": "success"}}}
		}, "Windows test is: missing"},
		{"Linux passed on GitHub", func(s *state) { s.results = onGitHub; s.linux = test("completed", "success") }, ""},
		{"Linux failed on GitHub", func(s *state) { s.results = onGitHub; s.linux = test("completed", "failure") }, "Linux test is: failure"},
		{"Linux still runs on GitHub", func(s *state) { s.results = onGitHub; s.linux = test("queued", nil) }, "Linux test is: queued"},
		{"Linux did not start on GitHub", func(s *state) { s.results = onGitHub; s.linux = obj{"check_runs": []obj{}} }, "Linux test is: missing"},
		{"Linux is not known", func(s *state) { s.results = onGitHub }, "does not answer"},
		{"Linux passed here later", func(s *state) {
			s.results = strings.Replace(onGitHub, "HEAD\tBASE\tcomplete", "HEAD\tBASE\ttest-linux\tpass\tx\t5\nHEAD\tBASE\tcomplete", 1)
		}, ""},
		{"Linux was skipped for another commit", func(s *state) { s.results = strings.Replace(onGitHub, "HEAD", "OTHER", 1) }, ""},
		{"an unknown flag", func(s *state) { s.args = []string{"--force"} }, "usage"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			s := state{
				pull: pull("open", "Nox-HQ/nox", "HEAD", "main"), main: obj{"sha": "BASE"}, run: run("success"), results: pass,
			}
			tt.change(&s)
			m := newMergeRepo(t)
			m.copy("may-merge.sh", "scripts/ci/may-merge.sh")
			if s.inCore {
				m.write("core/x.go", "package core\n")
			}
			m.commit()
			head := m.commitOf("HEAD")
			base := m.commitOf("base")
			fill := strings.NewReplacer("HEAD", head, "BASE", base).Replace

			answers := obj{
				pullPath: s.pull, mainPath: s.main, mainRunPath: s.run,
				"repos/Nox-HQ/nox/commits/" + head + "/check-runs?check_name=Test%20(windows-latest)&filter=latest": s.windows,
				"repos/Nox-HQ/nox/commits/" + head + "/check-runs?check_name=Test%20(ubuntu-latest)&filter=latest":  s.linux,
			}
			data, err := json.Marshal(answers)
			if err != nil {
				t.Fatal(err)
			}
			bin := t.TempDir()
			for name, content := range map[string]string{"gh": fakeGh, "answers.json": fill(string(data))} {
				if err := os.WriteFile(filepath.Join(bin, name), []byte(content), 0o700); err != nil {
					t.Fatal(err)
				}
			}
			if s.results != "" {
				if err := os.WriteFile(m.results, []byte(fill(s.results)), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			cmd := exec.Command("bash", append([]string{"scripts/ci/may-merge.sh", "7", head}, s.args...)...)
			cmd.Dir = m.dir
			cmd.Env = append(os.Environ(), "PATH="+bin+":"+os.Getenv("PATH"), "GH_ANSWERS="+filepath.Join(bin, "answers.json"), "NOX_MERGE_RESULTS="+m.results)
			out, err := cmd.CombinedOutput()
			if (err == nil) != (tt.want == "") || !strings.Contains(string(out), tt.want) {
				t.Errorf("err %v, want refusal %q, got:\n%s", err, tt.want, out)
			}
			if tt.want == "" && !strings.Contains(string(out), "may-merge: yes") {
				t.Errorf("no clear yes:\n%s", out)
			}
		})
	}
}

func (r repo) commitOf(ref string) string {
	r.t.Helper()
	cmd := exec.Command("git", "rev-parse", ref)
	cmd.Dir = r.dir
	out, err := cmd.Output()
	if err != nil {
		r.t.Fatal(err)
	}
	return strings.TrimSpace(string(out))
}
