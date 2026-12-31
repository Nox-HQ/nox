package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

const repo = "../.."

// The README told readers to pin the Action at v1.5.0 and the usage guide at v0.4.2, sixty
// releases behind. Every place now follows the pin in actions/remediate/action.yml.
func TestEveryPinIsTheOneOfTheSource(t *testing.T) {
	want, err := sourcePin(repo)
	if err != nil {
		t.Fatal(err)
	}
	const how = "run `go run ./internal/releasepins`"
	all, err := files(repo)
	if err != nil {
		t.Fatal(err)
	}
	pins := 0
	for _, path := range all {
		content, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		for i, line := range strings.Split(string(content), "\n") {
			use := actionUse.FindStringSubmatch(line)
			if use == nil {
				continue
			}
			pins++
			if got, err := readPin(use); err != nil {
				t.Errorf("%s:%d: %v", path, i+1, err)
			} else if got != want {
				t.Errorf("%s:%d pins %s (v%s), %s pins %s (v%s): %s", path, i+1, got.sha, got.version, source, want.sha, want.version, how)
			}
		}
	}
	if pins < 9 {
		t.Errorf("found %d pins of the Action, want at least 9: the pattern no longer matches, and this test checks nothing", pins)
	}
	raw, err := os.ReadFile(filepath.Join(repo, remediation))
	if err != nil {
		t.Fatal(err)
	}
	version := noxVersion.FindAllStringSubmatch(string(raw), -1)
	if len(version) != 1 || version[0][2] != want.version {
		t.Errorf("%s runs nox %v, %s pins v%s: %s", remediation, version, source, want.version, how)
	}
}

// The weekly run only proposes, and gets one secret. A person merges what it opens.
func TestTheRemediationOnlyProposes(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join(repo, remediation))
	if err != nil {
		t.Fatal(err)
	}
	var workflow struct {
		Jobs map[string]struct {
			Uses    string         `yaml:"uses"`
			With    map[string]any `yaml:"with"`
			Secrets any            `yaml:"secrets"`
		} `yaml:"jobs"`
	}
	if err := yaml.Unmarshal(raw, &workflow); err != nil {
		t.Fatal(err)
	}
	if len(workflow.Jobs) != 1 {
		t.Fatalf("%s has %d jobs, want one: this test knows only that", remediation, len(workflow.Jobs))
	}
	for name, job := range workflow.Jobs {
		if merge, ok := job.With["auto-merge"].(bool); !ok || merge {
			t.Errorf("%s: auto-merge is %v, want false: the default merges", name, job.With["auto-merge"])
		}
		secrets, ok := job.Secrets.(map[string]any)
		if !ok || len(secrets) != 1 || secrets["NOX_TOKEN"] != "${{ secrets.NOX_TOKEN }}" {
			t.Errorf("%s: secrets are %v, want NOX_TOKEN alone", name, job.Secrets)
		}
		if _, ref, _ := strings.Cut(job.Uses, "@"); !commitSHA.MatchString(ref) {
			t.Errorf("%s: %s is not pinned to a commit", name, job.Uses)
		}
		if cmd, _ := job.With["verify-cmd"].(string); !strings.HasPrefix(cmd, "go run ./internal/releasepins && ") {
			t.Errorf("%s: verify-cmd %q does not move the other pins first", name, cmd)
		}
	}
}

func TestMove(t *testing.T) {
	oldSHA, newSHA := strings.Repeat("a", 40), strings.Repeat("b", 40)
	oldSum, newSum := strings.Repeat("1", 64), strings.Repeat("2", 64)
	use := func(sha, version string) string { return "    - uses: nox-hq/nox@" + sha + " # v" + version + "\n" }
	run := func(version, sum string) string {
		return "    with:\n      nox-version: '" + version + "'\n      nox-sha256: '" + sum + "'\n      other: 'x'\n"
	}
	tree := func(t *testing.T, action string) string {
		root := t.TempDir()
		for name, content := range map[string]string{
			source:              action,
			remediation:         run("1.0.0", oldSum),
			"README.md":         "text\n" + use(oldSHA, "1.0.0") + "  with:\n",
			"MARKETPLACE.md":    use(oldSHA, "1.0.0"),
			"docs/a.md":         use(oldSHA, "1.0.0") + use(oldSHA, "1.0.0"),
			"docs/other.md":     "    - uses: nox-hq/nox-plugin@v1\n",
			"examples/x/ci.yml": use(oldSHA, "1.0.0"),
		} {
			p := filepath.Join(root, name)
			if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		return root
	}
	read := func(t *testing.T, root, name string) string {
		b, err := os.ReadFile(filepath.Join(root, name))
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	noSum := func(string) (string, error) { t.Error("asked for a checksum"); return "", nil }

	t.Run("a new release", func(t *testing.T) {
		root := tree(t, use(newSHA, "1.1.0"))
		changed, err := move(root, func(v string) (string, error) {
			if v != "1.1.0" {
				t.Errorf("asked for %s", v)
			}
			return newSum, nil
		})
		if err != nil || len(changed) != 5 {
			t.Errorf("changed %v, %v, want five files", changed, err)
		}
		for name, want := range map[string]string{
			remediation:         run("1.1.0", newSum),
			"README.md":         "text\n" + use(newSHA, "1.1.0") + "  with:\n",
			"docs/a.md":         use(newSHA, "1.1.0") + use(newSHA, "1.1.0"),
			"docs/other.md":     "    - uses: nox-hq/nox-plugin@v1\n",
			"examples/x/ci.yml": use(newSHA, "1.1.0"),
		} {
			if got := read(t, root, name); got != want {
				t.Errorf("%s is\n%s\nwant\n%s", name, got, want)
			}
		}
		if again, err := move(root, noSum); err != nil || len(again) != 0 {
			t.Errorf("the second time: %v, %v", again, err)
		}
	})
	for name, c := range map[string]struct {
		action   string
		checksum func(string) (string, error)
	}{
		"no checksum":   {use(newSHA, "1.1.0"), func(string) (string, error) { return "", errors.New("no network") }},
		"a wrong one":   {use(newSHA, "1.1.0"), func(string) (string, error) { return "<html>", nil }},
		"a movable tag": {"    - uses: nox-hq/nox@v1\n", noSum},
		"no version":    {"    - uses: nox-hq/nox@" + newSHA + "\n", noSum},
		"no pin":        {"name: x\n", noSum},
		"more than one": {use(newSHA, "1.1.0") + use(oldSHA, "1.0.0"), noSum},
	} {
		t.Run(name, func(t *testing.T) {
			root := tree(t, c.action)
			if changed, err := move(root, c.checksum); err == nil || len(changed) != 0 {
				t.Errorf("changed %v, %v, want an error and no change", changed, err)
			}
			if got := read(t, root, "README.md") + read(t, root, remediation); !strings.Contains(got, use(oldSHA, "1.0.0")) || !strings.Contains(got, run("1.0.0", oldSum)) {
				t.Errorf("files were changed:\n%s", got)
			}
		})
	}
}

func TestArchiveSum(t *testing.T) {
	const sums = "aa  nox_1.1.0_linux_amd64.tar.gz.sbom.json\nbb  nox_1.1.0_linux_amd64.tar.gz\ncc  nox_1.1.0_linux_arm64.tar.gz\n"
	if got, err := archiveSum(sums, "1.1.0"); err != nil || got != "bb" {
		t.Errorf("got %q, %v", got, err)
	}
	if got, err := archiveSum(sums, "1.2.0"); err == nil {
		t.Errorf("got %q for a release that is not there", got)
	}
}
