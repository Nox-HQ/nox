package cli

import (
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// releases answers as the public release source does and counts the requests.
type releases struct{ asked int }

func (r *releases) RoundTrip(req *http.Request) (*http.Response, error) {
	r.asked++
	body := `{"tag_name":"v9.0.0"}`
	if strings.Contains(req.URL.Path, "security-advisories") {
		body = `[{"vulnerabilities":[{"patched_versions":"8.0.0"}]}]`
	}
	return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(body)), Request: req}, nil
}

// asked makes nox a released build in a terminal with no CI around it.
func asked(t *testing.T) *releases {
	t.Helper()
	t.Setenv("NOX_HOME", t.TempDir())
	t.Setenv("NOX_UPDATE_CHECK", "")
	t.Setenv("NOX_NO_DEFAULT_REGISTRY", "1") // a first start writes a line of its own
	for _, name := range noCheckWhenSet {
		t.Setenv(name, "")
		_ = os.Unsetenv(name)
	}
	r := &releases{}
	stamp, terminal, transport := version, atTerminal, releaseTransport
	version, atTerminal, releaseTransport = "7.0.0", func() bool { return true }, r
	t.Cleanup(func() { version, atTerminal, releaseTransport = stamp, terminal, transport })
	return r
}

// runNox returns what a command writes.
func runNox(t *testing.T, args ...string) (code int, out, errs string) {
	t.Helper()
	errs = captureStderr(t, func() { out = captureStdout(t, func() { code = Main(Build{version, commit, date}, args) }) })
	return code, out, errs
}

const newer = "nox 9.0.0 is out, you have 7.0.0; a release in between fixes a security problem\n"

func TestVersionSaysANewerReleaseOnStderr(t *testing.T) {
	asked(t)
	if code, out, errs := runNox(t, "version"); code != 0 || !strings.HasPrefix(out, "nox 7.0.0 (") || strings.Contains(out, "is out") || errs != newer {
		t.Errorf("%d %q %q", code, out, errs)
	}
	code, out, errs := runNox(t, "version", "--json")
	if code != 0 || errs != "" || !strings.Contains(out, `"version":"7.0.0"`) ||
		!strings.Contains(out, `"update_check":{"status":"update_available","current":"7.0.0","latest":"9.0.0","security_fix":true}`) {
		t.Errorf("%d %q %q", code, out, errs)
	}
}

func TestDoctorSaysANewerRelease(t *testing.T) {
	asked(t)
	if _, out, errs := runNox(t, "doctor"); errs != newer || strings.Contains(out, "is out") {
		t.Errorf("%q %q", out, errs)
	}
}

func TestVersionAsksNothing(t *testing.T) {
	setting := func(content string) func(*testing.T) {
		return func(t *testing.T) {
			if err := os.WriteFile(filepath.Join(os.Getenv("NOX_HOME"), "config.yaml"), []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	env := func(name, value string) func(*testing.T) { return func(t *testing.T) { t.Setenv(name, value) } }
	for name, arrange := range map[string]func(*testing.T){
		"the variable":          env("NOX_UPDATE_CHECK", "off"),
		"the setting":           setting("update_check: false\n"),
		"an unreadable setting": setting("update_check: [\n"),
		"a misspelled setting":  setting("update_chek: false\n"),
		"CI":                    env("CI", ""),
		"another CI":            env("GITHUB_ACTIONS", "true"),
		"a git hook":            env("GIT_INDEX_FILE", "x"),
		"no terminal":           func(*testing.T) { atTerminal = func() bool { return false } },
		"a development build":   func(*testing.T) { version = "dev" },
	} {
		t.Run(name, func(t *testing.T) {
			r := asked(t)
			arrange(t)
			if code, _, errs := runNox(t, "version"); code != 0 || errs != "" || r.asked != 0 {
				t.Errorf("%d %q, %d requests", code, errs, r.asked)
			}
			if _, out, _ := runNox(t, "version", "--json"); !strings.Contains(out, `"update_check":{"status":"not_checked"}`) {
				t.Errorf("json %s", out)
			}
		})
	}
}

// The setting is the user's: a repository cannot change it, and switching it on is no mistake.
func TestTheUpdateSettingIsTheUsers(t *testing.T) {
	r := asked(t)
	t.Chdir(t.TempDir())
	for _, file := range []string{".nox.yaml", "config.yaml"} {
		if err := os.WriteFile(file, []byte("update_check: false\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, content := range []string{"", "update_check: true\n"} {
		if err := os.WriteFile(filepath.Join(os.Getenv("NOX_HOME"), "config.yaml"), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, _, errs := runNox(t, "version"); errs != newer {
			t.Errorf("%q: %q", content, errs)
		}
	}
	if r.asked != 2 {
		t.Errorf("%d requests in one day", r.asked)
	}
}

// No command that does nox's work asks, and neither does the flag that scripts read.
func TestOtherCommandsAskForNoRelease(t *testing.T) {
	r := asked(t)
	t.Chdir(t.TempDir())
	for _, args := range [][]string{{"scan", ".", "--offline"}, {"--version"}, {"rules"}} {
		if _, _, errs := runNox(t, args...); strings.Contains(errs, "is out") || r.asked != 0 {
			t.Errorf("%v: %d requests, %q", args, r.asked, errs)
		}
	}
}
