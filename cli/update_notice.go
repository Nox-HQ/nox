package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"golang.org/x/term"
	"gopkg.in/yaml.v3"

	"github.com/nox-hq/nox/cli/releasecheck"
)

// noCheckWhenSet are the variables that mean CI or a git hook. With any of them set, whatever its
// value, nothing is asked (#1569).
var noCheckWhenSet = []string{
	"CI", "CONTINUOUS_INTEGRATION", "GITHUB_ACTIONS", "GITLAB_CI", "JENKINS_URL", "TF_BUILD",
	"BUILDKITE", "CIRCLECI", "TRAVIS", "TEAMCITY_VERSION", "DRONE", "BITBUCKET_BUILD_NUMBER",
	"GIT_DIR", "GIT_INDEX_FILE", "GIT_PREFIX",
}

// Seams for tests: whether a person is at a terminal, and the way out.
var (
	atTerminal = func() bool {
		return term.IsTerminal(int(os.Stdin.Fd())) && term.IsTerminal(int(os.Stderr.Fd()))
	}
	releaseTransport http.RoundTripper
)

// wantsUpdateCheck reads update_check from config.yaml in nox's own directory of this user. It is
// never read from a repository. A file that cannot be read, or that holds anything else, switches
// the check off: what it would have said is not known.
func wantsUpdateCheck(dir string) bool {
	body, err := os.ReadFile(filepath.Join(dir, "config.yaml"))
	if errors.Is(err, os.ErrNotExist) {
		return true
	}
	if err != nil {
		return false
	}
	var settings struct {
		UpdateCheck *bool `yaml:"update_check"`
	}
	dec := yaml.NewDecoder(bytes.NewReader(body))
	dec.KnownFields(true)
	if err := dec.Decode(&settings); err != nil && !errors.Is(err, io.EOF) {
		return false
	}
	return settings.UpdateCheck == nil || *settings.UpdateCheck
}

// releaseNotice is what is known about a newer release, for version and doctor alone: never for a
// command that does nox's work.
func releaseNotice() releasecheck.Result {
	unchecked := releasecheck.Result{Status: releasecheck.NotChecked}
	switch strings.ToLower(strings.TrimSpace(os.Getenv("NOX_UPDATE_CHECK"))) {
	case "off", "false", "0", "no":
		return unchecked
	}
	set := func(name string) bool { _, ok := os.LookupEnv(name); return ok }
	if !atTerminal() || slices.ContainsFunc(noCheckWhenSet, set) || !wantsUpdateCheck(noxHome()) {
		return unchecked
	}
	return releasecheck.Check(context.Background(), noxHome(), version, releaseTransport)
}

// printReleaseNotice adds one line when a newer release is out. It goes to stderr, so what other
// programs read stays as it is.
func printReleaseNotice() {
	r := releaseNotice()
	if r.Status != releasecheck.Available {
		return
	}
	security := ""
	if r.SecurityFix {
		security = "; a release in between fixes a security problem"
	}
	fmt.Fprintf(os.Stderr, "nox %s is out, you have %s%s\n", r.Latest, r.Current, security)
}

// runVersion handles `nox version [--json]`.
func runVersion(args []string) int {
	if !slices.Contains(args, "--json") && !slices.Contains(args, "-json") {
		fmt.Println("nox", buildStamp{version, commit, date, committed})
		printReleaseNotice()
		return 0
	}
	if err := json.NewEncoder(os.Stdout).Encode(struct {
		Version     string              `json:"version"`
		Commit      string              `json:"commit"`
		Built       string              `json:"built"`
		Committed   string              `json:"committed,omitempty"`
		UpdateCheck releasecheck.Result `json:"update_check"`
	}{version, commit, date, committed, releaseNotice()}); err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 2
	}
	return 0
}
