// Command releasepins moves every place that names the nox release this repository uses to
// the one in actions/remediate/action.yml.
//
// That pin is the one that the weekly remediation raises by itself (`nox fix --actions`).
// The pins in the documents and examples, and the nox that the remediation runs, stayed
// behind after every release, and the test beside this file stopped the run. The run now
// calls this program before its tests, and what it changes is part of the same pull request.
//
//	go run ./internal/releasepins
package main

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

const (
	// source is the one place for the version. All others follow it.
	source      = "actions/remediate/action.yml"
	remediation = ".github/workflows/remediation.yml"
)

var (
	actionUse  = regexp.MustCompile(`(uses:\s*nox-hq/nox@)(\S+)([^\n]*)`)
	commitSHA  = regexp.MustCompile(`^[0-9a-f]{40}$`)
	comment    = regexp.MustCompile(`^\s*#\s*v(\d+\.\d+\.\d+)\s*$`)
	noxVersion = regexp.MustCompile(`(?m)^(\s*nox-version:\s*')(\d+\.\d+\.\d+)(')`)
	noxSHA256  = regexp.MustCompile(`(?m)^(\s*nox-sha256:\s*')([0-9a-f]{64})(')`)
	digest     = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// pin is a use of the nox Action: the commit, and the release its comment names.
type pin struct{ sha, version string }

func readPin(use []string) (pin, error) {
	if !commitSHA.MatchString(use[2]) {
		return pin{}, fmt.Errorf("pins the Action at %q; it takes a full commit", use[2])
	}
	version := comment.FindStringSubmatch(use[3])
	if version == nil {
		return pin{}, errors.New("the pin does not say which release it is (want a trailing `# vX.Y.Z`)")
	}
	return pin{use[2], version[1]}, nil
}

func sourcePin(root string) (pin, error) {
	content, err := os.ReadFile(filepath.Join(root, source))
	if err != nil {
		return pin{}, err
	}
	uses := actionUse.FindAllStringSubmatch(string(content), -1)
	if len(uses) != 1 {
		return pin{}, fmt.Errorf("%s uses the nox Action %d times, want once", source, len(uses))
	}
	p, err := readPin(uses[0])
	if err != nil {
		return pin{}, fmt.Errorf("%s: %w", source, err)
	}
	return p, nil
}

// files are those a reader copies a workflow from, and the composite actions under actions/.
func files(root string) ([]string, error) {
	out := []string{filepath.Join(root, "README.md"), filepath.Join(root, "MARKETPLACE.md")}
	for _, dir := range []string{"docs", "examples", "actions"} {
		err := filepath.WalkDir(filepath.Join(root, dir), func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			switch filepath.Ext(p) {
			case ".md", ".yml", ".yaml":
				if d.Type().IsRegular() {
					out = append(out, p)
				}
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	return out, nil
}

// move brings all places to the source's pin and returns the files it changed. checksum
// returns the sha256 of the Linux archive of a release, and is asked only for a new one.
func move(root string, checksum func(version string) (string, error)) ([]string, error) {
	want, err := sourcePin(root)
	if err != nil {
		return nil, err
	}
	path := filepath.Join(root, remediation)
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	old := string(raw)
	version := noxVersion.FindAllStringSubmatch(old, -1)
	if len(version) != 1 || len(noxSHA256.FindAllString(old, -1)) != 1 {
		return nil, fmt.Errorf("%s: want one nox-version and one nox-sha256", remediation)
	}
	changed := map[string]string{}
	if version[0][2] != want.version {
		sum, err := checksum(want.version)
		if err != nil {
			return nil, err
		}
		if !digest.MatchString(sum) {
			return nil, fmt.Errorf("the checksum of nox %s is no sha256: %q", want.version, sum)
		}
		text := noxVersion.ReplaceAllString(old, "${1}"+want.version+"${3}")
		changed[path] = noxSHA256.ReplaceAllString(text, "${1}"+sum+"${3}")
	}
	all, err := files(root)
	if err != nil {
		return nil, err
	}
	for _, p := range all {
		content, err := os.ReadFile(p)
		if err != nil {
			return nil, err
		}
		text := actionUse.ReplaceAllString(string(content), "${1}"+want.sha+" # v"+want.version)
		if text != string(content) {
			changed[p] = text
		}
	}
	// Written only now: an error above leaves everything as it was.
	var names []string
	for _, p := range append(all, path) {
		if text, ok := changed[p]; ok {
			if err := os.WriteFile(p, []byte(text), 0o644); err != nil { //nolint:gosec // tracked files of the repository
				return names, err
			}
			names = append(names, p)
		}
	}
	return names, nil
}

// published reads the sha256 of the Linux archive from the checksums of a release.
func published(version string) (string, error) {
	client := &http.Client{Timeout: 30 * time.Second}
	resp, err := client.Get("https://github.com/nox-hq/nox/releases/download/v" + version + "/checksums.txt")
	if err != nil {
		return "", err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("the checksums of nox %s: %s", version, resp.Status)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return "", err
	}
	return archiveSum(string(body), version)
}

func archiveSum(checksums, version string) (string, error) {
	name := "nox_" + version + "_linux_amd64.tar.gz"
	for _, line := range strings.Split(checksums, "\n") {
		if f := strings.Fields(line); len(f) == 2 && f[1] == name {
			return f[0], nil
		}
	}
	return "", fmt.Errorf("the checksums of nox %s do not name %s", version, name)
}

func main() {
	changed, err := move(".", published)
	if err != nil {
		fmt.Fprintln(os.Stderr, "releasepins:", err)
		os.Exit(1)
	}
	for _, p := range changed {
		fmt.Println("moved", p)
	}
}
