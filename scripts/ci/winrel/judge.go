package main

import (
	"path"
	"regexp"
	"strings"
)

// judge returns why one changed file can differ on Windows, or "".
func (r repository) judge(c change) (string, error) {
	name := path.Base(c.path)
	switch {
	case strings.Contains(name, "_windows") || strings.Contains(path.Base(c.old), "_windows"):
		return c.path + " is named for Windows", nil
	case name == "go.mod" || name == "go.sum" || name == "go.work" || name == "go.work.sum":
		return c.path + " changes what is built", nil
	case name == ".gitattributes":
		return c.path + " changes what a checkout writes", nil
	case c.status != 'D' && c.status != 'M' && !checksOutOnWindows(c.path):
		return c.path + " is a name Windows cannot check out", nil
	case c.status != 'D' && c.mode == "120000":
		return c.path + " is a symlink", nil
	case strings.HasPrefix(c.path, ".github/workflows/"):
		return r.judgeWorkflow(c)
	case strings.HasPrefix(c.path, ".github/actions/"):
		return c.path + " is an action a job may use", nil
	case strings.HasPrefix(c.path, "scripts/ci/") && (strings.HasSuffix(name, ".sh") || strings.HasSuffix(name, ".env")):
		return r.judgeScript(c)
	case strings.HasPrefix(c.path, "testdata/") || strings.Contains(c.path, "/testdata/"):
		return r.judgeTestdata(c)
	case strings.HasPrefix(c.path, "internal/testenv/") || strings.HasPrefix(c.path, "internal/testtiming/"):
		return c.path + " is what tests use to judge the machine they run on", nil
	case strings.HasSuffix(name, ".go"):
		return r.judgeGo(c)
	}
	return r.judgeData(c)
}

var reserved = regexp.MustCompile(`(?i)^(con|prn|aux|nul|com\d|lpt\d)(\.|$)`)

func checksOutOnWindows(file string) bool {
	for part := range strings.SplitSeq(file, "/") {
		if strings.ContainsAny(part, `<>:"|?*\`) || strings.HasSuffix(part, ".") ||
			strings.HasSuffix(part, " ") || reserved.MatchString(part) {
			return false
		}
	}
	return true
}

// judgeTestdata: a fixture that was there before and passed is not looked at
// again. A new one is a new file for Windows to write.
func (r repository) judgeTestdata(c change) (string, error) {
	if c.status == 'M' || c.status == 'D' {
		return "", nil
	}
	same, err := r.sameBytesEverywhere(c.path)
	if err != nil || same {
		return "", err
	}
	return c.path + " is new testdata whose line endings are not pinned", nil
}

// judgeData is every file that is neither Go nor part of the checks.
func (r repository) judgeData(c change) (string, error) {
	name := path.Base(c.path)
	switch path.Ext(name) {
	case ".md", ".png", ".jpg", ".jpeg", ".gif", ".svg":
		return "", nil
	}
	// editors/ is built by a job that runs on Linux only.
	for _, dir := range []string{"docs/", "wiki/", ".roady/", ".github/", "editors/"} {
		if strings.HasPrefix(c.path, dir) {
			return "", nil
		}
	}
	if strings.HasPrefix(name, "LICENSE") || c.status == 'D' {
		return "", nil
	}
	same, err := r.sameBytesEverywhere(c.path)
	if err != nil || same {
		return "", err
	}
	return c.path + " is a file whose line endings are not pinned", nil
}
