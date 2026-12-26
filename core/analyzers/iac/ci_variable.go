package iac

import (
	"regexp"
	"strings"

	"github.com/nox-hq/nox/core/findings"
)

var (
	gitStrategyKey  = regexp.MustCompile(`(?i)^\s*["']?GIT_STRATEGY["']?\s*:`)
	variablesOpen   = regexp.MustCompile(`^\s*(?:-\s+)?["']?variables["']?\s*:\s*(?:&\S+\s*)?(?:#.*)?$`)
	variablesInline = regexp.MustCompile(`(?i)["']?variables["']?\s*:\s*\{[^}]*GIT_STRATEGY`)
)

// dropUnsetGitStrategy drops an IAC-354 match that sets no variable: GitLab reads
// GIT_STRATEGY as a key under variables:, for all jobs or one. The same words in a
// script are text (#1510).
func dropUnsetGitStrategy(in []findings.Finding, content []byte, drop refuteFunc) []findings.Finding {
	var lines []string
	out := in[:0]
	for _, f := range in {
		if f.RuleID != "IAC-354" {
			out = append(out, f)
			continue
		}
		if lines == nil {
			lines = strings.Split(string(content), "\n")
		}
		if setsVariable(lines, f.Location.StartLine-1) {
			out = append(out, f)
			continue
		}
		drop(f, "GIT_STRATEGY stands in no variables: block, so it is text and sets nothing")
	}
	return out
}

// setsVariable reports whether the line at i is a key of a variables: block.
func setsVariable(lines []string, i int) bool {
	if i < 0 || i >= len(lines) || variablesInline.MatchString(lines[i]) {
		return true
	}
	if !gitStrategyKey.MatchString(lines[i]) {
		return false
	}
	depth := indentOf(lines[i])
	for i--; i >= 0; i-- {
		if text := strings.TrimSpace(lines[i]); text == "" || text[0] == '#' || indentOf(lines[i]) >= depth {
			continue
		}
		return variablesOpen.MatchString(strings.TrimRight(lines[i], "\r"))
	}
	return false
}
