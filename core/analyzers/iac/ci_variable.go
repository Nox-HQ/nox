package iac

import (
	"regexp"
	"strings"

	"github.com/nox-hq/nox/core/findings"
)

var (
	gitStrategyKey = regexp.MustCompile(`(?i)^\s*["']?GIT_STRATEGY["']?\s*:`)
	// settingsOpen is a line whose block below holds variables: variables:, a merge into
	// it, or any block with an anchor, which variables: may name.
	settingsOpen = regexp.MustCompile(`(?:^\s*(?:-\s+)?(?:["']?variables["']?|<<)\s*:\s*(?:&\S+\s*)?|(?::|^\s*-)\s*&\S+\s*)(?:#.*)?$`)
	// settingsMap is the same as a map in braces, up to its opening brace.
	settingsMap = regexp.MustCompile(`(?:(?:["']?variables["']?|<<)\s*:\s*(?:&\S+\s*)?|(?::|^)\s*&\S+\s+)\{`)
	gitStrategy = regexp.MustCompile(`(?i)GIT_STRATEGY`)
)

// dropUnsetGitStrategy drops an IAC-354 match that sets no variable: GitLab reads
// GIT_STRATEGY as a key under variables:, for all jobs or one. The same words in a
// script are text (#1510).
func dropUnsetGitStrategy(in []findings.Finding, content []byte, drop refuteFunc) []findings.Finding {
	var sets []bool
	out := in[:0]
	for _, f := range in {
		if f.RuleID != "IAC-354" {
			out = append(out, f)
			continue
		}
		if sets == nil {
			sets = gitStrategySet(strings.Split(string(content), "\n"))
		}
		if i := f.Location.StartLine - 1; i < 0 || i >= len(sets) || sets[i] {
			out = append(out, f)
			continue
		}
		drop(f, "GIT_STRATEGY stands in no variables: block, so it is text and sets nothing")
	}
	return out
}

// gitStrategySet reports, line by line, whether GIT_STRATEGY there is a variable's key.
func gitStrategySet(lines []string) []bool {
	type block struct {
		indent   int
		settings bool
	}
	var open []block   // the blocks around the line, the innermost last
	braces, at := 0, 0 // the depth in a map in braces, and the indent of its first line
	sets := make([]bool, len(lines))
	for i, line := range lines {
		line = strings.TrimRight(line, "\r")
		text := strings.TrimSpace(line)
		if text == "" || text[0] == '#' {
			continue
		}
		indent := indentOf(line)
		for len(open) > 0 && open[len(open)-1].indent >= indent {
			open = open[:len(open)-1]
		}
		if len(open) > 0 && text[0] == '&' && !strings.ContainsAny(text, " {") {
			open[len(open)-1].settings = true // the anchor of the block, on a line of its own
			continue
		}
		inBlock := len(open) > 0 && open[len(open)-1].settings
		open = append(open, block{indent, settingsOpen.MatchString(line)})

		// A quoted brace may leave a map open: it ends with the key after it at the latest.
		if braces > 0 && indent <= at && strings.HasSuffix(text, ":") {
			braces = 0
		}
		inMap := braces > 0 || inBlock && text[0] == '{'
		rest := line
		if m := settingsMap.FindStringIndex(line); !inMap && m != nil {
			inMap, at, rest = true, indent, line[m[1]-1:]
		}
		if inMap {
			braces = max(0, braces+strings.Count(rest, "{")-strings.Count(rest, "}"))
		}
		sets[i] = inMap && gitStrategy.MatchString(rest) || inBlock && gitStrategyKey.MatchString(line)
	}
	return sets
}
