package discovery

import (
	"path"
	"strings"
)

type noxPattern struct {
	parts    []string
	negated  bool
	dirOnly  bool
	basename bool
}

func parseNoxPattern(pattern string) noxPattern {
	pattern, negated := strings.CutPrefix(pattern, "!")
	pattern, dirOnly := strings.CutSuffix(pattern, "/")
	pattern, anchored := strings.CutPrefix(pattern, "/")
	return noxPattern{
		parts: strings.Split(pattern, "/"), negated: negated, dirOnly: dirOnly,
		basename: !anchored && !strings.Contains(pattern, "/"),
	}
}

// noxMatch can also test whether a pattern can match below a directory. Using
// the same segment matcher for both questions keeps an exception for web/keep
// from forcing the walker into an unrelated directory.
func noxMatch(glob, parts []string, below bool) bool {
	// Keep the possible pattern positions after consuming each path segment.
	// ** can either consume a segment or advance without consuming one.
	at := make([]bool, len(glob)+1)
	at[0] = true
	for _, part := range parts {
		for i, segment := range glob {
			if at[i] && segment == "**" {
				at[i+1] = true
			}
		}
		for i := len(glob) - 1; i >= 0; i-- {
			match, _ := path.Match(glob[i], part)
			at[i+1] = at[i] && match || (glob[i] == "**" && at[i+1])
		}
		at[0] = glob[0] == "**"
	}
	for i, segment := range glob {
		if at[i] && segment == "**" {
			at[i+1] = true
		}
		if below && at[i] {
			return true
		}
	}
	return !below && at[len(glob)]
}

func (p noxPattern) matches(parts []string, isDir bool) bool {
	if p.dirOnly && !isDir {
		return false
	}
	if p.basename {
		matched, _ := path.Match(p.parts[0], parts[len(parts)-1])
		return matched
	}
	// web/** can prune web as a directory, but cannot exclude a file web.
	if !isDir && len(p.parts) > 1 && p.parts[len(p.parts)-1] == "**" &&
		noxMatch(p.parts[:len(p.parts)-1], parts, false) {
		return false
	}
	return noxMatch(p.parts, parts, false)
}

func lastNoxMatch(patterns []noxPattern, parts []string, isDir bool) int {
	inherited, matched, lifted := -1, -1, -1
	for i := range parts {
		matched = inherited
		for j := len(patterns) - 1; j > inherited; j-- {
			if j < lifted && patterns[j].everything() {
				continue
			}
			if patterns[j].matches(parts[:i+1], isDir || i < len(parts)-1) {
				matched = j
				break
			}
		}
		// A negation can reopen this directory. Its children still have
		// to pass their own rules and any exclusion inherited from above,
		// unless it names the directory: then that is brought back.
		switch {
		case matched < 0:
		case !patterns[matched].negated:
			inherited = matched
		case patterns[matched].bringsBack():
			inherited, lifted = -1, matched
		}
	}
	return matched
}

// everything reports a pattern like "*", "web/**" or "*/", which picks nothing.
func (p noxPattern) everything() bool {
	return strings.Trim(p.parts[len(p.parts)-1], "*") == ""
}

// bringsBack reports an exception for a folder with all that is in it: "!dist"
// and "!gen-*/", but not "!*/", nor "!*.js" where a folder is called chart.js.
func (p noxPattern) bringsBack() bool {
	return p.negated && !p.everything() && (p.dirOnly || !strings.ContainsAny(p.parts[len(p.parts)-1], "*?["))
}

func (p noxPattern) canReopen(parts []string) bool {
	return p.negated && (p.basename || noxMatch(p.parts, parts, true))
}
