package secrets

import (
	"strings"

	"github.com/nox-hq/nox/core/findings"
)

// isPathValue reports whether value is a filesystem path: an absolute path or
// one written relative to the working directory or the home directory, made
// entirely of path segments.
//
// The prefix is what separates a path from a token that merely contains a
// separator. A base64 credential can hold `/`, so "contains a slash" says
// nothing; `+` and `=` say it is not a path (the filter isLikelyNotSecret
// already applies, when the candidate reaches it without a binding).
func isPathValue(value string) bool {
	var rest string
	switch {
	case strings.HasPrefix(value, "./"), strings.HasPrefix(value, "~/"):
		rest = value[2:]
	case strings.HasPrefix(value, "/"):
		rest = value[1:]
	default:
		return false
	}
	// A trailing separator names a directory, and an empty segment (`/a//b`)
	// is not a path either.
	if rest == "" || strings.HasSuffix(rest, "/") {
		return false
	}
	for _, seg := range strings.Split(rest, "/") {
		if seg == "" {
			return false
		}
		for i := 0; i < len(seg); i++ {
			if !isPathByte(seg[i]) {
				return false
			}
		}
	}
	return true
}

// isPathByte reports whether c can appear in a path segment.
func isPathByte(c byte) bool {
	return c == '.' || c == '_' || c == '-' || c == '~' ||
		(c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
}

// isPathFinding reports whether an entropy finding's claimed value is a
// filesystem path.
//
// An entropy rule's candidate is often the whole `NAME=value` token, so
// isLikelyNotSecret's path test (a string with a `/` and no `+` or `=`) never
// sees a value that is written after a binding: the `=` that binds the name to
// the value is the character that excuses it from the filter. The claimed
// value is read here instead, and a path is not a secret candidate whatever
// the name it is assigned to says.
//
// Only entropy-only rules are affected. A provider rule has established a
// credential's format, and no path matches one.
func isPathFinding(content []byte, f *findings.Finding) bool {
	if !entropyOnlyRules[f.RuleID] {
		return false
	}
	value, _ := findingClaimedValue(content, f)
	return isPathValue(value)
}
