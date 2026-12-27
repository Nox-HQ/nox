package pathjoin

import (
	"regexp"
	"strings"

	"github.com/nox-hq/nox/core/srcfile"
)

// plainParts are literals without a value in them, as further arguments.
const plainParts = `(?:\s*,\s*(?:'[^'\n]*'|"[^"\n]*"))*\s*,?\s*`

var (
	quoted = regexp.MustCompile("(?:\\bf)?\"[^\"\\n]*\"|(?:\\bf)?'[^'\\n]*'|`[^`]*`")
	// absolutePart is a literal that starts at the root, or on a drive.
	absolutePart = regexp.MustCompile("[\"'`](?:[/\\\\]|[A-Za-z]:)")
	climbs       = regexp.MustCompile(`(?:^|[^.\w])\.\.(?:[^.\w]|$)`)
	word         = regexp.MustCompile(`[@$]?[A-Za-z_][\w$]*`)
	// joinCall is the start of a call that builds a path.
	joinCall = regexp.MustCompile(`(?:\bnew\s+)?(?:\bjava\.(?:io|nio\.file)\.)?(?:\b(?:path|os\.path|pathlib)\.)?\b(?:join|resolve|Path|Paths\.get|Path\.of|Path\.Combine|Path\.Join|File|File\.join|str)\s*\(`)
	constant = regexp.MustCompile(`^[A-Z][A-Z0-9_]*$`)
	homeDir  = regexp.MustCompile(`^(?:os\.(?:homedir|tmpdir)\(\)|(?:pathlib\.)?Path\.home\(\)|os\.path\.expanduser\(["']~["']\)|tempfile\.gettempdir\(\)|` +
		`System\.getProperty\("(?:user\.home|java\.io\.tmpdir)"\)|Path\.GetTempPath\(\)|sys_get_temp_dir\(\)|Dir\.(?:home|tmpdir))$`)
	// besideProgram is a directory found from where the program's own file lies, and
	// literals: path.resolve(__dirname, '../dist').
	besideProgram = regexp.MustCompile(`^(?:__dirname|(?:path\.)?(?:join|resolve)\(\s*__dirname` + plainParts + `\)|` +
		`os\.path\.join\(\s*os\.path\.dirname\(\s*(?:__file__|os\.path\.(?:abspath|realpath)\(\s*__file__\s*\))\s*\)` + plainParts + `\))$`)
	requestValue = `[^\n;]*\b(?:req|request|Request|params|query|body|ctx|args|_GET|_POST|_REQUEST)\b`
)

// onlyFixedBehind reports whether base, the one part of expr that is not a constant, is a
// directory of the program's own, and all behind it are literals that stay in it: then
// nobody can lead the path out of it (#1450).
func (spec *langSpec) onlyFixedBehind(text string, mask []byte, at int, expr, base string) bool {
	switch {
	case spec.ownField.MatchString(base):
		if regexp.MustCompile(srcfile.Quote(base) + `\s*=` + requestValue).MatchString(text) {
			return false
		}
	case ident.MatchString(base):
		if from, _ := binding(text, mask, at, strings.TrimPrefix(base, "$")); !homeDir.MatchString(from) && !besideProgram.MatchString(from) {
			return false
		}
	default:
		return false
	}
	i := strings.Index(expr, base)
	if i < 0 || climbs.MatchString(expr) || spec.leaves != nil && spec.leaves.MatchString(expr) && absolutePart.MatchString(expr[i:]) {
		return false
	}
	// What is left without the base and the literals only joins them.
	rest := quoted.ReplaceAllStringFunc(expr[:i]+expr[i+len(base):], func(s string) string {
		var in strings.Builder
		for _, m := range interp.FindAllStringSubmatch(s, -1) {
			in.WriteString(" " + strings.Join(m[1:], " "))
		}
		return in.String()
	})
	for _, w := range word.FindAllString(joinCall.ReplaceAllString(rest, "("), -1) {
		if !constant.MatchString(w) {
			return false
		}
	}
	return true
}
