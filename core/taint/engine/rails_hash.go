package engine

import (
	"regexp"
	"strings"

	"github.com/nox-hq/nox/core/taint"
)

// takesHash are the methods of ActiveRecord that take a text or a hash. Of a hash they bind
// the values.
var takesHash = map[string]bool{"where": true, "delete_by": true, "destroy_by": true, "update_all": true}

var (
	// A name in a hash, its literals blank: id:, "items.id": or, in braces, :id => and "id" =>.
	fixedName  = regexp.MustCompile(`^\s*(?:\w*:(?:\s|$)|(?::\w+)?\s*=>)`)
	fixedArrow = regexp.MustCompile(`(?:^|[{,(])\s*(?::\w+)?\s*=>`)
	builtName  = regexp.MustCompile(`\}\s*:(?:\s|$)`) // "#{name}": v
)

// bindsHash reports a call of Rails that gets nothing but a hash with names that stand in
// the code: where(id: ids, shop: { id: s }) (#1605). SQL text among the values comes from
// Arel.sql, which is a sink itself.
func bindsHash(lang string, sink *taint.Sink, info taint.SinkArgInfo) bool {
	return lang == "ruby" && takesHash[sink.Call] && info.FixedNames
}

// namesFixed reports whether the arguments of a Ruby call, their literals blank, are a hash
// with fixed names, with or without its braces.
func namesFixed(code string) bool {
	code = strings.TrimRight(code, " \t\r\n,")
	if inner := strings.TrimSpace(code); strings.HasPrefix(inner, "{") && closeAt(inner, 0) == len(inner) {
		code = strings.TrimRight(inner[1:len(inner)-1], " \t\r\n,")
	}
	args := splitTopLevelArgs(code)
	for _, arg := range args {
		if !fixedName.MatchString(arg) || builtName.MatchString(arg) || strings.Contains(arg, "**") ||
			strings.Count(arg, "=>") != len(fixedArrow.FindAllString(arg, -1)) {
			return false
		}
	}
	return len(args) > 0
}
