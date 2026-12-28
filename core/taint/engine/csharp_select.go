package engine

import (
	"regexp"
	"strings"
)

var (
	// csharpTypeArgs are the type arguments of a call: GetFromJsonAsync<Order>(url).
	csharpTypeArgs = regexp.MustCompile(`\w(<[\w\s.,?<>\[\]]{1,200}>)\s*\(`)
)

// dropTypeArguments blanks the type arguments between a call's name and its parenthesis. A
// Deserialize that names its type builds no other, and is not read as a call.
func dropTypeArguments(ll logicalLine) logicalLine {
	for _, m := range csharpTypeArgs.FindAllStringSubmatchIndex(ll.code, -1) {
		if strings.HasSuffix(ll.code[:m[2]], "Deserialize") || strings.HasSuffix(ll.code[:m[2]], "DeserializeObject") {
			continue
		}
		ll.code = blankRange(ll.code, m[2], m[3])
		ll.raw = blankRange(ll.raw, m[2], min(m[3], len(ll.raw)))
	}
	return ll
}

// csharpRead reads a line without its type arguments.
func csharpRead(ll logicalLine, read func(logicalLine) (stmtDraft, bool)) []stmtDraft {
	if st, ok := read(dropTypeArguments(ll)); ok {
		return []stmtDraft{st}
	}
	return nil
}
