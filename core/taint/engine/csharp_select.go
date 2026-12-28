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
	found := csharpTypeArgs.FindAllStringSubmatchIndex(ll.code, -1)
	if len(found) == 0 {
		return ll
	}
	code, raw := []byte(ll.code), []byte(ll.raw)
	for _, m := range found {
		if name := ll.code[:m[2]]; strings.HasSuffix(name, "Deserialize") || strings.HasSuffix(name, "DeserializeObject") {
			continue
		}
		for i := m[2]; i < m[3]; i++ {
			code[i] = ' '
			if i < len(raw) {
				raw[i] = ' '
			}
		}
	}
	ll.code, ll.raw = string(code), string(raw)
	return ll
}

// csharpRead reads a line without its type arguments.
func csharpRead(ll logicalLine, read func(logicalLine) (stmtDraft, bool)) []stmtDraft {
	if st, ok := read(dropTypeArguments(ll)); ok {
		return []stmtDraft{st}
	}
	return nil
}
