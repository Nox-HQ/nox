package engine

import (
	"regexp"
)

var (
	// csharpTypeArgs are the type arguments of a call: GetFromJsonAsync<Order>(url).
	csharpTypeArgs = regexp.MustCompile(`\w(<[\w\s.,?<>\[\]]{1,200}>)\s*\(`)
	// csharpPicks are calls that return entries of what they are called on, and take a
	// condition that says which.
	csharpPicks  = regexp.MustCompile(`\.\s*(?:(?:First|Single|Last)(?:OrDefault)?|Where|Any|All|Count|SkipWhile|TakeWhile|Find|FindAll|FindLast|FindIndex|Exists|RemoveAll|OrderBy|OrderByDescending)(?:Async)?\s*(?:<[^<>()]*>\s*)?\(`)
	csharpLambda = regexp.MustCompile(`^\s*(?:\w+|\([^()]*\))\s*=>`)
	// csharpCompares are the calls a condition may hold: they compare, and open nothing.
	csharpCompares = wordSet("Equals StartsWith EndsWith Contains Compare CompareTo IsNullOrEmpty IsNullOrWhiteSpace " +
		"ToLower ToLowerInvariant ToUpper ToUpperInvariant ToString Trim HasFlag IsMatch")
	// csharpSets is an assignment, not a comparison or the arrow of a lambda.
	csharpSets   = regexp.MustCompile(`(?:^|[^=!<>])=(?:[^=>]|$)|\+\+|--|<<=|>>=`)
	csharpCalled = regexp.MustCompile(`(\w+)\s*(?:<[^<>()]*>\s*)?\(`)
)

// dropTypeArguments blanks the type arguments between a call's name and its parenthesis.
func dropTypeArguments(ll logicalLine) logicalLine {
	for _, m := range csharpTypeArgs.FindAllStringSubmatchIndex(ll.code, -1) {
		ll.code = blankRange(ll.code, m[2], m[3])
		ll.raw = blankRange(ll.raw, m[2], min(m[3], len(ll.raw)))
	}
	return ll
}

// maxPicks is how many of them are looked at on a line. The rest is judged as it stands.
const maxPicks = 64

// dropConditions blanks the condition in `files.First(i => i.Name == name)`: it only picks
// a record, which holds what the program stored, not what the request sent.
func dropConditions(ll logicalLine) logicalLine {
	for _, m := range csharpPicks.FindAllStringIndex(ll.code, maxPicks) {
		end := matchParen(ll.code, m[1]-1)
		if end < 0 {
			continue
		}
		from := m[1]
		for from < end && isSpace(ll.code[from]) {
			from++
		}
		first := splitTopLevelArgs(ll.code[from:end])
		if len(first) == 0 || !csharpLambda.MatchString(first[0]) || !onlyCompares(first[0]) {
			continue
		}
		ll = blankBoth(ll, from, from+len(first[0]))
	}
	return ll
}

func blankBoth(ll logicalLine, from, to int) logicalLine {
	ll.code = blankRange(ll.code, from, to)
	ll.raw = blankRange(ll.raw, from, min(to, len(ll.raw)))
	return ll
}

// csharpRead reads a line without what only picks a record.
func csharpRead(ll logicalLine, read func(logicalLine) (stmtDraft, bool)) []stmtDraft {
	if st, ok := read(dropTypeArguments(dropConditions(ll))); ok {
		return []stmtDraft{st}
	}
	return nil
}

func onlyCompares(condition string) bool {
	if csharpSets.MatchString(condition) {
		return false
	}
	for _, m := range csharpCalled.FindAllStringSubmatch(condition, -1) {
		if !csharpCompares[m[1]] {
			return false
		}
	}
	return true
}
