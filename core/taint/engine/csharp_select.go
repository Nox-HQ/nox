package engine

import (
	"regexp"
	"slices"
	"strings"

	"github.com/nox-hq/nox/core/taint"
)

var (
	// csharpTypeArgs are the type arguments of a call: GetFromJsonAsync<Order>(url).
	csharpTypeArgs = regexp.MustCompile(`\w(<[\w\s.,?<>\[\]]{1,200}>)\s*\(`)
	// csharpPicks are calls that return entries of what they are called on, and take a
	// condition that says which.
	csharpPicks = regexp.MustCompile(`\.\s*(?:(?:First|Single|Last)(?:OrDefault)?|Where|Any|All|Count|SkipWhile|TakeWhile|Find|FindAll|FindLast|FindIndex|Exists|RemoveAll|OrderBy|OrderByDescending)(?:Async)?\s*(?:<[^<>()]*>\s*)?\(`)
	// csharpLookup is a call that finds a record by a key.
	csharpLookup = regexp.MustCompile(`\.\s*(?:Get|Find|Load|Fetch)\w*By[A-Z]\w*\s*(?:<[^<>()]*>\s*)?\(`)
	csharpLambda = regexp.MustCompile(`^\s*(?:\w+|\([^()]*\))\s*=>`)
	// csharpCompares are the calls a condition may hold: they compare, and open nothing.
	csharpCompares = wordSet("Equals StartsWith EndsWith Contains Compare CompareTo IsNullOrEmpty IsNullOrWhiteSpace " +
		"ToLower ToLowerInvariant ToUpper ToUpperInvariant ToString Trim HasFlag IsMatch")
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

// dropConditions blanks the condition in `files.First(i => i.Name == name)`: it only picks
// a record, which holds what the program stored, not what the request sent.
func dropConditions(ll logicalLine) logicalLine {
	for _, m := range csharpPicks.FindAllStringIndex(ll.code, -1) {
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

// dropKeys blanks the key in `store.GetFileById(id)`, which picks a record as well.
func dropKeys(ll logicalLine) (without logicalLine, found bool) {
	for _, m := range csharpLookup.FindAllStringIndex(ll.code, -1) {
		if end := matchParen(ll.code, m[1]-1); end >= 0 && !strings.Contains(ll.code[m[1]:end], "(") {
			ll, found = blankBoth(ll, m[1], end), true
		}
	}
	return ll, found
}

func blankBoth(ll logicalLine, from, to int) logicalLine {
	ll.code = blankRange(ll.code, from, to)
	ll.raw = blankRange(ll.raw, from, min(to, len(ll.raw)))
	return ll
}

// csharpRead reads a line without what only picks a record. If that is the key of a lookup,
// it returns the statement in both forms.
func csharpRead(ll logicalLine, read func(logicalLine) (stmtDraft, bool)) []stmtDraft {
	ll = dropTypeArguments(dropConditions(ll))
	without, found := dropKeys(ll)
	st, ok := read(without)
	if !ok {
		return nil
	}
	if with, ok := read(ll); found && ok {
		st.lookup, with.lookup = taint.LookupWithoutKey, taint.LookupWithKey
		return []stmtDraft{st, with}
	}
	return []stmtDraft{st}
}

// otherForm reports the form of a lookup that does not count: with its key, it does once
// the function is known, which may well make more of the key than a choice.
func otherForm(st *taint.Statement, summaries map[string]*funcSummary) bool {
	if st.Lookup == taint.NoLookup {
		return false
	}
	known := slices.ContainsFunc(st.Calls, func(call string) bool {
		return csharpLookupName.MatchString(call) && resolveLocalCallee(call, summaries) != nil
	})
	return known != (st.Lookup == taint.LookupWithKey)
}

var csharpLookupName = regexp.MustCompile(`(?:^|\.)(?:Get|Find|Load|Fetch)\w*By[A-Z]\w*$`)

func onlyCompares(condition string) bool {
	for _, m := range csharpCalled.FindAllStringSubmatch(condition, -1) {
		if !csharpCompares[m[1]] {
			return false
		}
	}
	return true
}
