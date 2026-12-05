package authz

import (
	"regexp"
	"strconv"
	"strings"
)

// A handler of Laravel, Go, ASP.NET Core, Rails or actix-web is read for
// AUTHN-002 the way the JVM and JavaScript handlers are: its own body, the
// functions it calls (one hop), and the functions those call (a second hop
// that stays where the language's reader draws its line: the callee's file,
// or its class). Each reader says what a callee is; this file does the
// bookkeeping that is the same for all of them.

// codeBody is a stretch of comment-free source in one file.
type codeBody struct {
	path       string
	sans       string
	lineStarts []int
	from, to   int
}

func (b codeBody) valid() bool {
	return b.path != "" && b.from >= 0 && b.to > b.from && b.to <= len(b.sans)
}

func (b codeBody) text() string { return b.sans[b.from:b.to] }

func (b codeBody) key() string { return b.path + ":" + strconv.Itoa(b.from) + ":" + strconv.Itoa(b.to) }

func (b codeBody) sites() []siteRef {
	return passwordCheckSites(b.path, b.sans, b.lineStarts, b.from, b.to)
}

// readHops returns the text of own and of the bodies it reaches, for attempt
// limiting, and the password checks in all of them. next lists the bodies a
// body calls; hop is 1 for the handler's callees and 2 for theirs. A body is
// read once however many bodies call it.
func readHops(own codeBody, next func(b codeBody, hop int) []codeBody) (string, []siteRef) {
	if !own.valid() {
		return "", nil
	}
	var text strings.Builder
	var sites []siteRef
	seen := map[string]bool{}
	visit := func(b codeBody) bool {
		if !b.valid() || seen[b.key()] {
			return false
		}
		seen[b.key()] = true
		text.WriteString(b.text())
		text.WriteByte('\n')
		sites = append(sites, b.sites()...)
		return true
	}
	visit(own)
	for _, c1 := range next(own, 1) {
		if !visit(c1) {
			continue
		}
		for _, c2 := range next(c1, 2) {
			visit(c2)
		}
	}
	return text.String(), sites
}

// receiverlessCalls returns group 1 of every match of re in text that is not
// the member of something (`x.name(`): re finds `name(` and the caller drops
// those preceded by a dot, a colon, a sigil or more of an identifier. A prefix in the pattern
// would swallow the parenthesis of the call before it, and `Ok(Check(d))`
// would lose Check.
func receiverlessCalls(re *regexp.Regexp, text string) []string {
	var out []string
	for _, loc := range re.FindAllStringSubmatchIndex(text, -1) {
		if loc[0] > 0 && (strings.IndexByte(".:@$", text[loc[0]-1]) >= 0 || isIdentByte(text[loc[0]-1])) {
			continue
		}
		out = append(out, text[loc[2]:loc[3]])
	}
	return out
}
