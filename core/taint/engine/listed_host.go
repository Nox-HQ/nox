package engine

import (
	"regexp"
	"strings"

	"github.com/nox-hq/nox/core/lexctx"
	"github.com/nox-hq/nox/core/taint"
)

// A host that is checked against a list (#1604):
//
//	const HOSTS = new Set(['a.example', 'b.example'])
//	const u = new URL(link)
//	if (!HOSTS.has(u.hostname)) { throw new Error('no') }
//
// It counts like a comparison with a literal (host_allowlist.go) if the list holds literals
// only, no place of the file can change it or hand it on, and u is a parsed address: the
// hostname of a plain object says nothing about the rest of it.

var (
	jsListedHost = []*regexp.Regexp{
		regexp.MustCompile(`^!\s*(.+?)\s*\.\s*(?:has|includes)\s*\(\s*([A-Za-z_$][\w$]*)\.(hostname|host|origin|protocol)\s*\)$`),
		regexp.MustCompile(`^(.+?)\s*\.\s*indexOf\s*\(\s*([A-Za-z_$][\w$]*)\.(hostname|host|origin|protocol)\s*\)\s*(?:===?\s*-1|<\s*0)$`),
	}
	jsInlineList = regexp.MustCompile(`^(?:\[|new\s+Set\b)`)
	jsOwnSet     = regexp.MustCompile(`\b(?:class|function|const|let|var|as)\s+Set\b`)
	// What may stand around the name of a list: it is made, asked, or copied.
	listMade  = regexp.MustCompile(`(?:^|[;{}\n])[ \t]*(?:const|let|var)\s+$`)
	listAsked = regexp.MustCompile(`^\s*\.\s*(?:(?:has|includes|indexOf|join)\s*\(|(?:size|length)\b)`)
)

// listedHosts reads the checks of one JavaScript file. A file may have one in every route,
// so what holds for a name is found once.
type listedHosts struct {
	lists  literalLists
	asked  map[string]bool
	ownSet bool
}

// jsHostAllowlists returns the checks of a JavaScript file, against literals and lists.
func jsHostAllowlists(content []byte) []taint.HostAllowlist {
	var h *listedHosts
	term := func(t string) (v, prop string, ok bool) {
		if v, prop, ok = jsTerm(t); ok || !strings.Contains(t, ".") {
			return v, prop, ok
		}
		if h == nil {
			text := blanked(content, lexctx.Classify(lexctx.LangJavaScript, content), false)
			h = &listedHosts{asked: map[string]bool{}, ownSet: jsOwnSet.MatchString(text)}
			h.lists = literalLists{lang: lexctx.LangJavaScript, text: text, known: map[string]bool{}, found: map[string]string{}, enums: map[string]bool{}}
		}
		return h.term(t)
	}
	return guardHostAllowlists(lexctx.LangJavaScript, content, term, jsHostProps)
}

// term is jsTerm for a check against a list.
func (h *listedHosts) term(t string) (v, prop string, ok bool) {
	for _, re := range jsListedHost {
		m := re.FindStringSubmatch(t)
		if m == nil {
			continue
		}
		if h.ownSet || !jsInlineList.MatchString(m[1]) && !once(h.asked, m[1], h.onlyAsked) {
			return "", "", false
		}
		_, _, ok = h.lists.body(m[1])
		return m[2], m[3], ok
	}
	return "", "", false
}

// onlyAsked reports whether the file makes the list name once and then does nothing with it
// but ask it or copy it.
func (h *listedHosts) onlyAsked(name string) bool {
	made := 0
	for _, at := range h.lists.occurrences(name) {
		before, behind := h.lists.text[max(0, at-len(name)-40):at-len(name)], h.lists.text[at:min(len(h.lists.text), at+40)]
		switch {
		case listMade.MatchString(before):
			made++
		case strings.HasSuffix(before, "...") || listAsked.MatchString(behind) && !strings.HasSuffix(before, "."):
		default:
			return false
		}
	}
	return made == 1
}

// once keeps the answer to a question about a name.
func once(answers map[string]bool, name string, ask func(string) bool) bool {
	answer, known := answers[name]
	if !known {
		answer = ask(name)
		answers[name] = answer
	}
	return answer
}
