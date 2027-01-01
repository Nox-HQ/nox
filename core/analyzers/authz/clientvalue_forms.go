package authz

// AUTHZ-002 reads its sources where the code names the request. This file adds
// the names a server gives them itself: the request's cookies or headers kept
// under a local name, and a Java loop over the cookies.

import (
	"regexp"
	"sort"
	"strings"

	"github.com/nox-hq/nox/core/internal/workcount"
	"github.com/nox-hq/nox/core/lexctx"
)

var (
	// cvCookieObjRe binds a name to the request's cookies: taken from the
	// request or parsed by a helper. cvVerifiedRe excludes a parser that
	// checks a signature.
	cvCookieObjRe = regexp.MustCompile(`\b(?:const|let|var)\s+(\w*[cC]ookies)\s*(?::[^=\n]+)?=\s*(?:await\s+)?((?:req|request)\s*\.\s*cookies\b|cookie\s*\.\s*parse\s*\(|[\w.]*Cookies?\w*\s*\()`)
	cvVerifiedRe  = regexp.MustCompile(`(?i)signed|verif|decrypt|unsign|sealed`)
	// cvHeaderObjRe binds a name to the request's headers: Next's headers()
	// or req.headers itself.
	cvHeaderObjRe = regexp.MustCompile(`\b(?:const|let|var)\s+(\w+)\s*=\s*(?:await\s+)?(?:headers\s*\(\s*\)|(?:req|request)\s*\.\s*headers\s*(?:;|\n))`)
	// cvCookieStoreRe binds a name to Next's cookies().
	cvCookieStoreRe = regexp.MustCompile(`\b(?:const|let|var)\s+(\w+)\s*(?::[^=\n]+)?=\s*(?:await\s+)?cookies\s*\(\s*\)`)
	// cvServerReadRe is a file plainly reading the incoming request, so a path
	// that looks like browser code does not make it browser code.
	cvServerReadRe = regexp.MustCompile(`\b(?:req|request)\s*\.\s*(?:headers|cookies)\b|(?:^|[^.\w])headers\s*\(\s*\)`)
	// cvBoolRe is a line that keeps or returns a comparison.
	cvBoolRe = regexp.MustCompile(`^\s*(?:return\b|(?:(?:const|let|var|final|val|boolean|bool)\s+)?\$?[A-Za-z_]\w*(?:(?:\.|->)[A-Za-z_]\w*)*\s*(?::\s*bool\w*)?\s*:?=[^=])`)
	// cvRunsOnRe is a line whose expression goes on into the next one.
	cvRunsOnRe = regexp.MustCompile(`(?:=|&&|\|\||\?|:|\()\s*$`)
	// cvCookieLoopRe is Java's `c.getName().equals("x") &&
	// c.getValue().equals("y")`, each comparison written either way round.
	cvCookieLoopRe = regexp.MustCompile(`(?:(\w+)\.getName\(\)\.equals(?:IgnoreCase)?\("([\w-]+)"\)|"([\w-]+)"\.equals(?:IgnoreCase)?\((\w+)\.getName\(\)\))\s*&&\s*(?:(\w+)\.getValue\(\)\.equals(?:IgnoreCase)?\(("[^"\n]+")\)|("[^"\n]+")\.equals(?:IgnoreCase)?\((\w+)\.getValue\(\)\))`)
)

// cvSpan is where a local name stands for the request's cookies or headers.
type cvSpan struct {
	from, to int
	kind     string
}

var (
	cvNameRe = regexp.MustCompile(`[A-Za-z_$][\w$]*`)
	// What follows a bound name: `.get("key")` on headers, `["key"]` on
	// either, `.key` on cookies.
	cvGetRe = regexp.MustCompile(`^\s*\??\.\s*get\s*\(\s*` + cvKey + `\s*\)`)
	// cvCookieGetRe is `.get("key")` on cookies, with the `.value` Next puts
	// after it.
	cvCookieGetRe = regexp.MustCompile(`^\s*\??\.\s*get\s*\(\s*` + cvKey + `\s*\)(?:\s*\??\.\s*value\b)?`)
	cvIndexRe     = regexp.MustCompile(`^\s*\[\s*` + cvKey + `\s*\]`)
	cvMemberRe    = regexp.MustCompile(`^\s*\??\.\s*([A-Za-z_$][\w$]*)`)
)

// localSources are the reads through the names this file gave the request's
// cookies and headers. One pass finds the bindings and one the names, so the
// cost does not grow with names times the size of the file.
func (s *cvScan) localSources() []cvOperand {
	if s.lang != lexctx.LangJavaScript {
		return nil
	}
	bound := s.boundNames()
	if len(bound) == 0 {
		return nil
	}
	var out []cvOperand
	workcount.Add(workcount.Rescan, len(s.view))
	for _, m := range cvNameRe.FindAllStringIndex(s.view, -1) {
		spans, ok := bound[s.view[m[0]:m[1]]]
		if !ok || !s.unmasked(m[0]) || !s.startsExpression(m[0]) {
			continue
		}
		i := sort.Search(len(spans), func(i int) bool { return spans[i].to > m[0] })
		if i == len(spans) || spans[i].from > m[0] {
			continue // outside the block that binds it
		}
		kind, rest := spans[i].kind, s.view[m[1]:]
		loc := cvIndexRe.FindStringSubmatchIndex(rest)
		keyGroup := 2
		if loc == nil {
			if kind == "header" {
				loc = cvGetRe.FindStringSubmatchIndex(rest)
			} else {
				loc = cvCookieGetRe.FindStringSubmatchIndex(rest)
			}
		}
		switch {
		case loc != nil || kind == "header":
		default:
			loc, keyGroup = cvMemberRe.FindStringSubmatchIndex(rest), 1
			if len(loc) > 0 && strings.HasPrefix(strings.TrimLeft(rest[loc[1]:], " \t"), "(") {
				loc = nil // a method, not a cookie
			}
		}
		if loc == nil {
			continue
		}
		key := rest[loc[2*keyGroup]:loc[2*keyGroup+1]]
		out = append(out, cvOperand{start: m[0], end: m[1] + loc[1], kind: kind, key: key, names: []string{key}})
	}
	return out
}

// startsExpression reports that nothing the name would be a member of stands
// before it: `upstream.headers` and `jar?.cookies` are another object's.
func (s *cvScan) startsExpression(at int) bool {
	before := strings.TrimRight(s.view[:at], " \t\r\n")
	if strings.HasSuffix(before, ".") {
		return strings.HasSuffix(before, "...") // a spread starts one
	}
	return !strings.HasSuffix(strings.TrimRight(s.view[:at], " \t"), "]")
}

// boundNames returns, for each local name of the request's cookies or
// headers, the blocks in which it is that.
func (s *cvScan) boundNames() map[string][]cvSpan {
	type binding struct {
		name, kind string
		at         int
	}
	var found []binding
	for _, m := range cvCookieObjRe.FindAllStringSubmatchIndex(s.code, -1) {
		if !cvVerifiedRe.MatchString(s.code[m[4]:m[5]]) {
			found = append(found, binding{name: s.code[m[2]:m[3]], kind: "cookie", at: m[0]})
		}
	}
	for _, m := range cvCookieStoreRe.FindAllStringSubmatchIndex(s.code, -1) {
		found = append(found, binding{name: s.code[m[2]:m[3]], kind: "cookie", at: m[0]})
	}
	for _, m := range cvHeaderObjRe.FindAllStringSubmatchIndex(s.code, -1) {
		found = append(found, binding{name: s.code[m[2]:m[3]], kind: "header", at: m[0]})
	}
	if len(found) == 0 {
		return nil
	}
	sort.Slice(found, func(i, j int) bool { return found[i].at < found[j].at })
	// One walk over the braces: which one closes each, and which is open at
	// each binding.
	closes := map[int]int{}
	enclosing := make([]int, len(found))
	var open []int
	next := 0
	for i := 0; i <= len(s.code); i++ {
		for next < len(found) && found[next].at == i {
			enclosing[next] = -1
			if len(open) > 0 {
				enclosing[next] = open[len(open)-1]
			}
			next++
		}
		if i == len(s.code) {
			break
		}
		switch s.code[i] {
		case '{':
			open = append(open, i)
		case '}':
			if len(open) > 0 {
				closes[open[len(open)-1]] = i
				open = open[:len(open)-1]
			}
		}
	}
	blockEnd := func(brace int) int {
		if end, ok := closes[brace]; ok {
			return end
		}
		return len(s.code)
	}
	spans := map[string][]cvSpan{}
	for i, b := range found {
		to := len(s.code)
		if enclosing[i] >= 0 {
			to = blockEnd(enclosing[i])
		}
		list := spans[b.name]
		if n := len(list); n > 0 && b.at < list[n-1].to {
			list[n-1].to = max(list[n-1].to, to) // bound again inside
			continue
		}
		spans[b.name] = append(list, cvSpan{from: b.at, to: to, kind: b.kind})
	}
	return spans
}

// cookieLoop reads a Java line that looks for one cookie and compares its
// value, and returns the cookie's name when that is an access decision.
func (s *cvScan) cookieLoop(from, to int) (string, bool) {
	if s.lang != lexctx.LangJava {
		return "", false
	}
	m := cvCookieLoopRe.FindStringSubmatchIndex(s.view[from:to])
	if len(m) == 0 || !s.unmasked(from+m[0]) {
		return "", false
	}
	g := func(i int) string {
		if m[2*i] < 0 {
			return ""
		}
		return s.view[from+m[2*i] : from+m[2*i+1]]
	}
	name := g(2) + g(3)
	if g(1)+g(4) != g(5)+g(8) {
		return "", false // the value of another cookie
	}
	hit := cvHit{op: cvOperand{names: []string{name}}, lits: []string{g(6) + g(7)}}
	return name, hit.roleLike()
}
