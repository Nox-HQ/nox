package authz

import (
	"regexp"
	"slices"
	"strings"
)

// AUTHZ-001 over a nested resource in a Spring or JAX-RS handler: a narrower
// proposition than the reader's general claim, and reported as a finding
// where that claim is only a lead.
//
//	A handler takes two caller-supplied ids, a parent's and a child's
//	(/matters/{matterId}/documents/{docId}). It authorizes the parent, with a
//	check that names the parent's id or a lookup that takes the parent's id
//	together with the caller, and then loads the child by the child's id
//	alone. Nothing ties the child to that parent or to the caller, so the
//	parent check is a key to every child: a caller who may see one matter
//	reads any document by id (CWE-639).
//
// The general claim gives the benefit of the doubt to a handler that reads the
// caller or calls any check, because a service it cannot follow may scope the
// lookup. Here the handler shows where it decided authorization, and that the
// decision was about the other record.
//
// COUNTEREXAMPLES, each a tie between the child and the parent or the caller:
//
//   - the child lookup takes the parent's id, a local derived from it (the
//     parent record), or the caller (findByIdAndMatterId(docId, matterId),
//     documentService.find(matter, docId));
//   - a comparison that names the child (or its id) and the parent or the
//     caller (doc.getMatterId().equals(matterId), doc.getOwnerId() == uid);
//   - a check that names the child (requireDocumentAccess(doc, user));
//   - one call that receives both the child and the parent
//     (filingService.file(matter, doc, user));
//   - and the reader's own: an authorization annotation on the method or its
//     class, a request-scoped object handed to the lookup, URL-level
//     authorization in the module.
//
// Not a tie: a string that names both ids (a redirect), and a call that
// receives the child and the caller but not the parent (a service that acts on
// the child for the caller; the handler already placed its check elsewhere).

var (
	// jvmBareCallRe: a call on the handler's own class (`requireBranchOfficer(
	// appId, user)`), which jvmCallRe, reading `receiver.method(`, does not see.
	jvmBareCallRe = regexp.MustCompile(`(?:^|[^.\w$])([A-Za-z_]\w*)\s*\(`)
	// jvmNotCalls: keywords and the like that precede a parenthesis.
	jvmNotCalls = map[string]bool{"if": true, "for": true, "while": true, "switch": true, "catch": true, "synchronized": true,
		"return": true, "throw": true, "new": true, "super": true, "this": true, "when": true, "try": true, "else": true, "do": true}
	// jvmNullCmpRe: a comparison with null, with its operand. It relates
	// nothing, so a tie is read with it removed.
	jvmNullCmpRe = regexp.MustCompile(`[\w.()]+\s*[!=]=\s*null\b|\bnull\s*[!=]=\s*[\w.()]+`)
	// jvmCompareRe: a statement that compares.
	jvmCompareRe = regexp.MustCompile(`\.\s*(?:equals|equalsIgnoreCase|contentEquals|compareTo|isEqual|eq)\s*\(|\bObjects\s*\.\s*equals\s*\(|==|!=|\bif\s*\(|\bassert\w*\s*\(|\brequire\w*\s*\(|\bcheck\w*\s*\(`)
)

// jvmNestedHit is a child lookup that the handler never ties to the parent it
// authorized.
type jvmNestedHit struct {
	sink   sinkHit
	parent string // the parent's id parameter
}

// jvmStatement is a statement of a handler body, as an offset range into it.
type jvmStatement struct{ start, end int }

// jvmStatements splits a body at ';' (Java) or a newline (Kotlin) outside
// parentheses and brackets, and at braces, so a block's contents are their own
// statements.
func jvmStatements(body string, kotlin bool) []jvmStatement {
	var out []jvmStatement
	depth, start := 0, 0
	cut := func(i int) {
		if strings.TrimSpace(body[start:i]) != "" {
			out = append(out, jvmStatement{start, i})
		}
		start = i + 1
	}
	for i := 0; i < len(body); i++ {
		switch c := body[i]; c {
		case '(', '[':
			depth++
		case ')', ']':
			if depth > 0 {
				depth--
			}
		case ';', '{', '}':
			if depth == 0 {
				cut(i)
			}
		case '\n':
			if kotlin && depth == 0 {
				cut(i)
			}
		}
	}
	cut(len(body))
	return out
}

// jvmNestedChild reads a handler body (offset base in f.code) for the nested
// proposition. params are the handler's; ids its id parameters.
func jvmNestedChild(f *jvmFile, base int, body string, params []jvmParam, ids map[string]label) (jvmNestedHit, bool) {
	kotlin := strings.HasSuffix(strings.ToLower(f.path), ".kt")
	stmts := jvmStatements(body, kotlin)

	// origin: each id parameter names itself; a local assigned from an
	// expression naming exactly one id parameter carries it. callers: the
	// caller's parameters and the locals that hold the caller.
	origin := map[string]string{}
	for id := range ids {
		origin[id] = id
	}
	callers := map[string]bool{}
	for _, p := range params {
		if jvmPrincipalParamRe.MatchString(p.text) {
			callers[p.name] = true
		}
	}
	for _, s := range stmts {
		name, rhs, ok := jvmLocalAssign(body[s.start:s.end])
		if !ok {
			continue
		}
		if jvmCallerReadRe.MatchString(rhs) && !jvmMentionsAny(rhs, ids) {
			callers[name] = true
			continue
		}
		if o := jvmSingleOrigin(rhs, origin); o != "" && origin[name] == "" {
			origin[name] = o
		}
	}
	mentionsCaller := func(text string) bool {
		if jvmCallerReadRe.MatchString(text) {
			return true
		}
		for c := range callers {
			if hasWord(text, c) {
				return true
			}
		}
		return false
	}

	var calls []jvmCall
	for _, loc := range jvmCallRe.FindAllStringSubmatchIndex(body, -1) {
		open := loc[1] - 1
		closeAt := matchClose(body, open)
		if closeAt < 0 {
			continue
		}
		calls = append(calls, jvmCall{name: body[loc[4]:loc[5]], at: loc[4], open: open, closeAt: closeAt, args: body[open+1 : closeAt]})
	}
	for _, loc := range jvmBareCallRe.FindAllStringSubmatchIndex(body, -1) {
		name := body[loc[2]:loc[3]]
		if jvmNotCalls[name] || strings.HasSuffix(strings.TrimRight(body[:loc[2]], " \t\n"), "new") {
			continue
		}
		open := loc[1] - 1
		closeAt := matchClose(body, open)
		if closeAt < 0 {
			continue
		}
		calls = append(calls, jvmCall{name: name, at: loc[2], open: open, closeAt: closeAt, args: body[open+1 : closeAt]})
	}
	slices.SortFunc(calls, func(a, b jvmCall) int { return a.at - b.at })

	// authorizedBefore: the id parameters a check, or a lookup that takes the
	// caller, names before offset at -- the parents the handler authorizes
	// before it loads the child. A call after the load that names the child
	// acts on it; whether that ties it is jvmChildTied's question.
	authorizedBefore := func(at int) map[string]bool {
		out := map[string]bool{}
		for _, c := range calls {
			if c.at >= at {
				break
			}
			if jvmCheckRe.MatchString(c.name+"(") || mentionsCaller(c.args) {
				for p := range jvmOriginsIn(c.args, origin) {
					out[p] = true
				}
			}
		}
		return out
	}

	for _, c := range calls {
		if !jvmDataVerbRe.MatchString(c.name) || mentionsCaller(c.args) {
			continue
		}
		named := jvmOriginsIn(c.args, origin)
		if len(named) != 1 {
			continue
		}
		var child string
		for k := range named {
			child = k
		}
		authorized := authorizedBefore(c.at)
		parent := ""
		for p := range authorized { // the lowest name, so the choice is stable
			if p != child && (parent == "" || p < parent) {
				parent = p
			}
		}
		if parent == "" || authorized[child] {
			continue
		}
		// The names the child goes by: its id and the locals carrying it,
		// the record the lookup assigns among them.
		childNames := map[string]bool{}
		parentNames := map[string]bool{}
		for n, o := range origin {
			switch o {
			case child:
				childNames[n] = true
			case parent:
				parentNames[n] = true
			}
		}
		var sinkStmt jvmStatement
		for _, s := range stmts {
			if s.start <= c.at && c.at < s.end {
				sinkStmt = s
			}
		}
		if jvmChildTied(body, stmts, sinkStmt, calls, c.open, childNames, parentNames, mentionsCaller) {
			continue
		}
		return jvmNestedHit{
			sink:   sinkHit{off: base + c.at, method: jvmReceiverBefore(body, c.at) + c.name, idFrom: ids[child]},
			parent: parent,
		}, true
	}
	return jvmNestedHit{}, false
}

// jvmCall is a call in a handler body: its name, the offsets of the name and
// of its parentheses, and its argument text.
type jvmCall struct {
	name              string
	at, open, closeAt int
	args              string
}

// jvmChildTied reports a tie between the child and the parent or the caller
// anywhere outside the lookup's own statement: a call that receives the child
// and the parent, or a statement that names the child and compares or checks
// (a check call is such a statement).
func jvmChildTied(body string, stmts []jvmStatement, sinkStmt jvmStatement, calls []jvmCall, skip int, child, parent map[string]bool, mentionsCaller func(string) bool) bool {
	for _, c := range calls {
		if c.open == skip || !jvmMentionsAny(c.args, child) {
			continue
		}
		if jvmMentionsAny(c.args, parent) {
			return true
		}
	}
	for _, s := range stmts {
		if s == sinkStmt {
			continue
		}
		t := jvmNullCmpRe.ReplaceAllString(body[s.start:s.end], "")
		if !jvmMentionsAny(t, child) || !jvmCompareRe.MatchString(t) {
			continue
		}
		if jvmMentionsAny(t, parent) || mentionsCaller(t) || jvmCheckRe.MatchString(t) {
			return true
		}
	}
	return false
}

// jvmLocalAssign reads `Type name = rhs`, `val name = rhs` or `name = rhs`.
var jvmLocalAssignRe = regexp.MustCompile(`^\s*(?:final\s+)?(?:val\s+|var\s+|[\w.<>\[\],?]+\s+)?([A-Za-z_]\w*)\s*(?::\s*[\w.<>?]+\s*)?=\s*([^=].*)$`)

func jvmLocalAssign(stmt string) (name, rhs string, ok bool) {
	m := jvmLocalAssignRe.FindStringSubmatch(strings.TrimSpace(stmt))
	if m == nil {
		return "", "", false
	}
	return m[1], m[2], true
}

// jvmOriginsIn returns the id parameters text names, directly or through a
// local that carries one.
func jvmOriginsIn(text string, origin map[string]string) map[string]bool {
	out := map[string]bool{}
	for n, o := range origin {
		if hasWord(text, n) {
			out[o] = true
		}
	}
	return out
}

// jvmSingleOrigin is the one id parameter rhs carries, or "".
func jvmSingleOrigin(rhs string, origin map[string]string) string {
	named := jvmOriginsIn(rhs, origin)
	if len(named) != 1 {
		return ""
	}
	for o := range named {
		return o
	}
	return ""
}

func jvmMentionsAny[V any](text string, names map[string]V) bool {
	for n := range names {
		if hasWord(text, n) {
			return true
		}
	}
	return false
}

// jvmReceiverBefore is "recv." for the call whose name starts at at, or "".
func jvmReceiverBefore(body string, at int) string {
	i := at
	for i > 0 && (body[i-1] == ' ' || body[i-1] == '\t' || body[i-1] == '\n') {
		i--
	}
	if i == 0 || body[i-1] != '.' {
		return ""
	}
	j := i - 1
	for j > 0 && isIdentByte(body[j-1]) {
		j--
	}
	return body[j:i]
}
