package authz

import (
	"regexp"
	"slices"
	"strings"
)

// Which value of a handler variable reaches the statement that serves it.
//
// The Go reader runs a function's statements in order, so on its own the last
// assignment wins, also one inside an `if` that may not run: `if cfg.Auth {
// handler = requireAuth(mux) }` credited the wrapper although with the flag off
// the bare mux is served (#1328). The reader therefore records every assignment
// of a variable and, where the variable is served, works out the values that
// can reach that point:
//
//   - an assignment in a block that encloses the serve always ran, so it
//     replaces what came before;
//   - an if/else-if/else chain that ends in a plain else, a switch with a
//     default, and a select run exactly one branch: the values they leave are
//     those of their branches, each run in turn, nested constructs included;
//     a branch that assigns nothing keeps the earlier value;
//   - any other construct (an if with no else, a switch with no default, a
//     loop, a closure) adds its branches' values to the earlier ones;
//   - a branch that exits (return, log.Fatal, os.Exit, panic) reaches
//     nothing after it, so its values do not count;
//   - name := ... in a block that does not hold the serve is another
//     variable, and handler = logging(handler) keeps what handler held.
//
// A wrapper is credited only when every value that can reach the serve is an
// authentication-named wrapper of a router. A value before any assignment the
// reader saw (`var handler http.Handler = mux`) is unknown, never a wrapper.
//
// The same walk judges a router's Use inside a block (#1374): its
// authentication covers a route, a group made from the router, or a helper
// the router is passed to, only when every path there ran one.

// goWrapEv is one assignment of a variable: the wrapper it holds, or a zero
// goWrap for any other value.
type goWrapEv struct {
	at int
	w  goWrap
	// decl: name := ..., a new variable from here to the end of its block.
	decl bool
	// keep: name = logging(name), the value it held under another wrapper.
	keep bool
}

// wrappersAt is the set of values name can hold at pos, and whether every one
// of them is an authentication wrapper of a router.
func (e *goExec) wrappersAt(name string, pos int) ([]goWrap, bool) {
	return valuesAt(e.file, e.wrapEvs[name], pos)
}

// valuesAt is the set of values the events evs leave at pos, and whether
// every one of them is a wrapper of a router.
func valuesAt(f *goFile, all []goWrapEv, pos int) ([]goWrap, bool) {
	sans, code := f.sans, f.code
	var evs []goWrapEv
	for _, ev := range all {
		if ev.at <= pos {
			evs = append(evs, ev)
		}
	}
	slices.SortStableFunc(evs, func(a, b goWrapEv) int { return a.at - b.at })
	evs = dropShadows(sans, evs, pos)
	state := []goWrap{{}}
	for i := 0; i < len(evs); {
		b := enclosingBrace(sans, evs[i].at)
		if blockHolds(sans, b, pos) {
			state = applyEv(state, evs[i])
			i++
			continue
		}
		top := b
		for par := enclosingBrace(sans, top); !blockHolds(sans, par, pos); par = enclosingBrace(sans, top) {
			top = par
		}
		state, i = evalConstruct(sans, code, state, top, evs, i)
	}
	for _, w := range state {
		if w.router == nil {
			return state, false
		}
	}
	return state, true
}

// dropShadows removes the events of a variable declared with := in a block
// that does not hold pos: from the declaration to the end of its block, the
// name is another variable (#1374).
func dropShadows(sans string, evs []goWrapEv, pos int) []goWrapEv {
	for _, d := range evs {
		b := enclosingBrace(sans, d.at)
		if !d.decl || blockHolds(sans, b, pos) {
			continue
		}
		end := blockClose(sans, b)
		evs = slices.DeleteFunc(evs, func(ev goWrapEv) bool { return ev.at >= d.at && ev.at < end })
	}
	return evs
}

// wrapsItself reports whether the call's argument is name itself.
func wrapsItself(code string, call seg, name string) bool {
	for _, a := range splitArgs(code, call.args.start, call.args.end) {
		if strings.TrimSpace(code[a.start:a.end]) == name {
			return true
		}
	}
	return false
}

func applyEv(state []goWrap, ev goWrapEv) []goWrap {
	if ev.keep {
		return state
	}
	return []goWrap{ev.w}
}

// goBranch is one part of a construct that runs as a whole: a block, or one
// case of a switch. own is the brace whose statements are the branch's own.
type goBranch struct{ own, lo, hi int }

// construct is the branches of the statement whose block opens at top,
// whether exactly one of them runs, and where the statement ends.
func construct(sans string, top int) (brs []goBranch, exhaustive bool, end int) {
	if h, _ := blockHeaderAt(sans, top); isKeyword(h, "switch") || isKeyword(h, "select") {
		return switchCases(sans, top, isKeyword(h, "select"))
	}
	blocks, exhaustive := ifChain(sans, top)
	for _, bl := range blocks {
		brs = append(brs, goBranch{bl, bl, blockClose(sans, bl)})
	}
	return brs, exhaustive, blockClose(sans, blocks[len(blocks)-1])
}

// caseLabel is a case or default label at the start of a line.
var caseLabel = regexp.MustCompile(`(?m)^[ \t]*(?:case\b|default\s*:)`)

// switchCases splits a switch block into its cases: one runs when there is
// a default; a select always runs one.
func switchCases(sans string, top int, isSelect bool) (brs []goBranch, exhaustive bool, end int) {
	end = blockClose(sans, top)
	var starts []int
	for _, m := range caseLabel.FindAllStringIndex(sans[top+1:end], -1) {
		at := top + 1 + m[0]
		if enclosingBrace(sans, at+1) != top {
			continue
		}
		starts = append(starts, at)
		if strings.Contains(sans[at:top+1+m[1]], "default") {
			exhaustive = true
		}
	}
	for k, lo := range starts {
		hi := end
		if k+1 < len(starts) {
			hi = starts[k+1]
		}
		brs = append(brs, goBranch{top, lo, hi})
	}
	return brs, exhaustive || isSelect, end
}

// evalConstruct runs the construct at top over the events from evs[i] on
// that lie inside it, and returns the values it leaves and the next event.
func evalConstruct(sans, code string, state []goWrap, top int, evs []goWrapEv, i int) (next []goWrap, j int) {
	brs, exhaustive, end := construct(sans, top)
	j = i + 1 // the construct holds evs[i]; the bound only gathers the rest
	for j < len(evs) && evs[j].at < end {
		j++
	}
	if !exhaustive {
		next = append(next, state...)
	}
	for _, br := range brs {
		// A branch that exits never reaches the serve, so the value it
		// leaves does not count (#1365 review): else { log.Fatal(...) }.
		if branchLeaves(code, br) {
			continue
		}
		var in []goWrapEv
		for _, ev := range evs[i:j] {
			if ev.at >= br.lo && ev.at < br.hi {
				in = append(in, ev)
			}
		}
		next = append(next, evalBranch(sans, code, state, br, in)...)
	}
	return next, j
}

// evalBranch runs one branch: its own assignments replace the value, and a
// construct nested in it is run in turn (#1374).
func evalBranch(sans, code string, state []goWrap, br goBranch, evs []goWrapEv) []goWrap {
	st := slices.Clone(state)
	for i := 0; i < len(evs); {
		b := enclosingBrace(sans, evs[i].at)
		if b == br.own {
			st = applyEv(st, evs[i])
			i++
			continue
		}
		top := b
		for par := enclosingBrace(sans, top); par != br.own && par >= 0; par = enclosingBrace(sans, top) {
			top = par
		}
		st, i = evalConstruct(sans, code, st, top, evs, i)
	}
	return st
}

// branchLeaves reports whether the branch's last statement at its own
// level leaves the function or the program (lastStatementExits), read on
// code with strings and comments masked: an exit nested in an if, a loop or
// a closure may not run, and `log.Print("return")` is not one (#1377
// review). A switch case is read after its label.
func branchLeaves(code string, br goBranch) bool {
	body := code[br.lo:br.hi]
	if br.lo == br.own {
		body = code[br.lo+1 : br.hi] // a block: inside its braces
	} else if c := caseLabelEnd(body); c >= 0 {
		body = body[c+1:]
	}
	return lastStatementExits(body)
}

// caseLabelEnd is the offset of the colon that ends a case or default label
// at the start of text, or -1. The colon of := in a select case is not it.
func caseLabelEnd(text string) int {
	depth := 0
	for i := 0; i < len(text); i++ {
		switch text[i] {
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			depth--
		case ':':
			if depth == 0 && (i+1 >= len(text) || text[i+1] != '=') {
				return i
			}
		}
	}
	return -1
}

// lastStatementExits reports whether the last statement of a block body
// leaves the function or the program (#1365 review). body has strings and
// comments masked. Only a statement at the body's own level counts, and only
// the last: an exit nested in an if, a loop, a switch case, a deferred
// closure or a goroutine may not run, and one followed by other statements
// is conditional or dead code after it.
func lastStatementExits(body string) bool {
	last, depth, start := "", 0, 0
	end := func(i int) {
		if t := strings.TrimSpace(body[start:i]); t != "" {
			last = t
		}
		start = i + 1
	}
	for i := 0; i < len(body); i++ {
		switch body[i] {
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			depth--
		case '\n', ';':
			if depth == 0 {
				end(i)
			}
		}
	}
	end(len(body))
	return branchExits.MatchString(last)
}

// serveWrapped credits the wrappers name holds at pos, if every value that can
// reach pos is one.
func (e *goExec) serveWrapped(name string, pos int) {
	ws, all := e.wrappersAt(name, pos)
	if !all {
		return
	}
	for _, w := range ws {
		e.serve(w.router, w.label)
	}
}

// serveBare marks every router name can hold unwrapped at pos as served
// bare: reachable without what wraps it on another path (#1374).
func (e *goExec) serveBare(name string, pos int) {
	evs, ok := e.wrapEvs[name]
	if !ok {
		if r := e.vars[name]; r != nil {
			r.root.bare = true
		}
		return
	}
	ws, _ := valuesAt(e.file, evs, pos)
	for _, w := range ws {
		if w.bare != nil {
			w.bare.root.bare = true
		}
	}
}

// useInBlock notes a Use inside a block: its authentication covers a route
// only when every path to the route ran an authenticating Use (#1374).
// Authorization evidence is applied as before.
func (e *goExec) useInBlock(r *goRouter, args []span, at int) {
	e.noteMiddleware(r, args)
	label := ""
	for _, a := range args {
		authn, authz := e.mwEvidence(a)
		if label == "" {
			label = authn
		}
		if r.authz == "" && !lateUse(r) {
			r.authz = authz
		}
	}
	if label != "" {
		e.useEvs[r] = append(e.useEvs[r], goWrapEv{at: at, w: goWrap{router: r, label: label}})
	}
}

// lateUse: the router applies its Use to every route, also those
// registered before it (gorilla/mux, the echo engine).
func lateUse(r *goRouter) bool {
	return r.kind == goMux || r.kind == goEcho && r.engine
}

// usedAt is the authentication every path to pos added to r by a Use inside
// a block, or "".
func (e *goExec) usedAt(r *goRouter, pos int) string {
	evs := e.useEvs[r]
	if len(evs) == 0 {
		return ""
	}
	if ws, all := valuesAt(e.file, evs, pos); all && len(ws) > 0 {
		return ws[0].label
	}
	return ""
}

// useOf is usedAt, or else what the caller guaranteed for r when it called
// this function (#1374): routes a helper registers on a router the caller
// gave it inside the block that ran the Use.
func (e *goExec) useOf(r *goRouter, pos int) string {
	if l := e.usedAt(r, pos); l != "" {
		return l
	}
	if e.callerUse != nil {
		return e.callerUse(r)
	}
	return ""
}

// useAtCall is the callerUse a function called at pos receives.
func (e *goExec) useAtCall(pos int) func(*goRouter) string {
	return func(r *goRouter) string { return e.useOf(r, pos) }
}

// judgeLateUses credits a late Use inside a block when every path to the end
// of the body ran one.
func (e *goExec) judgeLateUses(end int) {
	for r := range e.useEvs {
		if !lateUse(r) {
			continue
		}
		label := e.usedAt(r, end)
		switch {
		case label == "":
		case r.kind == goMux && r.late == "":
			r.late = label
		case r.kind == goEcho && r.root.late == "":
			r.root.late = label
		}
	}
}

// branchExits is a statement that leaves the function or the program.
var branchExits = regexp.MustCompile(`^(?:return\b|log\.(?:Fatal|Fatalf|Fatalln|Panic|Panicf|Panicln)\s*\(|os\.Exit\s*\(|panic\s*\()`)

// enclosingBrace is the offset of the `{` of the innermost block holding pos,
// or -1 at the top level.
func enclosingBrace(sans string, pos int) int {
	depth := 0
	for i := min(pos, len(sans)) - 1; i >= 0; i-- {
		switch sans[i] {
		case '}':
			depth++
		case '{':
			if depth == 0 {
				return i
			}
			depth--
		}
	}
	return -1
}

// blockClose is the offset of the `}` that closes the block opened at open.
func blockClose(sans string, open int) int {
	depth := 0
	for i := open; i < len(sans); i++ {
		switch sans[i] {
		case '{':
			depth++
		case '}':
			depth--
			if depth == 0 {
				return i
			}
		}
	}
	return len(sans)
}

// blockHolds reports whether pos lies inside the block opened at open.
func blockHolds(sans string, open, pos int) bool {
	return open < 0 || (open < pos && pos < blockClose(sans, open))
}

// blockHeaderAt is the text on the line before the block opened at open,
// and the offset of the character that ends the
// scan backwards (a newline or a brace), or -1.
func blockHeaderAt(sans string, open int) (header string, stop int) {
	depth := 0
	for i := open - 1; i >= 0; i-- {
		switch c := sans[i]; c {
		case ')', ']':
			depth++
		case '(', '[':
			depth--
		case '\n', '{', '}':
			if depth <= 0 {
				return strings.TrimSpace(sans[i+1 : open]), i
			}
		}
	}
	return strings.TrimSpace(sans[:open]), -1
}

// blockOpenOf is the { matching the } at end, or -1.
func blockOpenOf(sans string, end int) int {
	depth := 0
	for i := end; i >= 0; i-- {
		switch sans[i] {
		case '}':
			depth++
		case '{':
			depth--
			if depth == 0 {
				return i
			}
		}
	}
	return -1
}

// ifChain returns the blocks of the if/else-if/else chain the block opened at
// open belongs to, in order, and whether the chain ends in a plain else, so
// that exactly one of its blocks runs. A block of any other statement is a
// chain of its own that need not run.
func ifChain(sans string, open int) ([]int, bool) {
	// An else's chain starts at its if: the earlier blocks count too, as a
	// branch that exits reaches nothing (#1365 review).
	first := open
	for {
		h, stop := blockHeaderAt(sans, first)
		if stop >= 0 && sans[stop] == '}' && isKeyword(h, "else") {
			if first = blockOpenOf(sans, stop); first < 0 {
				return []int{open}, false
			}
			continue
		}
		if !isKeyword(h, "if") {
			return []int{open}, false
		}
		break
	}
	blocks := []int{first}
	for cur := first; ; {
		j := blockClose(sans, cur) + 1
		for j < len(sans) && (sans[j] == ' ' || sans[j] == '\t') {
			j++
		}
		if !isKeyword(sans[j:min(j+5, len(sans))], "else") {
			return blocks, false
		}
		next := braceAtTop(sans, j)
		if next < 0 {
			return blocks, false
		}
		cur = next
		blocks = append(blocks, cur)
		if strings.TrimSpace(sans[j:cur]) == "else" {
			return blocks, true
		}
	}
}

// braceAtTop is the first `{` at or after from outside parentheses and
// brackets: the block of an else-if whose condition holds a closure.
func braceAtTop(sans string, from int) int {
	depth := 0
	for i := from; i < len(sans); i++ {
		switch sans[i] {
		case '(', '[':
			depth++
		case ')', ']':
			depth--
		case '{':
			if depth <= 0 {
				return i
			}
		}
	}
	return -1
}

// isKeyword reports whether s starts with the keyword kw as a whole word.
func isKeyword(s, kw string) bool {
	return strings.HasPrefix(s, kw) && (len(s) == len(kw) || !isIdentByte(s[len(kw)]))
}
