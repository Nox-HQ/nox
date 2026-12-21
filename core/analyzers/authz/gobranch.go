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
//   - an assignment in a branch of an if/else-if/else chain that ends in a
//     plain else replaces it only where every branch assigns; a branch that
//     does not keeps the earlier value;
//   - any other block (an if with no else, a loop, a switch, a closure, an
//     assignment nested deeper in a branch) adds its value to the earlier ones.
//
// A wrapper is credited only when every value that can reach the serve is an
// authentication-named wrapper of a router. A value before any assignment the
// reader saw (`var handler http.Handler = mux`) is unknown, never a wrapper.

// goWrapEv is one assignment of a variable: the wrapper it holds, or a zero
// goWrap for any other value.
type goWrapEv struct {
	at int
	w  goWrap
}

// recordWrap notes an assignment of name ending at at.
func (e *goExec) recordWrap(name string, at int, w goWrap) {
	e.wrapEvs[name] = append(e.wrapEvs[name], goWrapEv{at, w})
}

// wrappersAt is the set of values name can hold at pos, and whether every one
// of them is an authentication wrapper of a router.
func (e *goExec) wrappersAt(name string, pos int) ([]goWrap, bool) {
	var evs []goWrapEv
	for _, ev := range e.wrapEvs[name] {
		if ev.at <= pos {
			evs = append(evs, ev)
		}
	}
	slices.SortStableFunc(evs, func(a, b goWrapEv) int { return a.at - b.at })
	sans := e.file.sans
	state := []goWrap{{}}
	for i := 0; i < len(evs); {
		b := enclosingBrace(sans, evs[i].at)
		if blockHolds(sans, b, pos) {
			state = []goWrap{evs[i].w}
			i++
			continue
		}
		top := b
		for par := enclosingBrace(sans, top); !blockHolds(sans, par, pos); par = enclosingBrace(sans, top) {
			top = par
		}
		blocks, exhaustive := ifChain(sans, top)
		end := blockClose(sans, blocks[len(blocks)-1])
		j := i + 1 // the chain holds evs[i]; the bound only gathers the rest
		for j < len(evs) && evs[j].at < end {
			j++
		}
		var next []goWrap
		if !exhaustive {
			next = append(next, state...)
		}
		for _, bl := range blocks {
			closeAt := blockClose(sans, bl)
			// A branch that exits never reaches the serve, so the value it
			// leaves does not count (#1365 review): else { log.Fatal(...) }.
			if lastStatementExits(e.file.code[bl+1 : closeAt]) {
				continue
			}
			st := slices.Clone(state)
			for _, ev := range evs[i:j] {
				switch {
				case ev.at < bl || ev.at > closeAt:
				case enclosingBrace(sans, ev.at) == bl:
					st = []goWrap{ev.w}
				default:
					st = append(st, ev.w)
				}
			}
			next = append(next, st...)
		}
		state, i = next, j
	}
	for _, w := range state {
		if w.router == nil {
			return state, false
		}
	}
	return state, true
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

// branchExits is a statement that leaves the function or the program.
var branchExits = regexp.MustCompile(`^(?:return\b|log\.(?:Fatal|Fatalf|Fatalln|Panic|Panicf|Panicln)\s*\(|os\.Exit\s*\(|panic\s*\()`)

// lastStatementExits reports whether the last statement of a block body
// leaves the function or the program (#1365 review). body is the text
// between the braces with strings and comments masked. Only a statement at
// the body's own level counts, and only the last: an exit nested in an if,
// a loop, a switch case, a deferred closure or a goroutine may not run, and
// one followed by other statements is conditional or dead code after it.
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
