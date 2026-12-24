package weakcrypto

import (
	"regexp"
	"slices"
	"strings"

	"github.com/nox-hq/nox/core/internal/workcount"
)

// pyStatements gives Python lines the form of statements: as deep as they are
// indented.
func pyStatements(lines []pyLine) []javaStmt {
	stmts := make([]javaStmt, len(lines))
	for i, ln := range lines {
		stmts[i] = javaStmt{start: ln.start, end: ln.end, depth: ln.indent}
	}
	return stmts
}

// setsAnew reports whether the statement gives name a new value.
func setsAnew(text, name string) bool {
	eq := topLevelAssign(text)
	return eq >= 0 && strings.TrimSpace(text[:eq]) == name
}

// uses answers what the later uses of a name say about it. It reads the file
// once and each use once, however many draws ask: reading on from every draw
// takes time with the square of the draws.
type uses struct {
	content, masked []byte
	stmts           []javaStmt
	js              bool
	shallower       []int               // the next statement that is less deep, by statement
	words           map[string][]wordAt // where each word stands
	names           map[string]*nameUses
}

// wordAt is a word at offset at of statement stmt.
type wordAt struct{ stmt, at int }

// nameUses is what one name's uses say.
type nameUses struct {
	sets     []int // statements that set it anew
	contexts []*around
}

// around is one name found around uses, and where.
type around struct {
	ctxName
	seen []place
}

// place orders contexts: by statement, then in the order they were read.
type place struct{ stmt, order int }

func newUses(content, masked []byte, stmts []javaStmt, js bool) *uses {
	return &uses{content: content, masked: masked, stmts: stmts, js: js, names: map[string]*nameUses{}}
}

var wordRe = regexp.MustCompile(`\w+`)

// index reads the file. It runs with the first question, as most files have none.
func (u *uses) index() {
	u.words = map[string][]wordAt{}
	u.shallower = make([]int, len(u.stmts))
	steps := 0
	for i := len(u.stmts) - 1; i >= 0; i-- {
		next := i + 1
		for ; next < len(u.stmts) && u.stmts[next].depth >= u.stmts[i].depth; steps++ {
			next = u.shallower[next]
		}
		u.shallower[i] = next
	}
	workcount.Add(workcount.UseScan, steps)
	for i, s := range u.stmts {
		text := string(u.masked[s.start:s.end])
		workcount.Add(workcount.UseScan, len(text))
		for _, loc := range wordRe.FindAllStringIndex(text, -1) {
			word := text[loc[0]:loc[1]]
			u.words[word] = append(u.words[word], wordAt{i, loc[0]})
		}
	}
}

// of returns the names around the uses of name after statement from, each name
// once, up to where name is set anew or a statement stands less deep than depth.
func (u *uses) of(name string, from, depth int) []ctxName {
	if u.words == nil {
		u.index()
	}
	n := u.names[name]
	if n == nil {
		n = u.read(name)
		u.names[name] = n
	}
	end, steps := from+1, 0
	for ; end < len(u.stmts) && u.stmts[end].depth >= depth; steps++ {
		end = u.shallower[end]
	}
	if i, _ := slices.BinarySearch(n.sets, from+1); i < len(n.sets) {
		end = min(end, n.sets[i])
	}
	type hit struct {
		ctxName
		place
	}
	var hits []hit
	workcount.Add(workcount.UseScan, steps+len(n.contexts))
	for _, c := range n.contexts {
		i, _ := slices.BinarySearchFunc(c.seen, from+1, func(p place, stmt int) int { return p.stmt - stmt })
		if i < len(c.seen) && c.seen[i].stmt < end {
			hits = append(hits, hit{c.ctxName, c.seen[i]})
		}
	}
	slices.SortFunc(hits, func(a, b hit) int { return a.order - b.order })
	var out []ctxName
	for _, h := range hits {
		out = append(out, h.ctxName)
	}
	return out
}

// read reads every statement that holds name.
func (u *uses) read(name string) *nameUses {
	n := &nameUses{}
	byName := map[ctxName]*around{}
	order, last := 0, -1
	for _, w := range u.words[name] {
		s := u.stmts[w.stmt]
		if w.stmt != last {
			last = w.stmt
			workcount.Add(workcount.UseScan, s.end-s.start)
			if !s.header && setsAnew(string(u.masked[s.start:s.end]), name) {
				n.sets = append(n.sets, w.stmt)
			}
		}
		if w.at > 0 && u.masked[s.start+w.at-1] == '.' {
			continue // a field of something else
		}
		workcount.Add(workcount.UseScan, w.at)
		names, enclosing, _ := contextAtLang(u.content, u.masked, s.start, s.start+w.at, u.js)
		if anyLookup(enclosing) {
			// `csrf = get_csrf_token(value)`: the value selects what the call
			// returns; the result's name says nothing about the value.
			continue
		}
		for _, c := range names {
			if byName[c] == nil {
				byName[c] = &around{ctxName: c}
				n.contexts = append(n.contexts, byName[c])
			}
			byName[c].seen = append(byName[c].seen, place{w.stmt, order})
			order++
		}
	}
	return n
}
