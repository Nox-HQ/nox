package engine

import (
	"cmp"
	"regexp"
	"slices"
)

// A name can be an HTTP client in one method of a Java or Kotlin file and a map in the next.
// Where it is declared says where it counts: a local variable up to the end of its block, a
// parameter in the body behind it, a field in its class.

// declaredName is a declaration at an offset. kind is what the catalog calls its type, ""
// for any other type; open says that the type can't be told.
type declaredName struct {
	at         int
	name, kind string
	open       bool
}

// nameScope is a declaration with the lines it counts on. up is the one around it, -1 for
// none.
type nameScope struct {
	declaredName
	field    bool
	from, to int
	up       int
}

// classHead is what stands before the braces of a class.
var classHead = regexp.MustCompile(`\b(?:class|interface|enum)\s+\w|\brecord\s+[A-Z]\w*\s*[(<]|\bobject\s*$|(?:^|[=(,{>]|\breturn)\s*object\s*:|\bobject\s+\w+\s*(?::|$)|\bnew\s+[\w.<>,\s]+\([^{}]*\)\s*$`)

var (
	functionWord = regexp.MustCompile(`\bfun\b`)
	propertyWord = regexp.MustCompile(`(?:^|\s)va[lr]\s[^=]*$`)
)

// scopesOf returns where each declaration counts, by name. One that stands in brackets
// without a body behind them is left out.
func scopesOf(code []byte, declared []declaredName) map[string][]nameScope {
	slices.SortStableFunc(declared, func(a, b declaredName) int { return cmp.Compare(a.at, b.at) })
	starts := lineStartsOf(code)
	line := func(at int) int {
		i, exact := slices.BinarySearch(starts, at)
		if exact {
			i++
		}
		return i
	}
	type block struct {
		from  int
		class bool
		depth int   // the brackets open around it
		holds []int // what ends with it
		short []int // the parameters of a function without braces: fun size(m: Map) = m.size
	}
	blocks := []block{{class: true}}
	parameters, deepest := map[int][]int{}, 0 // by depth, until the brackets close and a body opens
	scopes := make([]nameScope, len(declared))
	known := make([]bool, len(declared))
	depth, head, next, bracket := 0, 0, 0, 0
	// ended ends what the functions without braces hold: something else begins.
	ended := func(top *block, at int) {
		for _, s := range top.short {
			scopes[s].to = max(scopes[s].from, line(at)-1)
		}
		top.short = nil
	}
	drop := func() {
		if len(parameters) == 0 {
			deepest = depth
		}
		for ; deepest >= depth; deepest-- {
			delete(parameters, deepest)
		}
	}
	for at := 0; at < len(code); at++ {
		for ; next < len(declared) && declared[next].at <= at; next++ {
			scopes[next] = nameScope{declaredName: declared[next], from: line(at)}
			top := &blocks[len(blocks)-1]
			if depth > top.depth {
				parameters[depth-1], deepest = append(parameters[depth-1], next), max(deepest, depth-1)
				continue
			}
			known[next], top.holds = true, append(top.holds, next)
			if top.class {
				scopes[next].field, scopes[next].from = true, line(top.from)
			}
		}
		switch code[at] {
		case '(':
			top := &blocks[len(blocks)-1]
			if len(parameters)+len(top.short) > 0 && functionWord.Match(code[bracket:at]) { // the one before has ended
				drop()
				ended(top, at)
			}
			depth++
			bracket = at
		case ')':
			depth--
			bracket = at
		case '=':
			top := &blocks[len(blocks)-1]
			if len(top.short) > 0 && propertyWord.Match(code[max(bracket, at-200):at]) {
				ended(top, at)
			}
			begin := 0 // where the expression does, once it is asked for
			for _, scope := range parameters[depth] {
				// Where the expression ends takes more to tell. A client counts up to the
				// next function, anything else only on the line it begins on, so that it
				// hides none.
				known[scope] = true
				if scopes[scope].kind != "" {
					top.short = append(top.short, scope)
				} else {
					if begin == 0 {
						begin = at + 1
					}
					for begin < len(code)-1 && (code[begin] == ' ' || code[begin] == '\t' || code[begin] == '\r' || code[begin] == '\n') {
						begin++
					}
					scopes[scope].to = line(min(begin, len(code)-1))
				}
			}
			drop()
		case '{':
			b := block{from: at, class: classHead.Match(code[head:at]), depth: depth}
			for _, scope := range parameters[depth] {
				known[scope], b.holds = true, append(b.holds, scope)
				scopes[scope].field = b.class // class A(val rest: RestTemplate)
			}
			drop()
			blocks = append(blocks, b)
			head = at + 1
		case '}':
			if len(blocks) > 1 {
				b := blocks[len(blocks)-1]
				for _, s := range append(b.holds, b.short...) {
					scopes[s].to = line(at)
				}
				depth, blocks = b.depth, blocks[:len(blocks)-1]
			}
			head = at + 1
		case ';':
			drop()
			head = at + 1
		}
	}
	out := map[string][]nameScope{}
	for i := range scopes {
		s := scopes[i]
		if !known[i] {
			continue
		}
		if s.to == 0 {
			s.to = len(starts) + 1
		}
		out[s.name] = append(out[s.name], s)
	}
	for _, all := range out {
		slices.SortStableFunc(all, func(a, b nameScope) int { return cmp.Compare(a.from, b.from) })
		for i := range all {
			up := i - 1
			for up >= 0 && (all[up].to < all[i].to || all[up].to == all[i].to && all[up].field == all[i].field) {
				up = all[up].up
			}
			all[i].up = up
		}
	}
	return out
}

// declaredAt is the declaration that counts on a line, of a field if only such is meant.
func declaredAt(all []nameScope, line int, field bool) (nameScope, bool) {
	i, _ := slices.BinarySearchFunc(all, line+1, func(s nameScope, line int) int { return cmp.Compare(s.from, line) })
	for i--; i >= 0; i = all[i].up {
		if all[i].to >= line && (all[i].field || !field) {
			return all[i], true
		}
	}
	return nameScope{}, false
}
