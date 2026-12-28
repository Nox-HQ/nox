package shellcmd

import (
	"cmp"
	"regexp"
	"slices"
	"strings"

	"github.com/nox-hq/nox/core/taint/engine"
	"github.com/nox-hq/nox/core/treesitter"
)

// Ruby closes its blocks with a word, runs one as often as the method wants, and starts one
// again with retry or redo. So nothing here asks which binding ran last before the call
// (#1422): in the whole method, the name is only ever bound to conversions, whichever that
// is. Before the first of them it holds nil, which writes no text.

// rubyFile is the syntax tree of one Ruby file.
type rubyFile struct {
	nodes   []treesitter.Node
	kids    [][]int32
	names   map[string][]int32
	uses    map[rubyName][]int32
	scope   []int32              // of each node
	sets    map[rubyBlock]uint32 // where a block first sets a variable
	known   map[rubyName]bool
	escaped map[rubyName]bool // the variables that hold an escaped text at times
	groups  map[string]bool   // the groups of patterns, which =~ binds
	own     bool              // the file has a conversion of its own: def Integer(x)
}

// rubyBlock is a variable in a block, or outside every block of its scope.
type rubyBlock struct {
	block int32
	name  rubyName
}

// rubyName is a variable of a method, class or file.
type rubyName struct {
	scope int32
	name  string
}

func readRuby(text string) *rubyFile {
	f := &rubyFile{names: map[string][]int32{}, uses: map[rubyName][]int32{}, sets: map[rubyBlock]uint32{}, known: map[rubyName]bool{}, escaped: map[rubyName]bool{}, groups: map[string]bool{}}
	// It may be a method of another class, or stand in a comment. No name is trusted then.
	f.own = rubyOwnRe.MatchString(text)
	for _, m := range rubyGroupRe.FindAllStringSubmatch(text, -1) {
		f.groups[m[1]] = true
	}
	tree := engine.RubyTree([]byte(text))
	if tree == nil {
		return f
	}
	f.nodes, f.kids, f.scope = tree.Nodes, make([][]int32, len(tree.Nodes)), make([]int32, len(tree.Nodes))
	for i := range f.nodes {
		n := &f.nodes[i]
		if i > 0 {
			f.scope[i] = f.scope[n.Parent]
			if rubyScopes[f.nodes[n.Parent].Kind] {
				f.scope[i] = n.Parent
			}
			if n.Named && !n.Extra {
				f.kids[n.Parent] = append(f.kids[n.Parent], int32(i))
			}
		}
		// call(n:) hands over the variable n, and in {n:} binds it.
		short := n.Kind == "hash_key_symbol" && (tree.Nodes[n.Parent].Kind == "pair" || tree.Nodes[n.Parent].Kind == "keyword_pattern") && !strings.Contains(text[n.End:tree.Nodes[n.Parent].End], " ")
		if n.Kind == "identifier" || short {
			name := text[n.Start:n.End]
			f.names[name] = append(f.names[name], int32(i))
			key := rubyName{f.scope[i], name}
			f.uses[key] = append(f.uses[key], int32(i))
			if f.nodes[n.Parent].Kind == "assignment" && n.Field == "left" {
				in := rubyBlock{f.block(int32(i)), key}
				if _, seen := f.sets[in]; !seen {
					f.sets[in] = n.Start
				}
			}
		}
	}
	return f
}

var (
	// rubyScopes have variables of their own.
	rubyScopes = words("method", "singleton_method", "class", "module", "singleton_class", "program")
	// rubyBlocks see the variables around them, and keep what they add.
	rubyBlocks = words("block", "do_block", "lambda")
	// rubyReads are the places in which a name is read, and its value left as it is.
	rubyReads = words("if", "unless", "elsif", "while", "until", "if_modifier", "unless_modifier", "while_modifier",
		"until_modifier", "conditional", "case", "when", "parenthesized_statements", "return", "array", "pair", "then", "else", "body_statement", "block_body")
	// rubyBodies hold statements one after the other.
	rubyBodies = words("body_statement", "block_body", "then", "else", "do", "begin")
	// rubyStatements hold statements, whose value goes nowhere.
	rubyStatements = words("body_statement", "block_body", "then", "else", "elsif", "if", "unless", "case", "when", "while", "until", "do",
		"begin", "ensure", "rescue", "if_modifier", "unless_modifier", "while_modifier", "until_modifier", "rescue_modifier")
	// rubyEvals set a variable by a name in a text.
	rubyEvals = []string{"eval", "instance_eval", "binding", "local_variable_set"}
)

func words(all ...string) map[string]bool {
	out := map[string]bool{}
	for _, w := range all {
		out[w] = true
	}
	return out
}

// alwaysConverted reports whether name, in the call at at, only ever holds what a
// conversion returned, and whether one of them is an escape.
func (c code) alwaysConverted(at int, name string) (ok, escaped bool) {
	if c.ruby.names == nil { // also after a parse that failed
		*c.ruby = *readRuby(c.text)
	}
	f := c.ruby
	uses := f.names[name]
	// The use in the call, or the last one before it, says which variable it is.
	i, exact := slices.BinarySearchFunc(uses, at, func(u int32, at int) int { return cmp.Compare(int(f.nodes[u].Start), at) })
	if !exact && i == len(uses) {
		return false, false
	}
	key := rubyName{f.scope[uses[i]], name}
	// It has to be set before, in a block around the call: otherwise the name is a method.
	for block := f.block(uses[i]); ; block = f.block(block) {
		if from, set := f.sets[rubyBlock{block, key}]; set && int(from) < at {
			ok = c.onlyConversions(key)
			return ok, f.escaped[key]
		}
		if block <= key.scope {
			return false, false
		}
	}
}

// onlyConversions reports whether every binding of the name in a scope is a conversion, and
// every other use only reads it.
func (c code) onlyConversions(key rubyName) bool {
	f := c.ruby
	ok, seen := f.known[key]
	if seen {
		return ok
	}
	ok = !f.own
	for _, eval := range rubyEvals {
		ok = ok && len(f.uses[rubyName{key.scope, eval}]) == 0
	}
	ok = ok && !f.groups[key.name]
	texts, escaped, changes := false, false, false
	for _, u := range f.uses[key] {
		if !ok {
			break
		}
		p := f.nodes[u].Parent
		switch kind := f.nodes[p].Kind; {
		case kind == "assignment" && f.nodes[u].Field == "left":
			value := &f.nodes[f.kids[p][len(f.kids[p])-1]]
			names, converted := c.unconverted(int(value.Start), int(value.End))
			ok = value.Kind == "nil" || value.Kind == "integer" || converted && len(names) == 0
			texts = texts || value.Kind != "nil" && value.Kind != "integer" && !f.isNumber(c.text, f.kids[p][len(f.kids[p])-1])
			escaped = escaped || escapeRe.MatchString(c.mask[value.Start:value.End])
			changes = changes || !f.isStatement(p, key.scope) // m = (n = v)
		case kind == "interpolation": // copied
		case kind == "assignment", rubyReads[kind]:
			changes = true // a text may be changed under another name
		case kind == "binary":
			// n << x adds to a text.
			changes = changes || c.text[f.nodes[f.kids[p][0]].End:f.nodes[f.kids[p][1]].Start] != " + "
		case kind == "argument_list", kind == "call" && f.nodes[u].Field == "receiver":
			changes = true // for all we know
		default:
			ok = false // a parameter, n += x, a, n = x
		}
	}
	// A number can't be changed, only replaced.
	ok = ok && (!texts || !changes)
	f.known[key], f.escaped[key] = ok, escaped
	return ok
}

// isStatement reports whether nothing takes the value of i.
func (f *rubyFile) isStatement(i, scope int32) bool {
	last := true // a block returns what its last statement gives
	for p := f.nodes[i].Parent; p != scope; i, p = p, f.nodes[p].Parent {
		kind := f.nodes[p].Kind
		if rubyBlocks[kind] || rubyBodies[kind] {
			last = last && f.kids[p][len(f.kids[p])-1] == i
		}
		if rubyBlocks[kind] {
			return !last
		}
		if !rubyStatements[kind] {
			return false
		}
	}
	return true
}

var rubyOwnRe = regexp.MustCompile(`\bdef\s+(?:self\s*\.\s*)?(?:Integer|Float|to_i|to_f)\b`)

var rubyGroupRe = regexp.MustCompile(`\(\?[<']([\w\x{80}-\x{10ffff}]+)[>']`)

// isNumber reports whether i is a conversion that returns a number, and nothing done with it.
func (f *rubyFile) isNumber(text string, i int32) bool {
	receiver, method := false, ""
	if f.nodes[i].Kind != "call" {
		return false
	}
	for _, k := range f.kids[i] {
		switch f.nodes[k].Field {
		case "receiver":
			receiver = true
		case "method":
			method = text[f.nodes[k].Start:f.nodes[k].End]
		}
	}
	return receiver && (method == "to_i" || method == "to_f") || !receiver && (method == "Integer" || method == "Float")
}

// block is the innermost block around i, or the scope.
func (f *rubyFile) block(i int32) int32 {
	for p := f.nodes[i].Parent; p > f.scope[i]; p = f.nodes[p].Parent {
		if rubyBlocks[f.nodes[p].Kind] {
			return p
		}
	}
	return f.scope[i]
}
