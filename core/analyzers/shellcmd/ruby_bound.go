package shellcmd

import (
	"cmp"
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
	nodes []treesitter.Node
	kids  [][]int32
	names map[string][]int32
	known map[rubyName]bool
}

// rubyName is a variable of a method, class or file.
type rubyName struct {
	scope int32
	name  string
}

func readRuby(text string) *rubyFile {
	f := &rubyFile{names: map[string][]int32{}, known: map[rubyName]bool{}}
	tree := engine.RubyTree([]byte(text))
	if tree == nil {
		return f
	}
	f.nodes, f.kids = tree.Nodes, make([][]int32, len(tree.Nodes))
	for i := range f.nodes {
		n := &f.nodes[i]
		if i > 0 && n.Named && !n.Extra {
			f.kids[n.Parent] = append(f.kids[n.Parent], int32(i))
		}
		// call(n:) hands over the variable n, and in {n:} binds it.
		short := n.Kind == "hash_key_symbol" && (tree.Nodes[n.Parent].Kind == "pair" || tree.Nodes[n.Parent].Kind == "keyword_pattern") && !strings.Contains(text[n.End:tree.Nodes[n.Parent].End], " ")
		if n.Kind == "identifier" || short {
			name := text[n.Start:n.End]
			f.names[name] = append(f.names[name], int32(i))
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
// conversion returned.
func (c code) alwaysConverted(at int, name string) bool {
	if c.ruby.nodes == nil {
		*c.ruby = *readRuby(c.text)
	}
	f := c.ruby
	uses := f.names[name]
	// The use in the call, or the last one before it, says which variable it is.
	i, exact := slices.BinarySearchFunc(uses, at, func(u int32, at int) int { return cmp.Compare(int(f.nodes[u].Start), at) })
	if !exact && i == len(uses) {
		return false
	}
	scope := f.within(uses[i], rubyScopes)
	bound := false // where it is not, the name is a method
	for _, u := range uses {
		if int(f.nodes[u].Start) >= at {
			break
		}
		p := f.nodes[u].Parent
		if f.within(u, rubyScopes) == scope && f.nodes[p].Kind == "assignment" && f.nodes[u].Field == "left" {
			block := f.within(u, rubyBlocks)
			bound = bound || block <= scope || f.holds(block, at)
		}
	}
	return bound && c.onlyConversions(scope, name)
}

// onlyConversions reports whether every binding of the name in a scope is a conversion, and
// every other use only reads it.
func (c code) onlyConversions(scope int32, name string) bool {
	f, key := c.ruby, rubyName{scope, name}
	ok, seen := f.known[key]
	if seen {
		return ok
	}
	ok = true
	for _, eval := range rubyEvals {
		ok = ok && !slices.ContainsFunc(f.names[eval], func(u int32) bool { return f.within(u, rubyScopes) == scope })
	}
	ok = ok && !strings.Contains(c.text, "(?<"+name+">") // =~ binds the groups of a pattern
	texts, changes := false, false
	for _, u := range f.names[name] {
		if !ok || f.within(u, rubyScopes) != scope {
			continue
		}
		p := f.nodes[u].Parent
		switch kind := f.nodes[p].Kind; {
		case kind == "assignment" && f.nodes[u].Field == "left":
			value := &f.nodes[f.kids[p][len(f.kids[p])-1]]
			names, converted := c.unconverted(int(value.Start), int(value.End))
			ok = value.Kind == "nil" || value.Kind == "integer" || converted && len(names) == 0
			texts = texts || escapeRe.MatchString(" "+c.mask[value.Start:value.End])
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
	f.known[key] = ok
	return ok
}

// within is the innermost node of these kinds around i, 0 for none: the file.
func (f *rubyFile) within(i int32, kinds map[string]bool) int32 {
	for p := f.nodes[i].Parent; p > 0; p = f.nodes[p].Parent {
		if kinds[f.nodes[p].Kind] {
			return p
		}
	}
	return 0
}

func (f *rubyFile) holds(i int32, at int) bool {
	return int(f.nodes[i].Start) <= at && at < int(f.nodes[i].End)
}
