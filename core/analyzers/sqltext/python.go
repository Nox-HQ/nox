package sqltext

import (
	"sort"
	"strings"
	"unicode"

	"github.com/nox-hq/nox/core/lexctx"
	"github.com/nox-hq/nox/core/taint/engine"
	"github.com/nox-hq/nox/core/treesitter"
)

// Parts of a query in Python that only ever are text from the code (#1563):
//
//	live = "AND merged_into IS NULL" if has_merged else ""
//	cols = ", ".join(c for c in ["id", "note"] if c in present)
//
// A name is one if its function sets it, and every place there where it stands either sets it
// to such a text or is known to do nothing but read it. All others leave the query reported.

// pyTexts answers for one Python file which names are such texts.
type pyTexts struct {
	src   string
	nodes []treesitter.Node
	kids  [][]int32          // named ones without the comments
	names map[string][]int32 // the identifiers, in order
	scope []int32            // the function or class whose body holds each, or else the file
	fixed map[pyName]bool
	whole map[int32]bool // the texts that were judged
}

// pyName is a name in a function.
type pyName struct {
	fn   int32
	name string
}

// newPyTexts reads a file; nil if it does not parse or has names in other letters.
func newPyTexts(path, src string) *pyTexts {
	tree := engine.SyntaxTree(path, lexctx.LangPython, []byte(src))
	if tree == nil {
		return nil
	}
	p := &pyTexts{src: src, nodes: tree.Nodes, kids: make([][]int32, len(tree.Nodes)), names: map[string][]int32{}, scope: make([]int32, len(tree.Nodes)), fixed: map[pyName]bool{}, whole: map[int32]bool{}}
	for i := range p.nodes {
		n := &p.nodes[i]
		if n.Parent > 0 { // it comes before what it holds
			p.scope[i] = p.scope[n.Parent]
			if kind := p.nodes[n.Parent].Kind; n.Field == "body" && (kind == "function_definition" || kind == "class_definition") {
				p.scope[i] = n.Parent
			}
		}
		if n.Named && !n.Extra && n.Parent >= 0 {
			p.kids[n.Parent] = append(p.kids[n.Parent], int32(i))
		}
		if n.Kind == "identifier" {
			if strings.ContainsFunc(p.text(int32(i)), func(r rune) bool { return r > unicode.MaxASCII }) {
				return nil // two spellings may be one name
			}
			p.names[p.text(int32(i))] = append(p.names[p.text(int32(i))], int32(i))
		}
	}
	return p
}

func (p *pyTexts) text(i int32) string { return p.src[p.nodes[i].Start:p.nodes[i].End] }

// pyJoins are what a text is put together with.
var pyJoins = map[string]bool{"interpolation": true, "string": true, "concatenated_string": true, "binary_operator": true, "parenthesized_expression": true}

// only reports whether every one of names, from one byte to another, stands in a text that
// holds nothing but fixed parts. The text may hold a value that names does not have.
func (p *pyTexts) only(names []string, from, to int) bool {
	if p == nil {
		return false
	}
	for _, name := range dedupe(names) {
		found := false
		for _, i := range p.within(name, from, to) {
			whole := i
			for up := 0; pyJoins[p.nodes[p.nodes[whole].Parent].Kind]; up++ {
				if whole = p.nodes[whole].Parent; up == 100 {
					return false
				}
			}
			if _, known := p.whole[whole]; !known {
				p.whole[whole] = whole != i && p.fixedText(whole, "")
			}
			if !p.whole[whole] {
				return false
			}
			found = true
		}
		if !found {
			return false
		}
	}
	return true
}

// within returns where a name stands from one byte to another.
func (p *pyTexts) within(name string, from, to int) []int32 {
	all := p.names[name]
	start := sort.Search(len(all), func(k int) bool { return int(p.nodes[all[k]].Start) >= from })
	end := sort.Search(len(all), func(k int) bool { return int(p.nodes[all[k]].Start) >= to })
	return all[start:max(start, end)]
}

// fixedText reports an expression that is text from the code. own is the name that is set to it.
func (p *pyTexts) fixedText(i int32, own string) bool {
	kids := p.kids[i]
	switch p.nodes[i].Kind {
	case "string", "concatenated_string", "binary_operator", "parenthesized_expression":
		return p.all(kids, own)
	case "string_start", "string_content", "string_end":
		return true
	case "interpolation":
		return len(kids) == 1 && p.fixedText(kids[0], own)
	case "conditional_expression":
		return len(kids) == 3 && p.fixedText(kids[0], own) && p.fixedText(kids[2], own)
	case "identifier":
		return p.text(i) == own || p.fixedName(i)
	case "call":
		return len(kids) == 2 && p.joined(p.kids[kids[0]], kids[1], own)
	}
	return false
}

func (p *pyTexts) all(nodes []int32, own string) bool {
	for _, i := range nodes {
		if !p.fixedText(i, own) {
			return false
		}
	}
	return true
}

var pyLists = map[string]bool{"list": true, "tuple": true, "set": true}

// joined reports whether a call joins texts that are written out, or those of them that pass a test.
func (p *pyTexts) joined(function []int32, args int32, own string) bool {
	if len(function) != 2 || p.text(function[1]) != "join" || !p.fixedText(function[0], own) {
		return false
	}
	if p.nodes[args].Kind == "argument_list" {
		if len(p.kids[args]) != 1 {
			return false
		}
		args = p.kids[args][0]
	}
	kids := p.kids[args]
	switch kind := p.nodes[args].Kind; {
	case pyLists[kind]:
		return p.all(kids, own)
	case kind != "generator_expression" && kind != "list_comprehension", len(kids) < 2:
		return false
	}
	for _, k := range kids[2:] {
		if p.nodes[k].Kind != "if_clause" {
			return false
		}
	}
	loop := p.kids[kids[1]]
	return len(loop) == 2 && p.nodes[loop[0]].Kind == "identifier" && p.text(loop[0]) == p.text(kids[0]) && pyLists[p.nodes[loop[1]].Kind] && p.all(p.kids[loop[1]], own)
}

// pyReads are the places where a name is read and nothing else.
var pyReads = map[string]bool{
	"interpolation": true, "binary_operator": true, "comparison_operator": true, "boolean_operator": true, "not_operator": true,
	"conditional_expression": true, "if_statement": true, "argument_list": true, "keyword_argument": true, "return_statement": true,
}

// fixedName reports whether the name at i is only ever a fixed text in its function.
func (p *pyTexts) fixedName(i int32) bool {
	name := pyName{p.scope[i], p.text(i)}
	if p.nodes[name.fn].Kind != "function_definition" {
		return false // the file's own may be set anywhere, and a class may take that
	}
	if known, ok := p.fixed[name]; ok {
		return known
	}
	p.fixed[name] = false // while it is looked at, and it is asked for again
	set := false
	for _, at := range p.within(name.name, int(p.nodes[name.fn].Start), int(p.nodes[name.fn].End)) {
		parent := p.nodes[at].Parent
		switch kind := p.nodes[parent].Kind; {
		case (kind == "assignment" || kind == "augmented_assignment") && p.nodes[at].Field == "left":
			kids := p.kids[parent]
			if !p.fixedText(kids[len(kids)-1], name.name) {
				return false
			}
			set = set || p.scope[at] == name.fn // and not only one within, that has a name of its own
		case kind == "assignment" && p.nodes[at].Field == "right", pyReads[kind]:
		default:
			return false
		}
	}
	p.fixed[name] = set
	return set
}

// offsets returns the first byte of each line, and of the one after the last.
func offsets(text string) []int {
	out := []int{0}
	for i := strings.IndexByte(text, '\n'); i >= 0; {
		out = append(out, out[len(out)-1]+i+1)
		i = strings.IndexByte(text[out[len(out)-1]:], '\n')
	}
	return append(out, len(text)+1)
}
