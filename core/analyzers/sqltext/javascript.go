package sqltext

import (
	"slices"
	"sort"
	"strings"

	"github.com/nox-hq/nox/core/lexctx"
	"github.com/nox-hq/nox/core/taint/engine"
	"github.com/nox-hq/nox/core/treesitter"
)

// jsTexts answers for one JavaScript or TypeScript file which texts of a query can only be text
// from the code: a choice between texts, `${unique ? 'UNIQUE ' : ”}`, a const that is one, or a
// small function that returns nothing else (#1633).
type jsTexts struct {
	src     string
	nodes   []treesitter.Node
	kids    [][]int32          // named ones without the comments
	names   map[string][]int32 // the identifiers, in order
	texts   []int32            // what is put together, the outermost of each, in order
	ends    []uint32           // how far those up to each reach
	queries []int32            // the calls that run a query, in order
	known   map[jsName]bool
	given   map[string]bool           // the names that a query gets
	closure []bool                    // what is in a function without a name
	blocks  map[string]map[int32]bool // that declare a const of a name
}

// jsName is a name, and whether it is asked for as a function.
type jsName struct {
	name     string
	function bool
}

// newJSTexts reads a file; nil if it does not parse, spells a name with an escape or has a with,
// where a name may be anything.
func newJSTexts(path, src string) *jsTexts {
	tree := engine.SyntaxTree(path, lexctx.LangJavaScript, []byte(src))
	if tree == nil {
		return nil
	}
	p := &jsTexts{src: src, nodes: tree.Nodes, kids: make([][]int32, len(tree.Nodes)), names: map[string][]int32{}, known: map[jsName]bool{}, given: map[string]bool{}, closure: make([]bool, len(tree.Nodes)), blocks: map[string]map[int32]bool{}}
	for i := range p.nodes {
		n := &p.nodes[i]
		if n.Parent < 0 || !n.Named || n.Extra {
			continue
		}
		p.kids[n.Parent] = append(p.kids[n.Parent], int32(i))
		switch n.Kind {
		case "identifier", "this", "shorthand_property_identifier", "shorthand_property_identifier_pattern":
			name := p.text(int32(i))
			if strings.Contains(name, `\`) {
				return nil
			}
			p.names[name] = append(p.names[name], int32(i))
		case "with_statement":
			return nil
		}
	}
	inText := make([]bool, len(p.nodes))
	for i := range p.nodes { // a node comes before what it holds
		n := &p.nodes[i]
		if n.Parent < 0 || !n.Named || n.Extra {
			continue
		}
		inText[i] = inText[n.Parent]
		switch n.Kind {
		case "arrow_function": // one that a variable is set to has its name
			p.closure[i] = p.nodes[n.Parent].Kind != "variable_declarator"
		case "function_expression", "generator_function":
			p.closure[i] = true
		case "function_declaration", "generator_function_declaration", "method_definition":
		default:
			p.closure[i] = p.closure[n.Parent]
		}
		if n.Kind == "call_expression" && p.isQuery(int32(i)) {
			p.queries = append(p.queries, int32(i))
		}
		if !inText[i] && (n.Kind == "template_string" || n.Kind == "binary_expression" && p.joins(int32(i))) {
			end := n.End
			if k := len(p.ends); k > 0 {
				end = max(end, p.ends[k-1])
			}
			inText[i], p.texts, p.ends = true, append(p.texts, int32(i)), append(p.ends, end)
		}
	}
	return p
}

func (p *jsTexts) text(i int32) string { return p.src[p.nodes[i].Start:p.nodes[i].End] }

func (p *jsTexts) field(i int32, field string) int32 {
	for _, k := range p.kids[i] {
		if p.nodes[k].Field == field {
			return k
		}
	}
	return -1
}

// only reports whether every text that begins from one byte to another holds nothing but fixed
// parts and goes to a query as it is, and whether the names stand in them.
func (p *jsTexts) only(names []string, from, to int) bool {
	if p == nil {
		return false
	}
	first := sort.Search(len(p.texts), func(k int) bool { return int(p.nodes[p.texts[k]].Start) >= from })
	if first > 0 && int(p.ends[first-1]) > from {
		return false // a text that begins before
	}
	start := from
	var in []int32
	for _, i := range p.texts[first:] {
		if int(p.nodes[i].Start) >= to {
			break
		}
		if !p.fixedText(i) || !p.queried(i) {
			return false
		}
		in = append(in, i)
		if begins := int(p.nodes[i].Start); from < begins && holdsQuery(p.src[from:begins]) {
			return false
		}
		from = max(from, int(p.nodes[i].End))
	}
	if from < to && holdsQuery(p.src[from:to]) {
		return false
	}
	first = sort.Search(len(p.queries), func(k int) bool { return int(p.nodes[p.queries[k]].Start) >= start })
	for _, call := range p.queries[first:] {
		if int(p.nodes[call].Start) >= to {
			break
		}
		// Another query on the line, of which nobody knows the text, may be what was found.
		if args := p.field(call, "arguments"); args < 0 || len(p.kids[args]) > 0 && !p.fixedText(p.kids[args][0]) {
			return false
		}
	}
	return !slices.ContainsFunc(dedupe(names), func(name string) bool {
		return !p.standsOnlyIn(in, name, start, to)
	})
}

// asked reports a name that is a parameter there or decides whether something happens.
func (p *jsTexts) asked(i int32) bool {
	switch at := p.nodes[i].Parent; p.nodes[at].Kind {
	case "formal_parameters", "required_parameter", "optional_parameter":
		return true
	case "ternary_expression":
		return p.nodes[i].Field == "condition"
	case "binary_expression":
		right := p.field(at, "right")
		return p.nodes[i].Field == "left" && right >= 0 && strings.TrimSpace(p.src[p.nodes[i].End:p.nodes[right].Start]) == "&&"
	}
	return false
}

// standsOnlyIn reports whether a value that was found stands in one of the texts, as a name and
// not only by its letters, which may be a column. Elsewhere it may only be asked about.
func (p *jsTexts) standsOnlyIn(texts []int32, name string, from, to int) bool {
	root := name
	if k := strings.IndexAny(name, ".["); k >= 0 {
		root = name[:k]
	}
	found := false
	at := p.names[root]
	first := sort.Search(len(at), func(k int) bool { return int(p.nodes[at[k]].Start) >= from })
	for _, i := range at[first:] {
		if int(p.nodes[i].Start) >= to {
			break
		}
		if !strings.HasPrefix(p.src[p.nodes[i].Start:], name) {
			continue // another field of it
		}
		t := sort.Search(len(texts), func(k int) bool { return p.nodes[texts[k]].End > p.nodes[i].Start })
		if t < len(texts) && p.nodes[texts[t]].Start <= p.nodes[i].Start {
			found = true
		} else if !p.asked(i) {
			return false
		}
	}
	return found
}

// fixedText reports an expression that is text from the code.
func (p *jsTexts) fixedText(i int32) bool {
	switch p.nodes[i].Kind {
	case "string", "string_fragment", "escape_sequence", "number":
		return true
	case "template_string", "template_substitution", "parenthesized_expression":
		return !slices.ContainsFunc(p.kids[i], func(k int32) bool { return !p.fixedText(k) })
	case "binary_expression":
		return p.joins(i) && p.fixedText(p.field(i, "left")) && p.fixedText(p.field(i, "right"))
	case "ternary_expression":
		a, b := p.field(i, "consequence"), p.field(i, "alternative")
		return a >= 0 && b >= 0 && p.fixedText(a) && p.fixedText(b) && !p.holdsText(p.field(i, "condition"))
	case "identifier":
		return p.fixedName(i, false)
	case "call_expression":
		function := p.field(i, "function")
		return function >= 0 && p.nodes[function].Kind == "identifier" && p.fixedName(function, true) && !p.holdsText(p.field(i, "arguments"))
	}
	return false
}

// holdsQuery reports code that is no judged text and has the text of a query in it, or a value in a
// string that something else fills: what was found may be that one.
func holdsQuery(code string) bool { return strings.Contains(code, "${") || sqlText.MatchString(code) }

// holdsText reports an expression with a text that is put together: it may be another query, which
// nobody judges if this one is fixed.
func (p *jsTexts) holdsText(i int32) bool {
	if i < 0 || holdsQuery(p.text(i)) {
		return i >= 0
	}
	for k := i; int(k) < len(p.nodes) && p.nodes[k].Start < p.nodes[i].End; k++ {
		if p.nodes[k].Kind == "binary_expression" && p.joins(k) {
			return true
		}
	}
	return false
}

// joins reports a binary expression with a +.
func (p *jsTexts) joins(i int32) bool {
	left, right := p.field(i, "left"), p.field(i, "right")
	return left >= 0 && right >= 0 && strings.TrimSpace(p.src[p.nodes[left].End:p.nodes[right].Start]) == "+"
}

// jsReads are the places where a name is read and nothing else.
var jsReads = map[string]bool{
	"template_substitution": true, "arguments": true, "binary_expression": true, "ternary_expression": true, "parenthesized_expression": true,
	"return_statement": true, "member_expression": true, "unary_expression": true, "call_expression": true, "array": true, "object": true,
}

// fixedName reports whether the name at i is a const that is fixed text, or a const function that
// returns nothing else. Whatever else the file calls so has to be as well.
func (p *jsTexts) fixedName(i int32, function bool) bool {
	name := jsName{p.text(i), function}
	fixed, known := p.known[name]
	if !known {
		p.known[name] = false // while it is looked at
		fixed = true
		for _, at := range p.names[name.name] {
			if value, ok := p.constant(at); ok {
				fixed = fixed && (function && p.returnsFixed(value) || !function && p.fixedText(value))
			} else {
				fixed = fixed && jsReads[p.nodes[p.nodes[at].Parent].Kind]
			}
		}
		p.known[name] = fixed
	}
	return fixed && p.declared(i)
}

// constant returns the value that a const gets, if i is its name.
func (p *jsTexts) constant(i int32) (value int32, ok bool) {
	at := p.nodes[i].Parent
	if p.nodes[at].Kind != "variable_declarator" || p.nodes[i].Field != "name" {
		return -1, false
	}
	value = p.field(at, "value")
	return value, value >= 0 && strings.HasPrefix(p.text(p.nodes[at].Parent), "const")
}

// block returns the block that a const at i belongs to.
func (p *jsTexts) block(i int32) int32 {
	block := p.nodes[p.nodes[p.nodes[i].Parent].Parent].Parent
	if p.nodes[block].Kind == "export_statement" {
		block = p.nodes[block].Parent
	}
	return block
}

// declared reports whether a const of its name is declared around i. It may be the variable of
// another file otherwise.
func (p *jsTexts) declared(i int32) bool {
	name := p.text(i)
	blocks, known := p.blocks[name]
	if !known {
		blocks = map[int32]bool{}
		for _, at := range p.names[name] {
			if _, ok := p.constant(at); ok {
				blocks[p.block(at)] = true
			}
		}
		p.blocks[name] = blocks
	}
	for at, up := p.nodes[i].Parent, 0; at >= 0 && up < 1000; at, up = p.nodes[at].Parent, up+1 {
		if blocks[at] {
			return true
		}
	}
	return false
}

// returnsFixed reports a function that gives back nothing but fixed text.
func (p *jsTexts) returnsFixed(i int32) bool {
	body := p.field(i, "body")
	if body < 0 {
		return false
	}
	if p.nodes[body].Kind != "statement_block" {
		return p.fixedText(body)
	}
	for k := body + 1; int(k) < len(p.nodes) && p.nodes[k].Start < p.nodes[body].End; k++ {
		if p.nodes[k].Kind == "return_statement" && slices.ContainsFunc(p.kids[k], func(v int32) bool { return !p.fixedText(v) }) {
			return false
		}
	}
	return true
}

// jsQueries are methods that run their text and give none of it back.
var jsQueries = map[string]bool{"raw": true, "query": true, "execute": true, "exec": true, "prepare": true, "all": true}

// isQuery reports the call of a method that runs a query, as far as its name says.
func (p *jsTexts) isQuery(call int32) bool {
	function := p.field(call, "function")
	if function < 0 {
		return false
	}
	name := p.field(function, "property")
	return name >= 0 && jsQueries[p.text(name)]
}

// runs returns the query that gets i as an argument of its own, if need be with text around it; -1 for none.
func (p *jsTexts) runs(i int32) int32 {
	for up := 0; up < 100; up++ {
		switch at := p.nodes[i].Parent; p.nodes[at].Kind {
		case "parenthesized_expression", "template_substitution", "template_string", "binary_expression", "await_expression":
			i = at
			continue
		case "arguments":
			call := p.nodes[at].Parent
			if !p.isQuery(call) {
				return -1
			}
			return call
		default:
			return -1
		}
	}
	return -1
}

// queried reports a text that a query gets as it is: what is judged has to be all that the
// database gets. What a query returns is no text, so if a query gets that, it was none.
func (p *jsTexts) queried(i int32) bool {
	for p.nodes[p.nodes[i].Parent].Kind == "parenthesized_expression" {
		i = p.nodes[i].Parent
	}
	call := p.runs(i)
	if call < 0 || p.nodes[p.nodes[i].Parent].Kind != "arguments" {
		return false
	}
	return p.isDropped(call)
}

// isDropped reports a query whose result goes to a place that is known to make no text of it: nothing
// takes it, it is returned or tested, or it is all that variables are set to which no query gets.
// Anywhere else the method may have made a text and run none, whatever its name.
func (p *jsTexts) isDropped(value int32) bool {
	at := p.nodes[value].Parent
	for up := 0; up < 100 && (p.nodes[at].Kind == "await_expression" || p.nodes[at].Kind == "parenthesized_expression"); up++ {
		value, at = at, p.nodes[at].Parent
	}
	switch p.nodes[at].Kind {
	case "expression_statement":
		return true
	case "return_statement", "arrow_function":
		return !p.closure[at]
	case "if_statement", "while_statement", "do_statement", "ternary_expression":
		return p.nodes[value].Field == "condition"
	case "unary_expression":
		return strings.HasPrefix(p.text(at), "!")
	case "binary_expression":
		return jsCompares[strings.Trim(p.src[p.nodes[p.kids[at][0]].End:p.nodes[p.kids[at][1]].Start], " \t\r\n")]
	case "variable_declarator":
		return p.setsOthers(p.kids[at][0])
	case "assignment_expression":
		return p.nodes[value].Field == "right" && p.nodes[p.nodes[at].Parent].Kind == "expression_statement" && p.setsOthers(p.kids[at][0])
	}
	return false
}

var jsCompares = map[string]bool{"==": true, "===": true, "!=": true, "!==": true, "<": true, "<=": true, ">": true, ">=": true}

// setsOthers reports a left side of nothing but variables that no query gets.
func (p *jsTexts) setsOthers(left int32) bool {
	for i := left; int(i) < len(p.nodes) && p.nodes[i].Start < p.nodes[left].End; i++ {
		switch p.nodes[i].Kind {
		case "member_expression", "subscript_expression":
			return false
		case "identifier", "shorthand_property_identifier_pattern":
			if p.isRun(p.text(i)) {
				return false
			}
		}
	}
	return true
}

// isRun reports a name that a query gets somewhere in the file.
func (p *jsTexts) isRun(name string) bool {
	given, known := p.given[name]
	if !known {
		given = slices.ContainsFunc(p.names[name], func(at int32) bool { return p.runs(at) >= 0 })
		p.given[name] = given
	}
	return given
}
