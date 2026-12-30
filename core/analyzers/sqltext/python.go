package sqltext

import (
	"slices"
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
	src     string
	nodes   []treesitter.Node
	kids    [][]int32          // named ones without the comments
	names   map[string][]int32 // the identifiers, in order
	scope   []int32            // the function or class whose body holds each, or else the file
	fixed   map[pyName]bool
	run     map[pyName]bool // see onlyRun
	toRun   map[string]bool // the names that a query gets
	ownDict bool            // the file may have a dict that is not the one of the language
	around  map[int32]bool  // see fixedWhole
	whole   map[int32]bool  // the texts that were judged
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
	p := &pyTexts{src: src, nodes: tree.Nodes, kids: make([][]int32, len(tree.Nodes)), names: map[string][]int32{}, scope: make([]int32, len(tree.Nodes)), fixed: map[pyName]bool{}, run: map[pyName]bool{}, toRun: map[string]bool{}, around: map[int32]bool{}, whole: map[int32]bool{}}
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
		p.ownDict = p.ownDict || n.Kind == "wildcard_import"
	}
	p.ownDict = p.ownDict || slices.ContainsFunc(p.names["dict"], func(i int32) bool {
		switch at := p.nodes[i].Parent; p.nodes[at].Kind {
		case "call", "type", "generic_type", "argument_list": // only these are sure to read it
			return false
		}
		return true
	})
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
				p.whole[whole] = whole != i && p.fixedText(whole, "") && p.queried(whole)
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

// pyQueries run their text and give none of it back. pyLog doesn't either.
var (
	pyQueries = map[string]bool{"execute": true, "executemany": true, "executescript": true, "query": true, "raw": true}
	pyLog     = map[string]bool{"print": true, "log": true, "debug": true, "info": true, "warning": true, "error": true}
)

// given returns the call that has the text i as an argument of its own, and the last part of its name.
func (p *pyTexts) given(i int32) (call int32, name string) {
	args := p.nodes[i].Parent
	if call = p.nodes[args].Parent; p.nodes[args].Kind != "argument_list" || p.nodes[call].Kind != "call" {
		return -1, ""
	}
	if name = p.called(call); name == "" {
		return -1, ""
	}
	return call, name
}

// called returns the last name of what a call calls; "" if it has none.
func (p *pyTexts) called(call int32) string {
	if len(p.kids[call]) == 0 {
		return ""
	}
	function := p.kids[call][0]
	if of := p.kids[function]; p.nodes[function].Kind == "attribute" && len(of) == 2 {
		function = of[1]
	} else if p.nodes[function].Kind != "identifier" {
		return ""
	}
	return p.text(function)
}

// queried reports a text that a query gets as it is, at once or by way of a variable: what is
// judged has to be all that the database gets.
func (p *pyTexts) queried(whole int32) bool {
	if p.toQuery(whole) {
		return true
	}
	at := p.nodes[whole].Parent
	if p.nodes[at].Kind != "assignment" || p.nodes[whole].Field != "right" || p.nodes[p.kids[at][0]].Kind != "identifier" {
		return false
	}
	return p.onlyRun(p.kids[at][0])
}

func (p *pyTexts) toQuery(i int32) bool {
	call, name := p.given(i)
	if call < 0 || !pyQueries[name] || p.nodes[p.kids[call][0]].Kind != "attribute" {
		return false
	}
	return p.isDropped(call)
}

// pyRows are methods of a cursor, which has run its query. A text has none of them.
var pyRows = map[string]bool{"fetchone": true, "fetchall": true, "fetchmany": true}

// isDropped reports a query whose result goes to a place that is known to make no text of it: nothing
// takes it, it is returned or tested, or it is all that variables are set to which no query gets.
// Anywhere else the method may have made a text and run none, whatever its name.
func (p *pyTexts) isDropped(value int32) bool {
	at := p.nodes[value].Parent
	for up := 0; up < 100 && (p.nodes[at].Kind == "await" || p.nodes[at].Kind == "parenthesized_expression"); up++ {
		value, at = at, p.nodes[at].Parent
	}
	switch p.nodes[at].Kind {
	case "attribute":
		return pyRows[p.text(p.kids[at][1])] && p.nodes[p.nodes[at].Parent].Kind == "call"
	case "argument_list":
		return !p.ownDict && p.text(p.kids[p.nodes[at].Parent][0]) == "dict"
	case "expression_statement", "return_statement", "not_operator", "comparison_operator", "if_statement", "elif_clause", "while_statement":
		return true
	case "assignment":
		return p.nodes[value].Field == "right" && p.nodes[p.nodes[at].Parent].Kind == "expression_statement" && p.setsOthers(p.kids[at][0])
	}
	return false
}

// setsOthers reports a left side of nothing but variables that no query gets.
func (p *pyTexts) setsOthers(left int32) bool {
	for i := left; int(i) < len(p.nodes) && p.nodes[i].Start < p.nodes[left].End; i++ {
		switch p.nodes[i].Kind {
		case "attribute", "subscript":
			return false
		case "identifier":
			if p.isRun(p.text(i)) {
				return false
			}
		}
	}
	return true
}

// isRun reports a name that a query gets somewhere in the file.
func (p *pyTexts) isRun(name string) bool {
	given, known := p.toRun[name]
	if !known {
		given = slices.ContainsFunc(p.names[name], func(at int32) bool {
			for up := 0; up < 100 && pyJoins[p.nodes[p.nodes[at].Parent].Kind]; up++ {
				at = p.nodes[at].Parent
			}
			return p.runs(at)
		})
		p.toRun[name] = given
	}
	return given
}

// runs reports what a call gets that has the name of a query.
func (p *pyTexts) runs(i int32) bool {
	call, name := p.given(i)
	return call >= 0 && pyQueries[name]
}

// onlyRun reports a name that only ever is a text of fixed parts, and that nothing but queries get:
// not a function that may give it back with something added, a list, or another name.
func (p *pyTexts) onlyRun(i int32) bool {
	if !p.fixedName(i) {
		return false
	}
	name := pyName{p.scope[i], p.text(i)}
	if known, ok := p.run[name]; ok {
		return known
	}
	p.run[name] = false
	last := int32(-1)
	for _, at := range p.within(name.name, int(p.nodes[name.fn].Start), int(p.nodes[name.fn].End)) {
		if kind := p.nodes[p.nodes[at].Parent].Kind; p.nodes[at].Field == "left" && (kind == "assignment" || kind == "augmented_assignment") {
			continue
		}
		whole := at
		for up := 0; pyJoins[p.nodes[p.nodes[whole].Parent].Kind]; up++ {
			if whole = p.nodes[whole].Parent; up == 100 {
				return false
			}
		}
		if whole == last {
			continue // it holds the name more than once
		}
		last = whole
		parent := p.nodes[whole].Parent
		again := (p.nodes[parent].Kind == "assignment" || p.nodes[parent].Kind == "augmented_assignment") && p.nodes[whole].Field == "right" && p.text(p.kids[parent][0]) == name.name
		call, called := p.given(whole)
		logged := call >= 0 && pyLog[called] && p.nodes[p.nodes[call].Parent].Kind == "expression_statement"
		if !p.fixedWhole(whole) || !p.toQuery(whole) && !again && !logged && p.nodes[parent].Kind != "comparison_operator" && p.nodes[parent].Kind != "if_statement" {
			return false
		}
	}
	p.run[name] = true
	return true
}

// fixedWhole is fixedText of a text around names that only ever are fixed. Many may share one.
func (p *pyTexts) fixedWhole(i int32) bool {
	yes, known := p.around[i]
	if !known {
		yes = p.fixedText(i, "")
		p.around[i] = yes
	}
	return yes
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

// offsets returns the first byte of each line, and the end of the text.
func offsets(text string) []int {
	out := []int{0}
	for i := strings.IndexByte(text, '\n'); i >= 0; {
		out = append(out, out[len(out)-1]+i+1)
		i = strings.IndexByte(text[out[len(out)-1]:], '\n')
	}
	return append(out, len(text))
}
