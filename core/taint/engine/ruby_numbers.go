package engine

import (
	"regexp"
	"strings"

	"github.com/nox-hq/nox/core/internal/workcount"
	"github.com/nox-hq/nox/core/lexctx"
	"github.com/nox-hq/nox/core/taint"
	"github.com/nox-hq/nox/core/treesitter"
)

// Numbers in the text of a Ruby query hold no SQL (#1611):
//
//	n = v.to_i
//	ids = v.map(&:to_i)
//	Item.find_by_sql("… a = #{n} AND b IN (#{ids.join(", ")})")
//
// A local counts if every place in its method that sets it gives it that, whatever the order, and
// every other place is known to leave it what it is. In doubt it counts as before.

// rubyKind is what a local only ever is.
type rubyKind int

const (
	rubyOther    rubyKind = iota
	rubyNumber            // nothing changes a number in place
	rubyNumbers           // a list, which its methods can change
	rubyNumberIn          // the text of such a list, which its methods can change, too
)

var (
	// makesNumbers is worth a look at the whole file.
	makesNumbers = regexp.MustCompile(`\bto_[if]\b|\b(?:Integer|Float)\b`)
	// setsUnseen are ways to set a local that the tree does not show as one; see matchSets, too.
	setsUnseen = regexp.MustCompile(`\b(?:binding|eval|instance_eval|class_eval|module_eval|local_variable_set)\b`)
	// numberMethods are the methods this leans on. A file that gives one a meaning is left as it was.
	numberMethods = map[string]bool{"to_i": true, "to_f": true, "Integer": true, "Float": true, "map": true, "collect": true, "join": true}
	// listReads are the methods that leave a list alone and hand it to nobody.
	listReads = map[string]bool{"join": true, "size": true, "length": true, "empty?": true}
	// numberReads are the places where a name is read and not set.
	numberReads = map[string]bool{
		"argument_list": true, "interpolation": true, "pair": true, "binary": true, "unary": true, "conditional": true, "range": true,
		"if": true, "unless": true, "if_modifier": true, "unless_modifier": true, "then": true, "else": true, "body_statement": true,
		"block_body": true, "array": true, "parenthesized_statements": true,
	}
	// rubyScopes have locals of their own.
	rubyScopes = map[string]bool{"method": true, "singleton_method": true, "class": true, "singleton_class": true, "module": true, "block": true, "do_block": true, "lambda": true}
	// numberList is what stands in #{}: a plain chain that ends in a list of numbers, joined by a text.
	numberList = regexp.MustCompile(`^\s*@?\w+(?:\.\w+[?!]?|\[[^\[\]{}()#]*\]|\([^()#{}]*\))*\.(?:map|collect)\s*` +
		`(?:\(\s*&:to_[if]\s*\)|\{\s*\|\s*(\w+)\s*\|\s*(?:(\w+)\.to_[if]|(?:Integer|Float)\(\s*(\w+)\s*\))\s*\})` +
		`\.join\(\s*(?:"[^"#\\]*"|'[^'\\]*')\s*\)\s*$`)
)

// rubyTree reads the locals of a file.
type rubyTree struct {
	src    string
	nodes  []treesitter.Node
	kids   [][]int32 // named ones without the comments
	scope  []int32   // the nearest of rubyScopes, or the file
	method []int32   // the nearest method; -1 outside
}

func (r *rubyTree) text(i int32) string { return r.src[r.nodes[i].Start:r.nodes[i].End] }

// field returns the named child of i in a field; -1 if there is none.
func (r *rubyTree) field(i int32, name string) int32 {
	for _, k := range r.kids[i][:min(len(r.kids[i]), 4)] {
		if r.nodes[k].Field == name {
			return k
		}
	}
	return -1
}

// attachRubyNumbers notes where the locals of a file are set to numbers and nothing else.
func attachRubyNumbers(units []taint.Unit, content []byte) {
	if !makesNumbers.Match(content) {
		return
	}
	tree := FileSyntaxTree("", lexctx.LangRuby, content)
	if tree == nil {
		return
	}
	workcount.Add(workcount.UseScan, len(tree.Nodes))
	r := &rubyTree{src: string(content), nodes: tree.Nodes, kids: make([][]int32, len(tree.Nodes)), scope: make([]int32, len(tree.Nodes)), method: make([]int32, len(tree.Nodes))}
	if !r.index() {
		return
	}
	var at map[taint.NameAt]bool
	if !setsUnseen.Match(content) && !matchSets.Match(content) {
		at = r.numbersSet()
	}
	for i := range units {
		units[i].RubyNumbers, units[i].NumberSet = true, at
	}
}

// index fills the tree's tables; false if the file gives a method of numberMethods a meaning.
func (r *rubyTree) index() bool {
	for i := range r.nodes {
		n := &r.nodes[i]
		if n.Parent < 0 {
			r.method[i] = -1
			continue
		}
		parent := &r.nodes[n.Parent]
		r.scope[i], r.method[i] = r.scope[n.Parent], r.method[n.Parent]
		if rubyScopes[parent.Kind] {
			r.scope[i] = n.Parent
		}
		if parent.Kind == "method" || parent.Kind == "singleton_method" {
			r.method[i] = n.Parent
		}
		if !n.Named || n.Extra {
			continue
		}
		r.kids[n.Parent] = append(r.kids[n.Parent], int32(i))
		switch name := strings.Trim(r.text(int32(i)), `:"'`); {
		case !numberMethods[name]:
		case n.Field == "name" && (parent.Kind == "method" || parent.Kind == "singleton_method" || parent.Kind == "alias"), // def to_i, alias to_i to_s
			(n.Kind == "simple_symbol" || n.Kind == "string") && parent.Kind == "argument_list": // define_method(:to_i)
			return false
		}
	}
	return true
}

// rubyLocal is a name in a method.
type rubyLocal struct {
	method int32
	name   string
}

// numbersSet returns the lines on which a local is set that only ever is a number, or numbers.
func (r *rubyTree) numbersSet() map[taint.NameAt]bool {
	kinds, sets := map[rubyLocal]rubyKind{}, map[rubyLocal][]int{} // the lines
	other, fields := map[rubyLocal]bool{}, map[string]bool{}
	line, counted := 1, uint32(0)
	for i := range r.nodes {
		at := int32(i)
		switch r.nodes[i].Kind {
		case "instance_variable", "class_variable", "global_variable":
			fields[strings.TrimLeft(r.text(at), "@$")] = true // the engine takes @n for n
		case "hash_key_symbol":
			if r.nodes[r.nodes[i].Parent].Kind == "keyword_pattern" {
				other[rubyLocal{r.method[i], r.text(at)}] = true // in { n: }
			}
		case "identifier":
			local := rubyLocal{r.method[i], r.text(at)}
			parent := r.nodes[i].Parent
			if r.nodes[parent].Kind != "assignment" || r.nodes[i].Field != "left" {
				continue
			}
			kind := rubyOther
			if right := r.field(parent, "right"); right >= 0 && r.scope[i] == local.method {
				kind = r.kindOf(right)
			}
			if before, known := kinds[local]; known && before != kind {
				kind = rubyOther
			}
			kinds[local] = kind
			line += strings.Count(r.src[counted:r.nodes[i].Start], "\n") // a node comes before those behind it
			counted = r.nodes[i].Start
			sets[local] = append(sets[local], line)
		}
	}
	for i := range r.nodes {
		if r.nodes[i].Kind != "identifier" {
			continue
		}
		local := rubyLocal{r.method[i], r.text(int32(i))}
		if kind := kinds[local]; kind != rubyOther && !r.leaves(int32(i), kind) {
			other[local] = true
		}
	}
	out := map[taint.NameAt]bool{}
	for local, lines := range sets {
		ok := kinds[local] != rubyOther && !other[local] && !fields[local.name]
		for _, line := range lines {
			at := taint.NameAt{Name: local.name, Line: line}
			before, known := out[at]
			out[at] = ok && (!known || before) // two methods may stand on one line
		}
	}
	return out
}

// leaves reports a place of a local that sets it, which is judged elsewhere, or leaves it what it is.
func (r *rubyTree) leaves(i int32, kind rubyKind) bool {
	n := &r.nodes[i]
	parent := &r.nodes[n.Parent]
	if parent.Kind == "assignment" && n.Field == "left" {
		return true
	}
	receiver := parent.Kind == "call" && n.Field == "receiver"
	switch kind {
	case rubyNumber:
		return receiver || numberReads[parent.Kind] || (parent.Kind == "assignment" || parent.Kind == "operator_assignment") && n.Field == "right"
	case rubyNumbers:
		method := r.field(n.Parent, "method")
		return receiver && method >= 0 && listReads[r.text(method)] && r.field(n.Parent, "block") < 0
	case rubyNumberIn:
		return parent.Kind == "interpolation"
	}
	return false
}

// kindOf says what an expression gives.
func (r *rubyTree) kindOf(i int32) rubyKind {
	if r.nodes[i].Kind != "call" {
		return rubyOther
	}
	receiver, method, args, block := r.field(i, "receiver"), r.field(i, "method"), r.field(i, "arguments"), r.field(i, "block")
	if method < 0 {
		return rubyOther
	}
	switch name := r.text(method); name {
	case "to_i", "to_f":
		if receiver >= 0 && block < 0 {
			return rubyNumber
		}
	case "Integer", "Float":
		if receiver < 0 && block < 0 && args >= 0 {
			return rubyNumber
		}
	case "map", "collect":
		if receiver >= 0 && (block >= 0) != (args >= 0) && (r.mapsBySymbol(args) || r.mapsByBlock(block)) {
			return rubyNumbers
		}
	case "join":
		if receiver >= 0 && args >= 0 && len(r.kids[args]) == 1 && r.plainText(r.kids[args][0]) && r.kindOf(receiver) == rubyNumbers {
			return rubyNumberIn
		}
	}
	return rubyOther
}

// mapsBySymbol reports (&:to_i).
func (r *rubyTree) mapsBySymbol(args int32) bool {
	if args < 0 || len(r.kids[args]) != 1 || r.nodes[r.kids[args][0]].Kind != "block_argument" {
		return false
	}
	of := r.kids[r.kids[args][0]]
	return len(of) == 1 && (r.text(of[0]) == ":to_i" || r.text(of[0]) == ":to_f")
}

// mapsByBlock reports { |x| x.to_i } and { |x| Integer(x) }: one statement, which makes a number.
func (r *rubyTree) mapsByBlock(block int32) bool {
	if block < 0 {
		return false
	}
	body := r.field(block, "body")
	return body >= 0 && len(r.kids[body]) == 1 && r.kindOf(r.kids[body][0]) == rubyNumber
}

// plainText reports a text that is written out.
func (r *rubyTree) plainText(i int32) bool {
	if r.nodes[i].Kind != "string" {
		return false
	}
	for _, k := range r.kids[i] {
		if r.nodes[k].Kind != "string_content" {
			return false
		}
	}
	return true
}

// joinsNumbers reports what stands in #{} if it is a list of numbers, joined by a text.
func joinsNumbers(code string) bool {
	m := numberList.FindStringSubmatch(code)
	return len(m) == 4 && (m[1] == "" || m[1] == m[2]+m[3])
}
