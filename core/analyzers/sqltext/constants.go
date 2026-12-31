package sqltext

import (
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/nox-hq/nox/core/lexctx"
	"github.com/nox-hq/nox/core/taint/engine"
	"github.com/nox-hq/nox/core/treesitter"
)

// textProof says for one file which names can only be text from the code: constants that are
// declared once, whose name stands for nothing else in the file (#1467). Go has its own, in
// Python a name in capitals counts as one, and in PHP a constant is not taken for a value.
type textProof struct {
	src      string
	lang     lexctx.Lang
	nodes    []treesitter.Node
	children [][]int32
	class    []int32 // the innermost class around each node, -1 outside of all
	names    map[string]textName
	joined   map[string]bool // what joinsLater found for a name
}

// textName is a name with the places it stands at, the first declares it. value is what it is
// set to, -1 if it is not a constant or stands for something else somewhere.
type textName struct {
	value int32
	at    []int32
}

func readTextConstants(path, src string, lang lexctx.Lang) *textProof {
	if lang == lexctx.LangPython || lang == lexctx.LangGo || lang == lexctx.LangPHP {
		return nil
	}
	tree := engine.FileSyntaxTree(path, lang, []byte(src))
	if tree == nil || tree.HasError() || lang == lexctx.LangJava && strings.Contains(src, `\u`) {
		return nil
	}
	p := &textProof{src, lang, tree.Nodes, make([][]int32, len(tree.Nodes)), make([]int32, len(tree.Nodes)), map[string]textName{}, map[string]bool{}}
	for i, n := range p.nodes { // a node comes before what it holds
		p.class[i] = -1
		if classKinds[n.Kind] {
			p.class[i] = int32(i)
		} else if n.Parent >= 0 {
			p.class[i] = p.class[n.Parent]
		}
		if n.Parent >= 0 && !n.Extra {
			p.children[n.Parent] = append(p.children[n.Parent], int32(i))
		}
	}
	// A name's first occurrence must declare it. Every later occurrence must read it.
	for i, n := range p.nodes {
		switch n.Kind {
		case "with_statement":
			if lang == lexctx.LangJavaScript {
				return nil
			}
		case "lambda_literal", "delegation_specifiers":
			return nil // in Kotlin, a name may be the receiver's or the parent's
		case ".":
			if p.kind(n.Parent) == "function_declaration" || p.kind(n.Parent) == "property_declaration" {
				return nil // Kotlin extension receiver
			}
		case "identifier", "constant", "property_identifier", "shorthand_property_identifier",
			"shorthand_property_identifier_pattern", "implicit_parameter", "type_identifier":
			word := p.text(int32(i))
			if ambiguousTextName.MatchString(word) {
				return nil
			}
			b := p.names[word]
			b.at = append(b.at, int32(i))
			if len(b.at) == 1 {
				b.value = p.declaration(int32(i))
			} else if b.value >= 0 && !p.readsName(int32(i), b.at[0]) {
				b.value = -1
			}
			p.names[word] = b
		}
	}
	return p
}

var ambiguousTextName = regexp.MustCompile(`[^\x00-\x7f]|[\\@` + "`" + `]|^(?:eval|const_set|remove_const|autoload|class_eval|module_eval|instance_eval)$`)

func (p *textProof) kind(i int32) string {
	if i < 0 {
		return ""
	}
	return p.nodes[i].Kind
}

func (p *textProof) text(i int32) string {
	n := &p.nodes[i]
	return p.src[n.Start:n.End]
}

func (p *textProof) first(i int32) int32 {
	kids := p.children[i]
	if at := slices.IndexFunc(kids, func(child int32) bool { return p.nodes[child].Named }); at >= 0 {
		return kids[at]
	}
	return -1
}

func (p *textProof) has(i int32, kind string) bool {
	return i >= 0 && slices.ContainsFunc(p.children[i], func(child int32) bool { return p.kind(child) == kind })
}

func (p *textProof) afterEquals(i int32) int32 {
	kids := p.children[i]
	if at := slices.IndexFunc(kids, func(child int32) bool { return p.kind(child) == "=" }) + 1; at > 0 && at < len(kids) {
		return kids[at]
	}
	return -1
}

func (p *textProof) declaration(i int32) int32 {
	parent := p.nodes[i].Parent
	outer := p.nodes[parent].Parent
	switch {
	case p.kind(parent) == "variable_declarator" && p.first(parent) == i:
		mods := p.first(outer)
		switch {
		case p.lang == lexctx.LangJavaScript && p.kind(p.children[outer][0]) == "const",
			p.lang == lexctx.LangJava && p.kind(mods) == "modifiers" && p.has(mods, "static") && p.has(mods, "final"),
			p.lang == lexctx.LangCSharp && slices.ContainsFunc(p.children[p.nodes[outer].Parent], func(child int32) bool {
				return p.kind(child) == "modifier" && p.text(child) == "const"
			}):
			return p.afterEquals(parent)
		}
	case p.lang == lexctx.LangKotlin && p.kind(parent) == "variable_declaration" && p.first(parent) == i:
		if p.kind(outer) == "property_declaration" && p.has(outer, "val") && !p.has(outer, "getter") &&
			(p.kind(p.nodes[outer].Parent) == "source_file" || slices.Contains(strings.Fields(p.text(p.first(outer))), "const")) {
			return p.afterEquals(outer)
		}
	case p.kind(parent) == "assignment" && p.nodes[i].Field == "left":
		if p.kind(i) == "constant" && p.kind(outer) == "program" { // Ruby
			return p.afterEquals(parent)
		}
	}
	return -1
}

func (p *textProof) readsName(i, decl int32) bool {
	body := p.nodes[p.nodes[p.nodes[decl].Parent].Parent].Parent
	if p.lang == lexctx.LangCSharp {
		body = p.nodes[body].Parent
	}
	// A class may take a name from its parent, unless it has it itself. Kotlin files with a
	// parent are not read at all.
	if p.lang != lexctx.LangJavaScript && p.lang != lexctx.LangKotlin && p.class[i] != p.class[decl] {
		return false
	}
	if body >= 0 && p.kind(body) != "global_statement" && (p.nodes[i].Start < p.nodes[body].Start || p.nodes[i].End > p.nodes[body].End) {
		return false
	}
	parent := p.nodes[i].Parent
	switch p.kind(parent) {
	case "binary_expression", "binary_operator", "binary":
		return p.join(parent)
	case "interpolation", "template_substitution", "argument_list", "arguments", "argument", "value_argument", "value_arguments":
		return p.lang != lexctx.LangRuby || p.kind(parent) == "interpolation"
	}
	// A second constant can use the first as its entire initializer.
	left := p.first(parent)
	if left >= 0 && p.kind(left) == "variable_declaration" {
		left = p.first(left)
	}
	return left >= 0 && left != i && p.lang != lexctx.LangRuby && p.declaration(left) == i
}

// classKinds are the nodes whose members have names of their own.
var classKinds = map[string]bool{
	"class_body": true, "interface_body": true, "enum_body": true, "record_declaration": true, "class_declaration": true,
	"struct_declaration": true, "interface_declaration": true, "anonymous_class": true, "object_declaration": true,
	"companion_object": true, "class": true, "module": true, "singleton_class": true,
}

func (p *textProof) join(i int32) bool {
	return p.has(i, "+")
}

func (p *textProof) fixed(i int32, depth int, budget *int) bool {
	if i <= 0 || depth == 0 || *budget == 0 {
		return false
	}
	*budget--
	switch p.kind(i) {
	case "argument", "value_argument":
		child := p.first(i)
		return child >= 0 && p.nodes[child].Start == p.nodes[i].Start && p.nodes[child].End == p.nodes[i].End && p.fixed(child, depth-1, budget)
	case "identifier", "constant":
		return p.fixed(p.names[p.text(i)].value, depth-1, budget)
	case "binary_expression", "binary_operator", "binary":
		if !p.join(i) {
			return false
		}
	case "string", "string_literal", "template_string", "interpolated_string_expression",
		"interpolation", "template_substitution", "parenthesized_expression", "parenthesized_statements":
	case "string_content", "string_fragment":
		return p.lang != lexctx.LangKotlin || !strings.Contains(p.text(i), "$")
	case "string_start":
		return !strings.ContainsAny(strings.ToLower(p.text(i)), "bt")
	case "string_end", "escape_sequence", "string_literal_content", "interpolation_start", "interpolation_brace",
		"string_text", "interpolated_string_text", "verbatim_string_literal", "raw_string_literal":
		return true
	default:
		return false
	}
	for _, child := range p.children[i] {
		if p.nodes[child].Named && !p.fixed(child, depth-1, budget) {
			return false
		}
	}
	return true
}

// queryHead is the end of a text up to the bracket of a call that runs a query: Query<Item>(
var queryHead = regexp.MustCompile(strings.TrimSuffix(sink.String(), `[(<]`) + `(?:<[^()]*>\s*)?\($`)
var queryMarker = regexp.MustCompile(sqlText.String() + `|\${`)

func (p *textProof) onlyQueryText(from, to int, vals []string) bool {
	if p == nil {
		return false
	}
	m := queryMarker.FindStringIndex(p.src[from:to])
	if m == nil {
		return false
	}
	at := from + m[0]
	i := int32(sort.Search(len(p.nodes), func(j int) bool { return int(p.nodes[j].Start) > at }) - 1)
	for i > 0 {
		parent := p.kind(p.nodes[i].Parent)
		if int(p.nodes[i].End) > at && (parent == "arguments" || parent == "argument_list" || parent == "value_arguments") {
			break
		}
		i = p.nodes[i].Parent
	}
	if i <= 0 {
		return false
	}
	parent := p.nodes[i].Parent
	call := &p.nodes[p.nodes[parent].Parent]
	arg := &p.nodes[i]
	open := p.nodes[parent].Start
	if p.first(parent) != i || int(arg.Start) < from || int(call.End) > to || from+m[1] > int(arg.End) ||
		queryMarker.MatchString(p.src[arg.End:to]) || !queryHead.MatchString(p.src[max(int(call.Start), int(open)-80):open+1]) ||
		!p.separateResult(p.nodes[parent].Parent) {
		return false
	}

	budget := 256
	for _, name := range vals {
		if !p.fixed(p.names[name].value, 32, &budget) {
			return false
		}
	}
	return p.fixed(i, 32, &budget)
}

// separateResult reports whether nothing puts together a query from what a call gives back, as
// one could from the part of a query a builder returns.
func (p *textProof) separateResult(i int32) bool {
	for {
		parent := p.nodes[i].Parent
		switch p.kind(parent) {
		case "await_expression", "parenthesized_expression", "non_null_expression":
		case "member_expression", "member_access_expression", "navigation_expression", "field_access", "method_invocation", "invocation_expression", "call_expression":
			// What is called on it: rows.ToList(), but not builder.where(x).
			if args := p.arguments(parent); args >= 0 && p.first(args) >= 0 {
				return false
			}
		case "argument", "value_argument":
		case "arguments", "argument_list", "value_arguments":
			return !p.runsQuery(parent) // toItems(db.query(…))
		case "expression_statement", "return_statement", "return_expression", "program", "block", "source_file", "function_body", "body_statement", "statements", "arrow_expression_clause", "arrow_function",
			"foreach_statement", "enhanced_for_statement", "for_statement", "for_in_statement", "yield_statement":
			return true
		case "property_declaration", "variable_declarator", "resource", "assignment_expression", "assignment":
			return !p.joinsLater(parent)
		default:
			return false
		}
		i = parent
	}
}

func (p *textProof) arguments(call int32) int32 {
	kids := p.children[call]
	if at := slices.IndexFunc(kids, func(k int32) bool {
		kind := p.kind(k)
		return kind == "arguments" || kind == "argument_list" || kind == "value_arguments"
	}); at >= 0 {
		return kids[at]
	}
	return -1
}

// runsQuery reports whether the arguments at i are those of a call that runs or builds a query.
func (p *textProof) runsQuery(i int32) bool {
	open := int(p.nodes[i].Start)
	return queryHead.MatchString(p.src[max(0, open-80) : open+1])
}

// joinsLater reports whether the variable declared at i is joined to a text or goes to a query.
func (p *textProof) joinsLater(i int32) bool {
	target := p.first(i)
	for _, k := range p.children[i] {
		if p.kind(k) == "variable_declaration" { // Kotlin
			target = p.first(k)
		} else if p.kind(i) == "resource" && p.nodes[k].Field == "name" { // Java
			target = k
		}
	}
	if target < 0 || p.kind(target) != "identifier" {
		return p.kind(target) != "object_pattern" && p.kind(target) != "array_pattern"
	}
	name := p.text(target)
	joined, known := p.joined[name]
	if !known {
		joined = p.nameJoined(name)
		p.joined[name] = joined
	}
	return joined
}

func (p *textProof) nameJoined(name string) bool {
	for _, at := range p.names[name].at {
		for q, steps := p.nodes[at].Parent, 0; q >= 0; q, steps = p.nodes[q].Parent, steps+1 {
			kind := p.kind(q)
			if steps == 50 || kind == "interpolation" || kind == "template_substitution" || strings.HasPrefix(kind, "binary") && p.join(q) {
				return true
			}
			if (kind == "arguments" || kind == "argument_list" || kind == "value_arguments") && p.runsQuery(q) {
				return true
			}
			if strings.HasSuffix(kind, "statement") || kind == "block" || kind == "variable_declarator" || kind == "property_declaration" {
				break
			}
		}
	}
	return false
}
