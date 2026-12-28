package shellcmd

import (
	"cmp"
	"regexp"
	"slices"
	"strings"

	"github.com/nox-hq/nox/core/lexctx"
	"github.com/nox-hq/nox/core/taint/engine"
	"github.com/nox-hq/nox/core/treesitter"
)

// Options that a file keeps in a variable (#1554):
//
//	const options = { shell: true };
//	spawn('ls ' + x, [], options);
//
// Which value a name has at a call is read from the syntax tree. It counts only where it
// is plain: an object or a dict written out, in the last assignment before the call, in a
// block around the call. Anything else says nothing about the shell, as before. What another
// function, or the object under another name, does to it is not followed: a shell that was
// on stays on.

// maxLookups bounds the names looked at for one file, and the steps from each up its tree.
const maxLookups = 5_000_000

type outerName struct {
	function int32
	name     string
}

type optionNames struct {
	text   string
	nodes  []treesitter.Node
	kids   [][]int32
	names  map[string][]int32 // in the order of the file
	left   int
	python bool
	uses   map[int32]use // what is known about a name so far
	// outer are the names that a Python function takes from outside.
	outer map[outerName]bool
	found map[outerName]*nameSets // see setsIn
}

// newOptionNames reads a file; its lookups find nothing when it does not parse.
func newOptionNames(path string, lang lexctx.Lang, text string) *optionNames {
	o := &optionNames{text: text, left: maxLookups, names: map[string][]int32{}, uses: map[int32]use{}, outer: map[outerName]bool{}, found: map[outerName]*nameSets{}, python: lang == lexctx.LangPython}
	if !strings.Contains(text, "shell") {
		return o // no options say anything about it
	}
	tree := engine.SyntaxTree(path, lang, []byte(text))
	if tree == nil {
		return o
	}
	o.nodes, o.kids = tree.Nodes, make([][]int32, len(tree.Nodes))
	for i := range o.nodes {
		n := &o.nodes[i]
		if i > 0 && n.Named && !n.Extra {
			o.kids[n.Parent] = append(o.kids[n.Parent], int32(i))
		}
		switch n.Kind {
		case "identifier", "shorthand_property_identifier", "shorthand_property_identifier_pattern":
			name := text[n.Start:n.End]
			o.names[name] = append(o.names[name], int32(i))
			if k := o.kind(n.Parent); k == "global_statement" || k == "nonlocal_statement" {
				o.outer[outerName{o.function(int32(i)), name}] = true
			}
		}
	}
	return o
}

func (o *optionNames) kind(i int32) string {
	if i < 0 {
		return ""
	}
	return o.nodes[i].Kind
}

// parent is the node around i. Every step up counts, so that no nesting makes a file slow.
func (o *optionNames) parent(i int32) int32 {
	o.left--
	if i <= 0 {
		return -1
	}
	return o.nodes[i].Parent
}

func (o *optionNames) child(i int32, field string) int32 {
	for _, k := range o.kids[i] {
		if o.nodes[k].Field == field {
			return k
		}
	}
	return -1
}

func (o *optionNames) holds(i int32, at uint32) bool {
	return o.nodes[i].Start <= at && at < o.nodes[i].End
}

var functions = map[string]bool{
	"function_declaration": true, "function_expression": true, "generator_function": true, "generator_function_declaration": true,
	"arrow_function": true, "method_definition": true, "function_definition": true, "lambda": true,
}

func (o *optionNames) sets(i int32) bool {
	k := o.kind(i)
	return k == "variable_declarator" || k == "assignment" || k == "assignment_expression"
}

// function is the function that i belongs to, 0 for none. Its own name does not.
func (o *optionNames) function(i int32) int32 {
	field := o.nodes[i].Field
	for p := o.parent(i); p > 0; p = o.parent(p) {
		if functions[o.kind(p)] && field != "name" {
			return p
		}
		field = o.nodes[p].Field
	}
	return 0
}

// lookup returns the text of the object or dict that name holds at an offset, and where
// it is set.
func (o *optionNames) lookup(name string, at int) (object string, start int, ok bool) {
	if len(o.names[name]) == 0 || o.left < 0 {
		return "", 0, false
	}
	offset := uint32(at)
	for fn := o.around(offset, 0); ; fn = o.function(fn) {
		value, found := o.valueIn(fn, name, offset)
		if found {
			if value < 0 {
				return "", 0, false
			}
			set := value
			for !o.sets(set) {
				set = o.parent(set)
			}
			if value == set { // only this entry is set
				return o.entry(o.child(value, "right")), int(o.nodes[set].Start), true
			}
			return o.str(value), int(o.nodes[set].Start), true
		}
		if fn == 0 {
			return "", 0, false
		}
	}
}

// nameSets is what a function does to a name, without what functions within it do to a
// variable of their own.
type nameSets struct {
	set []nameSet
	// vars are those that make it a variable of the whole function, and blocks are the
	// blocks that have one for themselves.
	vars   []int32
	blocks map[int32]bool
}

// nameSet is one place that sets a name, or may do so.
type nameSet struct {
	use   int32
	end   uint32 // of the block it stands in
	outer int    // the last one before it whose block ends later, -1 for none
}

// setsIn collects that once for each function and name.
func (o *optionNames) setsIn(fn int32, name string) *nameSets {
	key := outerName{fn, name}
	if s := o.found[key]; s != nil {
		return s
	}
	s := &nameSets{blocks: map[int32]bool{}}
	o.found[key] = s
	all := o.names[name]
	from, _ := slices.BinarySearch(all, fn)
	hidden := map[int32]bool{} // the functions within fn that have a variable of the name
	var set []int32
	for _, u := range all[from:] {
		if o.nodes[u].Start >= o.nodes[fn].End || o.left < 0 {
			break
		}
		o.left--
		how, known := o.uses[u]
		if !known {
			how = o.use(u)
			o.uses[u] = how
		}
		if how == useRead {
			continue
		}
		if how == useDeclares {
			if f := o.function(u); f != fn {
				hidden[f] = true
				continue
			}
			if o.kind(o.declaration(u)) == "lexical_declaration" || o.kind(o.parent(u)) == "for_in_statement" && !loopVar.MatchString(o.text[o.nodes[o.parent(u)].Start:o.nodes[u].Start]) {
				s.blocks[o.block(u)] = true
			} else {
				s.vars = append(s.vars, u)
			}
		}
		set = append(set, u)
	}
	for _, u := range set {
		if o.left < 0 {
			break
		}
		if o.isHidden(u, fn, hidden) {
			continue
		}
		n := nameSet{use: u, end: o.nodes[o.block(u)].End, outer: len(s.set) - 1}
		for n.outer >= 0 && s.set[n.outer].end <= n.end {
			n.outer = s.set[n.outer].outer
		}
		s.set = append(s.set, n)
	}
	return s
}

// valueIn is the value a name gets in fn, for the call at at. found says that the name
// belongs to fn; the value is -1 if it can't be told.
func (o *optionNames) valueIn(fn int32, name string, at uint32) (value int32, found bool) {
	s, inner := o.setsIn(fn, name), o.around(at, fn)
	if o.left < 0 {
		return -1, true
	}
	counts := func(u int32) bool {
		o.left--
		return !o.besideCall(u, fn, s.blocks, at) && (inner == fn || !o.ofClass(u, fn))
	}
	first, _ := slices.BinarySearchFunc(s.set, at, func(n nameSet, at uint32) int { return cmp.Compare(o.nodes[n.use].Start, at) })
	if fn != inner {
		for _, n := range s.set[first:] {
			o.left--
			if o.left < 0 {
				return -1, true
			}
			// What a function does to it counts nowhere else: it may never be called.
			if o.uses[n.use] != useDeclares && o.function(n.use) != fn {
				continue
			}
			if counts(n.use) {
				return -1, true // it may be set again before the function runs
			}
		}
	}
	found = slices.ContainsFunc(s.vars, func(u int32) bool { return o.left < 0 || counts(u) })
	// What was set last before the call counts. What a branch or a function sets may not:
	// a shell that was on stays on, also one that is set outside of fn. So whatever stands in
	// a block that has ended is passed over.
	for i := first - 1; i >= 0; {
		n := s.set[i]
		o.left--
		if o.left < 0 {
			return -1, true
		}
		if n.end <= at {
			i = n.outer
			continue
		}
		i--
		if !counts(n.use) {
			continue
		}
		if fn != inner || !o.holds(o.parent(n.use), at) {
			return o.object(n.use), true
		}
		found = found || o.uses[n.use] == useDeclares
	}
	return -1, found
}

// around is the innermost function at an offset, looked for from fn.
func (o *optionNames) around(at uint32, fn int32) int32 {
	for i := fn; ; {
		o.left--
		kids := o.kids[i]
		k, exact := slices.BinarySearchFunc(kids, at, func(k int32, at uint32) int { return cmp.Compare(o.nodes[k].Start, at) })
		if !exact {
			k--
		}
		if k < 0 || !o.holds(kids[k], at) {
			return fn
		}
		next := kids[k]
		if functions[o.kind(next)] {
			fn = next
		}
		i = next
	}
}

func (o *optionNames) isHidden(u, fn int32, hidden map[int32]bool) bool {
	if len(hidden) == 0 {
		return false
	}
	for f := o.function(u); f > fn; f = o.function(f) {
		if hidden[f] {
			return true
		}
	}
	return false
}

// besideCall reports whether u stands in one of the blocks, looked for up to fn, and the call
// at at does not.
func (o *optionNames) besideCall(u, fn int32, blocks map[int32]bool, at uint32) bool {
	for p := o.parent(u); p > fn && len(blocks) > 0; p = o.parent(p) {
		o.left--
		if blocks[p] && !o.holds(p, at) {
			return true
		}
	}
	return false
}

// ofClass reports a name set in the body of a class in fn, which its methods do not see.
func (o *optionNames) ofClass(u, fn int32) bool {
	for p := o.parent(u); p > fn; p = o.parent(p) {
		o.left--
		if o.kind(p) == "class_definition" {
			return true
		}
	}
	return false
}

// declaration is what declares a name, also as a part of a pattern: const { a: [b] } = c.
func (o *optionNames) declaration(u int32) int32 {
	for p := o.parent(u); p > 0; p = o.parent(p) {
		if k := o.kind(p); k == "variable_declarator" {
			return o.parent(p)
		} else if !strings.HasSuffix(k, "pattern") {
			break
		}
	}
	return 0
}

// block is what holds the statement of an assignment.
func (o *optionNames) block(u int32) int32 {
	if p := o.parent(u); o.kind(p) == "for_in_statement" && o.nodes[u].Field == "left" && loopDeclares.MatchString(o.text[o.nodes[p].Start:o.nodes[u].Start]) {
		return p
	}
	for i, p := u, o.parent(u); p > 0; i, p = p, o.parent(p) {
		if functions[o.kind(p)] && o.nodes[i].Field != "name" { // () => options.shell = false
			return p
		}
		switch o.kind(p) {
		case "lexical_declaration", "variable_declaration", "expression_statement":
			switch above := o.parent(p); o.kind(above) {
			case "export_statement":
				return o.parent(above)
			case "if_statement": // without braces it is alone in its branch
				return p
			default:
				return above
			}
		}
	}
	return 0
}

// object is the object or dict that u is plainly set to, -1 for anything else.
func (o *optionNames) object(u int32) int32 {
	p := o.parent(u)
	value := int32(-1)
	switch o.kind(p) {
	case "variable_declarator":
		value = o.child(p, "value")
	case "assignment", "assignment_expression":
		if o.nodes[u].Field == "left" && o.kind(o.parent(p)) == "expression_statement" {
			value = o.child(p, "right")
		}
	}
	if g := o.parent(p); o.setsEntry(p, "shell") && o.kind(o.parent(g)) == "expression_statement" {
		return g
	}
	for k := o.kind(value); k == "as_expression" || k == "satisfies_expression"; k = o.kind(value) {
		value = o.kids[value][0]
	}
	switch o.kind(value) {
	case "object", "dictionary":
		return value
	case "call":
		if f := o.child(value, "function"); o.kind(f) == "identifier" && o.text[o.nodes[f].Start:o.nodes[f].End] == "dict" {
			return value
		}
	}
	return -1
}

func (o *optionNames) str(i int32) string {
	if i < 0 {
		return ""
	}
	return o.text[o.nodes[i].Start:o.nodes[i].End]
}

// entry is an object or dict with this value for the shell, and nothing else.
func (o *optionNames) entry(value int32) string {
	o.left -= len(o.str(value)) / 16
	if o.python {
		return "{'shell': " + o.str(value) + "}"
	}
	return "{ shell: " + o.str(value) + " }"
}

// plainKey is a key that is written out.
var plainKey = regexp.MustCompile("^(?:\"[\\w-]*\"|'[\\w-]*')$")

// setsEntry reports that i is options.key, or options["key"], and gets a value.
func (o *optionNames) setsEntry(i int32, key string) bool {
	name, ok := o.entrySet(i)
	return ok && name == key
}

// entrySet is the key that i, options.key or options["key"], gives a value.
func (o *optionNames) entrySet(i int32) (key string, ok bool) {
	g := o.parent(i)
	if k := o.kind(g); k != "assignment" && k != "assignment_expression" || o.nodes[i].Field != "left" {
		return "", false
	}
	return o.entryKey(i)
}

// entryKey is the key of options.key, or of options["key"].
func (o *optionNames) entryKey(i int32) (key string, ok bool) {
	switch o.kind(i) {
	case "member_expression":
		return o.str(o.child(i, "property")), true
	case "subscript_expression":
		key = o.str(o.child(i, "index"))
	case "subscript":
		key = o.str(o.child(i, "subscript"))
	}
	if !plainKey.MatchString(key) {
		return "", false
	}
	return key[1 : len(key)-1], true
}

// dictReads are the methods of a dict that leave it as it is.
var dictReads = wordSet("get items keys values copy")

type use int

const (
	useOther    use = iota // it is changed in another way than by a plain assignment
	useRead                // it is only read, or another thing of that name
	useDeclares            // a variable of the function it stands in
)

// use says what a name is there for. Changes are what written knows, a method of the object
// that may change it, and what declares another variable. Everything else reads it.
func (o *optionNames) use(u int32) use {
	n := &o.nodes[u]
	p := o.parent(u)
	switch o.kind(p) {
	case "arrow_function", "lambda":
		return useDeclares // or its body, which sets nothing
	case "member_expression", "attribute", "subscript_expression", "subscript":
		if n.Field == "attribute" || n.Field == "index" || n.Field == "subscript" {
			return useRead
		}
		// options.x = v, options.x += v and delete options.x; and a method may change them all.
		if o.written(p) {
			return useOther
		}
		if k := o.kind(o.parent(p)); (k == "call" || k == "call_expression") && o.nodes[p].Field == "function" {
			if o.python && dictReads[o.str(o.child(p, "attribute"))] {
				return useRead
			}
			return useOther
		}
		return useRead
	case "keyword_argument", "global_statement", "nonlocal_statement":
		return useRead // its name, or a value that is handed over
	case "variable_declarator":
		if n.Field == "name" {
			return useDeclares
		}
		return useRead
	case "assignment":
		if n.Field == "right" {
			return useRead
		}
		return o.pythonSets(u)
	case "for_statement", "for_in_statement":
		switch {
		case n.Field == "left" && o.python:
			return o.pythonSets(u)
		case n.Field == "left" && loopDeclares.MatchString(o.text[o.nodes[p].Start:o.nodes[u].Start]): // for (const options of all)
			return useDeclares
		}
	case "default_parameter", "typed_default_parameter", "assignment_pattern", "object_assignment_pattern", "required_parameter", "optional_parameter":
		if n.Field == "value" || n.Field == "right" {
			return useRead
		}
		return o.parameter(u)
	case "function_declaration", "function_definition", "class_definition", "class_declaration", "function_expression":
		return useDeclares
	case "type_annotation", "type", "generic_type", "type_arguments", "union_type", "array_type":
		return useRead
	default:
		return o.parameter(u)
	}
	return o.changed(u)
}

func (o *optionNames) changed(i int32) use {
	if o.written(i) {
		return useOther
	}
	return useRead
}

// written reports whether a name, or an entry like options.shell, stands where something gets
// a value or loses it: x = v, [x] = v, for (x of v), v as x, delete x, import x.
func (o *optionNames) written(i int32) bool {
	for {
		if key, ok := o.entryKey(i); ok && key != "shell" { // options.env.PATH
			return false
		}
		p := o.parent(i)
		field := o.nodes[i].Field
		switch k := o.kind(p); {
		case strings.HasSuffix(k, "assignment") || strings.HasSuffix(k, "assignment_expression") || k == "for_statement" || k == "for_in_statement":
			return field == "left"
		case k == "named_expression":
			return field == "name"
		case k == "unary_expression":
			return strings.HasPrefix(o.str(p), "delete")
		case k == "assignment_pattern" && field == "right": // a default
			return false
		case strings.HasPrefix(k, "import_"), k == "aliased_import", k == "namespace_import", k == "update_expression", k == "delete_statement", k == "as_pattern_target", k == "catch_clause":
			return true
		case strings.HasSuffix(k, "pattern"), k == "pattern_list", k == "expression_list", k == "dotted_name", k == "parenthesized_expression", k == "as_expression", k == "satisfies_expression", k == "non_null_expression":
		case (k == "member_expression" || k == "subscript_expression") && field == "object": // (options as T).shell
		default:
			return false
		}
		i = p
	}
}

// loopVar is one whose variable belongs to the function.
var loopVar = regexp.MustCompile(`^for\s*(?:await\s*)?\(\s*var\b`)

// loopDeclares is a loop with a variable of its own.
var loopDeclares = regexp.MustCompile(`^for\s*(?:await\s*)?\(\s*(?:const|let|var)\b`)

// pythonSets: an assignment makes a variable of the function, unless it says otherwise.
func (o *optionNames) pythonSets(u int32) use {
	if o.outer[outerName{o.function(u), o.str(u)}] {
		return useOther
	}
	return useDeclares
}

// parameter reports a name in a parameter list, in whatever pattern.
func (o *optionNames) parameter(u int32) use {
	for i := u; i > 0; i = o.parent(i) {
		p := o.parent(i)
		field := o.nodes[i].Field
		switch k := o.kind(p); {
		case k != "pair_pattern" && (field == "value" || field == "right"): // a default
			return o.changed(u)
		case functions[k]:
			if f := o.nodes[i].Field; f == "parameters" || f == "parameter" {
				return useDeclares
			}
			return o.changed(u)
		case k == "variable_declarator" && o.nodes[i].Field == "name": // const { options } = b
			return useDeclares
		case k == "function_type", k == "constructor_type", k == "call_signature", k == "method_signature":
			return useRead // a name in a type
		case k == "statement_block", k == "block":
			return o.changed(u)
		}
	}
	return o.changed(u)
}

// isName reports a plain name.
func isName(s string) bool {
	return s != "" && (s[0] < '0' || s[0] > '9') && strings.IndexFunc(s, func(r rune) bool {
		return r != '$' && (r > 127 || !isIdent(byte(r)))
	}) < 0
}
