package engine

import (
	"context"
	"iter"
	"strings"

	"github.com/nox-hq/nox/core/lexctx"
	"github.com/nox-hq/nox/core/treesitter"
)

func addressTreeUnits(grammar string, content []byte, regions []lexctx.Region, statements, bodies map[string]bool, extract func([]logicalLine) []unitDraft) ([]unitDraft, bool) {
	tree, lines := treeAndLogicalLines(grammar, content, regions, statements, bodies)
	if tree == nil {
		return nil, false
	}
	units := extract(lines)
	markTreeFixedAddresses(tree, string(content), units)
	return units, true
}

// treeAndLogicalLines returns a clean tree and its logical lines, or two nils
// if the parser declines the file.
func treeAndLogicalLines(grammar string, content []byte, regions []lexctx.Region, statements, bodies map[string]bool) (*treesitter.Tree, []logicalLine) {
	p := sharedTreeParser()
	if p == nil {
		return nil, nil
	}
	tree, lim := p.ParseFile(context.Background(), grammar, content, treesitter.Budget{})
	if lim != nil {
		return nil, nil
	}
	if grammar == "python" {
		return tree, pyLinesFromTree(tree, content, regions)
	}
	join := treeLineJoins(tree, content, statements, bodies)
	return tree, logicalLinesJoined(content, regions, true, nil, func(l int) bool { return join[l] })
}

type addressSyntax struct {
	src              string
	tree             *treesitter.Tree
	end              []int // first node after each subtree
	block, statement []int // block and its direct child containing each node
	prev, next       []int // other occurrences of an identifier
	reflective       bool
	ownURL           bool
	ownJavaURI       bool
	ownCSharpURI     bool
	importsURI       bool
}

type addressArgs struct {
	count int
	slots []int
	names []string
}

type addressSite struct {
	line int
	args string
}

// Match only short physical lines. This bounds the work of hashing full
// arguments when many calls are nested on a line.
const maxAddressLine = 4096

// markTreeFixedAddresses adds evidence to the same argument slots used for
// literal addresses. The line recognizer must have kept the argument list
// verbatim and there must be only one such list on that line.
func markTreeFixedAddresses(tree *treesitter.Tree, src string, units []unitDraft) {
	if !strings.Contains(src, "://") {
		return // fixedLiteralPrefix requires the literal scheme delimiter.
	}
	s := newAddressSyntax(tree, src)
	lines := lineStartsOf([]byte(src))
	sites := map[addressSite]addressArgs{}
	line := 0
	for i, n := range tree.Nodes {
		for line+1 < len(lines) && lines[line+1] <= int(n.Start) {
			line++
		}
		if n.Kind != "arguments" && n.Kind != "argument_list" {
			continue
		}
		start := lines[line]
		end := len(src)
		if line+1 < len(lines) {
			end = lines[line+1]
		}
		if end-start > maxAddressLine || int(n.End) > end {
			continue
		}
		raw := s.text(i)
		if len(raw) < 2 || raw[0] != '(' || raw[len(raw)-1] != ')' {
			continue
		}
		key := addressSite{line + 1, raw[1 : len(raw)-1]}
		if _, seen := sites[key]; seen {
			sites[key] = addressArgs{}
			continue
		}
		stmt := s.statement[i]
		statement := tree.Nodes[stmt]
		if int(statement.Start) < start || int(statement.End) > end ||
			strings.TrimSpace(src[start:statement.Start]) != "" || !s.onlyTrailingComments(stmt, end) {
			sites[key] = addressArgs{}
			continue
		}
		sites[key] = s.fixedArgs(i)
	}
	for _, u := range units {
		for _, st := range u.stmts {
			for call, info := range st.sinkArgs {
				info.each(func(a *sinkArgDraft) {
					if len(a.argsRaw) > maxAddressLine {
						return
					}
					fixed := sites[addressSite{st.line, a.argsRaw}]
					if fixed.count == len(a.positionalArgs) {
						a.fixedServer = append(a.fixedServer, fixed.slots...)
						a.fixedServerNames = append(a.fixedServerNames, fixed.names...)
					}
				})
				st.sinkArgs[call] = info
			}
		}
	}
}

// onlyTrailingComments checks the rest of the physical line against the tree.
// Gaps between comment nodes must contain only whitespace.
func (s addressSyntax) onlyTrailingComments(stmt, end int) bool {
	after := int(s.tree.Nodes[stmt].End)
	for i := s.end[stmt]; i < len(s.tree.Nodes); i = s.end[i] {
		n := s.tree.Nodes[i]
		start, stop := int(n.Start), int(n.End)
		if start >= end {
			break
		}
		if start == stop {
			continue
		}
		if !n.Extra || (n.Kind != "comment" && n.Kind != "line_comment" && n.Kind != "block_comment") ||
			start < after || stop > end || strings.TrimSpace(s.src[after:start]) != "" {
			return false
		}
		after = stop
	}
	return strings.TrimSpace(s.src[after:end]) == ""
}

func newAddressSyntax(tree *treesitter.Tree, src string) addressSyntax {
	n := len(tree.Nodes)
	s := addressSyntax{
		src: src, tree: tree, end: make([]int, n), block: make([]int, n), statement: make([]int, n),
		prev: make([]int, n), next: make([]int, n),
	}
	last := map[string]int{}
	for i, node := range tree.Nodes {
		s.end[i], s.prev[i], s.next[i] = i+1, -1, -1
		if p := int(node.Parent); p >= 0 {
			s.block[i], s.statement[i] = s.block[p], s.statement[p]
			if s.block[p] == p {
				s.statement[i] = i
			}
		}
		if addressBlock(node.Kind) || node.Field == "body" {
			s.block[i] = i
		}
		name := s.addressName(i)
		if name != "" {
			if before, ok := last[name]; ok {
				s.prev[i], s.next[before] = before, i
			}
			last[name] = i
		}
	}
	for i := n - 1; i > 0; i-- {
		p := s.parent(i)
		s.end[p] = max(s.end[p], s.end[i])
	}
	s.checkAddressNames()
	return s
}

func addressBlock(kind string) bool {
	switch kind {
	case "block", "body_statement", "statement_block", "do_block", "class_body", "declaration_list",
		"function_definition", "function_declaration", "function_expression", "arrow_function", "method_definition",
		"generator_function", "generator_function_declaration", "lambda", "method", "singleton_method",
		"lambda_expression", "anonymous_method_expression", "local_function_statement", "method_declaration",
		"if", "unless", "case", "while", "until", "for", "begin", "with_statement":
		return true
	}
	return false
}

func (s addressSyntax) text(i int) string {
	n := s.tree.Nodes[i]
	return s.src[n.Start:n.End]
}

func (s addressSyntax) parent(i int) int { return int(s.tree.Nodes[i].Parent) }

func (s addressSyntax) children(i int) iter.Seq[int] {
	return func(yield func(int) bool) {
		for j := i + 1; j < s.end[i]; j = s.end[j] {
			if !s.tree.Nodes[j].Extra && !yield(j) {
				return
			}
		}
	}
}

func (s addressSyntax) field(i int, field string) int {
	for j := range s.children(i) {
		if s.tree.Nodes[j].Field == field {
			return j
		}
	}
	return -1
}

func (s addressSyntax) addressName(i int) string {
	switch n := s.tree.Nodes[i]; n.Kind {
	case "identifier", "property_identifier", "shorthand_property_identifier", "shorthand_property_identifier_pattern", "type_identifier", "constant":
		if n.Kind == "identifier" && n.Field == "name" && s.tree.Nodes[s.parent(i)].Kind == "keyword_argument" {
			return ""
		}
		return strings.TrimPrefix(s.text(i), "@")
	}
	return ""
}

// Ambiguous names make the deliberately small proof stop. Dynamic evaluation
// can set a local without ever naming it in the tree.
func (s *addressSyntax) checkAddressNames() {
	// Java expands Unicode escapes before it recognizes tokens and comments.
	// An escape can therefore put code somewhere the tree sees no code.
	if s.tree.Language == "java" {
		_, _, s.ownJavaURI = strings.Cut(s.src, `\u`)
	}
	for i, n := range s.tree.Nodes {
		switch {
		case n.Kind == "with_statement" && s.tree.Language != "python", // JavaScript's changes what a name means
			n.Kind == "exec_statement", strings.HasPrefix(n.Kind, "preproc_"):
			s.reflective, s.ownURL = true, true
		case n.Kind == "superclass", n.Kind == "super_interfaces", n.Kind == "extends_interfaces":
			s.ownJavaURI = true // an inherited field can stand in for the type
		case n.Kind == "static" && s.tree.Nodes[s.parent(i)].Kind == "import_declaration":
			s.ownJavaURI = true
		}
		name := s.addressName(i)
		if name == "" {
			continue
		}
		for _, c := range name {
			if c == '\\' || c > 127 && (s.tree.Language == "python" || s.tree.Language == "csharp") {
				s.reflective, s.ownURL = true, true
				break
			}
		}
		switch name {
		case "eval", "exec", "binding", "local_variable_set", "local_variables", "locals", "globals", "vars", "settrace", "refine", "__radd__":
			s.reflective, s.ownURL = true, true
		case "class_eval", "class_exec", "module_eval", "module_exec":
			if s.tree.Language == "ruby" {
				s.reflective = true // these can replace String#+ through the string's class
			}
		case "Function", "globalThis", "global", "window", "self", "getPrototypeOf", "setPrototypeOf", "__proto__":
			s.ownURL = true
		case "URL":
			if !s.inlineURLUse(i) {
				s.ownURL = true
			}
		case "String", "var":
			if name == "String" && s.tree.Language == "ruby" || name == "var" && s.tree.Language == "csharp" {
				s.reflective = true
			}
		case "URI", "java":
			if s.tree.Language == "java" {
				s.checkJavaURI(i, name)
			}
		case "Uri":
			if s.tree.Language == "csharp" && n.Field == "name" {
				switch s.tree.Nodes[s.parent(i)].Kind {
				case "class_declaration", "record_declaration", "struct_declaration":
					s.ownCSharpURI = true
				}
			}
		}
	}
}

// A URL that escapes into a local can be used to change the shared prototype.
func (s addressSyntax) inlineURLUse(i int) bool {
	expr := s.parent(i)
	switch {
	case s.jsURLParseReceiver(i):
		expr = s.parent(expr)
	case s.tree.Nodes[expr].Kind == "new_expression" && s.tree.Nodes[i].Field == "constructor":
	default:
		return false
	}
	return s.tree.Nodes[s.parent(expr)].Kind == "arguments"
}

func (s addressSyntax) jsURLParseReceiver(i int) bool {
	p := s.parent(i)
	if s.tree.Nodes[p].Kind != "member_expression" || s.tree.Nodes[i].Field != "object" {
		return false
	}
	prop := s.field(p, "property")
	return prop >= 0 && s.text(prop) == "parse" && s.tree.Nodes[s.parent(p)].Kind == "call_expression" &&
		s.tree.Nodes[p].Field == "function"
}

func (s *addressSyntax) checkJavaURI(i int, name string) {
	p := s.parent(i)
	if name == "java" {
		if s.tree.Nodes[p].Kind != "field_access" && s.tree.Nodes[p].Kind != "scoped_identifier" {
			s.ownJavaURI = true
		}
		return
	}
	switch s.tree.Nodes[p].Kind {
	case "scoped_identifier":
		if s.text(p) == "java.net.URI" && s.tree.Nodes[s.parent(p)].Kind == "import_declaration" {
			s.importsURI = true
		} else {
			s.ownJavaURI = true
		}
	case "method_invocation":
		s.ownJavaURI = s.ownJavaURI || s.tree.Nodes[i].Field != "object"
	case "field_access":
		s.ownJavaURI = s.ownJavaURI || s.text(p) != "java.net.URI"
	case "variable_declarator":
		s.ownJavaURI = s.ownJavaURI || s.tree.Nodes[i].Field == "name"
	default:
		s.ownJavaURI = s.ownJavaURI || s.tree.Nodes[i].Kind == "identifier"
	}
}

func (s addressSyntax) fixedArgs(list int) addressArgs {
	var out addressArgs
	for arg := range s.children(list) {
		node := s.tree.Nodes[arg]
		if !node.Named {
			continue
		}
		switch node.Kind {
		case "spread_element", "list_splat", "dictionary_splat":
			return addressArgs{}
		case "keyword_argument":
			name, value := s.field(arg, "name"), s.field(arg, "value")
			if name >= 0 && value >= 0 && s.fixedArgument(value) {
				out.names = append(out.names, s.text(name))
			}
			continue
		case "argument": // C# may pass an argument by name or by reference.
			arg = s.onlyChild(arg)
			if arg < 0 {
				return addressArgs{}
			}
		}
		if s.fixedArgument(arg) {
			out.slots = append(out.slots, out.count)
		}
		out.count++
	}
	return out
}

func (s addressSyntax) onlyChild(i int) int {
	child := -1
	for j := range s.children(i) {
		if child >= 0 {
			return -1
		}
		child = j
	}
	return child
}

func (s addressSyntax) fixedArgument(i int) bool {
	if s.tree.Nodes[i].Kind == "identifier" {
		return !s.reflective && s.fixedLocal(i)
	}
	return s.fixedObject(i)
}

// There are just two occurrences of the name in the whole function, including
// parameters and nested functions. The first is a plain binding in its body,
// the second is this argument in the same block.
func (s addressSyntax) fixedLocal(i int) bool {
	first := s.prev[i]
	if first < 0 {
		return false
	}
	set, value := s.localBinding(first)
	if set < 0 || value < 0 || s.end[set] > i {
		return false
	}
	body := s.parent(set)
	if body <= 0 || body != s.block[i] || s.tree.Nodes[body].Field != "body" {
		return false
	}
	fn := s.parent(body)
	switch s.tree.Nodes[fn].Kind {
	case "function_definition", "function_declaration", "function_expression", "arrow_function", "method_definition",
		"method", "singleton_method", "method_declaration", "local_function_statement":
	default:
		return false
	}
	return s.prev[first] < fn && (s.next[i] < 0 || s.next[i] >= s.end[fn]) && s.fixedText(value)
}

func (s addressSyntax) localBinding(id int) (set, value int) {
	n := s.tree.Nodes[id]
	p := s.parent(id)
	if n.Kind != "identifier" || p <= 0 {
		return -1, -1
	}
	switch s.tree.Nodes[p].Kind {
	case "assignment":
		if n.Field == "left" {
			set = p
			if s.tree.Language == "python" && s.tree.Nodes[s.parent(p)].Kind == "expression_statement" {
				set = s.parent(p)
			}
			return set, s.field(p, "right")
		}
	case "variable_declarator":
		if n.Field != "name" {
			break
		}
		d := s.parent(p)
		switch s.tree.Nodes[d].Kind {
		case "lexical_declaration", "variable_declaration":
			if s.tree.Language != "csharp" {
				return d, s.field(p, "value")
			}
			set := s.parent(d)
			if typ := s.field(d, "type"); s.tree.Nodes[set].Kind == "local_declaration_statement" && typ >= 0 &&
				(s.tree.Nodes[typ].Kind == "implicit_type" || s.text(typ) == "string") {
				// The initializer follows an equals sign as the last child.
				prev := ""
				for j := range s.children(p) {
					if prev == "=" && s.tree.Nodes[j].Named {
						return set, j
					}
					prev = s.tree.Nodes[j].Kind
				}
			}
		}
	}
	return -1, -1
}

func (s addressSyntax) fixedObject(i int) bool {
	switch s.tree.Nodes[i].Kind {
	case "new_expression":
		c := s.field(i, "constructor")
		if s.ownURL || c < 0 || s.tree.Nodes[c].Kind != "identifier" || s.text(c) != "URL" {
			return false
		}
	case "call_expression":
		f := s.field(i, "function")
		if s.ownURL || f < 0 || s.tree.Nodes[f].Kind != "member_expression" {
			return false
		}
		receiver := s.field(f, "object")
		if receiver < 0 || s.text(receiver) != "URL" || !s.jsURLParseReceiver(receiver) {
			return false
		}
	case "method_invocation":
		receiver, method := s.field(i, "object"), s.field(i, "name")
		if s.ownJavaURI || receiver < 0 || method < 0 || s.text(method) != "create" {
			return false
		}
		if name := s.text(receiver); name != "java.net.URI" && (name != "URI" || !s.importsURI) {
			return false
		}
	case "object_creation_expression":
		typ := s.field(i, "type")
		if s.ownCSharpURI || s.reflective || typ < 0 || s.text(typ) != "global::System.Uri" || s.field(i, "initializer") >= 0 {
			return false
		}
	default:
		return false
	}
	args := s.field(i, "arguments")
	if args < 0 {
		return false
	}
	only := -1
	for j := range s.children(args) {
		if s.tree.Nodes[j].Named {
			if only >= 0 {
				return false
			}
			only = j
		}
	}
	if only >= 0 && s.tree.Nodes[only].Kind == "argument" {
		only = s.onlyChild(only)
	}
	return only >= 0 && s.fixedText(only)
}

// Only a string's own text can close its authority. A value in a template
// or on the right of a join cannot finish it.
func (s addressSyntax) fixedText(i int) bool {
	for {
		switch s.tree.Nodes[i].Kind {
		case "binary", "binary_expression", "binary_operator":
			left, op := s.field(i, "left"), s.field(i, "operator")
			if left < 0 || op < 0 || s.tree.Nodes[op].Kind != "+" {
				return false
			}
			if s.tree.Language == "csharp" {
				right := s.field(i, "right")
				if right < 0 || !addressString(s.tree.Nodes[right].Kind) {
					return false // another type may overload +
				}
			}
			i = left
		default:
			return addressString(s.tree.Nodes[i].Kind) && s.fixedTextPart(i)
		}
	}
}

func addressString(kind string) bool {
	switch kind {
	case "string", "string_literal", "template_string", "interpolated_string_expression",
		"verbatim_string_literal", "raw_string_literal":
		return true
	}
	return false
}

func (s addressSyntax) fixedTextPart(i int) bool {
	for j := range s.children(i) {
		switch s.tree.Nodes[j].Kind {
		case "string_start", "interpolation_start", "\"", "'", "`":
		case "string_fragment", "string_content", "string_literal_content":
			return fixedLiteralPrefix.MatchString(s.text(j))
		default:
			return false
		}
	}
	return false
}
