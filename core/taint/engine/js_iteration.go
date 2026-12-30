package engine

import (
	"bytes"

	"github.com/nox-hq/nox/core/lexctx"
	"github.com/nox-hq/nox/core/taint"
	"github.com/nox-hq/nox/core/treesitter"
)

// JavaScript iteration bodies supplement ordinary extraction. Nested iterations
// share a unit so captures and checks reach their bodies in source order.
func jsIterationUnits(tree *treesitter.Tree, content []byte, regions []lexctx.Region) []unitDraft {
	if len(tree.Nodes) == 0 {
		return nil
	}
	hasIteration := false
	for _, n := range tree.Nodes {
		if n.Kind == "for_in_statement" || n.Field == "property" && jsIterationMethod(content[n.Start:n.End]) {
			hasIteration = true
			break
		}
	}
	if !hasIteration {
		return nil
	}
	j := jsIterationTree{
		nodes: tree.Nodes, raw: content, masked: bytes.Clone(content), code: make([]byte, len(content)),
		facts: make([]jsIterationNode, len(tree.Nodes)),
		names: map[string]*jsCollection{}, catalog: taint.MustDefault(),
	}
	region, row, off := 0, 1, 0
	for i, n := range j.nodes {
		for off < int(n.Start) {
			if content[off] == '\n' {
				row++
			}
			off++
		}
		j.facts[i].row = row
	}
	for i := range content {
		for region < len(regions) && regions[region].End <= i {
			region++
		}
		j.code[i] = ' '
		if content[i] == '\n' || region == len(regions) || i < regions[region].Start || regions[region].Kind == lexctx.KindCode {
			j.code[i] = content[i]
		}
	}
	for i := len(j.nodes) - 1; i > 0; i-- {
		p := j.nodes[i].Parent
		j.facts[i].next = j.facts[p].first
		j.facts[p].first = i
		if j.nodes[i].Named && !j.nodes[i].Extra {
			j.facts[p].named = i
		}
		j.facts[p].hasBody = j.facts[p].hasBody || j.facts[i].hasBody || jsFunctionScope(j.nodes[i].Kind)
	}
	for i := 1; i < len(j.nodes); i++ {
		parent := int(j.nodes[i].Parent)
		owner := j.facts[parent].function
		if jsFunctionScope(j.nodes[i].Kind) {
			owner = i
		}
		j.facts[i].function = owner
		if name := j.varPattern(i); name != 0 {
			j.namesOf(name, -1, func(name string, _ int) {
				j.facts[owner].vars = append(j.facts[owner].vars, name)
			})
		}
	}
	j.walk(0, nil, jsIterationPath{})
	out := make([]unitDraft, 0, len(j.units))
	for _, u := range j.units {
		if len(u.stmts) > u.seeds {
			out = append(out, u.unitDraft)
		}
	}
	return out
}

func jsIterationMethod(name []byte) bool {
	return bytes.Equal(name, []byte("map")) || bytes.Equal(name, []byte("forEach"))
}

type jsIterationTree struct {
	nodes             []treesitter.Node
	raw, masked, code []byte
	facts             []jsIterationNode
	names             map[string]*jsCollection
	bindings          []jsPreviousBinding
	writes            []jsCollectionWrite
	functions         int
	hidden            []jsHiddenSpan
	catalog           *taint.Catalog
	units             []*jsIterationBody
}

type jsIterationNode struct {
	first, next int // zero means absent, since only the root is at index zero
	named       int // first named child, excluding extras
	row         int
	hasBody     bool
	function    int
	vars        []string
	value       jsCollection
}

// A path can become a catalog source through member access. A source remains
// the same when taking its properties, elements or a subset of its elements.
// An index or predicate does not contribute any of its own text to the result.
type jsCollection struct {
	path      string
	parts     int
	source    bool
	number    bool
	numbers   bool // elements are numbers
	indexed   bool // entries of an array have a numeric first item
	canonical bool // a path produced by path.resolve
	request   bool // a source stands somewhere in the expression, as in path.join(root, req.body.dir)
}

type jsPreviousBinding struct {
	name  string
	value *jsCollection
}

type jsCollectionWrite struct {
	binding *jsCollection
	value   jsCollection
}

type jsIterationBody struct {
	unitDraft
	seeds int
}

func (j *jsIterationTree) field(i int, field string) int {
	for c := j.facts[i].first; c != 0; c = j.facts[c].next {
		if j.nodes[c].Field == field {
			return c
		}
	}
	return 0
}

func (j *jsIterationTree) firstNamed(i int) int {
	if i == 0 {
		return 0
	}
	return j.facts[i].named
}

func (j *jsIterationTree) text(i int) string {
	n := j.nodes[i]
	return string(j.raw[n.Start:n.End])
}

func (j *jsIterationTree) value(i int) jsCollection {
	if i == 0 {
		return jsCollection{}
	}
	return j.facts[i].value
}

func jsFunctionScope(kind string) bool {
	switch kind {
	case "arrow_function", "function_expression", "function_declaration", "generator_function", "generator_function_declaration", "method_definition":
		return true
	}
	return false
}

func (j *jsIterationTree) bind(name string, value jsCollection) {
	j.bindings = append(j.bindings, jsPreviousBinding{name, j.names[name]})
	j.names[name] = &value
}

func (j *jsIterationTree) restore(from int) {
	for k := len(j.bindings) - 1; k >= from; k-- {
		p := j.bindings[k]
		if p.value != nil {
			j.names[p.name] = p.value
		} else {
			delete(j.names, p.name)
		}
	}
	j.bindings = j.bindings[:from]
}

func (j *jsIterationTree) leaveFunction(from int) {
	for k := len(j.writes) - 1; k >= from; k-- {
		w := &j.writes[k]
		*w.binding = w.value
	}
	j.writes = j.writes[:from]
	j.functions--
}

// namesOf visits names with their outer pattern slot. Start with index -1.
// Commas next to holes still separate outer array slots.
func (j *jsIterationTree) namesOf(i, index int, visit func(string, int)) {
	if i == 0 {
		return
	}
	switch j.nodes[i].Kind {
	case "identifier", "shorthand_property_identifier_pattern":
		visit(j.text(i), max(index, 0))
	case "required_parameter", "optional_parameter":
		j.namesOf(j.field(i, "pattern"), index, visit)
	case "pair_pattern":
		j.namesOf(j.field(i, "value"), index, visit)
	case "assignment_pattern", "object_assignment_pattern":
		j.namesOf(j.field(i, "left"), index, visit)
	case "object_pattern", "array_pattern", "formal_parameters", "rest_pattern":
		at := 0
		for c := j.facts[i].first; c != 0; c = j.facts[c].next {
			if j.nodes[c].Kind == "," {
				at++
			}
			if j.nodes[c].Named && !j.nodes[c].Extra {
				slot := index
				if slot < 0 && (j.nodes[i].Kind == "array_pattern" || j.nodes[i].Kind == "formal_parameters") {
					slot = at
				}
				j.namesOf(c, max(slot, 0), visit)
			}
		}
	}
}

func (j *jsIterationTree) params(i int) int {
	if p := j.field(i, "parameter"); p != 0 {
		return p
	}
	return j.field(i, "parameters")
}

func (j *jsIterationTree) varPattern(i int) int {
	switch j.nodes[i].Kind {
	case "variable_declarator":
		if j.nodes[j.nodes[i].Parent].Kind == "variable_declaration" {
			return j.field(i, "name")
		}
	case "for_in_statement":
		if kind := j.field(i, "kind"); kind != 0 && j.nodes[kind].Kind == "var" {
			return j.field(i, "left")
		}
	}
	return 0
}

type jsIterationPath struct {
	conditional bool // a write to collection state may be skipped
	weak        bool // a write to iteration-unit state may be skipped
	effect      bool // the expression is used as a statement
}

func (j *jsIterationTree) childPath(i, c int, path jsIterationPath) jsIterationPath {
	switch j.nodes[i].Kind {
	case "if_statement", "for_statement", "while_statement", "do_statement", "switch_case", "switch_default", "catch_clause", "ternary_expression":
		path.conditional, path.weak = true, true
	case "try_statement":
		if j.nodes[c].Field == "body" {
			path.conditional, path.weak = true, true
		}
	case "binary_expression":
		shortCircuit := j.shortCircuit(i)
		path.effect = path.effect && shortCircuit
		if shortCircuit && j.nodes[c].Field == "right" {
			path.conditional, path.weak = true, true
		}
		return path
	case "expression_statement":
		path.effect = true
		return path
	case "parenthesized_expression":
		return path
	}
	path.effect = false
	return path
}

func (j *jsIterationTree) shortCircuit(i int) bool {
	if j.nodes[i].Kind == "binary_expression" {
		switch j.nodes[j.field(i, "operator")].Kind {
		case "&&", "||", "??":
			return true
		}
	}
	return false
}

// A standalone short-circuit expression is recorded operand by operand by
// walk. This records an ordinary expression that has not been split.
func (j *jsIterationTree) expressionStatement(body *jsIterationBody, i int, weak bool) {
	i = j.unparen(i)
	if !j.shortCircuit(i) {
		j.statement(body, i, weak)
	}
}

func (j *jsIterationTree) walk(i int, body *jsIterationBody, path jsIterationPath) {
	kind := j.nodes[i].Kind
	function := jsFunctionScope(kind)
	loop := kind == "for_in_statement"
	callback, from := j.callback(i)
	if function || loop || kind == "statement_block" || kind == "catch_clause" || kind == "for_statement" || kind == "switch_body" {
		defer j.restore(len(j.bindings))
	}
	if loop {
		if pattern := j.varPattern(i); pattern != 0 {
			defer j.joinVarLoop(len(j.bindings))
		}
	}
	if function {
		j.functions++
		defer j.leaveFunction(len(j.writes))
		defer j.hide(i)
	}
	if function && !callback {
		body = nil
	}
	if function || i == 0 {
		for _, name := range j.facts[i].vars {
			j.bind(name, jsCollection{})
		}
	}
	if function {
		if name := j.functionName(i); name != "" {
			j.bind(name, jsCollection{})
		}
		j.namesOf(j.params(i), -1, func(name string, position int) {
			if callback && position == 1 {
				j.bind(name, jsCollection{number: true})
				return
			}
			j.bind(name, jsCollection{path: name, parts: 1})
		})
	}
	if body != nil {
		switch kind {
		case "statement_block", "catch_clause", "switch_case", "switch_default":
			body.scope(taint.ScopeEnter, "", 0)
			defer body.scope(taint.ScopeLeave, "", 0)
		case "for_statement", "while_statement", "do_statement":
			body.scope(taint.ScopeEnterLoop, "", 0)
			defer body.scope(taint.ScopeLeave, "", 0)
		}
	}
	if kind == "catch_clause" {
		j.namesOf(j.field(i, "parameter"), -1, func(name string, _ int) {
			j.bind(name, jsCollection{})
			if body != nil {
				body.scope(taint.ScopeDeclare, name, 0)
			}
		})
	}

	split := body != nil && path.effect && j.shortCircuit(i)
	for c := j.facts[i].first; c != 0; c = j.facts[c].next {
		if j.nodes[c].Field == "body" && (loop || function) {
			active := j.iterationBody(i, body, callback, from)
			// A loop may be skipped, but statements within the same round see
			// each other's writes. The iteration scope joins at the loop exit.
			expression := function && j.nodes[c].Kind != "statement_block"
			j.walk(c, active, jsIterationPath{conditional: loop, effect: expression})
			if active != nil {
				if expression {
					j.expressionStatement(active, c, false)
				}
				active.scope(taint.ScopeLeave, "", 0)
			}
			continue
		}
		child := j.childPath(i, c, path)
		j.walk(c, body, child)
		if split && (j.nodes[c].Field == "left" || j.nodes[c].Field == "right") {
			j.expressionStatement(body, c, child.weak)
		}
	}

	value := j.expression(i)
	value.request = value.request || value.source
	for c := j.facts[i].first; c != 0 && !value.request && !function; c = j.facts[c].next {
		value.request = j.facts[c].value.request
	}
	j.facts[i].value = value
	if body != nil && kind == "member_expression" && j.facts[i].value.number {
		object := j.field(i, "object")
		if object != 0 && j.nodes[object].Kind == "identifier" {
			j.maskNumber(i)
		}
	}
	switch kind {
	case "variable_declarator":
		rhs, name := j.field(i, "value"), j.field(i, "name")
		value := j.value(rhs)
		simple := name != 0 && j.nodes[name].Kind == "identifier"
		functionScoped := j.varPattern(i) != 0
		j.namesOf(name, -1, func(name string, _ int) {
			var v jsCollection
			if simple || value.source {
				v = value
			}
			if functionScoped {
				if rhs != 0 {
					j.assign(name, v, path.conditional)
				}
				return
			}
			j.bind(name, v)
			if body != nil {
				body.scope(taint.ScopeDeclare, name, 0)
			}
		})
		if functionScoped && rhs == 0 {
			return
		}
	case "assignment_expression", "augmented_assignment_expression":
		if left := j.field(i, "left"); left != 0 && j.nodes[left].Kind == "identifier" {
			var value jsCollection
			if kind == "assignment_expression" {
				value = j.value(j.field(i, "right"))
			}
			j.assign(j.text(left), value, path.conditional && kind == "assignment_expression")
		}
	}
	if body == nil {
		return
	}
	switch kind {
	case "expression_statement":
		expr := j.unparen(j.firstNamed(i))
		if j.nodes[expr].Kind == "assignment_expression" {
			j.expressionStatement(body, expr, path.weak)
		} else if !j.shortCircuit(expr) {
			j.statement(body, i, path.weak)
		}
	case "variable_declarator", "return_statement", "throw_statement":
		j.statement(body, i, path.weak)
	case "if_statement":
		c := j.field(i, "condition")
		if c != 0 && !j.facts[c].hasBody {
			if check, folder := j.folderGuard(i, c); folder {
				if check.Offset.Known() {
					body.folderGuards = append(body.folderGuards, check)
					body.scope(taint.ScopeCheck, "", int(j.nodes[i].Start))
				}
				return
			}
			ll := j.line(c)
			ll.line, ll.code = j.facts[i].row, "if "+ll.code
			ll.raw = "if " + ll.raw
			guard, _ := conditionGuard(langJavaScript, ll)
			guard.line = ll.line
			body.guards = append(body.guards, guard)
			body.scope(taint.ScopeCheck, "", int(j.nodes[i].Start))
		}
	}
}

// Loop-header var bindings have a definite value within a round. A later
// statement sees that value or the binding it had before the loop ran.
func (j *jsIterationTree) joinVarLoop(from int) {
	for k := len(j.bindings) - 1; k >= from; k-- {
		bind := j.bindings[k]
		value := *j.names[bind.name]
		j.restore(k)
		j.assign(bind.name, value, true)
	}
}

func (j *jsIterationTree) assign(name string, value jsCollection, weak bool) {
	if binding := j.names[name]; binding != nil {
		previous := *binding
		canonical := value.canonical && (!weak || previous.canonical)
		request := value.request || weak && previous.request
		if weak && previous.source {
			if !value.source {
				value = previous
			}
			value.indexed = value.indexed && previous.indexed
		}
		if j.functions > 0 {
			j.writes = append(j.writes, jsCollectionWrite{binding, previous})
		}
		value.canonical, value.request = canonical, request
		*binding = value
	}
}

func (j *jsIterationTree) expression(i int) jsCollection {
	switch j.nodes[i].Kind {
	case "identifier":
		name := j.text(i)
		if v := j.names[name]; v != nil {
			return *v
		}
		return jsCollection{path: name, parts: 1}
	case "number":
		return jsCollection{number: true}
	case "parenthesized_expression", "await_expression", "as_expression", "non_null_expression":
		return j.value(j.firstNamed(i))
	case "member_expression":
		object, prop := j.field(i, "object"), j.field(i, "property")
		v := j.value(object)
		if prop == 0 || v.number {
			return jsCollection{}
		}
		name := j.text(prop)
		if v.source {
			if name == "length" {
				return jsCollection{number: true}
			}
			return v
		}
		if v.parts == 0 || v.parts >= 3 {
			return jsCollection{}
		}
		path := v.path + "." + name
		_, source := j.catalog.Source("javascript", path)
		return jsCollection{path: path, parts: v.parts + 1, source: source}
	case "subscript_expression":
		v := j.value(j.field(i, "object"))
		if v.numbers {
			return jsCollection{number: true}
		}
		if v.source {
			return v
		}
	case "binary_expression":
		operator := j.field(i, "operator")
		if operator == 0 {
			return jsCollection{}
		}
		switch j.nodes[operator].Kind {
		case "||", "??", "&&":
			if v := j.value(j.field(i, "right")); v.source || j.nodes[operator].Kind == "&&" {
				return v
			}
			return j.value(j.field(i, "left"))
		case "-", "*", "/", "%", "**", "<<", ">>", ">>>", "&", "|", "^":
			return jsCollection{number: true}
		}
	case "unary_expression":
		if op := j.field(i, "operator"); op != 0 {
			switch j.nodes[op].Kind {
			case "+", "-", "~":
				return jsCollection{number: true}
			}
		}
	case "call_expression":
		return j.callValue(i)
	}
	return jsCollection{}
}

func (j *jsIterationTree) method(call int) (object int, name string) {
	fn := j.field(call, "function")
	if fn != 0 && j.nodes[fn].Kind == "member_expression" {
		if prop := j.field(fn, "property"); prop != 0 {
			return j.field(fn, "object"), j.text(prop)
		}
	}
	return 0, ""
}

func (j *jsIterationTree) builtin(i int, name string) bool {
	if i == 0 || j.nodes[i].Kind != "identifier" || j.text(i) != name {
		return false
	}
	_, shadowed := j.names[name]
	return !shadowed
}

func (j *jsIterationTree) callValue(i int) jsCollection {
	fn := j.field(i, "function")
	if j.builtin(fn, "Number") || j.builtin(fn, "parseInt") || j.builtin(fn, "parseFloat") {
		return jsCollection{number: true}
	}
	obj, method := j.method(i)
	from := j.value(obj)
	arg := j.firstNamed(j.field(i, "arguments"))
	if j.builtin(obj, "Object") {
		switch method {
		case "keys", "values", "entries":
			return j.value(arg)
		}
	}
	if obj != 0 && j.nodes[obj].Kind == "identifier" && j.text(obj) == "path" && method == "resolve" {
		return jsCollection{canonical: true}
	}
	if j.builtin(obj, "JSON") && method == "parse" {
		return j.value(arg)
	}
	switch method {
	case "json", "formData", "text":
		v := j.value(fn)
		if src, ok := j.catalog.Source("javascript", v.path); ok && src.Kind == taint.SourceHTTPBody {
			return v
		}
	case "filter", "slice", "find", "at", "values":
		return from
	case "entries":
		from.indexed = true
		return from
	case "map":
		if j.builtin(arg, "Number") {
			return jsCollection{numbers: true}
		}
		if arg != 0 && j.nodes[arg].Kind == "arrow_function" {
			mapped := j.value(j.field(arg, "body"))
			if mapped.number {
				return jsCollection{numbers: true}
			}
			return mapped
		}
	}
	return jsCollection{}
}

func (j *jsIterationTree) callback(i int) (bool, jsCollection) {
	if j.nodes[i].Kind != "arrow_function" && j.nodes[i].Kind != "function_expression" {
		return false, jsCollection{}
	}
	args := int(j.nodes[i].Parent)
	if args <= 0 || j.nodes[args].Kind != "arguments" || j.firstNamed(args) != i {
		return false, jsCollection{}
	}
	call := int(j.nodes[args].Parent)
	if call < 0 || j.nodes[call].Kind != "call_expression" {
		return false, jsCollection{}
	}
	obj, method := j.method(call)
	return method == "map" || method == "forEach", j.value(obj)
}

func (j *jsIterationTree) functionName(i int) string {
	switch j.nodes[i].Kind {
	case "function_expression", "function_declaration", "generator_function", "generator_function_declaration":
		if name := j.field(i, "name"); name != 0 {
			return j.text(name)
		}
	}
	return ""
}

func (j *jsIterationTree) iterationBody(i int, active *jsIterationBody, callback bool, from jsCollection) *jsIterationBody {
	var bind int
	functionScoped := j.varPattern(i) != 0
	if j.nodes[i].Kind == "for_in_statement" {
		bind = j.field(i, "left")
		declared := false
		for c := j.facts[i].first; c != 0; c = j.facts[c].next {
			kind := j.nodes[c].Kind
			declared = declared || kind == "const" || kind == "let" || kind == "var"
		}
		if !declared && (bind == 0 || j.nodes[bind].Kind != "identifier" || j.names[j.text(bind)] == nil) {
			bind = 0
		}
		from = j.value(j.field(i, "right"))
	} else {
		if !callback {
			return nil
		}
		bind = j.params(i)
		if bind != 0 && j.nodes[bind].Kind == "formal_parameters" {
			bind = j.firstNamed(bind)
		}
	}
	if active == nil && from.source && bind != 0 {
		active = &jsIterationBody{unitDraft: unitDraft{headerLine: j.facts[i].row}}
		j.units = append(j.units, active)
	}
	if active != nil {
		if callback {
			active.scope(taint.ScopeEnterFunction, "", 0)
			if name := j.functionName(i); name != "" {
				active.scope(taint.ScopeDeclare, name, 0)
			}
			for _, name := range j.facts[i].vars {
				active.scope(taint.ScopeDeclare, name, 0)
			}
			j.namesOf(j.params(i), -1, func(name string, _ int) {
				active.scope(taint.ScopeDeclare, name, 0)
			})
		} else {
			active.scope(taint.ScopeEnterLoop, "", 0)
		}
	}
	row := j.facts[i].row
	j.namesOf(bind, -1, func(name string, index int) {
		if active != nil && !callback && !functionScoped {
			active.scope(taint.ScopeDeclare, name, 0)
		}
		if from.numbers || from.indexed && index == 0 && j.nodes[bind].Kind == "array_pattern" {
			j.bind(name, jsCollection{number: true})
			if active != nil && functionScoped {
				active.stmts = append(active.stmts, stmtDraft{line: row, assigns: name})
				active.seeds++
			}
			return
		}
		j.bind(name, jsCollection{path: from.path, source: from.source})
		if active != nil && (from.source || functionScoped) {
			st := stmtDraft{line: row, assigns: name}
			if from.source {
				st.chains, st.fieldBinding = []string{from.path}, true
			}
			active.stmts = append(active.stmts, st)
			active.seeds++
		}
	})
	return active
}

func (b *jsIterationBody) scope(kind taint.ScopeEventKind, name string, offset int) {
	b.iterationScopes = append(b.iterationScopes, taint.ScopeEvent{
		Before: len(b.stmts), Kind: kind, Name: name, Offset: taint.CheckAt(offset),
	})
}

func (j *jsIterationTree) maskNumber(i int) {
	n := j.nodes[i]
	for at := n.Start; at < n.End; at++ {
		if j.raw[at] != '\n' {
			j.masked[at], j.code[at] = ' ', ' '
		}
	}
	j.masked[n.Start], j.code[n.Start] = '0', '0'
}

type jsHiddenSpan struct{ start, end uint32 }

// Children have already been analyzed. Keep only the outermost hidden spans
// so later statements don't reread nested functions.
func (j *jsIterationTree) hide(i int) {
	n := j.nodes[i]
	for len(j.hidden) > 0 && j.hidden[len(j.hidden)-1].start >= n.Start {
		j.hidden = j.hidden[:len(j.hidden)-1]
	}
	j.hidden = append(j.hidden, jsHiddenSpan{n.Start, n.End})
}

func (j *jsIterationTree) line(i int) logicalLine {
	n := j.nodes[i]
	if !j.facts[i].hasBody {
		return logicalLine{line: j.facts[i].row, raw: string(j.masked[n.Start:n.End]), code: string(j.code[n.Start:n.End])}
	}
	first, last := len(j.hidden), len(j.hidden)
	for first > 0 && j.hidden[first-1].start >= n.Start {
		first--
	}
	// The tree provides original line numbers. In the logical statement one
	// blank is enough to stand for a hidden span, regardless of its physical lines.
	var raw, code bytes.Buffer
	at := n.Start
	for _, span := range j.hidden[first:last] {
		raw.Write(j.masked[at:span.start])
		code.Write(j.code[at:span.start])
		raw.WriteByte(' ')
		code.WriteByte(' ')
		at = span.end
	}
	raw.Write(j.masked[at:n.End])
	code.Write(j.code[at:n.End])
	return logicalLine{line: j.facts[i].row, raw: raw.String(), code: code.String()}
}

func (j *jsIterationTree) statement(body *jsIterationBody, i int, weak bool) {
	ll := j.line(i)
	if j.nodes[i].Kind == "variable_declarator" {
		ll.raw, ll.code = "const "+ll.raw, "const "+ll.code
	}
	if binds, ok := jsDestructuring(ll); ok {
		for _, b := range binds {
			if st, ok := recognizeStatement(langJavaScript, b); ok {
				st.fieldBinding, st.conditional = true, weak
				body.stmts = append(body.stmts, st)
			}
		}
		return
	}
	if st, ok := recognizeStatement(langJavaScript, ll); ok {
		st.conditional = weak
		if st.assigns != "" && j.value(j.field(i, "value")).number {
			// Check any calls in the expression, then bind its numeric result.
			assigns := st.assigns
			st.assigns = ""
			body.stmts = append(body.stmts, st, stmtDraft{line: st.line, assigns: assigns, conditional: weak})
			return
		}
		body.stmts = append(body.stmts, st)
	}
}

// Attach only checks whose if statement belongs to this iteration unit. In
// particular, adding a unit must not move any check away from the original.
func attachJSIterationChecks(units []taint.Unit, hosts []taint.HostAllowlist, values []fixedListCheck) {
	if len(units) == 0 {
		return
	}
	hostAt := make(map[taint.CheckOffset]taint.HostAllowlist)
	for _, h := range hosts {
		if h.Offset.Known() {
			hostAt[h.Offset] = h
		}
	}
	valueAt := make(map[taint.CheckOffset]taint.FixedValue)
	for _, v := range values {
		if v.Offset.Known() {
			valueAt[v.Offset] = v.FixedValue
		}
	}
	for i := range units {
		u := &units[i]
		for _, event := range u.IterationScopes {
			if event.Kind != taint.ScopeCheck {
				continue
			}
			if h, ok := hostAt[event.Offset]; ok {
				u.HostAllowlists = append(u.HostAllowlists, h)
			}
			if v, ok := valueAt[event.Offset]; ok {
				u.FixedValues = append(u.FixedValues, v)
			}
		}
	}
}
