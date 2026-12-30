package engine

import (
	"bytes"
	"regexp"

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
		j.facts[p].hasHidden = j.facts[p].hasHidden || j.facts[i].hasHidden || jsCanHide(j.nodes[i].Kind)
		if j.nodes[i].Kind == "optional_chain" {
			j.facts[p].optional = true
		} else if j.nodes[i].Field == "object" || j.nodes[i].Field == "function" {
			j.facts[p].optional = j.facts[p].optional || j.facts[i].optional
		}
	}
	for i := 1; i < len(j.nodes); i++ {
		parent := int(j.nodes[i].Parent)
		owner := j.facts[parent].function
		if jsFunctionScope(j.nodes[i].Kind) || j.nodes[i].Kind == "class_static_block" {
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
	hasHidden   bool
	optional    bool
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
	array     bool // every possible receiver is an array
	keyed     bool // a Map, form data, headers or search parameters: the keys are texts
	numbers   bool // elements are numbers
	indexed   bool // entries of an array have a numeric first item
	canonical bool // a path produced by path.resolve
	unset     bool // declared, with no value yet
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

func jsCanHide(kind string) bool {
	switch kind {
	case "class", "assignment_expression", "augmented_assignment_expression", "update_expression", "optional_chain":
		return true
	}
	return jsFunctionScope(kind)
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
	field := j.nodes[c].Field
	switch j.nodes[i].Kind {
	case "if_statement", "ternary_expression":
		if field != "condition" {
			path.conditional, path.weak = true, true
		}
	case "for_statement":
		if field == "body" || field == "increment" {
			path.conditional = true
		}
	case "while_statement":
		if field == "body" {
			path.conditional = true
		}
	case "do_statement", "switch_case", "switch_default", "catch_clause":
		path.conditional, path.weak = true, true
	case "try_statement":
		if field == "body" {
			path.conditional, path.weak = true, true
		}
	case "call_expression", "subscript_expression":
		if j.facts[i].optional && (field == "arguments" || field == "index") {
			path.conditional, path.weak = true, true
		}
	case "augmented_assignment_expression":
		if field == "right" && j.logicalAssignment(i) {
			path.conditional, path.weak = true, true
		}
	case "assignment_pattern", "object_assignment_pattern":
		if field == "right" {
			path.conditional, path.weak = true, true
		}
	case "binary_expression":
		if field == "right" && j.shortCircuit(i) {
			path.conditional, path.weak = true, true
		}
		return path
	case "expression_statement":
		path.effect = true
		return path
	case "parenthesized_expression", "sequence_expression":
		return path
	}
	path.effect = false
	return path
}

// These expressions execute without an enclosing expression statement.
func jsIterationHeader(kind, field string) bool {
	switch kind {
	case "if_statement", "while_statement", "do_statement":
		return field == "condition"
	case "for_statement":
		return field == "initializer" || field == "condition"
	case "for_in_statement":
		return field == "right"
	case "switch_statement", "switch_case", "required_parameter", "optional_parameter":
		return field == "value"
	case "with_statement":
		return field == "object"
	case "assignment_pattern", "object_assignment_pattern":
		return field == "right"
	case "pair_pattern":
		return field == "key"
	}
	return false
}

func (j *jsIterationTree) staticField(i int) bool {
	for c := j.facts[i].first; c != 0; c = j.facts[c].next {
		if j.nodes[c].Kind == "static" {
			return true
		}
	}
	return false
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

func (j *jsIterationTree) splitExpression(i int) bool {
	switch j.nodes[i].Kind {
	case "ternary_expression", "sequence_expression", "binary_expression":
		return true
	}
	return false
}

// walk records the operands of split expressions separately.
func (j *jsIterationTree) expressionStatement(body *jsIterationBody, i int, weak bool) {
	i = j.unparen(i)
	switch j.nodes[i].Kind {
	case "lexical_declaration", "variable_declaration", "empty_statement", "expression_statement", "class":
		return
	}
	if i != 0 && !j.splitExpression(i) {
		j.statement(body, i, weak)
	}
}

func (j *jsIterationTree) walk(i int, body *jsIterationBody, path jsIterationPath) {
	kind := j.nodes[i].Kind
	function := jsFunctionScope(kind)
	loop := kind == "for_in_statement"
	static := kind == "class_static_block"
	class := kind == "class" || kind == "class_declaration"
	classField := kind == "field_definition" || kind == "public_field_definition"
	var computed int
	if kind == "method_definition" {
		if name := j.field(i, "name"); name != 0 && j.nodes[name].Kind == "computed_property_name" {
			computed = name
			j.walk(name, body, path)
			if body != nil {
				j.statement(body, name, path.weak)
			}
		}
	}
	callback, from := j.callback(i)
	if function || loop || static || kind == "statement_block" || kind == "catch_clause" || kind == "for_statement" || kind == "switch_body" {
		defer j.restore(len(j.bindings))
	}
	if kind == "class" {
		defer j.hide(i, "")
	}
	if class {
		if name := j.field(i, "name"); name != 0 {
			if kind == "class" {
				defer j.restore(len(j.bindings))
				if body != nil {
					body.scope(taint.ScopeEnter, "", 0)
					defer body.scope(taint.ScopeLeave, "", 0)
				}
			}
			binding := j.text(name)
			j.bind(binding, jsCollection{})
			if body != nil {
				body.scope(taint.ScopeDeclare, binding, 0)
			}
		}
	}
	if loop {
		if pattern := j.varPattern(i); pattern != 0 {
			defer j.joinVarLoop(len(j.bindings))
		}
	}
	if function {
		j.functions++
		defer j.leaveFunction(len(j.writes))
		defer j.hide(i, "")
	}
	if function && !callback {
		body = nil
	}
	if static && body != nil {
		body.scope(taint.ScopeEnter, "", 0)
		defer body.scope(taint.ScopeLeave, "", 0)
	}
	if function || static || i == 0 {
		for _, name := range j.facts[i].vars {
			j.bind(name, jsCollection{unset: true})
			if static && body != nil {
				body.scope(taint.ScopeDeclare, name, 0)
			}
		}
	}
	if function {
		if name := j.functionName(i); name != "" {
			j.bind(name, jsCollection{})
		}
		j.namesOf(j.params(i), -1, func(name string, position int) {
			if callback && position == 1 && !from.keyed {
				j.bind(name, jsCollection{number: true})
				return
			}
			j.bind(name, jsCollection{path: name, parts: 1})
		})
	}
	var callbackBody *jsIterationBody
	if callback {
		callbackBody = j.iterationBody(i, body, true, from)
	}
	if body != nil {
		switch kind {
		case "statement_block", "catch_clause", "switch_case", "switch_default", "for_statement", "while_statement":
			body.scope(taint.ScopeEnter, "", 0)
			defer body.scope(taint.ScopeLeave, "", 0)
		case "do_statement":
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

	var guard logicalLine
	var kept, rejected []taint.HostAllowlist // folder checks that hold if the condition does, or doesn't
	var increment int
	split := body != nil && path.effect && j.splitExpression(i)
	for c := j.facts[i].first; c != 0; c = j.facts[c].next {
		if c == computed {
			continue
		}
		field := j.nodes[c].Field
		if kind == "for_statement" && field == "increment" {
			increment = c
			continue
		}
		if classField && field == "value" && !j.staticField(i) {
			// The value is made with each instance, not here. A function in it, also
			// one handed to a wrapper, has loops of its own.
			j.walk(c, nil, jsIterationPath{conditional: true, weak: true})
			continue
		}
		if field == "body" && (loop || function) {
			active := callbackBody
			if loop {
				active = j.iterationBody(i, body, false, jsCollection{})
			}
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
		active := body
		if function {
			active = callbackBody
		}
		if active != nil && field == "body" && (kind == "for_statement" || kind == "while_statement") {
			// The initializer and first condition run even if the body is
			// skipped. Only writes from a round join at the loop exit.
			active.scope(taint.ScopeEnterLoop, "", 0)
			defer active.scope(taint.ScopeLeave, "", 0) //nolint:gocritic // Only the body child can open this scope.
		}
		header := active != nil && (jsIterationHeader(kind, field) ||
			classField && (field == "value" || j.nodes[c].Kind == "computed_property_name") ||
			kind == "class_heritage" && j.nodes[c].Named && !j.nodes[c].Extra)
		operand := split && j.nodes[c].Named && !j.nodes[c].Extra
		child.effect = child.effect || header || operand
		var inside []taint.HostAllowlist
		if active != nil && kind == "if_statement" {
			switch field {
			case "consequence":
				inside = kept
			case "alternative":
				inside = rejected
			}
			if inside != nil {
				active.scope(taint.ScopeEnter, "", 0)
				active.checkFolders(inside)
			}
		}
		j.walk(c, active, child)
		if header || operand {
			j.expressionStatement(active, c, child.weak)
		}
		if header && kind == "if_statement" {
			guard = j.line(c)
			kept, rejected = j.folderChecks(c, true), j.folderChecks(c, false)
		}
		if inside != nil {
			active.scope(taint.ScopeLeave, "", 0)
		}
	}
	if increment != 0 {
		// The body runs before the increment, which has its own expression
		// span. Keep its hidden spans separate from the later source text.
		hidden := j.hidden
		j.hidden = nil
		child := j.childPath(i, increment, path)
		child.effect = body != nil
		j.walk(increment, body, child)
		if body != nil {
			j.expressionStatement(body, increment, child.weak)
		}
		j.hidden = hidden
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
				v.keyed = simple && v.keyed || !simple && textKeys(name)
			}
			if functionScoped {
				if rhs != 0 {
					j.assign(name, v, path.conditional)
				}
				return
			}
			v.unset = rhs == 0
			j.bind(name, v)
			if body != nil {
				body.scope(taint.ScopeDeclare, name, 0)
			}
		})
		if functionScoped && rhs == 0 {
			return
		}
	case "assignment_expression", "augmented_assignment_expression":
		left := j.field(i, "left")
		j.namesOf(left, -1, func(name string, _ int) {
			v := value
			if j.nodes[left].Kind != "identifier" {
				v = jsCollection{path: value.path, source: value.source, request: value.request}
			}
			j.assign(name, v, path.conditional)
		})
		if body != nil && !path.effect {
			j.statement(body, i, path.weak)
			result := ""
			if j.nodes[left].Kind == "identifier" {
				result = j.text(left)
			}
			j.hide(i, result)
		}
	case "update_expression":
		arg := j.field(i, "argument")
		if arg != 0 && j.nodes[arg].Kind == "identifier" {
			j.assign(j.text(arg), value, path.conditional)
		}
		if body != nil && !path.effect {
			j.statement(body, i, path.weak)
			j.hide(i, "0")
		}
	case "optional_chain":
		if body != nil {
			replacement := ""
			if j.nodes[j.nodes[i].Parent].Kind == "member_expression" {
				replacement = "."
			}
			j.hide(i, replacement)
		}
	}
	if body == nil {
		return
	}
	switch kind {
	case "expression_statement":
		j.expressionStatement(body, j.firstNamed(i), path.weak)
	case "variable_declarator", "return_statement", "throw_statement":
		j.statement(body, i, path.weak)
	case "if_statement":
		if j.field(i, "alternative") == 0 && j.rejectsFolder(i) {
			body.checkFolders(rejected)
		}
		if guard.line != 0 {
			guard.line, guard.code = j.facts[i].row, "if "+guard.code
			guard.raw = "if " + guard.raw
			draft, _ := conditionGuard(langJavaScript, guard)
			draft.line = guard.line
			body.guards = append(body.guards, draft)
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
		if weak {
			value = value.join(previous)
		}
		if j.functions > 0 {
			j.writes = append(j.writes, jsCollectionWrite{binding, previous})
		}
		*binding = value
	}
}

// Keep a possible source and retain shape only when both values agree.
func (v jsCollection) join(other jsCollection) jsCollection {
	if !v.source && other.source {
		v, other = other, v
	}
	v.number = v.number && other.number
	v.array = v.array && other.array
	v.keyed = v.keyed || other.keyed
	v.numbers = v.numbers && other.numbers
	v.indexed = v.indexed && other.indexed
	v.canonical = (v.canonical || v.unset) && (other.canonical || other.unset) && (v.canonical || other.canonical)
	v.unset = v.unset && other.unset
	v.request = v.request || other.request
	return v
}

func (j *jsIterationTree) logicalAssignment(i int) bool {
	if j.nodes[i].Kind == "augmented_assignment_expression" {
		switch j.nodes[j.field(i, "operator")].Kind {
		case "??=", "||=", "&&=":
			return true
		}
	}
	return false
}

func (j *jsIterationTree) expression(i int) jsCollection {
	switch j.nodes[i].Kind {
	case "identifier":
		name := j.text(i)
		if v := j.names[name]; v != nil {
			return *v
		}
		return jsCollection{path: name, parts: 1}
	case "number", "update_expression":
		return jsCollection{number: true}
	case "array":
		return j.arrayOf(i)
	case "sequence_expression":
		var last jsCollection
		for c := j.firstNamed(i); c != 0; c = j.facts[c].next {
			if j.nodes[c].Named && !j.nodes[c].Extra {
				last = j.value(c)
			}
		}
		return last
	case "spread_element":
		return j.value(j.firstNamed(i))
	case "parenthesized_expression", "await_expression", "as_expression", "non_null_expression":
		return j.value(j.firstNamed(i))
	case "member_expression":
		object, prop := j.field(i, "object"), j.field(i, "property")
		v := j.value(object)
		if prop == 0 || v.number {
			return jsCollection{}
		}
		name := j.text(prop)
		keyed := textKeys(name)
		if v.source {
			if name == "length" {
				return jsCollection{number: true}
			}
			return jsCollection{path: v.path, source: true, keyed: keyed}
		}
		if v.parts == 0 || v.parts >= 3 {
			return jsCollection{}
		}
		path := v.path + "." + name
		_, source := j.catalog.Source("javascript", path)
		return jsCollection{path: path, parts: v.parts + 1, source: source, keyed: keyed}
	case "subscript_expression":
		v := j.value(j.field(i, "object"))
		if v.numbers {
			return jsCollection{number: true}
		}
		if v.source {
			return jsCollection{path: v.path, source: true}
		}
	case "assignment_expression":
		return j.value(j.field(i, "right"))
	case "augmented_assignment_expression":
		left, right := j.value(j.field(i, "left")), j.value(j.field(i, "right"))
		if j.logicalAssignment(i) {
			return right.join(left)
		}
		if j.nodes[j.field(i, "operator")].Kind == "+=" {
			return jsCollection{path: left.path, source: left.source}
		}
		return jsCollection{number: true}
	case "ternary_expression":
		return j.value(j.field(i, "consequence")).join(j.value(j.field(i, "alternative")))
	case "binary_expression":
		operator := j.field(i, "operator")
		if operator == 0 {
			return jsCollection{}
		}
		switch j.nodes[operator].Kind {
		case "||", "??", "&&":
			return j.value(j.field(i, "right")).join(j.value(j.field(i, "left")))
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
	case "new_expression":
		constructor := j.field(i, "constructor")
		arg := j.value(j.firstNamed(j.field(i, "arguments")))
		switch {
		case j.builtin(constructor, "Array"):
			return j.arrayOf(j.field(i, "arguments"))
		case j.builtin(constructor, "URL"):
			return jsCollection{path: arg.path, source: arg.source}
		case j.builtin(constructor, "URLSearchParams"), j.builtin(constructor, "Map"), j.builtin(constructor, "FormData"), j.builtin(constructor, "Headers"):
			return jsCollection{path: arg.path, source: arg.source, keyed: true}
		}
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

var jsPathModule = regexp.MustCompile(`(?i)(?:^|_)(?:path|posix|win32|fsp?|fse|promises|native)$`)

// canonicalPath reports whether a call makes a path canonical: a function of the path or
// fs module, or one of them imported by name. A text has a normalize() of its own.
func (j *jsIterationTree) canonicalPath(fn, obj int, method string) bool {
	switch {
	case fn != 0 && j.nodes[fn].Kind == "identifier":
		method = j.text(fn)
	case obj == 0:
		return false
	default:
		if prop := j.field(obj, "property"); prop != 0 {
			obj = prop // fs.promises
		}
		if j.nodes[obj].Kind != "identifier" && j.nodes[obj].Kind != "property_identifier" || !jsPathModule.MatchString(j.text(obj)) {
			return false
		}
	}
	switch method {
	case "resolve", "normalize", "realpath", "realpathSync":
		return true
	}
	return false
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
			return jsArray(j.value(arg))
		}
	}
	if j.builtin(obj, "Array") {
		switch method {
		case "from", "fromAsync":
			return jsArray(j.value(arg))
		case "of":
			return j.arrayOf(j.field(i, "arguments"))
		}
	}
	if j.builtin(obj, "JSON") && method == "parse" {
		return j.value(arg)
	}
	switch method {
	case "json", "formData", "text":
		v := j.value(fn)
		if src, ok := j.catalog.Source("javascript", v.path); ok && src.Kind == taint.SourceHTTPBody {
			v.keyed = method == "formData"
			return v
		}
	case "split":
		// Splitting always returns an array. Keep the existing treatment of
		// local configuration, where each element can be a chosen base path.
		if j.isLocalConfiguration(from.path) {
			return jsCollection{array: true}
		}
		return jsArray(from)
	case "filter", "slice", "flat", "flatMap", "toSorted", "toReversed", "toSpliced":
		return jsArray(from)
	case "find", "at", "values":
		from.array = false
		return from
	case "entries":
		return jsCollection{path: from.path, source: from.source, indexed: !from.keyed}
	case "keys":
		return jsCollection{path: from.path, source: from.source, numbers: !from.keyed}
	case "map":
		if j.builtin(arg, "Number") {
			return jsCollection{array: true, numbers: true}
		}
		if arg != 0 && j.nodes[arg].Kind == "arrow_function" {
			mapped := j.value(j.field(arg, "body"))
			if mapped.number {
				return jsCollection{array: true, numbers: true}
			}
			return jsArray(mapped)
		}
		return jsCollection{array: true}
	}
	return jsCollection{canonical: j.canonicalPath(fn, obj, method)}
}

// textKeys reports whether a property of this name is a collection whose keys are texts.
func textKeys(name string) bool { return name == "searchParams" || name == "headers" }

func jsArray(v jsCollection) jsCollection {
	return jsCollection{path: v.path, source: v.source, array: true, numbers: v.numbers}
}

func (j *jsIterationTree) isLocalConfiguration(path string) bool {
	src, _ := j.catalog.Source("javascript", path)
	return src.Kind == taint.SourceArgv || src.Kind == taint.SourceEnv
}

func (j *jsIterationTree) arrayOf(i int) jsCollection {
	if i != 0 {
		for c := j.firstNamed(i); c != 0; c = j.facts[c].next {
			// A local configuration value does not make other literal cells request inputs.
			if v := j.value(c); v.source && !j.isLocalConfiguration(v.path) {
				return jsCollection{path: v.path, source: true, array: true}
			}
		}
	}
	return jsCollection{array: true}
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
	written := false // the header names a variable from before the loop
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
		written = !declared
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
	follow := func(name string, index int) {
		if active != nil && !callback && !functionScoped && !written {
			active.scope(taint.ScopeDeclare, name, 0)
		}
		if from.numbers || from.indexed && index == 0 && j.nodes[bind].Kind == "array_pattern" {
			j.bind(name, jsCollection{number: true})
			if active != nil && (functionScoped || written) {
				active.stmts = append(active.stmts, stmtDraft{line: row, assigns: name})
				active.seeds++
			}
			return
		}
		j.bind(name, jsCollection{path: from.path, source: from.source})
		if active != nil && (from.source || functionScoped || written) {
			st := stmtDraft{line: row, assigns: name}
			if from.source {
				st.chains, st.fieldBinding = []string{from.path}, true
			}
			active.stmts = append(active.stmts, st)
			active.seeds++
		}
	}
	j.namesOf(bind, -1, follow)
	if callback && from.keyed {
		j.namesOf(j.params(i), -1, func(name string, position int) {
			if position == 1 { // forEach of a Map or form data gives the key there
				follow(name, position)
			}
		})
	}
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

type jsHiddenSpan struct {
	start, end  uint32
	replacement string
	join        bool
}

// Keep only the outermost spans. The child has already been processed, and
// the enclosing expression sees its value or a blank.
func (j *jsIterationTree) hide(i int, replacement string) {
	n := j.nodes[i]
	for len(j.hidden) > 0 && j.hidden[len(j.hidden)-1].start >= n.Start {
		j.hidden = j.hidden[:len(j.hidden)-1]
	}
	j.hidden = append(j.hidden, jsHiddenSpan{n.Start, n.End, replacement, n.Kind == "optional_chain"})
}

func (j *jsIterationTree) line(i int) logicalLine {
	n := j.nodes[i]
	if !j.facts[i].hasHidden || len(j.hidden) == 0 || j.hidden[len(j.hidden)-1].start < n.Start {
		return logicalLine{line: j.facts[i].row, raw: string(j.masked[n.Start:n.End]), code: string(j.code[n.Start:n.End])}
	}
	first, last := len(j.hidden), len(j.hidden)
	for first > 0 && j.hidden[first-1].start >= n.Start {
		first--
	}
	// The tree provides the line number, so each span can be replaced without
	// walking its text or restoring its newlines.
	var raw, code bytes.Buffer
	at := n.Start
	for _, span := range j.hidden[first:last] {
		raw.Write(j.masked[at:span.start])
		code.Write(j.code[at:span.start])
		if !span.join {
			raw.WriteByte(' ')
			code.WriteByte(' ')
		}
		if span.replacement != "" {
			raw.WriteString(span.replacement)
			code.WriteString(span.replacement)
			if !span.join {
				raw.WriteByte(' ')
				code.WriteByte(' ')
			}
		}
		at = span.end
	}
	raw.Write(j.masked[at:n.End])
	code.Write(j.code[at:n.End])
	return logicalLine{line: j.facts[i].row, raw: raw.String(), code: code.String()}
}

func (j *jsIterationTree) statement(body *jsIterationBody, i int, weak bool) {
	ll := j.line(i)
	node := j.nodes[i].Kind
	lhs := j.field(i, "left")
	pattern := node == "assignment_expression" && (j.nodes[lhs].Kind == "array_pattern" || j.nodes[lhs].Kind == "object_pattern")
	if node == "variable_declarator" || pattern {
		ll.raw, ll.code = "const "+ll.raw, "const "+ll.code
	}
	if j.logicalAssignment(i) && j.nodes[lhs].Kind == "identifier" {
		op := j.nodes[j.field(i, "operator")]
		start := int(op.Start - j.nodes[i].Start)
		ll.raw = blankRange(ll.raw, start, start+2)
		ll.code = blankRange(ll.code, start, start+2)
		weak = true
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
		if node == "update_expression" {
			arg := j.field(i, "argument")
			if arg != 0 && j.nodes[arg].Kind == "identifier" {
				st.assigns = j.text(arg)
			}
		}
		if st.assigns != "" && (j.value(i).number || j.value(j.field(i, "value")).number) {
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
	hostAt := make(map[taint.CheckOffset][]taint.HostAllowlist) // one if can check several values
	for _, h := range hosts {
		if h.Offset.Known() {
			hostAt[h.Offset] = append(hostAt[h.Offset], h)
		}
	}
	valueAt := make(map[taint.CheckOffset][]taint.FixedValue)
	for _, v := range values {
		if v.Offset.Known() {
			valueAt[v.Offset] = append(valueAt[v.Offset], v.FixedValue)
		}
	}
	for i := range units {
		u := &units[i]
		for _, event := range u.IterationScopes {
			if event.Kind != taint.ScopeCheck {
				continue
			}
			u.HostAllowlists = append(u.HostAllowlists, hostAt[event.Offset]...)
			u.FixedValues = append(u.FixedValues, valueAt[event.Offset]...)
		}
	}
}
