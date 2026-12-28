package engine

import (
	"cmp"
	"context"
	"regexp"
	"slices"
	"strings"
	"unicode"

	"github.com/nox-hq/nox/core/lexctx"
	"github.com/nox-hq/nox/core/taint"
	"github.com/nox-hq/nox/core/treesitter"
)

// A query built from a parameter is a hint, because a caller elsewhere could pass request
// data (paramSQLFlows). Nobody outside its block can call a local function of C#. Where
// every use of its name is a call with literals, the query is one the code wrote itself
// (#1541). It is a proof: whatever has a form that isn't named here keeps the hint.

type localFunctions struct {
	src   []byte
	nodes []treesitter.Node
	kids  [][]int32
	names map[string][]int32 // the identifiers of each name, in the order of the file
	made  []int32            // what is made with new, in that order
	tops  map[int32]int32
	texts map[int32]bool
	left  int             // how many calls more are looked at
	vars  map[string]bool // by variable, whether it is a text that only becomes commands
}

// attachFixedCallers marks the units of the local functions that only get literals.
func attachFixedCallers(lang lexctx.Lang, units []taint.Unit, content []byte) {
	if lang != lexctx.LangCSharp || !strings.Contains(string(content), "Command") {
		return
	}
	p := sharedTreeParser()
	if p == nil {
		return
	}
	tree, lim := p.ParseFile(context.Background(), "csharp", content, treesitter.Budget{})
	if lim != nil || len(tree.Nodes) == 0 || tree.Nodes[0].HasError {
		return
	}
	l := &localFunctions{src: content, nodes: tree.Nodes, kids: make([][]int32, len(tree.Nodes)), names: map[string][]int32{}, tops: map[int32]int32{}, left: 1_000_000}
	var declared []int32
	for i := range l.nodes {
		n := &l.nodes[i]
		if i > 0 && n.Named && !n.Extra {
			l.kids[n.Parent] = append(l.kids[n.Parent], int32(i))
		}
		switch n.Kind {
		case "identifier":
			name := l.name(int32(i))
			if strings.ContainsFunc(name, func(r rune) bool { return r == '\\' || r > unicode.MaxASCII }) {
				return // the same name can be written in several ways
			}
			l.names[name] = append(l.names[name], int32(i))
		case "object_creation_expression", "implicit_object_creation_expression":
			l.made = append(l.made, int32(i))
		case "local_function_statement", "method_declaration":
			declared = append(declared, int32(i))
		}
	}
	type named struct {
		line int
		name string
	}
	fixed := map[named]bool{}
	line, at := 1, uint32(0)
	for _, fn := range declared {
		start := l.nodes[fn].Start
		line += strings.Count(string(content[at:start]), "\n")
		at = start
		key := named{line, l.name(l.child(fn, "name"))}
		before, seen := fixed[key]
		fixed[key] = (before || !seen) && l.kind(fn) == "local_function_statement" && l.onlyLiterals(fn)
	}
	for i := range units {
		units[i].FixedCallers = units[i].FuncName != "" && fixed[named{units[i].Line, strings.TrimPrefix(units[i].FuncName, "@")}]
	}
}

func (l *localFunctions) str(i int32) string {
	if i < 0 {
		return ""
	}
	return string(l.src[l.nodes[i].Start:l.nodes[i].End])
}

// name is an identifier as the language takes it: @Has is Has.
func (l *localFunctions) name(i int32) string { return strings.TrimPrefix(l.str(i), "@") }

func (l *localFunctions) kind(i int32) string { return l.nodes[i].Kind }

// child is the child of i in a field, -1 for none.
func (l *localFunctions) child(i int32, field string) int32 {
	for _, k := range l.kids[i] {
		if l.nodes[k].Field == field {
			return k
		}
	}
	return -1
}

// uses are the identifiers of a name inside a node.
func (l *localFunctions) uses(name string, in int32) []int32 {
	all := l.names[name]
	from, _ := slices.BinarySearch(all, in)
	to, _ := slices.BinarySearchFunc(all, l.nodes[in].End, func(u int32, end uint32) int { return cmp.Compare(l.nodes[u].Start, end) })
	return all[from:max(from, to)]
}

// onlyLiterals reports whether the queries of a local function hold nothing but literals,
// its own and those of its callers.
func (l *localFunctions) onlyLiterals(fn int32) bool {
	name, list, body := l.child(fn, "name"), l.child(fn, "parameters"), l.child(fn, "body")
	if name < 0 || list < 0 || body < 0 {
		return false
	}
	params := l.kids[list]
	fixed, text := make([]bool, len(params)), make([]bool, len(params))
	for i, p := range params {
		// More than a type and a name: ref, params, a default.
		if l.kind(p) != "parameter" || len(l.kids[p]) != 2 {
			return false
		}
		// Any other type may make another text of the literal.
		text[i] = literalTypes[l.str(l.kids[p][0])]
		fixed[i] = true
	}
	calls := 0
	for _, use := range l.names[l.name(name)] {
		if use == name {
			continue
		}
		l.left--
		if l.left < 0 {
			return false
		}
		call := l.nodes[use].Parent
		if l.kind(call) != "invocation_expression" || l.nodes[use].Field != "function" {
			return false
		}
		args := l.kids[l.child(call, "arguments")]
		if len(args) != len(params) {
			return false
		}
		for i, a := range args {
			fixed[i] = fixed[i] && text[i] && literalKinds[l.kind(l.kids[a][0])]
		}
		calls++
	}
	if calls == 0 {
		return false
	}
	given := map[string]bool{}
	l.texts, l.vars = map[int32]bool{}, map[string]bool{}
	for i, p := range params {
		if fixed[i] {
			given[l.name(l.child(p, "name"))] = true
		}
	}
	for i, p := range params {
		for _, use := range l.uses(l.name(l.child(p, "name")), body) {
			l.left--
			if l.left < 0 {
				return false
			}
			if fixed[i] && !l.bound(use) && !l.straight(l.top(use), body, given) || !fixed[i] && !l.connects(use) {
				return false
			}
		}
	}
	for _, use := range l.uses("CommandText", body) {
		l.left--
		if l.left < 0 {
			return false
		}
		set := l.nodes[l.nodes[use].Parent].Parent
		if l.kind(set) != "assignment_expression" || l.nodes[l.nodes[use].Parent].Field != "left" || !l.straight(l.child(set, "right"), body, given) {
			return false
		}
	}
	from, _ := slices.BinarySearch(l.made, body)
	for _, made := range l.made[from:] {
		if l.nodes[made].Start >= l.nodes[body].End {
			break
		}
		l.left--
		if l.left < 0 {
			return false
		}
		typ := l.child(made, "type")
		for p, up := l.nodes[made].Parent, 0; typ < 0 && up < 3; p, up = l.nodes[p].Parent, up+1 {
			if l.kind(p) == "variable_declaration" { // TimeSpan t = new(…)
				typ = l.child(p, "type")
			} else if l.kind(p) != "equals_value_clause" && l.kind(p) != "variable_declarator" {
				break
			}
		}
		if typ >= 0 && !commandTypes.MatchString(l.str(typ)) {
			continue // new(…) may make a command
		}
		if args := l.child(made, "arguments"); args >= 0 && len(l.kids[args]) > 0 && !l.straight(l.kids[l.kids[args][0]][0], body, given) {
			return false
		}
	}
	return true
}

var literalTypes = map[string]bool{"string": true, "string?": true, "int": true, "long": true}

var literalKinds = map[string]bool{
	"string_literal": true, "verbatim_string_literal": true, "raw_string_literal": true, "integer_literal": true,
}

// top is the whole text an operand is a part of.
func (l *localFunctions) top(i int32) int32 {
	path := []int32{i}
	for {
		if t, ok := l.tops[i]; ok {
			i = t
			break
		}
		p := l.nodes[i].Parent
		if k := l.kind(p); k != "interpolation" && k != "interpolated_string_expression" && k != "binary_expression" && k != "parenthesized_expression" {
			break
		}
		i = p
		path = append(path, i)
	}
	for _, p := range path {
		l.tops[p] = i
	}
	return i
}

// text reports a text made of literals and of parameters that only get such.
func (l *localFunctions) text(i int32, given map[string]bool) bool {
	kids := l.kids[i]
	switch k := l.kind(i); k {
	case "identifier":
		return given[l.name(i)]
	case "interpolation":
		// Its braces are named as well. A format is no text.
		kids = slices.DeleteFunc(slices.Clone(kids), func(k int32) bool { return l.kind(k) == "interpolation_brace" })
	case "interpolated_string_expression":
		kids = slices.DeleteFunc(slices.Clone(kids), func(k int32) bool { return l.kind(k) != "interpolation" })
	case "binary_expression", "parenthesized_expression":
	default:
		return literalKinds[k]
	}
	return !slices.ContainsFunc(kids, func(k int32) bool { return !l.text(k, given) })
}

// straight reports a text of literals that becomes a command as it is, or by way of a
// variable that is used for nothing else.
func (l *localFunctions) straight(i, body int32, given map[string]bool) bool {
	if l.kind(i) != "identifier" || given[l.name(i)] {
		return l.textAt(i, given) && l.becomes(i, body)
	}
	name := l.name(i)
	ok, seen := l.vars[name]
	if !seen {
		p := l.nodes[l.uses(name, body)[0]].Parent
		ok = l.kind(p) == "variable_declarator" && len(l.kids[p]) == 2 && l.textAt(l.kids[p][1], given) && l.becomes(l.kids[p][1], body)
		l.vars[name] = ok
	}
	return ok && l.sees(i, l.uses(name, body)[0])
}

// sees reports whether i stands in the block that declares a variable. Outside it, the name
// is a field.
func (l *localFunctions) sees(i, declared int32) bool {
	p := l.nodes[declared].Parent
	for p > 0 && l.kind(p) != "block" {
		p = l.nodes[p].Parent
	}
	return l.nodes[p].Start <= l.nodes[i].Start && l.nodes[i].Start < l.nodes[p].End
}

// textAt is text, worked out once.
func (l *localFunctions) textAt(i int32, given map[string]bool) bool {
	ok, seen := l.texts[i]
	if !seen {
		ok = l.text(i, given)
		l.texts[i] = ok
	}
	return ok
}

// becomes reports a text that becomes a command, or a variable that only does that.
func (l *localFunctions) becomes(i, body int32) bool {
	p := l.nodes[i].Parent
	if l.kind(p) != "variable_declarator" {
		return l.command(i)
	}
	// Any other type may make another text of it.
	if typ := l.child(l.nodes[p].Parent, "type"); l.str(typ) != "string" && l.str(typ) != "var" {
		return false
	}
	name := l.child(p, "name")
	if name < 0 {
		return false
	}
	key := "=" + l.name(name)
	ok, seen := l.vars[key]
	if !seen {
		ok = !slices.ContainsFunc(l.uses(l.name(name), body), func(u int32) bool { return u != name && !l.command(u) })
		l.vars[key] = ok
	}
	return ok
}

// command reports the text of a command: c.CommandText = text, new SqlCommand(text, …).
func (l *localFunctions) command(i int32) bool {
	p := l.nodes[i].Parent
	if l.kind(p) == "assignment_expression" {
		left := l.child(p, "left")
		return l.nodes[i].Field == "right" && l.operator(p) == "=" && l.kind(left) == "member_access_expression" && l.str(l.child(left, "name")) == "CommandText"
	}
	return l.created(i, 0)
}

func (l *localFunctions) operator(i int32) string {
	return strings.TrimSpace(string(l.src[l.nodes[l.child(i, "left")].End:l.nodes[l.child(i, "right")].Start]))
}

// commandTypes run their first argument. A command of the project may do anything with it.
var commandTypes = regexp.MustCompile(`^(?:global::)?(?:\w+\.)*(?:Sql|Sqlite|SQLite|MySql|Npgsql|Oracle|OleDb|Odbc|Firebird|Fb)Command$`)

// created reports the n-th argument of a command that is made.
func (l *localFunctions) created(i int32, n int) bool {
	arg := l.nodes[i].Parent
	list := l.nodes[arg].Parent
	made := l.nodes[max(list, 0)].Parent
	return l.kind(arg) == "argument" && l.nodes[arg].Start == l.nodes[i].Start && len(l.kids[arg]) == 1 && l.kind(made) == "object_creation_expression" &&
		commandTypes.MatchString(l.str(l.child(made, "type"))) && slices.Index(l.kids[list], arg) == n
}

// connects reports the use of a connection: c.CreateCommand(), new SqlCommand(text, c).
func (l *localFunctions) connects(i int32) bool {
	p := l.nodes[i].Parent
	return l.kind(p) == "member_access_expression" && l.nodes[i].Field == "expression" && l.str(l.child(p, "name")) == "CreateCommand" && l.nodes[p].Field == "function" || l.created(i, 1)
}

// bound reports a value that is bound: AddWithValue("@n", v).
func (l *localFunctions) bound(i int32) bool {
	arg := l.nodes[i].Parent
	call := l.nodes[max(l.nodes[arg].Parent, 0)].Parent
	return l.kind(arg) == "argument" && l.nodes[arg].Start == l.nodes[i].Start && l.kind(call) == "invocation_expression" && strings.HasSuffix(l.str(l.child(call, "function")), ".AddWithValue")
}
