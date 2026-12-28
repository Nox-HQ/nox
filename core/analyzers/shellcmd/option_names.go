package shellcmd

import (
	"cmp"
	"slices"
	"strings"

	"github.com/nox-hq/nox/core/lexctx"
	"github.com/nox-hq/nox/core/taint/engine"
)

// Options that a file keeps in a variable (#1554):
//
//	const options = { shell: true };
//	spawn('ls ' + x, [], options);
//
// The shell counts as on if anything the variable is set to in its scope switches it on: an
// object or a dict that is written out, one that it spreads, or options.shell = true. Neither
// the order nor a branch matters, so options.shell = false behind it does not count. What a
// Python function does to a global variable is not followed.

// optionVar is a variable in its scope, a function, a block or the file.
type optionVar struct {
	start, end uint32
	outer      *optionVar // the one of that name around it
	on         bool
	spreadBy   []*optionVar
}

// optionName is a name where it is used.
type optionName struct {
	name string
	at   uint32
}

// optionValue is an object or dict that a name is set to, or an entry of it.
type optionValue struct {
	optionName
	on, set bool // set: it says something about the shell
	spreads []optionName
}

type optionVars map[string][]*optionVar

var (
	optionScopes = wordSet("function_declaration function_expression arrow_function method_definition generator_function generator_function_declaration function_definition lambda")
	optionSets   = wordSet("variable_declarator assignment assignment_expression assignment_pattern object_assignment_pattern default_parameter typed_default_parameter required_parameter optional_parameter named_expression")
	optionWraps  = wordSet("as_expression satisfies_expression parenthesized_expression")
)

// readOptionVars reads the variables of a file; none if it does not parse.
func readOptionVars(path string, lang lexctx.Lang, text string) optionVars {
	vars := optionVars{}
	if !strings.Contains(text, "shell") {
		return vars // no options say anything about it
	}
	tree := engine.SyntaxTree(path, lang, []byte(text))
	if tree == nil || len(tree.Nodes) == 0 {
		return vars
	}
	nodes := tree.Nodes
	str := func(i int32) string { return text[nodes[i].Start:nodes[i].End] }
	type scoped struct {
		scope int32
		name  string
	}
	var (
		python  = lang == lexctx.LangPython
		scope   = make([]int32, len(nodes)) // the function around a node
		binds   = make([]int32, len(nodes)) // the scope it declares its names in, -1 for none
		target  = make([]int32, len(nodes)) // the child that is set, or the key
		objects = map[int32]*optionValue{}  // by the node that holds the entries
		known   = map[scoped]bool{}         // the variables found
		values  []*optionValue
	)
	declare := func(name string, in int32) {
		if v := (scoped{in, name}); !known[v] {
			known[v] = true
			vars[name] = append(vars[name], &optionVar{start: nodes[in].Start, end: nodes[in].End})
		}
	}
	// value adds what the name at node i is set to.
	value := func(i int32) *optionValue {
		v := &optionValue{optionName: optionName{str(i), nodes[i].Start}}
		declare(v.name, 0) // if nothing else declares it
		values = append(values, v)
		return v
	}
	binds[0] = -1
	for i := int32(1); int(i) < len(nodes); i++ {
		n := &nodes[i]
		p := n.Parent
		parent := nodes[p].Kind
		scope[i], binds[i] = scope[p], -1
		if optionScopes[parent] && n.Field != "name" {
			scope[i] = p
		}
		if !n.Named || n.Extra {
			continue
		}
		switch n.Field {
		case "name", "left", "pattern", "key":
			target[p] = i
		}
		switch {
		case optionScopes[parent]:
			if n.Field == "parameters" || n.Field == "parameter" {
				binds[i] = p
			}
		case parent == "variable_declarator" && n.Field == "name":
			binds[i] = scope[i]
			if d := nodes[p].Parent; nodes[d].Kind == "lexical_declaration" { // a let or const of its block
				if binds[i] = nodes[d].Parent; nodes[binds[i]].Kind == "export_statement" {
					binds[i] = 0
				}
			}
		case parent == "for_in_statement" && n.Field == "left" && nodes[i-1].Field == "kind": // const x of xs
			if binds[i] = p; nodes[i-1].Kind == "var" {
				binds[i] = scope[i]
			}
		case parent == "catch_clause" && n.Field == "parameter":
			binds[i] = p
		case python && n.Field == "left" && (parent == "assignment" || parent == "for_statement"):
			binds[i] = scope[i]
		case n.Field == "key", n.Field == "right", n.Field == "type", n.Field == "value" && parent != "pair_pattern":
		case strings.HasSuffix(parent, "parameters"), strings.HasSuffix(parent, "parameter"), strings.HasSuffix(parent, "pattern"), parent == "pattern_list":
			binds[i] = binds[p]
		}
		object := objects[p]
		switch n.Kind {
		case "identifier", "shorthand_property_identifier_pattern":
			if binds[i] >= 0 {
				declare(str(i), binds[i])
			}
			if parent == "spread_element" || parent == "dictionary_splat" {
				if object = objects[nodes[p].Parent]; object != nil {
					object.spreads = append(object.spreads, optionName{str(i), n.Start})
				}
			}
		case "shorthand_property_identifier":
			if object != nil && str(i) == "shell" {
				object.on, object.set, object.spreads = true, true, nil
			}
		case "spread_element":
			if object != nil && object.set {
				object.on = true // it may turn the shell on, as in options written in the call
			}
		case "argument_list":
			if d := objects[p]; d != nil { // dict(shell=True)
				objects[i] = d
			}
		}
		if n.Field != "value" && n.Field != "right" {
			continue
		}
		off := jsShellOff[str(i)]
		if python {
			off = pyShellOff[str(i)]
		}
		if entry := objects[nodes[p].Parent]; entry != nil && (parent == "pair" || parent == "keyword_argument") {
			if strings.Trim(str(target[p]), `'"`) == "shell" {
				entry.on, entry.set, entry.spreads = !off, true, nil
			}
			continue
		}
		if !optionSets[parent] || target[p] == 0 {
			continue
		}
		set, holder := target[p], i
		for optionWraps[nodes[holder].Kind] && int(holder)+1 < len(nodes) { // { … } as const
			holder++
			for int(holder)+1 < len(nodes) && !nodes[holder].Named {
				holder++
			}
		}
		switch kind := nodes[set].Kind; {
		case kind == "identifier" || kind == "shorthand_property_identifier_pattern":
			if k := nodes[holder].Kind; k == "object" || k == "dictionary" || python && k == "call" && strings.HasPrefix(str(holder), "dict(") {
				objects[holder] = value(set)
			}
		case strings.HasPrefix(kind, "subscript") || kind == "member_expression": // an entry
			if rest := strings.Trim(text[nodes[set+1].End:nodes[set].End], `[]'". `); !off && rest == "shell" && nodes[set+1].Kind == "identifier" {
				value(set + 1).on = true
			}
		}
	}
	vars.link(values)
	return vars
}

// link finds the variable of each value, and hands on what spreads into another.
func (vars optionVars) link(values []*optionValue) {
	for _, all := range vars {
		slices.SortFunc(all, func(a, b *optionVar) int {
			return cmp.Or(cmp.Compare(a.start, b.start), cmp.Compare(b.end, a.end))
		})
		for i := 1; i < len(all); i++ {
			for all[i].outer = all[i-1]; all[i].outer != nil && all[i].outer.end < all[i].end; {
				all[i].outer = all[i].outer.outer
			}
		}
	}
	var on []*optionVar
	for _, v := range values {
		to := vars.find(v.name, v.at)
		if v.on {
			on = append(on, to)
		}
		for _, s := range v.spreads {
			if from := vars.find(s.name, s.at); from != nil {
				from.spreadBy = append(from.spreadBy, to)
			}
		}
	}
	for len(on) > 0 {
		v := on[len(on)-1]
		on = on[:len(on)-1]
		if v != nil && !v.on {
			v.on = true
			on = append(on, v.spreadBy...)
		}
	}
}

// find returns the variable that a name stands for at an offset, nil if none is known.
func (vars optionVars) find(name string, at uint32) *optionVar {
	all := vars[name]
	i, _ := slices.BinarySearchFunc(all, at, func(v *optionVar, at uint32) int { return cmp.Compare(v.start, at) })
	if len(all) == 0 {
		return nil
	}
	v := all[max(i-1, 0)]
	for v != nil && v.end <= at {
		v = v.outer
	}
	return v
}
