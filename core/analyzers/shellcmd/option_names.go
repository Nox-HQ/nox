package shellcmd

import (
	"cmp"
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
	on, set          bool // set: it says something about the shell
	spreads          []optionName
	spreadStart      int
	beforeLiteralOff *optionSetting
}

type optionSetting struct {
	on          bool
	spreadStart int
}

func (v *optionValue) setShell(on, fromLiteralSpread bool) {
	if !on && fromLiteralSpread {
		if v.beforeLiteralOff == nil {
			v.beforeLiteralOff = &optionSetting{v.on, v.spreadStart}
		}
		v.spreadStart = len(v.spreads)
	} else {
		v.spreads, v.spreadStart, v.beforeLiteralOff = nil, 0, nil
	}
	v.on, v.set = on, true
}

// An opaque write after a literal spread could overwrite its shell=False.
// Retain the earlier evidence in that case, using a slice offset to avoid
// copying spread lists when definite and opaque writes alternate.
func (v *optionValue) retainEarlierShell() {
	if prior := v.beforeLiteralOff; prior != nil {
		v.on = v.on || prior.on
		v.spreadStart = prior.spreadStart
		v.beforeLiteralOff = nil
	}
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
		copies  = map[int32]bool{}          // dict argument lists awaiting their first argument
		splats  = map[int32]bool{}          // dictionary literals reached through **
		known   = map[scoped]bool{}         // the variables found
		values  []*optionValue
	)
	var keyFrom, keyTo uint32
	if !python && strings.Contains(text, "[") {
		keyFrom, keyTo = fixedNonShellKey(nodes, text)
	}
	objectKind := func(i int32) bool {
		k := nodes[i].Kind
		return k == "object" || k == "dictionary" || python && k == "call" && pyDictCall(str(i))
	}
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
		if copies[p] {
			delete(copies, p)
			base := optionHolder(nodes, i)
			if nodes[base].Kind == "identifier" {
				object.spreads = append(object.spreads, optionName{str(base), nodes[base].Start})
			} else if objectKind(base) {
				objects[base] = object
			}
		}
		switch n.Kind {
		case "identifier", "shorthand_property_identifier_pattern":
			if binds[i] >= 0 {
				declare(str(i), binds[i])
			}
		case "shorthand_property_identifier":
			if object != nil && str(i) == "shell" {
				object.setShell(true, false)
			}
		case "spread_element", "dictionary_splat":
			if object != nil {
				if n.Kind == "spread_element" && object.set {
					object.on = true // it may turn the shell on, as in options written in the call
				}
				base := optionHolder(nodes, optionChild(nodes, i))
				if n.Kind == "dictionary_splat" {
					if nodes[base].Kind == "dictionary" {
						objects[base], splats[base] = object, true
						break
					}
					object.retainEarlierShell()
				}
				if nodes[base].Kind == "identifier" {
					object.spreads = append(object.spreads, optionName{str(base), nodes[base].Start})
				}
			}
		case "argument_list":
			if d := objects[p]; d != nil { // dict(shell=True)
				objects[i] = d
				copies[i] = true
			}
		}
		if n.Field != "value" && n.Field != "right" {
			continue
		}
		off := jsShellOff[str(i)]
		if python {
			off = pyShellOff[str(i)]
		}
		owner := nodes[p].Parent
		if entry := objects[owner]; entry != nil && (parent == "pair" || parent == "keyword_argument") {
			key := str(target[p])
			literalKey := key == "'shell'" || key == `"shell"`
			fromLiteralSpread := splats[owner]
			if strings.Trim(key, `'"`) == "shell" && (!off || !fromLiteralSpread || literalKey) {
				entry.setShell(!off, fromLiteralSpread)
			} else if python && parent == "pair" && !off && entry.beforeLiteralOff != nil && !pyPlainKey.MatchString(key) {
				entry.retainEarlierShell()
			}
			continue
		}
		if !optionSets[parent] || target[p] == 0 {
			continue
		}
		set, holder := target[p], optionHolder(nodes, i)
		switch kind := nodes[set].Kind; {
		case kind == "identifier" || kind == "shorthand_property_identifier_pattern":
			if objectKind(holder) {
				objects[holder] = value(set)
			}
		case strings.HasPrefix(kind, "subscript") || kind == "member_expression": // an entry
			rest := text[nodes[set+1].End:nodes[set].End]
			if kind == "subscript_expression" && strings.Trim(rest, "[] ") == "shell" && keyFrom <= nodes[set].Start && nodes[set].End <= keyTo {
				continue
			}
			if !off && strings.Trim(rest, `[]'". `) == "shell" && nodes[set+1].Kind == "identifier" {
				value(set + 1).on = true
			}
		}
	}
	vars.link(values)
	return vars
}

// optionChild returns the first named child, or the node itself if it has none.
func optionChild(nodes []treesitter.Node, i int32) int32 {
	for child := i + 1; int(child) < len(nodes) && nodes[child].Parent == i; child++ {
		if nodes[child].Named && !nodes[child].Extra {
			return child
		}
	}
	return i
}

func optionHolder(nodes []treesitter.Node, i int32) int32 {
	// Each chain belongs to one assignment, positional base or spread.
	for optionWraps[nodes[i].Kind] {
		child := optionChild(nodes, i)
		if child == i {
			break
		}
		i = child
	}
	return i
}

// fixedNonShellKey proves only a single, plain const shell binding. Other uses of
// the name may shadow or write it, and dynamic scope may give it another meaning.
func fixedNonShellKey(nodes []treesitter.Node, text string) (from, to uint32) {
	for i := 1; i < len(nodes); i++ {
		n := nodes[i]
		switch n.Kind {
		case "with_statement":
			return 0, 0
		case "identifier", "shorthand_property_identifier_pattern", "shorthand_property_identifier", "type_identifier":
			name := text[n.Start:n.End]
			if name == "eval" || strings.Contains(name, `\`) {
				return 0, 0
			}
			if name != "shell" {
				continue
			}
			p := nodes[n.Parent]
			if p.Kind == "subscript_expression" && n.Field == "index" {
				continue
			}
			if to != 0 || p.Kind != "variable_declarator" || n.Field != "name" {
				return 0, 0
			}
			d := p.Parent
			if nodes[d].Kind != "lexical_declaration" || nodes[d+1].Kind != "const" {
				return 0, 0
			}
			block := nodes[nodes[d].Parent]
			if block.Kind != "program" && block.Kind != "statement_block" {
				return 0, 0
			}
			// A second binding returns above, so this scan runs at most once.
			for j := i + 1; j < len(nodes) && nodes[j].Start < p.End; j++ {
				v := nodes[j]
				if v.Parent == n.Parent && v.Field == "value" && v.Kind == "string" && v.End-v.Start >= 2 {
					key := text[v.Start+1 : v.End-1]
					if key != "shell" && !strings.Contains(key, `\`) {
						from, to = v.End, block.End
					}
				}
			}
			if to == 0 {
				return 0, 0
			}
		}
	}
	return from, to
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
		for _, s := range v.spreads[v.spreadStart:] {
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
