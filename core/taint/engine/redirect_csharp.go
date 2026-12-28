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

// ASP.NET says whether a redirect target stays on the site: Url.IsLocalUrl(returnUrl).
// Nothing is cleaned, so the value stays what the client sent, and only where the redirect
// stands tells the checked one from the other. That is read from the syntax tree: in the
// branch that holds for a local one, or behind an if that leaves with any other. A target
// that begins with a fixed path of the site needs no check.

type checkedRedirects struct {
	src   []byte
	nodes []treesitter.Node
	kids  [][]int32
	names map[string][]int32
	// spelled: a name in the file is written in another way than usual.
	spelled bool
	left    int // how many more nodes to look at in this file; then nothing counts as checked
}

var (
	csharpRedirect = regexp.MustCompile(`^(?:this\.|base\.|\w+\.)?(?:Local)?Redirect(?:Permanent|PreserveMethod|PermanentPreserveMethod)?$`)
	// csharpFixedPath is how a target on the site begins. After a lone slash the value
	// could write a second one, and name a host.
	csharpFixedPath = regexp.MustCompile(`^(?:\$?"~?/\w|Url\.Content\(\s*"~/[^"]*"\s*\)\s*\+\s*\$?"[#?\w])`)
	isLocalURL      = regexp.MustCompile(`^(?:this\.|base\.)?Url\.IsLocalUrl$`)
)

// maxRedirectName is how long the name of a redirect is read. What is longer, such as a
// chain of calls, counts as one that may lead elsewhere.
const maxRedirectName = 200

// attachLocalRedirects notes the lines on which every redirect stays on the site.
func attachLocalRedirects(lang lexctx.Lang, units []taint.Unit, content []byte) {
	if lang != lexctx.LangCSharp || !strings.Contains(string(content), "Redirect") {
		return
	}
	p := sharedTreeParser()
	if p == nil {
		return
	}
	tree, lim := p.ParseFile(context.Background(), "csharp", content, treesitter.Budget{})
	if lim != nil || len(tree.Nodes) == 0 {
		return
	}
	c := &checkedRedirects{src: content, nodes: tree.Nodes, kids: make([][]int32, len(tree.Nodes)), names: map[string][]int32{}, left: 2_000_000}
	var redirects []int32
	for i := range c.nodes {
		n := &c.nodes[i]
		if i > 0 && n.Named && !n.Extra {
			c.kids[n.Parent] = append(c.kids[n.Parent], int32(i))
		}
		switch n.Kind {
		case "goto_statement":
			return
		case "identifier":
			name := strings.TrimPrefix(c.str(int32(i)), "@") // @u is u
			// \u0075 is u, and so is u with a sign that isn't seen.
			c.spelled = c.spelled || strings.ContainsFunc(name, func(r rune) bool { return r == '\\' || unicode.Is(unicode.Cf, r) })
			c.names[name] = append(c.names[name], int32(i))
		case "invocation_expression":
			redirects = append(redirects, int32(i))
		}
	}
	starts := lineStartsOf(content)
	line := func(at uint32) int {
		i, exact := slices.BinarySearch(starts, int(at))
		if exact {
			i++
		}
		return i
	}
	local := map[int]bool{}
	for _, call := range redirects {
		name := c.child(call, "function")
		long := name >= 0 && c.nodes[name].End-c.nodes[name].Start > maxRedirectName
		if !long && !csharpRedirect.MatchString(c.str(name)) {
			continue
		}
		ok := !long && c.stays(call)
		for _, l := range []int{line(c.nodes[call].Start), line(c.nodes[c.statement(call)].Start)} {
			before, seen := local[l]
			local[l] = ok && (before || !seen)
		}
	}
	for i := range units {
		units[i].LocalRedirects = local
	}
}

func (c *checkedRedirects) str(i int32) string {
	if i < 0 {
		return ""
	}
	return string(c.src[c.nodes[i].Start:c.nodes[i].End])
}

func (c *checkedRedirects) child(i int32, field string) int32 {
	for _, k := range c.kids[i] {
		if c.nodes[k].Field == field {
			return k
		}
	}
	return -1
}

func (c *checkedRedirects) statement(i int32) int32 {
	for p := i; p > 0; p = c.nodes[p].Parent {
		if strings.HasSuffix(c.nodes[p].Kind, "_statement") {
			return p
		}
	}
	return i
}

// stays reports whether a redirect goes to a checked target or a fixed path.
func (c *checkedRedirects) stays(call int32) bool {
	args := c.child(call, "arguments")
	if args < 0 || len(c.kids[args]) != 1 {
		return false
	}
	target := c.str(c.kids[args][0])
	if csharpFixedPath.MatchString(target) {
		return c.begins(c.kids[args][0])
	}
	if !dottedName.MatchString(target) {
		return false
	}
	for i, p := call, c.nodes[call].Parent; p > 0 && c.left > 0; i, p = p, c.nodes[p].Parent {
		c.left--
		field := c.nodes[i].Field
		switch k := c.nodes[p].Kind; k {
		case "lambda_expression", "anonymous_method_expression", "local_function_statement", "method_declaration":
			return false // it runs whenever it is called
		case "if_statement", "conditional_expression":
			yes, no := c.checked(c.child(p, "condition"), target)
			if (field == "consequence" && yes || field == "alternative" && no) && c.unset(target, c.nodes[p].Start, c.nodes[call].Start, call) {
				return true
			}
		case "block":
			for _, before := range c.kids[p] {
				if before >= i || c.left <= 0 {
					break
				}
				c.left--
				if c.nodes[before].Kind != "if_statement" || !c.leaves(c.child(before, "consequence")) {
					continue
				}
				if _, no := c.checked(c.child(before, "condition"), target); no && c.unset(target, c.nodes[before].Start, c.nodes[call].Start, call) {
					return true
				}
			}
		}
	}
	return false
}

var dottedName = regexp.MustCompile(`^\w+(?:\.\w+)*$`)

// begins reports an expression that keeps the literal it begins with: "/a" + b. Not
// "/a"[2..] + b, "/a".Replace(…) or "/a" == b ? c : d.
func (c *checkedRedirects) begins(i int32) bool {
	for {
		switch c.nodes[i].Kind {
		case "binary_expression":
			if c.operator(i) != "+" {
				return false
			}
			i = c.child(i, "left")
		case "parenthesized_expression", "argument":
			i = c.kids[i][0]
		case "string_literal", "interpolated_string_expression":
			return true
		case "invocation_expression":
			// The text joined to it has to be a literal as well.
			next := c.child(c.nodes[i].Parent, "right")
			return strings.HasPrefix(c.str(i), "Url.Content(") && next >= 0 && (c.nodes[next].Kind == "string_literal" || c.nodes[next].Kind == "interpolated_string_expression")
		default:
			return false
		}
	}
}

func (c *checkedRedirects) operator(i int32) string {
	left, right := c.child(i, "left"), c.child(i, "right")
	if left < 0 || right < 0 {
		return ""
	}
	return strings.TrimSpace(string(c.src[c.nodes[left].End:c.nodes[right].Start]))
}

// checked reports whether target is a local address wherever a condition holds, and
// whether it is one wherever the condition does not.
func (c *checkedRedirects) checked(cond int32, target string) (yes, no bool) {
	c.left--
	if cond < 0 || c.left < 0 {
		return false, false
	}
	switch c.nodes[cond].Kind {
	case "parenthesized_expression":
		return c.checked(c.kids[cond][0], target)
	case "prefix_unary_expression":
		if strings.HasPrefix(c.str(cond), "!") {
			no, yes = c.checked(c.kids[cond][0], target)
		}
	case "binary_expression":
		op := c.operator(cond)
		if op != "&&" && op != "||" {
			return false, false
		}
		leftYes, leftNo := c.checked(c.child(cond, "left"), target)
		rightYes, rightNo := c.checked(c.child(cond, "right"), target)
		if op == "&&" {
			return leftYes || rightYes, leftNo && rightNo
		}
		return leftYes && rightYes, leftNo || rightNo
	case "invocation_expression":
		args := c.child(cond, "arguments")
		yes = isLocalURL.MatchString(c.str(c.child(cond, "function"))) && args >= 0 && len(c.kids[args]) == 1 && c.str(c.kids[args][0]) == target
	}
	return yes, no
}

// leaves reports a branch that always ends the method.
func (c *checkedRedirects) leaves(i int32) bool {
	if i < 0 {
		return false
	}
	switch c.nodes[i].Kind {
	case "return_statement", "throw_statement":
		return true
	case "block":
		return len(c.kids[i]) > 0 && c.leaves(c.kids[i][len(c.kids[i])-1])
	}
	return false
}

// unset reports that target keeps its value between two offsets: it is a parameter or a
// variable of the method, its name is only read there, no function sets it, and the object
// it belongs to has no other name. A property of the class may be set by any other method,
// and in a loop what stands below runs before the next round: there no check counts.
func (c *checkedRedirects) unset(target string, from, to uint32, call int32) bool {
	if c.spelled {
		return false
	}
	root, _, isMember := strings.Cut(target, ".")
	method := c.function(call)
	for p := c.nodes[call].Parent; p != method && p > 0; p = c.nodes[p].Parent {
		switch c.nodes[p].Kind {
		case "for_statement", "foreach_statement", "while_statement", "do_statement":
			return false
		}
	}
	own := false
	all := c.names[root]
	i, _ := slices.BinarySearchFunc(all, c.nodes[method].Start, func(u int32, at uint32) int { return cmp.Compare(c.nodes[u].Start, at) })
	for ; i < len(all) && c.nodes[all[i]].Start < c.nodes[method].End; i++ {
		c.left--
		if c.left < 0 {
			return false
		}
		at := c.nodes[all[i]].Start
		p, field, whole, read := c.nodes[all[i]].Parent, c.nodes[all[i]].Field, true, all[i]
		for {
			if k := c.nodes[p].Kind; k == "member_access_expression" && field == "expression" {
				whole, read = false, p
			} else if k != "parenthesized_expression" { // (u) = v sets it, too
				break
			}
			p, field = c.nodes[p].Parent, c.nodes[p].Field
		}
		sets := false
		own = own || whole && field == "name" && (c.nodes[p].Kind == "parameter" || c.nodes[p].Kind == "variable_declarator")
		if isMember && field == "function" && at >= from && at < to && c.str(c.child(c.child(p, "function"), "expression")) != target {
			return false // m.SetUrl(v)
		}
		switch k := c.nodes[p].Kind; k {
		case "ref_expression":
			return false // ref string other = ref u
		case "assignment_expression":
			sets = field == "left"
		case "postfix_unary_expression", "declaration_pattern":
			sets = true
		case "tuple_expression":
			sets = c.setsTuple(p)
		case "argument":
			sets = handedToSet.MatchString(c.str(p)) || c.setsTuple(c.nodes[p].Parent)
		}
		if sets && (at >= from && at < to || c.function(all[i]) != method) ||
			isMember && field != "name" && at < to && strings.HasPrefix(target, c.str(read)+".") && !c.compared(p) { // var other = m, or m.Child
			return false
		}
	}
	return own
}

// setsTuple reports a tuple that may be given values, (u, v) = (v, u), also as a part of one.
// It is only read where it is a value: on the right side, handed to a call, or returned.
func (c *checkedRedirects) setsTuple(i int32) bool {
	if c.nodes[i].Kind != "tuple_expression" {
		return false
	}
	for {
		p := c.nodes[i].Parent
		switch c.nodes[p].Kind {
		case "tuple_expression", "argument", "parenthesized_expression":
			i = p
		case "assignment_expression":
			return c.nodes[i].Field != "right"
		case "variable_declarator", "equals_value_clause", "argument_list", "return_statement":
			return false
		default:
			return true
		}
	}
}

// compared reports an expression that only compares its operands: m.Child == null.
func (c *checkedRedirects) compared(i int32) bool {
	switch c.nodes[i].Kind {
	case "binary_expression":
		op := c.operator(i)
		return op == "==" || op == "!="
	case "is_pattern_expression":
		return nullPattern.MatchString(c.str(c.child(i, "pattern")))
	}
	return false
}

// nullPattern gives what it looks at no other name, as `is Child other` does.
var nullPattern = regexp.MustCompile(`^(?:not\s+)?null$`)

// ofExtensions is a call of the class itself, not of a variable that ends in its name.
var ofExtensions = regexp.MustCompile(`(?:^|\.)HttpClientJsonExtensions\.`)

// handedToSet is an argument that the callee may set, also one given by name.
var handedToSet = regexp.MustCompile(`^(?:\w+\s*:\s*)?(?:ref|out)\b`)

// function is what i stands in: a method, a local function or a function value.
func (c *checkedRedirects) function(i int32) int32 {
	for p := c.nodes[i].Parent; p > 0; p = c.nodes[p].Parent {
		switch c.nodes[p].Kind {
		case "method_declaration", "local_function_statement", "lambda_expression", "anonymous_method_expression", "constructor_declaration", "accessor_declaration":
			return p
		}
	}
	return 0
}
