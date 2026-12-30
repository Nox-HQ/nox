package engine

import (
	"bytes"
	"regexp"
	"strings"

	"github.com/nox-hq/nox/core/lexctx"
	"github.com/nox-hq/nox/core/taint"
	"github.com/nox-hq/nox/core/treesitter"
)

var shellQuoters = map[string]string{"python": "shlex.quote", "javascript": "shell-quote.quote"}

// quoteImports requires one unconditional declaration and rejects names that
// the file may bind again, change or expose.
func quoteImports(path string, lang lexctx.Lang, content []byte, aliases aliasTable) map[string]string {
	quoter := shellQuoters[lang.String()]
	module, _, _ := strings.Cut(quoter, ".")
	if quoter == "" {
		return nil
	}
	found := lang == lexctx.LangPython && bytes.Contains(content, []byte(quoter))
	for _, name := range aliases.names {
		found = found || name == quoter || name == module
	}
	if !found {
		return nil
	}
	tree := SyntaxTree(path, lang, content)
	if tree == nil || tree.HasError() {
		return nil
	}
	type binding struct {
		name       string
		start, end uint32
	}
	bindings := map[string]binding{}
	blocked := map[string]bool{}
	for _, n := range tree.Nodes {
		if n.Parent != 0 {
			continue
		}
		for local, name := range quoteDeclaration(lang, n.Kind, content[n.Start:n.End]) {
			if name != quoter && name != module {
				continue
			}
			_, repeated := bindings[local]
			blocked[local] = repeated
			bindings[local] = binding{name, n.Start, n.End}
		}
	}
	out := map[string]string{}
	for _, n := range tree.Nodes {
		if n.Kind == "wildcard_import" || n.Kind == "with_statement" && lang == lexctx.LangJavaScript {
			return nil
		}
		if n.Kind != "identifier" && n.Kind != "shorthand_property_identifier_pattern" {
			continue
		}
		local := string(content[n.Start:n.End])
		if strings.ContainsRune(local, '\\') || strings.IndexFunc(local, func(r rune) bool { return r > '\x7f' }) >= 0 {
			return nil // the alias table cannot resolve this spelling
		}
		parent := tree.Nodes[n.Parent]
		if lang == lexctx.LangPython && (local == "str" || local == "dict") && !callHead(n, parent) && !pythonRead(n, parent) {
			out[local] = "" // a possible binding for a normally transparent wrapper
		}
		if lang == lexctx.LangJavaScript && local == "require" && !callHead(n, parent) {
			// A CommonJS load in this file may go through the file's own loader.
			return nil
		}
		if parent.Kind == "attribute" && n.Field == "attribute" {
			continue // the quote of shlex.quote is no name of the file
		}
		b, ok := bindings[local]
		if ok && (n.Start < b.start || n.End > b.end) &&
			(n.Start < b.end || !quoteReference(tree.Nodes, n, parent, b.name == module)) {
			blocked[local] = true
		}
	}
	for local, b := range bindings {
		if !blocked[local] {
			out[local] = b.name
		}
	}
	return out
}

func quoteDeclaration(lang lexctx.Lang, kind string, declaration []byte) map[string]string {
	switch {
	case lang == lexctx.LangPython && (kind == "import_statement" || kind == "import_from_statement"):
		return pythonAliases(declaration)
	case lang == lexctx.LangJavaScript && kind == "import_statement":
		return javascriptAliases(declaration)
	case lang == lexctx.LangJavaScript && (kind == "lexical_declaration" || kind == "variable_declaration"):
		if m := jsRequire.FindIndex(declaration); len(m) == 2 && strings.Trim(string(declaration[m[1]:]), " \t\r\n;") == "" {
			return javascriptAliases(declaration)
		}
	}
	return nil
}

func callHead(n, parent treesitter.Node) bool {
	return n.Field == "function" && (parent.Kind == "call" || parent.Kind == "call_expression")
}

var pythonReads = wordSet("type generic_type type_parameter union_type argument_list keyword_argument tuple list set dictionary pair comparison_operator binary_operator boolean_operator subscript attribute return_statement conditional_expression")

// pythonRead reports whether a name is only read where it stands, as str in x: str
// or isinstance(x, str).
func pythonRead(n, parent treesitter.Node) bool {
	return pythonReads[parent.Kind] || parent.Kind == "assignment" && n.Field == "right" ||
		(parent.Kind == "default_parameter" || parent.Kind == "typed_default_parameter") && n.Field == "value"
}

// quoteUnproven marks an import of the shell quoting function that may mean
// something else by the time it is called.
const quoteUnproven = "?"

// withUnproven adds the imports that quoteImports could not prove.
func withUnproven(lang lexctx.Lang, proven map[string]string, aliases aliasTable) map[string]string {
	quoter := shellQuoters[lang.String()]
	module, _, _ := strings.Cut(quoter, ".")
	for local, name := range aliases.names {
		if _, known := proven[local]; quoter == "" || known || name != quoter && name != module {
			continue
		}
		if proven == nil {
			proven = map[string]string{}
		}
		proven[local] = quoteUnproven
	}
	return proven
}

// callsUnprovenQuote reports whether a statement calls the quoting function by such
// a name. It clears as it always did: not knowing is no reason to report quoted code.
func (e *StructuralEngine) callsUnprovenQuote(st *taint.Statement) bool {
	for _, call := range st.Calls {
		head, _, _ := strings.Cut(call, ".")
		if e.quoteImports[head] == quoteUnproven {
			return true
		}
	}
	return false
}

func quoteReference(nodes []treesitter.Node, n, parent treesitter.Node, module bool) bool {
	if !module {
		// Handed to a function, as in map(quote, args), the name keeps its meaning.
		return callHead(n, parent) || parent.Kind == "argument_list" || parent.Kind == "arguments"
	}
	return (parent.Kind == "attribute" || parent.Kind == "member_expression") && n.Field == "object" &&
		callHead(parent, nodes[parent.Parent])
}

// A zero argument keeps the existing treatment of assignments and returns.
type quoteArgument struct {
	*besideView
	offset int
}

func commandArgument(lang, code string) quoteArgument {
	if shellQuoters[lang] == "" {
		return quoteArgument{}
	}
	return quoteArgument{besideView: &besideView{expr: code}}
}

func (arg quoteArgument) inside(c callChain) quoteArgument {
	arg.offset += c.argsStart
	return arg
}

var (
	quoteLeft    = regexp.MustCompile(`^\s*(?:(?:[\w.]+\s*)?\+\s*)*$`)
	quoteRight   = regexp.MustCompile(`^\s*(?:\+\s*(?:[\w.]+\s*)?)*$`)
	quoteMethod  = regexp.MustCompile(`^\??\.\s*(\w+)\s*\(`)
	quoteKeyword = regexp.MustCompile(`^\s*[A-Za-z_]\w*\s*=\s*`)
	// Methods of a text that can take quotes out of it. strip and trim do so only
	// with an argument of their own.
	quoteUndo = wordSet("replace replaceAll slice substring substr split rsplit splitlines partition rpartition translate removeprefix removesuffix strip lstrip rstrip match charAt at")
	// The lexical call scanner may mistake these before '(' for a callee.
	quoteNonCalls = wordSet("and assert await case catch delete do elif else for if in instanceof is lambda match new not or return switch throw typeof void while with yield")
)

// quoteDamaged recognizes an index or slice, or a call receiving the quoted
// value. Other uses retain the ordinary sanitizer behavior.
func (e *StructuralEngine) quoteDamaged(lang string, arg quoteArgument, c callChain) bool {
	code := arg.expr
	start, end := c.start, c.end
	cut, kept := quoteCut(code[end:])
	if cut {
		return true
	}
	end += kept
	if len(code) > besideLimit {
		// Too long to look around in. Only the usual name clears there, as it always did.
		quote := shellQuoters[lang]
		return c.callee != quote && !strings.HasSuffix(c.callee, "."+quote)
	}
	if !strings.ContainsAny(code[:start], "([{") {
		return false
	}
	arg.pairBrackets()
	mixed := false // the quoted value is an item of a list or a part of a larger text
	for open := int(arg.inner[start]); open >= 0; open = int(arg.inner[open]) {
		closed := int(arg.closing[open])
		if closed < end {
			return false
		}
		if code[open] != '(' {
			if code[open] == '{' {
				closed = arg.textEnd(closed)
			}
			cut, kept := quoteCut(code[closed+1:])
			if cut {
				return true
			}
			mixed, start, end = true, open, closed+1+kept
			continue
		}
		callee, before := calleeBefore(code[:open])
		left, right := arg.joinPart(open+1, start), arg.joinPart(end, closed)
		prefix := strings.TrimRight(before, anyBlank)
		if callee != "" && !quoteNonCalls[callee] || strings.HasSuffix(prefix, "]") || strings.HasSuffix(prefix, ")") {
			_, shadowed := e.quoteImports[callee]
			literalMethod := strings.HasSuffix(before, ".") && (callee == "format" || callee == "join")
			if literalMethod || !shadowed && (joinsText(before, callee) || lang == "python" && callee == "dict") {
				cut, kept := quoteCut(code[closed+1:])
				if cut {
					return true // str(quote(v))[1:-1]
				}
				// The wrapper's result may go on to another function.
				start, end = len(before), closed+1+kept
				continue
			}
			if mixed {
				return false // sorted([quote(v)]): what it does with the items is not known
			}
			left = left[strings.LastIndexByte(left, ',')+1:]
			right, _, _ = strings.Cut(right, ",")
			if lang == "python" {
				left = quoteKeyword.ReplaceAllString(left, "")
			}
			return quoteLeft.MatchString(left) && quoteRight.MatchString(right)
		}
		mixed = mixed || !quoteLeft.MatchString(left) || !quoteRight.MatchString(right)
		cut, kept := quoteCut(code[closed+1:])
		if cut {
			return true
		}
		start, end = open, closed+1+kept
	}
	return false
}

// textEnd returns the end of the f-string or template whose part ends at closed, or
// closed where no text goes on there.
func (arg quoteArgument) textEnd(closed int) int {
	for i := closed + 1; i < len(arg.expr); i++ {
		switch arg.expr[i] {
		case '{':
			if arg.closing[i] <= int32(i) {
				return closed
			}
			i = int(arg.closing[i])
		case '"', '\'', '`':
			for i+1 < len(arg.expr) && arg.expr[i+1] == arg.expr[i] {
				i++
			}
			return i
		case '[', '.':
			return i - 1 // the quotes of an f-string are blanked
		case ' ', '\t', '\n', '\r': // also what stands for the text itself
		default:
			return closed
		}
	}
	return closed
}

// quoteCut reports whether what follows a quoted text takes something out of it,
// also behind methods that keep it: quote(v).encode()[1:-1]. kept is the length of those.
func quoteCut(code string) (cut bool, kept int) {
	for {
		after := strings.TrimLeft(code[kept:], anyBlank)
		if strings.HasPrefix(strings.TrimPrefix(after, "?."), "[") {
			return true, kept
		}
		m := quoteMethod.FindStringSubmatchIndex(after)
		if m == nil {
			return false, kept
		}
		name, args := after[m[2]:m[3]], after[m[1]:]
		depth, end := 1, 0
		for ; end < len(args) && depth > 0; end++ {
			switch args[end] {
			case '(', '[', '{':
				depth++
			case ')', ']', '}':
				depth--
			}
		}
		if depth > 0 {
			return false, kept
		}
		if quoteUndo[name] && (end > 1 || !strings.HasSuffix(name, "strip")) {
			return true, kept
		}
		kept = len(code) - len(args) + end
	}
}

// A bracketed sibling is one operand. Its operators and commas are at
// another depth and do not decide whether this field concatenates the quote.
func (arg quoteArgument) joinPart(start, end int) string {
	var part strings.Builder
	for i := start; i < end; i++ {
		if closed := int(arg.closing[i]); closed >= 0 && closed < end {
			part.WriteByte('x')
			i = closed
		} else {
			part.WriteByte(arg.expr[i])
		}
	}
	return part.String()
}

func (e *StructuralEngine) argumentQuote(lang, called string) bool {
	quote := shellQuoters[lang]
	return quote != "" && (called == quote || strings.HasSuffix(called, "."+quote) || !strings.HasPrefix(called, "this.") &&
		expandChain(called, aliasTable{names: e.quoteImports, sep: "."}) == quote)
}

// argumentSanitizers resolves a proven alias to the existing catalog entry.
func (e *StructuralEngine) argumentSanitizers(lang string, c callChain, arg quoteArgument) []taint.VulnClass {
	if arg.besideView == nil || !e.argumentQuote(lang, c.callee) {
		return e.sanitizerClasses(lang, c.callee)
	}
	c.start += arg.offset
	c.end += arg.offset
	if calledIn(lang, arg.expr, c) != c.callee || e.quoteDamaged(lang, arg, c) {
		return nil
	}
	return e.sanitizerClasses(lang, shellQuoters[lang])
}
