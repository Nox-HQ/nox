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
		if lang == lexctx.LangPython && (local == "str" || local == "dict") && !callHead(n, parent) {
			out[local] = "" // a possible binding for a normally transparent wrapper
		}
		if lang == lexctx.LangJavaScript && local == "require" && !callHead(n, parent) {
			// A CommonJS load in this file may go through the file's own loader.
			return nil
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

func quoteReference(nodes []treesitter.Node, n, parent treesitter.Node, module bool) bool {
	if !module {
		return callHead(n, parent)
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
	if quoteCut(code[end:]) {
		return true
	}
	if len(code) > besideLimit || !strings.ContainsAny(code[:start], "([{") {
		return false
	}
	arg.pairBrackets()
	for open := int(arg.inner[start]); open >= 0; open = int(arg.inner[open]) {
		closed := int(arg.closing[open])
		if code[open] != '(' || closed < end {
			return false
		}
		callee, before := calleeBefore(code[:open])
		left, right := arg.joinPart(open+1, start), arg.joinPart(end, closed)
		prefix := strings.TrimRight(before, anyBlank)
		if callee != "" && !quoteNonCalls[callee] || strings.HasSuffix(prefix, "]") || strings.HasSuffix(prefix, ")") {
			_, shadowed := e.quoteImports[callee]
			literalMethod := strings.HasSuffix(before, ".") && (callee == "format" || callee == "join")
			if literalMethod || !shadowed && (joinsText(before, callee) || lang == "python" && callee == "dict") {
				if quoteCut(code[closed+1:]) {
					return true // str(quote(v))[1:-1]
				}
				// The wrapper's result may go on to another function.
				start, end = len(before), closed+1
				continue
			}
			left = left[strings.LastIndexByte(left, ',')+1:]
			right, _, _ = strings.Cut(right, ",")
			if lang == "python" {
				left = quoteKeyword.ReplaceAllString(left, "")
			}
			return quoteLeft.MatchString(left) && quoteRight.MatchString(right)
		}
		if !quoteLeft.MatchString(left) || !quoteRight.MatchString(right) {
			return false
		}
		if quoteCut(code[closed+1:]) {
			return true
		}
		start, end = open, closed+1
	}
	return false
}

// quoteCut reports whether what follows a quoted text takes something out of it,
// also behind methods that keep it: quote(v).encode()[1:-1].
func quoteCut(after string) bool {
	for {
		after = strings.TrimLeft(after, anyBlank)
		if strings.HasPrefix(after, "[") {
			return true
		}
		m := quoteMethod.FindStringSubmatchIndex(after)
		if m == nil {
			return false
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
			return false
		}
		if quoteUndo[name] && (end > 1 || !strings.HasSuffix(name, "strip")) {
			return true
		}
		after = args[end:]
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
