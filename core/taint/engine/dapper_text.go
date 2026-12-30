package engine

import (
	"regexp"
	"slices"
	"strings"

	"github.com/nox-hq/nox/core/lexctx"
	"github.com/nox-hq/nox/core/taint"
)

// Dapper takes the text of a query first. Only its Query without a type of its own may take
// the type of the rows before the text, Query(typeof(Order), sql). Execute and Query<Order>
// never do. So a name like selectByType is a text if it is handed to one of those, or
// declared as a string, and what stands behind it is bound.
var (
	// queryOfType is the first argument of a Query with a type of its own.
	queryOfType = regexp.MustCompile(`\.\s*Query\w*\s*<[^()=;{}]*>\s*\(\s*([\w.]+)\s*[,)]`)
	// textDeclared, varDeclared and typeDeclared find the declarations of a name.
	textDeclared = regexp.MustCompile(`\b[sS]tring\??\s+(\w+)`)
	varDeclared  = regexp.MustCompile(`\bvar\s+(\w+)(\s*=\s*[$@]*"[^"\n]*"+\s*;)?`)
	typeDeclared = regexp.MustCompile(`\bType\??\s+(\w+)`)
	// boundValues begin with no text: new { id }, new DynamicParameters().
	boundValues = regexp.MustCompile(`^\s*new\s*(?:\{|(?:Dapper\.)?DynamicParameters\b)`)
)

// csharpTexts are the names of a file that hold a text wherever they are declared in it.
func csharpTexts(content []byte) map[string]bool {
	declared, unknown, texts := map[string]int{}, map[string]bool{}, map[string]bool{}
	for _, m := range textDeclared.FindAllSubmatch(content, -1) {
		declared[string(m[1])]++
		texts[string(m[1])] = true
	}
	for _, m := range varDeclared.FindAllSubmatch(content, -1) {
		name := string(m[1])
		declared[name]++
		texts[name] = true
		unknown[name] = unknown[name] || len(m[2]) == 0
	}
	for name := range unknown {
		texts[name] = texts[name] && !unknown[name]
	}
	for _, m := range queryOfType.FindAllSubmatch(content, -1) {
		if name := string(m[1]); declared[name] < 2 {
			texts[name] = true
		}
	}
	for _, m := range typeDeclared.FindAllSubmatch(content, -1) {
		texts[string(m[1])] = false
	}
	return texts
}

// applyDapperTexts records the calls of Dapper whose first argument is the text.
func applyDapperTexts(drafts []unitDraft, lang lexctx.Lang, content []byte) {
	if lang != lexctx.LangCSharp {
		return
	}
	var texts map[string]bool
	for i := range drafts {
		for j := range drafts[i].stmts {
			args := drafts[i].stmts[j].sinkArgs
			for call, info := range args {
				if !dapperCall.MatchString(call) {
					continue
				}
				if texts == nil {
					texts = csharpTexts(content)
				}
				executes := strings.HasPrefix(lastSegment(call, "."), "Execute")
				info.each(func(d *sinkArgDraft) {
					if executes || len(d.positionalArgs) > 0 && texts[strings.TrimSpace(d.positionalArgs[0])] {
						d.first = taint.FirstArgSQL
					}
				})
				args[call] = info
			}
		}
	}
}

// executeOfAny are the calls of Dapper that the catalog knows of any receiver, for ADO.NET. There
// a helper may take the text at any place. Of a connection, new { a = v } holds bound values (#1600).
var (
	executeOfAny = wordSet("ExecuteScalar ExecuteReader ExecuteNonQuery")
	objectOnly   = regexp.MustCompile(`^\s*new\s*\{`)
)

// boundInObject reports whether a value stands only in such objects.
func boundInObject(calls []string, sink *taint.Sink, info taint.SinkArgInfo, name string) bool {
	if !executeOfAny[sink.Call] || !slices.Contains(calls, "DbConnection."+sink.Call) {
		return false
	}
	of := 0 // the call of the connection, by its own name and that one
	for _, call := range calls {
		if lastSegment(call, ".") == sink.Call {
			of++
		}
	}
	if of != 2 {
		return false
	}
	found := false
	for slot, arg := range info.PositionalArgs {
		if name != inlineOperandName(slot) && !containsWord(arg, name) {
			continue
		}
		open := strings.IndexByte(arg, '{')
		if !objectOnly.MatchString(arg) || closingBracket(arg, open, len(arg)) != len(strings.TrimRight(arg, " \t\r\n"))-1 {
			return false
		}
		found = true
	}
	return found
}
