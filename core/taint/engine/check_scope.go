package engine

import (
	"maps"
	"regexp"
	"slices"
	"strings"

	"github.com/nox-hq/nox/core/lexctx"
	"github.com/nox-hq/nox/core/taint"
)

// A check of a canonicalized path covers what comes after it, if it stops anything. Two
// kinds of check do not cover what follows them (#1442): one whose branch only logs, and
// one that stands in an `if` about something else, for what comes after that `if`. Only
// what is plainly so is taken from a check: one that cannot be read keeps counting.

// canonicalizers is what a file has to name before its checks are of interest.
var canonicalizers = regexp.MustCompile(`realpath|abspath|normalize|\bresolve\b|\bClean\b`)

// onlyLogs is a statement that stops nothing and changes nothing.
var onlyLogs = regexp.MustCompile(`^(?:pass$|(?:print|println|warn|error_log|puts|echo)\b|fmt\.F?[Pp]rint\w*\s*\(|log\.Print\w*\s*\(|System\.(?:out|err)\.\w+\s*\(|console\.(?:log|warn|error|info|debug)\s*\(|` +
	`(?:[\w$]+(?:\.|->))*(?i:log|logger|logging|slog|_logger)(?:\.|->)(?:trace|debug|info|warn|warning|error|Debug|Info|Warn|Error)\w*\s*\()`)

var plainIf = regexp.MustCompile(`(?m)^[ \t]*\}?\s*(?:else\s+)?(?:if|elif|elseif)\b`)

// ifHeader is the if that the header of a block ends with. Where no semicolon ends a
// statement, the text before a brace holds the ones above it, too.
func ifHeader(head string) string {
	all := plainIf.FindAllStringIndex(head, -1)
	if all == nil {
		return ""
	}
	head = strings.TrimSpace(head[all[len(all)-1][0]:])
	depth := 0
	for i := 0; i < len(head); i++ {
		switch head[i] {
		case '(', '[':
			depth++
		case ')', ']':
			depth--
		case '\n':
			if depth == 0 {
				return "" // a statement of its own
			}
		}
	}
	return head
}

// checkScopesFor returns what the ifs of a file say about the checks in their conditions.
func checkScopesFor(lang lexctx.Lang, content []byte) []taint.CheckScope {
	if !canonicalizers.Match(content) {
		return nil
	}
	var out []taint.CheckScope
	for _, g := range allIfs(lang, content) {
		if !strings.Contains(g.cond, "(") {
			continue
		}
		s, within := taint.CheckScope{Line: g.at}, ifHeader(g.within)
		switch {
		case !g.otherwise && stopsNothing(g.body):
			s.Useless = true
		case turnedRound(lang, g):
			s.Inside = g.line
		case within != "":
			s.From, s.Until, s.Within = g.from, g.until, within
		default:
			continue
		}
		out = append(out, s)
	}
	return out
}

// prefixTest is the call of a check that is true inside the folder.
var prefixTest = regexp.MustCompile(`^(?:[\w$.]+\.(?:startsWith|startswith|StartsWith|is_relative_to)|strings\.HasPrefix)$`)

// turnedRound reports an if that leaves where the value is inside: if (full.startsWith(root))
// { return; }. What comes after it is the outside. Only a condition that is the check and
// nothing else is read, and only a folder: rel.startsWith("..") is true outside. A `continue`
// may go on to the next of several folders.
func turnedRound(lang lexctx.Lang, g leavingIf) bool {
	cond := strings.TrimSpace(g.cond)
	calls, rest := topLevelCallsRest(cond)
	if len(calls) != 1 || strings.TrimSpace(rest) != "" || !prefixTest.MatchString(calls[0].callee) {
		return false
	}
	args := splitTopLevelArgs(cond[strings.IndexByte(cond, '(')+1 : len(cond)-1])
	at := 0
	if calls[0].callee == "strings.HasPrefix" {
		at = 1
	}
	if len(args) <= at {
		return false
	}
	if folder := strings.TrimSpace(args[at]); folder == "" || strings.IndexByte("\"'`", folder[0]) >= 0 {
		return false
	}
	from, to := lastStatement(g.body)
	last := strings.TrimSpace(g.body[from:to])
	return leaves[lang] != nil && leaves[lang].MatchString(last) && !strings.HasPrefix(last, "continue")
}

func stopsNothing(body string) bool {
	depth, start := 0, 0
	for i := 0; i <= len(body); i++ {
		if i < len(body) {
			switch body[i] {
			case '(', '[', '{':
				depth++
			case ')', ']', '}':
				depth--
			}
			if depth > 0 || body[i] != ';' && body[i] != '\n' {
				continue
			}
		}
		if s := strings.TrimSpace(body[start:i]); s != "" && !onlyLogs.MatchString(s) {
			return false
		}
		start = i + 1
	}
	return true
}

// attachCheckScopes gives each unit the scopes; a check finds its own by its line.
func attachCheckScopes(units []taint.Unit, scopes []taint.CheckScope) {
	if len(scopes) == 0 {
		return
	}
	for i := range units {
		units[i].CheckScopes = scopes
	}
}

// lineSpan is the lines a check covers.
type lineSpan struct{ from, until int }

// clears reports whether a class is cleared at line. A class without spans is cleared
// wherever the value goes.
func (ti *taintInfo) clears(class taint.VulnClass, line int) bool {
	if !ti.cleared[class] {
		return false
	}
	spans, checked := ti.checkedAt[class]
	return !checked || slices.ContainsFunc(spans, func(s lineSpan) bool { return s.from <= line && line <= s.until })
}

// clearsSink is clears for a sink at line. One that only builds a path is judged by any
// check of what it was built from: the check of the result has to come after it.
func (ti *taintInfo) clearsSink(sink *taint.Sink, line int) bool {
	if buildsPath[sink.Call] {
		return ti.cleared[sink.VulnClass]
	}
	return ti.clears(sink.VulnClass, line)
}

var buildsPath = map[string]bool{"path.join": true, "os.path.join": true, "File": true}

// both returns the lines that a and b both cover.
func both(a, b []lineSpan) []lineSpan {
	out := []lineSpan{}
	for _, x := range a {
		for _, y := range b {
			if s := (lineSpan{max(x.from, y.from), min(x.until, y.until)}); s.from <= s.until {
				out = append(out, s)
			}
		}
	}
	return out
}

// everyMentionCleaned reports whether v stands in code only inside calls that clear class:
// shlex.quote(s), but not shlex.quote(s) + s.
func (e *StructuralEngine) everyMentionCleaned(lang, code, v string, class taint.VulnClass, arg quoteArgument) bool {
	if !containsWord(code, v) {
		return false
	}
	calls, rest := topLevelCallsRest(code)
	if mentionedBeside(lang, rest, v) {
		return false
	}
	mentioned := false // x.v.lower() does not
	for _, c := range calls {
		if of, _, _ := strings.Cut(c.callee, "."); of == v && of != c.callee {
			return false // s.trim() is s, and shlex.s(v) is not
		}
		if !containsWord(c.codeArgs, v) {
			continue
		}
		mentioned = true
		if !slices.Contains(e.argumentSanitizers(lang, c, arg), class) &&
			!e.everyMentionCleaned(lang, c.codeArgs, v, class, arg.inside(c)) {
			return false
		}
	}
	return mentioned
}

// mentionedBeside reports whether v stands in code other than as the name of an argument or the
// key of an object, which only looks like the variable: run(v=quote(v)), { v: quote(v) }.
func mentionedBeside(lang, code, v string) bool {
	for at := 0; ; {
		i := strings.Index(code[at:], v)
		if i < 0 {
			return false
		}
		i += at
		at = i + len(v)
		if i > 0 && isIdentPart(code[i-1]) || at < len(code) && isIdentPart(code[at]) {
			continue
		}
		if !namesValue(lang, strings.TrimRight(code[:i], " \t\r\n"), strings.TrimLeft(code[at:], " \t\r\n")) {
			return true
		}
	}
}

// namesValue reports whether a name between before and after names the value behind it.
func namesValue(lang, before, after string) bool {
	opens := byte('(')
	if before != "" {
		opens = before[len(before)-1]
	}
	switch {
	case strings.HasPrefix(after, "=>"):
		return lang == "ruby" && opens == ':'
	case strings.HasPrefix(after, "="):
		value := strings.TrimLeft(after[1:], " \t\r\n")
		return !strings.HasPrefix(after, "==") && (lang != "python" || value == "" || strings.IndexByte("}!:", value[0]) < 0) && // f"{v=}"
			(opens == '(' || opens == ',' || opens == '{')
	case strings.HasPrefix(after, ":"):
		if lang == "python" || lang == "dart" || lang == "go" {
			return false // { v: a } has, or in Go may have, the variable's value as its key, and f"{v:>9}" a width
		}
		return opens == '(' || opens == ',' || opens == '{' && lang != "csharp"
	}
	return false
}

// helperBindingCleared returns the classes that a function of the file clears of every
// source and every tainted variable in its arguments, where the whole expression is the
// call of it: x = quoted(request.args.get("p")) is judged like p = …; x = quoted(p) (#1442).
// from is the source of the statement. It has to stand in an argument: one that is found
// elsewhere, such as the function's own name, is not cleaned by the call.
func (e *StructuralEngine) helperBindingCleared(lang, expr string, line int, from *taint.Source, tainted map[string]taintInfo, summaries map[string]*funcSummary) map[taint.VulnClass]bool {
	if len(summaries) == 0 {
		return nil
	}
	calls, rest := topLevelCallsRest(expr)
	if len(calls) != 1 || strings.TrimSpace(rest) != "" {
		return nil
	}
	sum := ownFunction("", calls[0].callee, summaries)
	if sum == nil {
		return nil
	}
	if _, isSource := e.sourceForChain(lang, calls[0].callee); isSource {
		return nil // its name is the source, whatever stands in an argument
	}
	// What is left when every argument has taken away what it still carries.
	out := map[taint.VulnClass]bool{}
	for _, c := range allVulnClasses {
		out[c] = true
	}
	seen := false
	for i, arg := range splitTopLevelArgs(calls[0].codeArgs) {
		source := false
		e.walkInlineSources(lang, arg, quoteArgument{}, func(s taint.Source, _ map[taint.VulnClass]bool) {
			source, seen = true, seen || s.Call == from.Call
		})
		var held []taintInfo
		for v := range tainted {
			if containsWord(arg, v) {
				held = append(held, tainted[v])
			}
		}
		if !source && len(held) == 0 {
			continue
		}
		if strings.HasPrefix(strings.TrimSpace(arg), "*") || strings.Contains(arg, "...") {
			return nil // unpacked: which parameter gets it is unknown
		}
		clears := sum.sanitizesClass[sum.paramIndex(arg, i)]
		maps.DeleteFunc(out, func(c taint.VulnClass, _ bool) bool {
			raw := source || slices.ContainsFunc(held, func(ti taintInfo) bool { return !ti.clears(c, line) })
			return raw && !clears[c]
		})
	}
	if !seen {
		return nil
	}
	return out
}
