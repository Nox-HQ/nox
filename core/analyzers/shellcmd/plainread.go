package shellcmd

import (
	"go/parser"
	"go/token"
	"regexp"
	"strings"

	"github.com/nox-hq/nox/core/internal/workcount"
	"github.com/nox-hq/nox/core/lexctx"
)

// A converted value stays converted only as long as nothing sets its name again,
// and there are more ways to do that than a list can hold. So the check is the
// other way round: every use of the name must be one that plainly only reads it.

const (
	// maxUses and maxStatement bound the work: beyond them the value is reported.
	maxUses      = 200
	maxStatement = 8000
	maxBracket   = 4000
	maxNesting   = 20
)

var (
	// assignRe: an assignment, at the start of what follows a name or a pattern.
	assignRe = regexp.MustCompile(`^(?:[-+*/%.|&^?]{0,3}|<<|>>>?|:)=(?:[^=~>]|$)`)
	// readAfterRe: an operator that reads the value before it.
	readAfterRe = regexp.MustCompile(`^(?:[=!]==?|=~|<=>|[<>]=?(?:[^<>=]|$)|\+|-(?:[^>]|$)|[*/%]|\|\||&&|\?(?:[^:,)=?]|\?)|` +
		`(?:and|or|is|if|else|unless|instanceof)\b)`)
	// bindsInsideRe: what may bind a name within brackets that only read.
	bindsInsideRe = regexp.MustCompile(`\b(?:for|lambda)\b`)
	// shellImportRe: Python's import of names from shlex or pipes. starImportRe:
	// an import that may bring any name.
	shellImportRe = regexp.MustCompile(`(?m)^[ \t]*from[ \t]+(?:shlex|pipes)[ \t]+import\b[ \t]*(\([^()]*\)|(?:[^\n;\\]|\\\r?\n)*)`)
	starImportRe  = regexp.MustCompile(`(?m)^[ \t]*from[ \t]+[\w.]+[ \t]+import[ \t]*\*`)
	// openLineRe: the end of a line that goes on. leadsOnRe: the start of one that
	// goes on from the line above.
	openLineRe = regexp.MustCompile(`(?:=>|[=+\-*/%&|?.])$`)
	leadsOnRe  = regexp.MustCompile(`^[ \t]*[*/%<>]`)
	// readWord: a word that reads the value or the brackets behind it.
	readWord = wordSet("if elif elseif while switch when return and or not in await typeof print echo assert throw raise yield")
	// callWord: a word that may stand before the name of a function it calls.
	callWord = wordSet("if elif elseif else while when return and or not in await typeof print echo assert throw raise yield new go defer do then case")
	// bindWord: a word whose brackets may bind the names in them.
	bindWord = wordSet("for foreach catch except function func fun fn def lambda async with using as of var let const val import del case list")
	// phpByValue: PHP functions that leave their arguments alone. Any other may
	// take them by reference.
	phpByValue = wordSet("system exec shell_exec passthru popen proc_open isset empty is_numeric is_int is_string is_null intval floatval strval " +
		"strlen count printf sprintf print echo in_array min max abs range round floor ceil number_format json_encode error_log var_dump " +
		"escapeshellarg escapeshellcmd htmlspecialchars implode die exit")
)

func wordSet(words string) map[string]bool {
	set := map[string]bool{}
	for _, w := range strings.Fields(words) {
		set[w] = true
	}
	return set
}

// code is a file as the check for plain reads sees it.
type code struct {
	lang       lexctx.Lang
	mask, text string
	bindings   map[string]*regexp.Regexp // bindingRe by name
	goFmt      bool                      // Go: fmt is the package, and nothing else has that name
	ownWriter  map[string]bool           // which of str, String and strval may be the project's own
	ruby       *rubyFile                 // filled when it is asked for
	shellQuote bool                      // Python: quote is the one from shlex or pipes
	declared   map[int]map[string]bool   // engine.TextlessNames, once it is asked for
	lines      []int                     // where each line starts, once it is asked for
}

func newCode(lang lexctx.Lang, mask, text string) code {
	c := code{lang: lang, mask: mask, text: text, bindings: map[string]*regexp.Regexp{}, ruby: &rubyFile{}}
	c.goFmt = lang == lexctx.LangGo && importsFmt(text) && !goFmtRe.MatchString(mask)
	c.ownWriter = map[string]bool{}
	for _, m := range ownWriterRe.FindAllStringSubmatch(mask, -1) {
		c.ownWriter[strings.Join(m[1:], "")] = true
	}
	c.shellQuote = lang == lexctx.LangPython && c.importsShellQuote()
	return c
}

// importsFmt reports whether fmt is Go's own package in a file.
func importsFmt(text string) bool {
	f, err := parser.ParseFile(token.NewFileSet(), "", text, parser.ImportsOnly)
	if err != nil {
		return false
	}
	found := false
	for _, i := range f.Imports {
		switch {
		case i.Path.Value == `"fmt"` && i.Name == nil:
			found = true
		case i.Name != nil && i.Name.Name == "fmt", i.Name == nil && strings.HasSuffix(i.Path.Value, `/fmt"`):
			return false
		}
	}
	return found
}

// importsShellQuote reports whether the file imports quote from shlex or pipes
// and the name plainly means nothing else anywhere in it.
func (c code) importsShellQuote() bool {
	const name = "quote"
	if !strings.Contains(c.mask, name) {
		return false
	}
	imports := shellImportRe.FindAllStringSubmatchIndex(c.mask, -1)
	found, from := false, 0
	for _, m := range imports {
		for _, item := range strings.Split(strings.Trim(c.mask[m[2]:m[3]], "( \t)"), ",") {
			words := strings.Fields(strings.ReplaceAll(item, "\\", " "))
			if len(words) == 0 || words[len(words)-1] != name {
				continue
			}
			if len(words) > 1 {
				return false // another one under this name
			}
			found = true
		}
	}
	if !found || starImportRe.MatchString(c.mask) {
		return false
	}
	for _, m := range imports {
		if !c.onlyCalled(name, from, m[0]) {
			return false
		}
		from = m[1]
	}
	return c.onlyCalled(name, from, len(c.mask))
}

// onlyCalled reports whether every use of name between from and to calls it or
// plainly only reads it.
func (c code) onlyCalled(name string, from, to int) bool {
	workcount.Add(workcount.ValueScan, to-from)
	reads := 0
	for i := from; ; i += len(name) {
		next := strings.Index(c.mask[i:to], name)
		if next < 0 {
			return true
		}
		i += next
		end := i + len(name)
		if end < len(c.mask) && isIdent(c.mask[end]) || c.partOfAnother(i) {
			continue
		}
		if strings.HasPrefix(c.after(end), "(") {
			if word := lastWord(c.mask[max(0, i-20):i]); word == "def" || word == "class" {
				return false
			}
			continue
		}
		reads++
		if reads > maxUses || !c.reads(i, end) {
			return false
		}
	}
}

// onlyRead reports whether every use of name between from and to plainly only
// reads it.
func (c code) onlyRead(name string, from, to int) bool {
	workcount.Add(workcount.ValueScan, to-from)
	uses := 0
	for i := from; ; i += len(name) {
		next := strings.Index(c.mask[i:to], name)
		if next < 0 {
			return true
		}
		i += next
		end := i + len(name)
		if end < len(c.mask) && isIdent(c.mask[end]) || c.partOfAnother(i) {
			continue
		}
		uses++
		if uses > maxUses || !c.reads(i, end) {
			return false
		}
	}
}

// partOfAnother reports whether the name at i is the end of a longer name or a
// field of something else. Two dots are a range or JavaScript's rest.
func (c code) partOfAnother(i int) bool {
	if i == 0 {
		return false
	}
	return isIdent(c.mask[i-1]) || c.mask[i-1] == '.' && !strings.HasSuffix(c.mask[:i], "..")
}

// placedInText reports whether the name at start is a value that a string places
// in its text, as in "job $id" and $"job {id}".
func (c code) placedInText(start int) bool {
	i := len(strings.TrimRight(c.text[:start], " \t")) - 1
	return i >= 0 && (c.text[i] == '$' || c.text[i] == '{') && c.mask[i] == ' '
}

// reads reports whether the name from start to end is plainly only read.
func (c code) reads(start, end int) bool {
	if c.lang == lexctx.LangJavaScript && strings.HasSuffix(c.mask[:start], "...") {
		start -= 3
	}
	after := c.after(end)
	if c.label(start, end-start) {
		return true
	}
	if assignRe.MatchString(after) || strings.HasPrefix(after, "=>") || strings.HasPrefix(after, "->") {
		return false
	}
	if readAfterRe.MatchString(after) || strings.HasPrefix(after, "++") || strings.HasPrefix(after, "--") {
		return true
	}
	if strings.HasPrefix(after, ".") {
		return true
	}
	if c.placedInText(start) {
		return true
	}
	before := c.before(start)
	if before == "" {
		return false
	}
	if c.lang == lexctx.LangPHP && c.inString(start) && after != "" && strings.IndexByte("\"{$}[-", after[0]) >= 0 {
		return true
	}
	word := lastWord(before)
	switch last := before[len(before)-1]; {
	case word != "":
		return readWord[word]
	case last == '=':
		return !strings.HasPrefix(after, ",") || c.inBrackets(start, after)
	case last == '>' && strings.HasSuffix(before, "=>"):
		return c.lang == lexctx.LangJavaScript || c.lang == lexctx.LangCSharp || c.inBrackets(start, after)
	case last == '.' && c.lang == lexctx.LangPHP:
		return true // joined
	case last == '{' && c.lang == lexctx.LangPython:
		return !c.pythonCase(start) // in a string, a set or a dict
	case strings.IndexByte("+-!~", last) >= 0:
		return true
	case strings.IndexByte("*/%<>", last) >= 0:
		left := before[:len(before)-1]
		return endsValue(left) && !bindWord[lastWord(left)] // for *n, m in x
	case last == '?', strings.HasSuffix(before, "||"), strings.HasSuffix(before, "&&"):
		return true
	case strings.IndexByte(",([{:", last) >= 0:
		return c.inBrackets(start, after)
	}
	return false
}

// label reports whether the name at start is the label of an argument or a key,
// as in f(n=1) or { n: 1 }, and not the value.
func (c code) label(start, length int) bool {
	after := c.after(start + length)
	open := c.opener(start)
	if open < 0 {
		return false
	}
	switch c.lang {
	case lexctx.LangPython:
		return c.mask[open] == '(' && strings.HasPrefix(after, "=") && !strings.HasPrefix(after, "==") && c.isCall(open)
	case lexctx.LangJavaScript:
		return c.mask[open] == '{' && strings.HasPrefix(after, ":") && literalRe.MatchString(c.mask[max(0, open-20):open])
	}
	return false
}

// inBrackets reports whether the name at start is an element of brackets that
// only read it: those of a call, an index, a condition, a literal or a string.
func (c code) inBrackets(start int, after string) bool {
	if after == "" || strings.IndexByte(",)]}", after[0]) < 0 && !strings.HasPrefix(after, "in ") {
		return false
	}
	for at, n := start, 0; n < maxNesting; n++ {
		open := c.opener(at)
		if open < 0 || bindsInsideRe.MatchString(c.mask[open:at]) {
			return false
		}
		switch reads, climb := c.bracketReads(open); {
		case reads:
			return true
		case !climb:
			return false
		}
		at = open
	}
	return false
}

// bracketReads reports whether the brackets opening at open only read what is in
// them, or else whether that depends on the brackets around them.
func (c code) bracketReads(open int) (reads, climb bool) {
	before := c.mask[max(0, open-maxLine):open]
	kind := c.mask[open]
	if kind == '[' && before != "" && (isIdent(before[len(before)-1]) || strings.IndexByte(")]", before[len(before)-1]) >= 0) && !bindWord[lastWord(before)] {
		return true, false // an index
	}
	if kind == '{' {
		switch {
		case strings.HasSuffix(before, "$"), strings.HasSuffix(before, "#"):
			return true, false // in a string
		case c.lang == lexctx.LangPython, c.lang == lexctx.LangPHP:
			return !c.pythonCase(open), false
		case c.lang == lexctx.LangKotlin, !literalRe.MatchString(before):
			return false, false // a block
		}
	}
	workcount.Add(workcount.ValueScan, maxBracket)
	end := matchClose([]byte(c.mask[open:min(len(c.mask), open+maxBracket)]), 0)
	if end < 0 {
		return false, false
	}
	behind := c.after(open + end + 1)
	if assignRe.MatchString(behind) || strings.HasPrefix(behind, "=>") || strings.HasPrefix(behind, "->") {
		return false, false // a pattern, or parameters
	}
	if kind == '(' && c.isCall(open) {
		return !c.isHeader(open, behind) && !c.pythonCase(open), false
	}
	if before = c.before(open); before == "" {
		return false, false
	}
	word, last := lastWord(before), before[len(before)-1]
	switch {
	case word != "":
		return readWord[word], false
	case strings.IndexByte("=+-*/%!<>?&|", last) >= 0:
		return true, false
	}
	return false, strings.IndexByte(",([{:", last) >= 0
}

// isCall reports whether the parenthesis at open belongs to a call that only
// reads its arguments.
func (c code) isCall(open int) bool {
	line := c.mask[max(0, open-maxLine):open]
	line = strings.TrimRight(line[strings.LastIndexByte(line, '\n')+1:], " \t")
	name := lastWord(line)
	if name == "" || bindWord[name] || readWord[name] || c.lang == lexctx.LangPHP && !phpByValue[name] {
		return false
	}
	before := strings.TrimRight(line[:len(line)-len(name)], " \t")
	word := lastWord(before)
	return word == "" || callWord[word]
}

// isHeader reports whether the parentheses at open, followed by behind, may be
// the parameters of a function.
func (c code) isHeader(open int, behind string) bool {
	switch {
	case strings.HasPrefix(behind, "{"):
		line := c.mask[max(0, open-maxLine):open]
		return !isPlain(c.lang, line[strings.LastIndexByte(line, '\n')+1:])
	case strings.HasPrefix(behind, ":"):
		return c.lang != lexctx.LangPython
	}
	return false
}

// pythonCase reports whether open stands in a case of Python's match, which
// binds the names in it.
func (c code) pythonCase(open int) bool {
	line := c.mask[max(0, open-maxLine):open]
	return c.lang == lexctx.LangPython && strings.HasPrefix(strings.TrimLeft(line[strings.LastIndexByte(line, '\n')+1:], " \t"), "case ")
}

// opener returns the offset of the innermost bracket open at at, or -1.
func (c code) opener(at int) int {
	depth, i := 0, at-1
	defer func() { workcount.Add(workcount.ValueScan, at-i) }()
	for ; i >= 0 && i > at-maxBracket; i-- {
		switch c.mask[i] {
		case ')', ']', '}':
			depth++
		case '(', '[', '{':
			if depth == 0 {
				return i
			}
			depth--
		}
	}
	return -1
}

// statementEnd returns the end of the statement the call at at is part of: a
// comprehension or a trailing condition may stand behind the call.
func (c code) statementEnd(at int) (end int, ok bool) {
	around := 0 // brackets of the same statement around the call
	for open := c.opener(at); open >= 0; open = c.opener(open) {
		if c.isBlock(open) {
			break
		}
		around++
		if around > maxNesting {
			return 0, false
		}
	}
	depth, i := around, at
	defer func() { workcount.Add(workcount.ValueScan, i-at) }()
	for ; i < len(c.mask); i++ {
		if i-at > maxStatement {
			return 0, false
		}
		switch c.mask[i] {
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			depth--
			if depth < 0 {
				return i, true
			}
		case ';', '\n':
			if depth == 0 {
				return i, true
			}
		}
	}
	return len(c.mask), true
}

// loopEnd returns the end of the loop around the call at at, whose header stands
// at indent. The line that closes it belongs to it: it may hold a condition.
func (c code) loopEnd(at, indent int) (end int, ok bool) {
	next := strings.IndexByte(c.mask[at:], '\n')
	for n := 0; next >= 0; n++ {
		end = at + next
		line, _, _ := strings.Cut(c.mask[end+1:min(len(c.mask), end+1+maxLine)], "\n")
		workcount.Add(workcount.ValueScan, len(line))
		blank := strings.TrimSpace(line) == ""
		if !blank && lineIndent(line) <= indent {
			if strings.HasPrefix(strings.TrimSpace(line), "}") {
				end += 1 + len(line)
			}
			return end, true
		}
		if n == bindingLookback || len(line) == maxLine {
			return 0, false
		}
		if next = strings.IndexByte(c.mask[end+1:], '\n'); next >= 0 {
			next += end + 1 - at
		}
	}
	return len(c.mask), len(c.mask)-at <= bindingLookback*maxLine
}

// before returns the part of the statement that stands before offset at. It is
// the only way to look there: outside brackets, a line above says nothing about
// a name unless it plainly goes on.
func (c code) before(at int) string {
	text := c.mask[max(0, at-maxBracket):at]
	if open := c.opener(at); open < 0 || c.isBlock(open) {
		from := strings.LastIndexByte(text, '\n') + 1
		for from > 0 {
			above := c.openLine(text[:from-1], text[from:])
			if above == "" {
				break
			}
			from = strings.LastIndexByte(above, '\n') + 1
		}
		text = text[from:]
	}
	if c.lang == lexctx.LangPython {
		text = strings.ReplaceAll(text, "\\", " ") // only joins lines
	}
	return strings.TrimRight(text, " \t\r\n")
}

// openLine returns above, the text that ends in the line above line, if the
// statement plainly goes on from there, or else "".
func (c code) openLine(above, line string) string {
	if c.lang == lexctx.LangPython {
		if above = strings.TrimRight(above, " \t\r"); strings.HasSuffix(above, "\\") {
			return above
		}
		return ""
	}
	above = strings.TrimRight(above, " \t\r\n")
	if leadsOnRe.MatchString(line) || openLineRe.MatchString(above) && !strings.HasSuffix(above, "++") && !strings.HasSuffix(above, "--") {
		return above
	}
	return ""
}

// isBlock reports whether the bracket at open is a brace around statements.
func (c code) isBlock(open int) bool {
	return c.mask[open] == '{' && c.lang != lexctx.LangPython && !literalRe.MatchString(c.mask[max(0, open-20):open])
}

// after returns what stands behind offset at, without the space before it. In
// Python a line break ends the statement, except in brackets.
func (c code) after(at int) string {
	text := c.mask[at:min(len(c.mask), at+maxLine)]
	if c.lang != lexctx.LangPython {
		return strings.TrimLeft(text, " \t\r\n")
	}
	for text = strings.TrimLeft(text, " \t\r"); strings.HasPrefix(text, "\\"); {
		text = strings.TrimLeft(text[1:], " \t\r\n")
	}
	if strings.HasPrefix(text, "\n") && c.opener(at) < 0 {
		return ""
	}
	return strings.TrimLeft(text, " \t\r\n")
}

// inString reports whether at stands between double quotes on its line.
func (c code) inString(at int) bool {
	start, _ := lineStart(c.mask, at)
	return strings.Count(c.mask[start:at], `"`)%2 == 1
}

func endsValue(s string) bool {
	s = strings.TrimRight(s, " \t\r\n")
	return s != "" && (isIdent(s[len(s)-1]) || strings.IndexByte(")]}\"'`", s[len(s)-1]) >= 0)
}

// lastWord returns the word s ends in, or "" when it ends in something else.
func lastWord(s string) string {
	s = strings.TrimRight(s, " \t\r\n")
	i := len(s)
	for i > 0 && isIdent(s[i-1]) {
		i--
	}
	return s[i:]
}
