package shellcmd

import (
	"regexp"
	"slices"
	"strings"
	"unicode"

	"github.com/nox-hq/nox/core/internal/workcount"
	"github.com/nox-hq/nox/core/lexctx"
	"github.com/nox-hq/nox/core/srcfile"
)

// A value that went through a conversion to a number, or was escaped for the
// shell, carries no shell syntax. The claim is narrow: a value counts as safe
// only if its nearest binding above, in the same function and at the same depth
// or further out, consists of conversions and constants, and every use since
// plainly only reads it (plainread.go). Whatever is not plainly that is reported.

const (
	bindingLookback = 40
	// maxLine is the longest line read: a longer one is data, not clear code.
	maxLine = 4000
)

var (
	// numberCalls and escapeRe: a call that coerces a value to a number, or escapes
	// it for the shell, by its whole name. It ends at the opening parenthesis. A number's
	// is one of the language: in another, Number(s) is a function of the project.
	numberCalls = map[lexctx.Lang]*regexp.Regexp{
		lexctx.LangJavaScript: numberCall(`(?:Number\.)?parse(?:Int|Float)|Number`),
		lexctx.LangPython:     numberCall(`int|float`),
		lexctx.LangRuby:       numberCall(`Integer|Float`),
		lexctx.LangPHP:        numberCall(`intval|floatval`),
		lexctx.LangGo:         numberCall(`int|strconv\.(?:Atoi|ParseInt|ParseUint|ParseFloat)`),
		lexctx.LangJava:       numberCall(javaNumbers),
		lexctx.LangKotlin:     numberCall(javaNumbers),
		lexctx.LangCSharp:     numberCall(`(?:int|long|double|decimal|Guid)\.Parse|Convert\.To(?:Int|UInt)\d+`),
	}
	// escapeRe goes by the name, in "echo " + shellEscape(x) as in fmt.Sprintf("echo %s", shellEscape(x)):
	// a function of the project with one of these names is trusted, even if it escapes nothing.
	escapeRe = regexp.MustCompile(`(?:^|[^\w$.\x{80}-\x{10ffff}])(?:shlex\.quote|pipes\.quote|escapeshellarg|escapeshellcmd|` +
		`Shellwords\.escape|shellescape|shell_escape|shellEscape|shellQuote)\s*\(`)
	// escapePyRe: Python's quote, where code.shellQuote says it is the shell's.
	// Elsewhere the bare name says nothing about a shell.
	escapePyRe = regexp.MustCompile(`(?:^|[^\w$.\x{80}-\x{10ffff}])quote\s*\(`)
	// textRe: a method that only writes a value out.
	textRe = regexp.MustCompile(`\.\s*(?:to(?:String|Fixed)|ToString)\s*\(\s*\d*\s*\)|\.to_s\b`)
	// indexRe: an index or a slice, which may take an escape off again.
	indexRe = regexp.MustCompile("[\\w)\\]\"'`\\x{80}-\\x{10ffff}]\\s*\\[\\s*[^\\]\\s]")
	// listRe: the start of an array, whose type is no value.
	listRe = regexp.MustCompile(`\bnew\s+[Ss]tring\s*\[\s*\d*\s*\]`)
	// castRe: a cast to a number, up to the value. PHP's dot joins strings, so
	// there it ends the value. toNumberRe and toNumberRubyRe: a conversion
	// written after the value.
	castRe     = regexp.MustCompile(`\(\s*(?:int|integer|long|float|double)\s*\)\s*\w+(?:\.\w+|\[[^\[\]]*\])*`)
	castPHPRe  = regexp.MustCompile(`\(\s*(?:int|integer|float|double)\s*\)\s*\$\w+(?:->\w+|\[[^\[\]]*\])*`)
	toNumberRe = regexp.MustCompile(`\w+(?:\??\.\w+|\([^()]*\)|\[[^\[\]]*\])*\??\.(?:toInt|toLong|toDouble)(?:OrNull)?\s*\(\s*\)`)

	toNumberRubyRe = regexp.MustCompile(`[$@]*\w+(?:&?\.\w+|\([^()]*\)|\[[^\[\]]*\])*&?\.to_[if]\b`)
	// afterValue holds the conversions around a value, by language.
	afterValue = map[lexctx.Lang]*regexp.Regexp{
		lexctx.LangKotlin: toNumberRe, lexctx.LangRuby: toNumberRubyRe, lexctx.LangPHP: castPHPRe,
		lexctx.LangJava: castRe, lexctx.LangCSharp: castRe,
	}
	// formatRe: a call that writes a number out, and no more.
	formatRe = regexp.MustCompile(`(?:^|[^\w$.\x{80}-\x{10ffff}])(?:str|String|strval|String\.valueOf|Integer\.toString|strconv\.Itoa)\s*\(`)
	// prefixRe: the letters before a Python or C# string.
	prefixRe = regexp.MustCompile("(^|[^\\w$])[fFrRbBuU]{1,2}([\"'])")
	// nameRe: a name, with the signs that are part of it.
	nameRe = regexp.MustCompile(`[$@]*[A-Za-z_\x{80}-\x{10ffff}][\w$\x{80}-\x{10ffff}]*`)

	declareRe = regexp.MustCompile(`^\s*(?:[A-Za-z_][\w.]*(?:<[^=]*>)?(?:\[\])*\??\s+)*$`)
	// goesOnRe: the next line starts with an operator that brings in another value.
	goesOnRe   = regexp.MustCompile(`^\s*(?:[+.?:|&]|(?:or|and)\b)`)
	controlRe  = regexp.MustCompile(`\b(?:if|elif|elsif|else|unless|for|foreach|while|until|when|case|switch|return|and|or)\b`)
	loopRe     = regexp.MustCompile(`^[\s}]*(?:for|async\s+for|foreach|while|do)\b|\.forEach\b`)
	functionRe = regexp.MustCompile(`\bfunction\b|=>|->\s*\{?\s*$|\b(?:def|func|fun|fn|lambda)\b|\{\s*\w+(?:\s*,\s*\w+)*\s*->`)
	// plainRe: a block header that is no function: its block sees the values
	// bound above it. Some of the words also begin a method: Java's default and
	// synchronized are modifiers too, and JavaScript names a method lock or do
	// without a word before it.
	plainRe = regexp.MustCompile(`^[\s}]*(?:(?:if|elif|else|elseif|for|foreach|while|when|case|switch|select|` +
		`try|do|finally|catch|except|with|using|lock)\b|default\s*(?::|->)|synchronized\s*\()|` +
		`\.forEach\s*\{$`)
	plainJSRe = regexp.MustCompile(`^[\s}]*(?:(?:if|for|while|switch|case|catch|with)(?:[^\w$\x{80}-\x{10ffff}]|$)|` +
		`(?:else|do|try|finally|default)(?:\s*(?:[{:]|$)|\s+[^\s(]))`)
	phpEndRe = regexp.MustCompile(`(?i)\bend(?:if|while|for|foreach|switch)\s*;`)
	// literalRe: what stands before the brace of an object, not of a block.
	literalRe = regexp.MustCompile(`(?:[=(,\[:?&|]|\breturn)\s*$`)
)

const javaNumbers = `(?:Integer|Long|Double)\.(?:parseInt|parseLong|parseDouble|valueOf)|UUID\.fromString`

func numberCall(names string) *regexp.Regexp {
	return regexp.MustCompile(`(?:^|[^\w$.\x{80}-\x{10ffff}])(?:` + names + `)\s*\(`)
}

// neutralized reports whether every value in the command from cmdAt to cmdEnd, in
// the call at at, is converted or escaped, inline or where it is bound.
func (c *code) neutralized(at, cmdAt, cmdEnd int) bool {
	names, converted := c.unconverted(cmdAt, cmdEnd)
	if len(names) == 0 && !converted {
		return false
	}
	if len(names) > 0 && c.wordBlocks() {
		return false
	}
	clear(c.escapes)
	for _, name := range names {
		name = strings.TrimSuffix(name, "(")
		if !c.boundToConversion(at, name) {
			return false
		}
	}
	if len(c.escapes) == 0 {
		return true
	}
	held := nameRe.FindAllStringIndex(c.mask[cmdAt:cmdEnd], -1)
	return !c.quoted(cmdAt, cmdEnd, slices.DeleteFunc(held, func(m []int) bool { return !c.escapes[c.mask[cmdAt+m[0]:cmdAt+m[1]]] }))
}

// encodedQuote is a quote or a backtick by its number: \x22, \u0027, \140.
var encodedQuote = regexp.MustCompile(`^\\(?:(?:x|u00|U0{6})(?:22|27|60)|u\{0*(?:22|27|60)\}|0?4[27]|140)`)

// characterRe is a place in a format that makes a character of a number: %c, %-5c, %1$c,
// %<n>c, %(n)c. The letter can be written by its number, and so can the percent sign.
var (
	characterRe      = regexp.MustCompile(`^%(?:[-+# *.$\d]|<\w+>|\(\w+\))*(?:c|\\[xuU0-7])`)
	encodedPercentRe = regexp.MustCompile(`^\\(?:(?:x|u00|U0{6})25|u\{0*25\}|0?45)`)
)

// wholeNumberRe is the name of a conversion where a % can fill in a format: in Python and Ruby.
var wholeNumberRe = regexp.MustCompile(`(?:^|[^\w$.\x{80}-\x{10ffff}])(?:int|float|len|Integer|Float)\s*$`)

// fillsIn reports whether a % in a masked expression may stand behind a text: behind a
// quote or a bracket, also that of a call. Behind a number or a conversion to one it is the
// rest of a division, and a name is left to be judged.
func fillsIn(expr string) bool {
	var before byte
	var numbers []bool // for each open parenthesis, whether it is that of a conversion
	number := false    // whether the last one closed was
	last := 0          // behind the last sign that is no space
	for i := range len(expr) {
		switch b := expr[i]; b {
		case ' ', '\t', '\r', '\n', '\\': // the last one goes on in the next line
			continue
		case '(':
			numbers = append(numbers, wholeNumberRe.MatchString(expr[max(0, last-16):last]))
		case ')':
			number = len(numbers) > 0 && numbers[len(numbers)-1]
			numbers = numbers[:max(len(numbers)-1, 0)]
		case '%':
			if strings.IndexByte("\"'`]", before) >= 0 || before == ')' && !number {
				return true
			}
		}
		before, last = expr[i], i+1
	}
	return false
}

// makesCharacter reports whether a text in the expression from from to to is a format that
// makes a character of a number. Only the operator fills one in: a call stays as a name.
func (c code) makesCharacter(from, to int) bool {
	if !fillsIn(c.mask[from:to]) {
		return false
	}
	for i := from; i < to; i++ {
		if c.text[i] == '\\' && c.mask[i] != '\\' && encodedPercentRe.MatchString(c.text[i:min(i+11, to)]) {
			return true
		}
		if c.text[i] != '%' || c.mask[i] == '%' {
			continue
		}
		if i+1 < to && c.text[i+1] == '%' {
			i++
		} else if characterRe.MatchString(c.text[i:to]) {
			return true
		}
	}
	return false
}

// shiftRe is n << 1, a number. Any other << may add a character to a text in Ruby.
var shiftRe = regexp.MustCompile(`(?:<<\s*\d+\s*)+(?:[;)}\],\n]|$)`)

// rubyPercent is a text written as %(…) or %Q{…}.
var rubyPercent = regexp.MustCompile(`%[Qq]?[(\[{<|!/]`)

// quoted reports whether one of the places found in the command stands in quotes of the
// shell. There an escape protects nothing: a quote in the value ends '…', and in "…" the
// quotes around the value are plain text, so $(…) in it runs.
func (c code) quoted(from, to int, found [][]int) bool {
	if len(found) == 0 {
		return false
	}
	if c.lang == lexctx.LangRuby && rubyPercent.MatchString(c.text[from:to]) && strings.ContainsAny(c.text[from:to], "'\"`") {
		return true // which quotes are the shell's in %(…) is not read
	}
	masked := []byte(c.mask[from:to])
	var literal byte // the sign that closes the text of the program
	signs := 1       // and how many of them do
	var q quoting
	unclear, fills := false, fillsIn(c.mask[from:to]) // the value may go where a %s stands
	for i := from; i < to && len(found) > 0; i++ {
		b, end := c.text[i], i
		switch {
		case literal == 0:
			if (b == '"' || b == '\'' || b == '`') && c.mask[i] == b { // and not in a comment
				literal, signs = b, 1
				if three := strings.Repeat(string(b), 3); b != '`' && strings.HasPrefix(c.text[i:to], three) {
					signs, end = 3, i+2
				}
			}
		case b == '\\' && i+1 < to:
			// What a backslash leaves of the next sign depends on the kind of text, and then
			// on the shell. Only a quote of the program's text and a line end are plain.
			switch next := c.text[i+1]; next {
			case '\'', '"':
				q.read(next, 0)
			case 'n', 'r', 't', '\n':
			default:
				unclear = true
				q.some = q.some || next == '`' || encodedQuote.MatchString(c.text[i:min(i+11, to)])
			}
			end++
		case b == '{' && c.mask[i] == '{': // a value filled in
			if closes := matchClose(masked, i-from); closes > 0 {
				end = from + closes
			}
		case b == literal && (signs == 1 || strings.HasPrefix(c.text[i:to], strings.Repeat(string(b), 3))):
			literal, end = 0, i+signs-1
		case b == '%' && fills:
			if c.text[i+1] == '%' {
				end++ // a written percent
			} else if q.in != 0 || unclear && q.some {
				return true
			}
		default:
			q.read(b, c.text[min(i+1, len(c.text)-1)])
		}
		for len(found) > 0 && from+found[0][1] <= end+1 {
			if q.in != 0 || unclear && q.some {
				return true
			}
			found = found[1:]
		}
		i = end
	}
	return false
}

// wordBlocks reports whether blocks may end with a word, as in Ruby and in PHP's
// if: ... endif. Neither braces nor indentation then show whether a binding ran
// before the call, so only a conversion in the command itself counts.
func (c code) wordBlocks() bool {
	return c.lang == lexctx.LangRuby || c.lang == lexctx.LangPHP && phpEndRe.MatchString(c.mask)
}

// unconverted takes the conversions out of the expression from from to to. On the
// mask, a string shows only the values it interpolates. It returns the names left
// in it, and whether it held a conversion: neither when it holds something it
// cannot read.
func (c code) unconverted(from, to int) (names []string, converted bool) {
	expr := c.mask[from:to]
	if c.quoted(from, to, escapeRe.FindAllStringIndex(expr, -1)) || c.shellQuote && c.quoted(from, to, escapePyRe.FindAllStringIndex(expr, -1)) {
		return nil, false
	}
	if c.makesCharacter(from, to) || c.lang == lexctx.LangRuby && strings.Contains(shiftRe.ReplaceAllString(expr, ""), "<<") {
		return nil, false // "%c" % n and "" << n make a character of a number
	}
	if c.lang == lexctx.LangKotlin && movedCharRe.MatchString(expr) {
		return nil, false
	}
	if c.lang == lexctx.LangGo {
		expr = c.withoutNumberFormats(from, expr)
	}
	rest := listRe.ReplaceAllString(prefixRe.ReplaceAllString(expr, "$1$2"), "")
	numbers := false
	if re := numberCalls[c.lang]; re != nil {
		var ok bool
		if rest, numbers, ok = takeOut(re, rest); !ok {
			return nil, false
		}
	}
	rest, escapes, ok := takeOut(escapeRe, rest)
	if c.lang == lexctx.LangCSharp {
		ok = ok && !escapes // .NET has no such function
	}
	if !ok {
		return nil, false
	}
	if c.shellQuote {
		var quoted bool
		if rest, quoted, ok = takeOut(escapePyRe, rest); !ok {
			return nil, false
		}
		escapes = escapes || quoted
	}
	if re := afterValue[c.lang]; re != nil && re.MatchString(rest) {
		rest, numbers = re.ReplaceAllString(rest, "0"), true
	}
	rest = formatRe.ReplaceAllStringFunc(rest, func(m string) string {
		// A bare name writes numbers out in one language, and is anything in another.
		if name := strings.TrimFunc(m, func(r rune) bool { return !unicode.IsLetter(r) }); c.ownWriter[name] ||
			!strings.Contains(name, ".") && !slices.Contains(writers[name], c.lang) {
			return m
		}
		if isIdent(m[0]) {
			return "("
		}
		return m[:1] + "("
	})
	names = nameOrCallRe.FindAllString(textRe.ReplaceAllString(rest, ""), -1)
	if (escapes || len(names) > 0) && indexRe.MatchString(rest) {
		return nil, false
	}
	return names, numbers || escapes
}

var (
	// movedCharRe: 'A' + n is a character in Kotlin.
	movedCharRe = regexp.MustCompile(`' *'\s*[-+]`)
	goFormatRe  = regexp.MustCompile(`\bfmt\.Sprintf\s*\(`)
	// goNumbersRe: a format that writes out all its values as whole numbers.
	goNumbersRe = regexp.MustCompile(`^\s*"(?:[^"%\\]|%[-+0 ]*\d*d|%%)*"\s*,`)
)

// withoutNumberFormats takes the name of Go's fmt.Sprintf off where it only writes numbers.
func (c code) withoutNumberFormats(from int, expr string) string {
	for _, m := range goFormatRe.FindAllStringIndex(expr, -1) {
		if goNumbersRe.MatchString(c.text[from+m[1] : from+len(expr)]) {
			expr = expr[:m[0]] + strings.Repeat(" ", m[1]-1-m[0]) + expr[m[1]-1:]
		}
	}
	return expr
}

// writers are the languages that have such a function without a type before it.
var writers = map[string][]lexctx.Lang{
	"str": {lexctx.LangPython}, "strval": {lexctx.LangPHP},
	"String": {lexctx.LangJavaScript, lexctx.LangRuby, lexctx.LangSwift},
}

// ownWriterRe: a file that has another function under the name of one that writes a number
// out.
var ownWriterRe = regexp.MustCompile(`\b(?:def|func|function|fun|class|import|as)\s+(str|String|strval)\b|\b(str|String|strval)\s*=[^=]|` +
	`\b(?:def|function)\b[^()]*\((?:[^()]*,)?\s*\*{0,2}(str|String)\s*[,:)=]|\b(str|String)\s*=>|\b(?:for|lambda)\s+(str)\b`)

// nameOrCallRe: a name, with the parenthesis behind it that calls it.
var nameOrCallRe = regexp.MustCompile(nameRe.String() + `(?:\s*\()?`)

// takeOut replaces the calls re finds with a constant. It is not ok when a call does not end.
func takeOut(re *regexp.Regexp, expr string) (rest string, found, ok bool) {
	left := []byte(expr)
	var out strings.Builder
	for {
		loc := re.FindIndex(left)
		if loc == nil {
			out.Write(left)
			return out.String(), found, true
		}
		end := matchClose(left, loc[1]-1)
		if end < 0 {
			return "", false, false
		}
		start := loc[0]
		if !isIdent(left[start]) {
			start++
		}
		out.Write(left[:start])
		out.WriteByte('0')
		left, found = left[end+1:], true
	}
}

// quoteName is a pattern for exactly this text. A file need not be valid UTF-8,
// and a pattern must be: each byte that is not stands for U+FFFD, which is how
// a search reads it.
func quoteName(text string) string {
	return srcfile.Quote(string([]rune(text)))
}

// bindingRe matches an assignment to name.
func (c code) bindingRe(name string) *regexp.Regexp {
	re := c.bindings[name]
	if re == nil {
		re = regexp.MustCompile(`(?:^|[^\w.$@])` + quoteName(name) + `(?:\s*,\s*[\w.*$@]+)*\s*(?::[^=;\n]*)?([-+*/%.|&^?]{0,3}|<<|>>|:)=(?:[^=>~]|$)`)
		c.bindings[name] = re
	}
	return re
}

// boundToConversion reports whether name's nearest binding above the call is a
// conversion, by the rule above.
func (c code) boundToConversion(at int, name string) bool {
	bindRe := c.bindingRe(name)
	start, short := lineStart(c.mask, at)
	callLine := c.mask[start:at]
	if !short || functionRe.MatchString(callLine) {
		return false
	}
	until, ok := c.statementEnd(at) // the name may only be read up to here
	if !ok {
		return false
	}
	level := lineIndent(callLine + "x")
	if loops(callLine) {
		end, ok := c.loopEnd(at, level)
		if !ok {
			return false
		}
		until = max(until, end)
	}
	closed := 0 // blocks that end between the line read and the call
	if semi := strings.LastIndexByte(callLine, ';'); semi >= 0 {
		if found, safe := c.boundOnLine(start, start+semi, at, until, bindRe, name); found {
			return safe
		}
	}
	if header := blockHeader(callLine, &closed); header != "" && !isPlain(c.lang, header) {
		return false
	}
	braceAlone := false // the header stands above its brace
	for n := 0; n < bindingLookback && start > 0; n++ {
		end := start - 1
		if start, short = lineStart(c.mask, end); !short {
			return false
		}
		line := c.mask[start:end]
		workcount.Add(workcount.ValueScan, len(line))
		if strings.TrimSpace(line) == "" {
			continue
		}
		indent := lineIndent(line)
		b := bindRe.FindStringSubmatchIndex(line)
		if len(b) > 0 && !c.label(start+b[0]+strings.Index(line[b[0]:b[1]], name), len(name)) {
			if indent > level || closed > 0 { // in a block that has ended
				return false
			}
			return c.conversionBinding(start, end, b, name) && c.onlyRead(name, end, until)
		}
		header := blockHeader(line, &closed)
		if braceAlone {
			header = line
		}
		if braceAlone = header != "" && strings.TrimSpace(header) == "{"; braceAlone {
			continue
		}
		if header != "" && !isPlain(c.lang, header) {
			return closed == 0 && c.numberParameter(header, name) && c.onlyRead(name, start+len(header), until)
		}
		if indent >= level && header == "" {
			continue
		}
		if functionRe.MatchString(line) {
			return false
		}
		if loopRe.MatchString(line) {
			loop := indent
			if indent >= level {
				loop = -1 // not indented: nothing shows where the loop ends
			}
			end, ok := c.loopEnd(at, loop)
			if !ok {
				return false
			}
			until = max(until, end)
		}
		level = indent
	}
	return false
}

// numberTypes are the types that hold a number, by language, as a pattern for a parameter:
// NAME is its name. Java and C# have a word of the language for each, which no type of the
// project can take. In Kotlin and Go a project could, and that is not looked for.
var numberTypes = map[lexctx.Lang]string{
	lexctx.LangJava:   `\b(?:byte|short|int|long|float|double)\s+NAME\s*[,)]`,
	lexctx.LangCSharp: `\b(?:s?byte|u?short|u?int|u?long|float|double|decimal)\s+NAME\s*[,)]`,
	lexctx.LangKotlin: `\bNAME\s*:\s*(?:U?Byte|U?Short|U?Int|U?Long|Float|Double)\s*[,)]`,
	lexctx.LangGo:     `\bNAME(?:\s*,\s*\w+)*\s+(?:u?int(?:8|16|32|64)?|float(?:32|64))\s*[,)]`,
}

// numberParameter reports whether name is a parameter of the function that header opens,
// declared as a number. The header has to stand on one line.
func (c code) numberParameter(header, name string) bool {
	types := numberTypes[c.lang]
	if types == "" || strings.Contains(header, "->") || strings.Contains(header, "=>") {
		return false
	}
	header = header[strings.LastIndexAny(header[:len(header)-1], "{};")+1:] // another one may stand before it
	at := regexp.MustCompile(strings.Replace(types, "NAME", quoteName(name), 1)).FindStringIndex(header)
	if len(at) == 0 {
		return false
	}
	depth, end := strings.Count(header[:at[0]], "(")-strings.Count(header[:at[0]], ")"), at[0]
	if depth != 1 {
		return false
	}
	for ; end < len(header) && depth > 0; end++ {
		switch header[end] {
		case '(':
			depth++
		case ')':
			depth--
		}
	}
	// C# may return a tuple, whose brackets stand before those of the parameters.
	return c.lang != lexctx.LangCSharp || !strings.Contains(header[end:], "(")
}

// loops reports whether a statement on the call's own line, before it, opens a
// loop.
func loops(callLine string) bool {
	return slices.ContainsFunc(strings.FieldsFunc(callLine, func(r rune) bool { return strings.ContainsRune(";{}", r) }), loopRe.MatchString)
}

// boundOnLine looks for the binding in the statements from start to end, before
// the call at at on its own line.
func (c code) boundOnLine(start, end, at, until int, bindRe *regexp.Regexp, name string) (found, safe bool) {
	for end > start {
		from := start + strings.LastIndexByte(c.mask[start:end], ';') + 1
		if b := bindRe.FindStringSubmatchIndex(c.mask[from:end]); len(b) > 0 {
			return true, !strings.Contains(c.mask[from:at], "}") &&
				c.conversionBinding(from, end, b, name) && c.onlyRead(name, end, until)
		}
		end = from - 1
	}
	return false, false
}

// blockHeader returns the part of line up to a brace that is still open at the
// call, or "" when there is none. closed counts the blocks that end below; an
// object's brace is no block.
func blockHeader(line string, closed *int) (header string) {
	for i := len(line) - 1; i >= 0; i-- {
		switch line[i] {
		case '}':
			*closed++
		case '{':
			if *closed > 0 {
				*closed--
			} else if header == "" && !literalRe.MatchString(line[:i]) {
				header = line[:i+1]
			}
		}
	}
	return header
}

// isPlain reports whether a header opens a block that is no function. A
// callback in it is looked for apart.
func isPlain(lang lexctx.Lang, header string) bool {
	if lang == lexctx.LangJavaScript {
		return plainJSRe.MatchString(header)
	}
	return plainRe.MatchString(header)
}

// conversionBinding reports whether the binding at b, on the line from start to
// end, always runs and consists of conversions and constants.
func (c code) conversionBinding(start, end int, b []int, name string) bool {
	line := c.mask[start:end]
	at := b[0] + strings.Index(line[b[0]:b[1]], name)
	if op := line[b[2]:b[3]]; op != "" && op != ":" {
		return false // appended to
	}
	if before := line[:at]; !declareRe.MatchString(before) || controlRe.MatchString(before) {
		return false
	}
	from := strings.IndexByte(line[b[3]:], '=') + b[3] + 1
	value := line[from:]
	if semi := strings.IndexByte(value, ';'); semi >= 0 {
		if strings.TrimSpace(value[semi+1:]) != "" {
			return false
		}
		value = value[:semi]
	} else if t := strings.TrimSpace(value); t == "" || strings.ContainsAny(t[len(t)-1:], `\+.,([{?:&|`) || goesOnRe.MatchString(c.mask[end:]) || strings.Count(t, "(") != strings.Count(t, ")") {
		return false // goes on below
	}
	names, converted := c.unconverted(start+from, start+from+len(value))
	c.escapes[name] = c.escapes[name] || escapeRe.MatchString(value) || c.shellQuote && escapePyRe.MatchString(value)
	return converted && len(names) == 0
}

func lineStart(mask string, at int) (int, bool) {
	from := max(0, at-maxLine)
	nl := strings.LastIndexByte(mask[from:at], '\n')
	return from + nl + 1, nl >= 0 || from == 0
}

func lineIndent(line string) int {
	return len(line) - len(strings.TrimLeft(line, " \t"))
}
