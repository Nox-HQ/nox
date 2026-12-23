package shellcmd

import (
	"regexp"
	"strings"

	"github.com/nox-hq/nox/core/internal/workcount"
	"github.com/nox-hq/nox/core/lexctx"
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
	// numberRe and escapeRe: a call that coerces a value to a number, or escapes
	// it for the shell, by its whole name. It ends at the opening parenthesis.
	numberRe = regexp.MustCompile(`(?:^|[^\w$.\x{80}-\x{10ffff}])(?:parseInt|parseFloat|Number|int|float|Integer|Float|intval|floatval|` +
		`(?:Number|Integer|Long|Double)\.(?:parseInt|parseFloat|parseLong|parseDouble|valueOf)|UUID\.fromString|` +
		`(?:int|long|double|decimal|Guid)\.Parse|Convert\.To(?:Int|UInt)\d+|strconv\.(?:Atoi|ParseInt|ParseUint|ParseFloat))\s*\(`)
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

	// hiddenRe: a value inside a string that the mask blanks.
	kotlinValueRe = regexp.MustCompile(`^\$[{A-Za-z_\x{80}-\x{10ffff}]`)
	hiddenRe      = regexp.MustCompile(`^(?:\$([A-Za-z_\x{80}-\x{10ffff}][\w\x{80}-\x{10ffff}]*)|\$?\{(\w+)(?::[^{}]*)?\})`)

	declareRe = regexp.MustCompile(`^\s*(?:[A-Za-z_][\w.]*(?:<[^=]*>)?(?:\[\])*\??\s+)*$`)
	// goesOnRe: the next line starts with an operator that brings in another value.
	goesOnRe  = regexp.MustCompile(`^\s*(?:[+.?:|&]|(?:or|and)\b)`)
	controlRe = regexp.MustCompile(`\b(?:if|elif|elsif|else|unless|for|foreach|while|until|when|case|switch|return|and|or)\b`)
	loopRe    = regexp.MustCompile(`^[\s}]*(?:for|async\s+for|foreach|while|until|do|loop)\b|\.(?:each|forEach|times|map)\b`)
	// rubyDoRe: a Ruby block, which any method may run again.
	rubyDoRe = regexp.MustCompile(`\bdo(?:\s*\||\s*$)`)
	// rubyRetryRe: runs a block again from its start.
	rubyRetryRe = regexp.MustCompile(`\b(?:retry|redo|end\s+(?:while|until))\b`)
	rubyDefRe   = regexp.MustCompile(`\n[ \t]*(?:private[ \t]+)?def\b`)
	// onceRe: a Ruby block that plainly runs once.
	onceRe     = regexp.MustCompile(`^\s*(?:if|elsif|else|unless|case|when|in|begin|ensure|rescue)\b`)
	functionRe = regexp.MustCompile(`\bfunction\b|=>|->\s*\{?\s*$|\b(?:def|func|fun|fn|lambda)\b|\{\s*\w+(?:\s*,\s*\w+)*\s*->`)
	// plainRe: a block header that is no function: its block sees the values
	// bound above it. Some of the words also begin a method: Java's default and
	// synchronized are modifiers too, and JavaScript names a method lock or do
	// without a word before it.
	plainRe = regexp.MustCompile(`^[\s}]*(?:(?:if|elif|elsif|else|unless|for|foreach|while|until|loop|when|case|switch|select|` +
		`try|do|begin|finally|ensure|catch|except|rescue|with|using|lock)\b|default\s*(?::|->)|synchronized\s*\()|` +
		`\.(?:each|forEach|times|map)\s*\{$`)
	plainJSRe = regexp.MustCompile(`^[\s}]*(?:(?:if|for|while|switch|case|catch|with)(?:[^\w$\x{80}-\x{10ffff}]|$)|` +
		`(?:else|do|try|finally|default)(?:\s*(?:[{:]|$)|\s+[^\s(]))`)
	// literalRe: what stands before the brace of an object, not of a block.
	literalRe = regexp.MustCompile(`(?:[=(,\[:?&|]|\breturn)\s*$`)
)

// neutralized reports whether every value in the command from cmdAt to cmdEnd, in
// the call at at, is converted or escaped, inline or where it is bound.
func (c code) neutralized(at, cmdAt, cmdEnd int) bool {
	names, converted := c.unconverted(cmdAt, cmdEnd)
	if len(names) == 0 && !converted {
		return false
	}
	for _, name := range names {
		if !c.boundToConversion(at, name) {
			return false
		}
	}
	return true
}

// unconverted takes the conversions out of the expression from from to to. On the
// mask, a string shows only the values it interpolates. It returns the names left
// in it, and whether it held a conversion: neither when it holds something it
// cannot read.
func (c code) unconverted(from, to int) (names []string, converted bool) {
	expr := c.mask[from:to]
	names, ok := hiddenValues(c.lang, expr, c.text[from:to])
	if !ok {
		return nil, false
	}
	rest := listRe.ReplaceAllString(prefixRe.ReplaceAllString(expr, "$1$2"), "")
	rest, numbers, ok := takeOut(numberRe, rest)
	if !ok {
		return nil, false
	}
	rest, escapes, ok := takeOut(escapeRe, rest)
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
		if isIdent(m[0]) {
			return "("
		}
		return m[:1] + "("
	})
	names = append(names, nameRe.FindAllString(textRe.ReplaceAllString(rest, ""), -1)...)
	if (escapes || len(names) > 0) && indexRe.MatchString(rest) {
		return nil, false
	}
	return names, numbers || escapes
}

// takeOut replaces the calls re finds with a constant. It is not ok when a call does not end.
func takeOut(re *regexp.Regexp, expr string) (rest string, found, ok bool) {
	for {
		loc := re.FindStringIndex(expr)
		if loc == nil {
			return expr, found, true
		}
		end := matchClose([]byte(expr), loc[1]-1)
		if end < 0 {
			return "", false, false
		}
		start := loc[0]
		if !isIdent(expr[start]) {
			start++
		}
		expr, found = expr[:start]+"0"+expr[end+1:], true
	}
}

// hiddenValues returns the names a string interpolates where the mask does not
// show it: Kotlin's $id and C#'s {id}. It is not ok when one is more than a name.
func hiddenValues(lang lexctx.Lang, mask, text string) (names []string, ok bool) {
	for i := range mask {
		if mask[i] == text[i] {
			continue
		}
		switch {
		case lang == lexctx.LangKotlin && text[i] == '$' && kotlinValueRe.MatchString(text[i:]):
		case lang == lexctx.LangCSharp && text[i] == '{' && (strings.Contains(text[:i], `$"`) || strings.Contains(text[:i], `$@"`)):
		default:
			continue
		}
		m := hiddenRe.FindStringSubmatch(text[i:])
		if m == nil {
			return nil, false
		}
		names = append(names, m[1]+m[2])
	}
	return names, true
}

// bindingRe matches an assignment to name.
func (c code) bindingRe(name string) *regexp.Regexp {
	re := c.bindings[name]
	if re == nil {
		re = regexp.MustCompile(`(?:^|[^\w.$@])` + regexp.QuoteMeta(name) + `(?:\s*,\s*[\w.*$@]+)*\s*(?::[^=;\n]*)?([-+*/%.|&^?]{0,3}|<<|>>|:)=(?:[^=>~]|$)`)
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
	if c.loops(callLine) {
		end, ok := c.loopEnd(at, level)
		if !ok {
			return false
		}
		until = max(until, end)
	}
	if c.lang == lexctx.LangRuby {
		end, ok := c.methodEnd(at)
		if !ok {
			return false
		}
		if rubyRetryRe.MatchString(c.mask[at:end]) {
			until = max(until, end)
		}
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
			return false
		}
		if indent >= level && header == "" {
			continue
		}
		if functionRe.MatchString(line) {
			return false
		}
		if c.loops(line) || c.lang == lexctx.LangRuby && !onceRe.MatchString(line) {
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

// methodEnd returns where the next Ruby method begins behind at, or the end of
// the file. It is not ok when neither is near.
func (c code) methodEnd(at int) (end int, ok bool) {
	behind := c.mask[at:min(len(c.mask), at+maxStatement)]
	workcount.Add(workcount.ValueScan, len(behind))
	if def := rubyDefRe.FindStringIndex(behind); def != nil {
		return at + def[0], true
	}
	return at + len(behind), at+len(behind) == len(c.mask)
}

// loops reports whether line opens a loop.
func (c code) loops(line string) bool {
	return loopRe.MatchString(line) || c.lang == lexctx.LangRuby && rubyDoRe.MatchString(line)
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
