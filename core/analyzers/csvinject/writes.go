package csvinject

import (
	"regexp"
	"sort"
	"strings"

	"github.com/nox-hq/nox/core/lexctx"
)

// writer is one way a language writes CSV rows: a call, and what the file
// must hold for that call to be a CSV library's. The call may name a receiver
// or function that needs declares.
type writer struct {
	call  *regexp.Regexp
	needs *regexp.Regexp
	// bind captures the local name the library is known by; the call is then
	// that name followed by suffix.
	bind   *regexp.Regexp
	suffix string
}

func lib(call, needs string) writer {
	return writer{call: regexp.MustCompile(call), needs: regexp.MustCompile(needs)}
}

func bound(bind, suffix string) writer {
	return writer{bind: regexp.MustCompile(bind), suffix: suffix}
}

var jvmWriters = []writer{
	lib(`\.printRecords?\s*\(`, `CSVPrinter`),
	lib(`\.(?:writeNext|writeAll)\s*\(`, `CSVWriter`),
}

var writersByLang = map[lexctx.Lang][]writer{
	lexctx.LangPython: {lib(`\.writerows?\s*\(`, `(?m)^\s*(?:import|from)\s[^\n]*csv\b`)},
	lexctx.LangJava:   jvmWriters,
	lexctx.LangKotlin: jvmWriters,
	lexctx.LangJavaScript: {
		bound(`\bstringify\s+as\s+(\w+)[^;\n]*csv-stringify`, `\s*\(`),
		bound(`\b(stringify)\b[^;\n]*csv-stringify`, `\s*\(`),
		bound(`\bimport\s+(\w+)\s+from\s*['"]csv-stringify`, `\s*\(`),
		lib(`\.unparse\s*\(`, `papaparse`),
		lib(`(?i:\w*parser?\w*)\.parse\s*\(|\bparseAsync\s*\(|\bjson2csv\w*\s*\(`, `json2csv`),
		lib(`\.writeTo(?:String|Buffer|Stream|Path)\s*\(|\bwriteTo(?:String|Buffer|Stream|Path)\s*\(`, `fast-csv`),
		lib(`\bcsvFormat(?:Rows|Body)?\s*\(`, `d3`),
	},
	lexctx.LangGo:     {bound(`(\w+)\s*:?=\s*csv\.NewWriter\b`, `\.Write(?:All)?\s*\(`)},
	lexctx.LangCSharp: {lib(`\.(?:WriteRecords?|WriteRecordsAsync|WriteField)\s*(?:<[^>\n]*>)?\s*\(`, `\bCsv(?:Writer|Helper)\b`)},
	lexctx.LangPHP:    {lib(`\bfputcsv\s*\(|->insert(?:One|All)\s*\(`, `(?i)csv`)},
	lexctx.LangRuby:   {lib(`\bcsv\s*<<`, `\bCSV\b`)},
	lexctx.LangRust:   {lib(`\.write_record\s*\(`, `\bcsv\b`)},
}

func writersFor(lang lexctx.Lang) []writer { return writersByLang[lang] }

// handBuiltRe joins cells with a comma. Only a function that says CSV is read
// this way: the join alone is any list.
var handBuiltRe = regexp.MustCompile(`\.join\s*\(\s*["'` + "`" + `],["'` + "`" + `]\s*\)` + // JS, Ruby
	`|["'],["']\s*\.join\s*\(` + // Python
	`|\b(?:String\.join|string\.Join|implode|strings\.Join)\s*\(\s*["'],["']` +
	`|\bstrings\.Join\s*\([^\n]*,\s*","\s*\)|\bjoinToString\s*\(\s*","` +
	`|\.append\s*\(\s*["'],["']\s*\)` +
	`|\+\s*["'],["']\s*\+` +
	`|\$\{[^{}\n]*\},["']*\$\{`)

// messageRe is the end of a string a joined list is appended to.
var messageRe = regexp.MustCompile(`\w[^\w"'\n]*["']\s*\+\s*$`)

// importRe names a function that reads CSV: its joins are messages.
var importRe = regexp.MustCompile(`(?i)import|parse|^read|^load`)

// write is one row written: where, and the text of its cells.
type write struct{ at, from, to int }

func (f *file) writes() []write {
	var out []write
	add := func(re *regexp.Regexp) {
		for _, m := range re.FindAllStringIndex(f.code, -1) {
			from, to := m[1], lineEnd(f.code, m[1])
			if f.code[m[1]-1] == '(' {
				to = closing(f.code, m[1]-1)
			}
			if strings.HasPrefix(f.code[m[0]:], "fputcsv") {
				from += strings.IndexByte(f.code[from:to]+",", ',') // the stream
				from = min(from, to)
			}
			if literalOnly(f.code[from:to]) {
				continue
			}
			out = append(out, write{at: m[0] + leading(f.code[m[0]:m[1]]), from: from, to: to})
		}
	}
	for _, w := range writersFor(f.lang) {
		if w.bind != nil {
			for _, m := range w.bind.FindAllStringSubmatch(f.view, -1) {
				add(regexp.MustCompile(`(?:^|[^.\w])` + regexp.QuoteMeta(m[1]) + w.suffix))
			}
		} else if w.needs.MatchString(f.view) {
			add(w.call)
		}
	}
	for _, m := range handBuiltRe.FindAllStringIndex(f.view, -1) {
		fn := f.functionAt(m[0])
		if fn.end == 0 || importRe.MatchString(fn.name) || !csvRe.MatchString(f.view[max(0, fn.start-200):fn.end]) {
			continue
		}
		if messageRe.MatchString(f.view[max(0, m[0]-20):m[0]]) {
			continue // "expected " + String.join(",", header)
		}
		from, to := f.handBuiltRow(m[0], m[1])
		out = append(out, write{at: m[0], from: from, to: to})
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].at < out[j].at })
	return out
}

// handBuiltRow is the text of the row a comma at from joins: the array before
// a join, the arguments of one, the line of a template, the statement of a
// chain of appends.
func (f *file) handBuiltRow(from, to int) (rowStart, rowEnd int) {
	switch joined := f.view[from:to]; {
	case strings.HasPrefix(joined, ".join"):
		i := len(strings.TrimRight(f.code[:from], " \t\r\n"))
		if i > 0 && f.code[i-1] == ']' {
			return openingBracket(f.code, i-1), i
		}
		return from, from
	case strings.HasPrefix(joined, "$"):
		return strings.LastIndexByte(f.code[:from], '\n') + 1, lineEnd(f.code, to)
	case strings.HasPrefix(joined, ".append"):
		start := strings.LastIndexAny(f.code[:from], ";{}") + 1
		if i := strings.IndexByte(f.code[from:], ';'); i >= 0 {
			return start, from + i
		}
		return start, lineEnd(f.code, to)
	}
	return from, lineEnd(f.code, to)
}

func openingBracket(code string, end int) int {
	depth := 0
	for i := end; i >= 0; i-- {
		switch code[i] {
		case ')', ']', '}':
			depth++
		case '(', '[', '{':
			depth--
			if depth == 0 {
				return i
			}
		}
	}
	return 0
}

// leading is the length of the character a bound call is anchored on.
func leading(s string) int {
	return len(s) - len(strings.TrimLeft(s, " \t\r\n([{=,:!&|?"))
}

var headerWordRe = regexp.MustCompile(`(?i)^(?:none|nil|null|new|string|str|list|vec|array|\w*(?:headers?|columns|field_?names))$`)

// literalOnly reports a row with no value in it: a header.
func literalOnly(args string) bool {
	for _, id := range identRe.FindAllString(args, -1) {
		if !headerWordRe.MatchString(id) {
			return false
		}
	}
	return true
}

func lineEnd(s string, at int) int {
	if i := strings.IndexByte(s[at:], '\n'); i >= 0 {
		return at + i
	}
	return len(s)
}

// closing returns the offset of the parenthesis that closes the one at open.
func closing(code string, open int) int {
	depth := 0
	for i := open; i < len(code); i++ {
		switch code[i] {
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			depth--
			if depth == 0 {
				return i
			}
		}
	}
	return len(code)
}

// ---- functions ----

// span is a function: its header from start, its statements from body.
type span struct {
	start, body, end int
	name             string
	top              bool // no function: a top-level statement
}

var (
	indentDefRe = regexp.MustCompile(`(?m)^([ \t]*)(?:async[ \t]+)?def[ \t]+(?:self\.)?(\w+)`)
	// headerRe reads a function's name from the text before its brace.
	headerRe = regexp.MustCompile(`(\w+)\s*(?:<[^<>]*>)?\s*\((?:[^()]|\((?:[^()]|\([^()]*\))*\))*\)\s*(?:(?:->|:)[^;{}]*|throws[\w\s.,]+|const|\([^()]*\)|[\w*.\[\]]+)?\s*$`)
	arrowRe  = regexp.MustCompile(`(\w+)\s*(?::[^=;{}]*)?=\s*(?:async\s*)?(?:<[^<>]*>\s*)?(?:\((?:[^()]|\([^()]*\))*\)|\w+)\s*(?::[^=;]*)?=>\s*$`)
	// assignedRe is R.draw = function (...) and draw: function (...).
	assignedRe = regexp.MustCompile(`(\w+)\s*[=:]\s*(?:async\s+)?function\s*\*?\s*\w*\s*\((?:[^()]|\([^()]*\))*\)\s*$`)
	blockRe    = regexp.MustCompile(`^(?:if|for|foreach|while|switch|catch|try|else|do|using|lock|with|synchronized|when|match|loop|unless|until|return|new)$`)
)

// declared returns the function of this file with that name.
func (f *file) declared(name string) (span, bool) {
	for _, m := range callRe(name).FindAllStringIndex(f.code, -1) {
		if f.lang == lexctx.LangPython || f.lang == lexctx.LangRuby {
			if s, ok := f.indentFunctionAt(m[0]); ok && s.name == name && m[0] < s.body {
				return s, true
			}
			continue
		}
		open := strings.IndexByte(f.code[closing(f.code, m[1]-1):], '{')
		if open < 0 {
			continue
		}
		if s := f.functionAt(closing(f.code, m[1]-1) + open + 1); s.name == name && s.start <= m[0] && m[0] < s.body {
			return s, true
		}
	}
	return span{}, false
}

// functionAt returns the function around at. A callback handed to map or
// forEach belongs to the function that calls it; one with no named function
// around it (a route handler) is its own. Code outside any function is the
// top-level statement it stands in, or the page in PHP.
func (f *file) functionAt(at int) span {
	if f.lang == lexctx.LangPython || f.lang == lexctx.LangRuby {
		if s, ok := f.indentFunctionAt(at); ok {
			return s
		}
		return f.topLevel(at)
	}
	var anonymous span
	for pos := at; ; {
		open := opening(f.code, pos)
		if open < 0 {
			break
		}
		from := max(0, open-600)
		head := f.code[from:open]
		name, start, fn := "", 0, false
		if strings.HasSuffix(strings.TrimRight(head, " \t\r\n"), "=>") {
			fn = true
			if m := arrowRe.FindStringSubmatchIndex(head); m != nil {
				name, start = head[m[2]:m[3]], from+m[2]
			}
		} else if m := assignedRe.FindStringSubmatchIndex(head); m != nil {
			name, start, fn = head[m[2]:m[3]], from+m[2], true
		} else if m := headerRe.FindStringSubmatchIndex(head); len(m) > 3 && !blockRe.MatchString(head[m[2]:m[3]]) {
			fn, start = true, from+m[2]
			if n := head[m[2]:m[3]]; n != "function" && n != "func" && n != "fn" && n != "fun" {
				name = n
			}
		}
		if fn {
			if start == 0 {
				start = open
			}
			s := span{start: start, body: open, end: closing(f.code, open), name: name}
			if name != "" {
				return s
			}
			anonymous = s
		}
		pos = open
	}
	if anonymous.end > 0 {
		return anonymous
	}
	return f.topLevel(at)
}

// opening returns the offset of the brace that encloses at, or -1.
func opening(code string, at int) int {
	depth := 0
	for i := at - 1; i >= 0; i-- {
		switch code[i] {
		case '}':
			depth++
		case '{':
			if depth == 0 {
				return i
			}
			depth--
		}
	}
	return -1
}

func (f *file) indentFunctionAt(at int) (span, bool) {
	best, ok := span{}, false
	for _, m := range indentDefRe.FindAllStringSubmatchIndex(f.code, -1) {
		if m[0] > at {
			break
		}
		body := lineEnd(f.code, m[1])
		if i := strings.IndexByte(f.code[m[1]:], '('); i >= 0 && m[1]+i < body {
			body = lineEnd(f.code, closing(f.code, m[1]+i))
		}
		end := f.indentEnd(body, m[3]-m[2])
		if at < end {
			best, ok = span{start: m[0], body: body, end: end, name: f.code[m[4]:m[5]]}, true
		}
	}
	return best, ok
}

// indentEnd returns where the block below from, deeper than indent, ends.
func (f *file) indentEnd(from, indent int) int {
	for pos := from; pos < len(f.code); {
		end := lineEnd(f.code, pos)
		line := f.view[pos:end]
		if t := strings.TrimLeft(line, " \t"); pos > from && strings.TrimSpace(t) != "" && len(line)-len(t) <= indent {
			return pos
		}
		pos = end + 1
	}
	return len(f.code)
}

var topNameRe = regexp.MustCompile(`^(?:export\s+)?(?:default\s+)?(?:const|let|var|val|function)\s+(\w+)`)

// topLevel is the statement around at that starts in the first column.
func (f *file) topLevel(at int) span {
	if f.lang == lexctx.LangPHP {
		return span{end: len(f.code), top: true}
	}
	start := strings.LastIndexByte(f.code[:at], '\n') + 1
	for start > 0 && !startsStatement(f.code[start:]) {
		start = strings.LastIndexByte(f.code[:start-1], '\n') + 1
	}
	end := lineEnd(f.code, at)
	for end < len(f.code) && !startsStatement(f.code[end+1:]) {
		if end = lineEnd(f.code, end+1); end >= len(f.code) {
			break
		}
	}
	s := span{start: start, body: start, end: end, top: true}
	if m := topNameRe.FindStringSubmatch(f.code[start:end]); m != nil {
		s.name = m[1]
	}
	return s
}

func startsStatement(s string) bool {
	return s != "" && !strings.ContainsRune(" \t\r\n)}]", rune(s[0]))
}
