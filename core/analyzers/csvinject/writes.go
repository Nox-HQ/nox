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
	suffix *regexp.Regexp
}

func lib(call, needs string) writer {
	return writer{call: regexp.MustCompile(call), needs: regexp.MustCompile(needs)}
}

func bound(bind, suffix string) writer {
	return writer{bind: regexp.MustCompile(bind), suffix: regexp.MustCompile(`^` + suffix)}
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
	add := func(at, end int) { // a call, up to its parenthesis
		from, to := end, lineEnd(f.code, end)
		if f.code[end-1] == '(' {
			to = closing(f.code, end-1)
		}
		if strings.HasPrefix(f.code[at:], "fputcsv") {
			from += strings.IndexByte(f.code[from:to]+",", ',') // the stream
			from = min(from, to)
		}
		if !literalOnly(f.code[from:to]) {
			out = append(out, write{at: at, from: from, to: to})
		}
	}
	for _, w := range writersFor(f.lang) {
		if w.bind != nil {
			// Each name's uses are looked up once, however often it is bound.
			bound := map[string]bool{}
			for _, m := range w.bind.FindAllStringSubmatch(f.view, -1) {
				if bound[m[1]] {
					continue
				}
				bound[m[1]] = true
				for _, at := range f.idents[m[1]] {
					end := at + len(m[1])
					if call := w.suffix.FindStringIndex(f.code[end:min(len(f.code), end+80)]); call != nil && (at == 0 || f.code[at-1] != '.') {
						add(at, end+call[1])
					}
				}
			}
		} else if w.needs.MatchString(f.view) {
			for _, m := range w.call.FindAllStringIndex(f.code, -1) {
				add(m[0], m[1])
			}
		}
	}
	for _, m := range handBuiltRe.FindAllStringIndex(f.view, -1) {
		fn := f.functionAt(m[0])
		if fn.end == 0 || importRe.MatchString(fn.name) || !f.saysCSV(fn.start-200, fn.end) {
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
		low := max(0, from-maxRow)
		return low + strings.LastIndexByte(f.code[low:from], '\n') + 1, lineEnd(f.code, to)
	case strings.HasPrefix(joined, ".append"):
		low := max(0, from-maxRow)
		start := low + strings.LastIndexAny(f.code[low:from], ";{}") + 1
		if i := strings.IndexByte(f.code[from:min(len(f.code), from+maxRow)], ';'); i >= 0 {
			return start, from + i
		}
		return start, lineEnd(f.code, to)
	}
	return from, lineEnd(f.code, to)
}

func openingBracket(code string, end int) int {
	depth := 0
	low := max(0, end-maxRow)
	for i := end; i >= low; i-- {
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
	return low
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

// closing returns the offset of the parenthesis that closes the one at open, no
// further on than the longest row read.
func closing(code string, open int) int {
	depth := 0
	high := min(len(code), open+maxRow)
	for i := open; i < high; i++ {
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
	return high
}
