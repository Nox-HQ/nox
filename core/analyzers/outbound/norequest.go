package outbound

import (
	"regexp"
	"strings"

	"github.com/nox-hq/nox/core/lexctx"
)

// An address is left out only in forms known here to be harmless. In any other,
// the finding stays: a name may be set in more ways than this file can list, so
// it asks that nothing else mentions the name at all (#1415).

// scopeLimit bounds the text read on either side of a request.
const scopeLimit = 20000

// around is the masked code and the text near [at, end], and where at is in them.
func around(mask []byte, text string, at, end int) (code, near string, shift int, whole bool) {
	lo, hi := max(0, at-scopeLimit), min(len(text), end+scopeLimit)
	return string(mask[lo:hi]), text[lo:hi], lo, hi == len(text)
}

var (
	// redirectCall is a call that sends the browser to an address: seeOther(uri).
	redirectCall = regexp.MustCompile(`\.\s*(?:seeOther|temporaryRedirect|permanentRedirect|redirect|created|location|setLocation)\s*\(\s*$`)
	// argumentEnd follows a call that is an argument by itself.
	argumentEnd = regexp.MustCompile(`^\s*[,)]`)
	// declaredInto is the local a URL is stored in where it is declared.
	declaredInto = regexp.MustCompile(`^\s*(?:final\s+)?(?:val|var|URL|URI|java\.net\.UR[LI])\s+([A-Za-z_$][\w$]*)\s*=\s*$`)
	// pathRead reads a part of a URL that does not say where it points. Its host
	// may go on to a request of its own, and its query may be an address.
	pathRead = regexp.MustCompile(`^\s*\.\s*(?:getPath|getProtocol)\s*\(`)
)

// notRequested reports whether nothing requests the URL built by the parse call
// at [at, end]: it is the argument of a redirect, or a local of which only parts
// are read.
func (r *requests) notRequested(at, end int) bool {
	code, near, shift, _ := around(r.mask, r.text, at, end)
	at, end = at-shift, end-shift
	before := code[strings.LastIndexAny(code[:at], ";{}\n")+1 : at]
	if redirectCall.MatchString(before) && argumentEnd.MatchString(code[end+1:]) {
		return true
	}
	m := declaredInto.FindStringSubmatch(before)
	if m == nil || !strings.HasPrefix(strings.TrimSpace(code[end+1:]), ";") && strings.TrimSpace(firstLine(code[end+1:])) != "" {
		return false
	}
	_, shut, ok := localBlock(code, at)
	if !ok || shut <= end {
		return false // brackets that do not match
	}
	uses := mentions(near[end+1:shut], m[1])
	for _, u := range uses {
		if !pathRead.MatchString(near[end+1+u+len(m[1]):]) || r.inURL(shift+end+1+u) {
			return false
		}
	}
	return uses != nil
}

func firstLine(s string) string {
	line, _, _ := strings.Cut(s, "\n")
	return line
}

// mentions are the places text has name as a word, in code or not.
func mentions(text, name string) []int {
	word := func(i int) bool {
		return i >= 0 && i < len(text) && isIdentByte(text[i])
	}
	var at []int
	for i := 0; ; {
		j := strings.Index(text[i:], name)
		if j < 0 {
			return at
		}
		i += j
		if !word(i-1) && !word(i+len(name)) {
			at = append(at, i)
		}
		i += len(name)
	}
}

var (
	codeHeader = regexp.MustCompile(`(?:\)\s*(?:throws[\w\s.,]+|:\s*[\w<>.\[\]?,| ]+)?|=>|->|\b(?:else|try|do|finally))\s*$`)
	// typeHeader opens a type's body, an enum constant's among them: RED(1) {…}.
	typeHeader = regexp.MustCompile(`\b(?:class|interface|object|enum|record|new)\b|^[\s,]*[A-Z][A-Z0-9_]*\s*\(`)
)

// localBlock returns the braces of the block at is in, if that block is code, so
// that what is declared at at is a local, and not a field.
func localBlock(code string, at int) (open, shut int, ok bool) {
	open = enclosingBrace(code, at)
	if open < 0 {
		return 0, 0, false
	}
	header := code[strings.LastIndexAny(code[:open], ";{}")+1 : open]
	shut = matchBrace(code, open)
	return open, shut, shut >= 0 && codeHeader.MatchString(header) && !typeHeader.MatchString(header)
}

var (
	pyDef   = regexp.MustCompile(`^\s*(?:async\s+)?def\b`)
	pyClass = regexp.MustCompile(`^\s*class\b`)
)

// pyFunction returns the Python function that at is in. whole says that code
// goes on to the end of the file.
func pyFunction(code string, at int, whole bool) (from, to int, ok bool) {
	// indent is a line's, and whether the line opens or closes a block at all.
	indent := func(line string) (int, bool) {
		rest := strings.TrimLeft(line, " \t")
		return len(line) - len(rest), strings.TrimSpace(rest) != "" && !strings.ContainsRune(")]}", rune(rest[0]))
	}
	start := lineStart(code, at)
	inner, _ := indent(firstLine(code[start:]))
	def := -1
	for end := start - 1; end >= 0 && def < 0; {
		from = lineStart(code, end)
		line := code[from:end]
		if n, counts := indent(line); counts && n < inner {
			if pyClass.MatchString(line) {
				return 0, 0, false
			}
			inner = n
			if pyDef.MatchString(line) {
				def = n
			}
		}
		end = from - 1
	}
	if def < 0 {
		return 0, 0, false
	}
	for to = start; to < len(code); {
		line := firstLine(code[to:])
		if n, counts := indent(line); counts && n <= def {
			return from, to, true
		}
		to += len(line) + 1
	}
	return from, len(code), whole
}

var (
	// fixedStart is a literal address whose host is finished, so that what follows
	// it cannot change the host.
	fixedStart = regexp.MustCompile(`^[fF]?["'` + "`" + `]https?://[\w.-]+(?::\d+)?/`)
	// rootStart is a literal that starts with a value: f"{root}/x".
	rootStart = regexp.MustCompile(`^[fF]?["'` + "`" + `]\$?\{(\w+)\}`)
	// declaration stands before a local's name.
	declaration = regexp.MustCompile(`^\s*(?:final\s+)?[A-Za-z_][\w.<>\[\]]*\s+$`)
	assigned    = regexp.MustCompile(`^\s*(?::\s*[\w.<>\[\]]+\s*)?=`)
	// choosing is what may put another value in the literal's place.
	choosing = regexp.MustCompile(`[?|&:,<>=]|\b(?:if|else|or|and|in)\b`)
)

// fixedHost reports whether name, requested at [at, end], is a local that is
// set once, to a literal address: asset_url = f"{root}/a.zip", where root is a
// local set once to a literal. The function names it nowhere else, unless in
// a text that shows it.
func fixedHost(lang lexctx.Lang, mask []byte, text string, at, end int, name string) bool {
	if !identRe.MatchString(name) {
		return false
	}
	code, near, shift, whole := around(mask, text, at, end)
	f := fixedReader{lang: lang, code: code, text: near, whole: whole}
	return f.fixed(name, at-shift, 2) // set, and requested
}

type fixedReader struct {
	lang       lexctx.Lang
	code, text string
	whole      bool // code goes on to the end of the file
}

// fixed reports whether name, used after from, has a fixed host and is named in
// so many places. A root has to be set above what is built from it, so this ends, also with
// base = f"{base}/v1".
func (f fixedReader) fixed(name string, from, places int) bool {
	above := f.named(name, 0, from)
	if above == nil {
		return false
	}
	set := above[len(above)-1]
	before := f.code[strings.LastIndexAny(f.code[:set], ";{}\n")+1 : set]
	var lo, hi int
	var ok bool
	if f.lang == lexctx.LangPython {
		lo, hi, ok = pyFunction(f.code, set, f.whole)
		ok = ok && strings.TrimSpace(before) == ""
	} else {
		lo, hi, ok = localBlock(f.code, set)
		ok = ok && declaration.MatchString(before)
	}
	if !ok || hi <= from || len(f.named(name, lo, hi)) != places {
		return false
	}
	eq := assigned.FindStringIndex(f.code[set+len(name):])
	if eq == nil {
		return false
	}
	value := set + len(name) + eq[1]
	for value < len(f.text) && strings.ContainsRune(" \t\r\n", rune(f.text[value])) {
		value++
	}
	shut := literalEnd(f.text, value)
	if shut < 0 || !f.endsPlainly(shut) {
		return false
	}
	if fixedStart.MatchString(f.text[value:]) {
		return true
	}
	m := rootStart.FindStringSubmatch(f.text[value:])
	return len(m) > 1 && f.fixed(m[1], set, 1) // set, and read as a field
}

// named are the places in [lo, hi) that name name, without those that can only
// read it: a field of a Python text, {name}, or of a template, ${name}.
func (f fixedReader) named(name string, lo, hi int) []int {
	var at []int
	for _, i := range mentions(f.text[lo:hi], name) {
		i += lo
		field := strings.HasSuffix(f.text[:i], "${") || f.lang == lexctx.LangPython && strings.HasSuffix(f.text[:i], "{")
		if !field || !strings.HasPrefix(f.text[i+len(name):], "}") {
			at = append(at, i)
		}
	}
	return at
}

// literalEnd returns the end of the string literal at i, or -1.
func literalEnd(text string, i int) int {
	if i < len(text) && (text[i] == 'f' || text[i] == 'F') {
		i++
	}
	if i >= len(text) || !strings.ContainsRune("\"'`", rune(text[i])) {
		return -1
	}
	quote := text[i]
	for i++; i < len(text); i++ {
		switch text[i] {
		case '\\':
			i++
		case quote:
			return i + 1
		}
	}
	return -1
}

// endsPlainly reports whether the statement ends at i, or only appends to the
// literal that ends there.
func (f fixedReader) endsPlainly(i int) bool {
	depth, end := 0, i
	for ; end < len(f.code); end++ {
		c := f.code[end]
		switch c {
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			depth--
		}
		if depth < 0 {
			return false // an argument, or a default
		}
		if depth == 0 && (c == ';' || c == '\n' && f.lang != lexctx.LangJava) {
			break
		}
	}
	tail := strings.TrimSpace(f.code[i:end])
	if tail != "" && (tail[0] != '+' || tail[len(tail)-1] == '+' || choosing.MatchString(tail)) {
		return false
	}
	next := strings.TrimLeft(f.code[end:], " \t\r\n")
	return next != "" && !strings.ContainsRune("+-*/%.?|&:,()[]", rune(next[0]))
}
