package templates

// XSS-002: HTML built in code from a value and sent as a response or written
// into the page (CWE-79).
//
// WHY THIS EXISTS. XSS-001 reads templates, and TAINT-003 reports a request
// value it can trace to an HTML sink. On the RealVuln dev split the XSS
// labels left over were mostly neither: a handler or service that splices a
// stored value (a product title, a review, a memo) into markup with a
// template literal, an f-string, % or .format, or concatenation and sends it,
// or a script that assigns data to innerHTML. The value's origin is a database
// read or a file away; the hazard is on the line: the browser parses whatever
// the string holds.
//
// WHAT IT READS. A string that holds an HTML element (`<div`, `</p>`, ...) and
// a value spliced into it, on a statement that sends a response --
// res.send/write/end, new Response/NextResponse, ctx.body, Python
// HTMLResponse/HttpResponse/make_response/wfile.write, Java ResponseEntity
// body/getWriter(), Go fmt.Fprintf(w, ...), C# Content(..., "text/html"),
// Ruby .html_safe -- or assigned to a name such a call (or a `return` in a
// file that declares HTML handlers) takes within the next 25 lines; then it is
// reported where it is sent, the line a taint flow reports. Also a DOM sink
// given a value that is not a literal: innerHTML/outerHTML, React
// dangerouslySetInnerHTML, insertAdjacentHTML, document.write, Vaadin
// setProperty("innerHTML", ...). Python's http.server wfile.write is a
// response body, so a formatted value written there is reported with no tag
// when the file declares text/html.
//
// WHAT IT LEAVES OUT. Escaped or sanitized values (escape, encode, sanitize,
// DOMPurify, bleach, HtmlUtils, Encode.forHtml, textContent); values that cannot
// carry markup (ids, counts, sizes, indexes, statuses, prices, CSS, URLs,
// constants) and values named for being cleaned (clean, sanitized);
// literals, a choice between two literals, a number, markup copied from
// another element, an element cleared or rewritten from itself, a function
// assigned;
// markup that is never sent; a repr like `<User {0}>`, which names no HTML
// element; test code, vendored and generated scripts (plugins/, lib/,
// generated/, jquery.*, bundles, hashed build chunks, any file with a line
// over 1000 characters).
//
// A value assigned from an escaping call in the 25 lines before counts as
// escaped. render_template_string is left to the template-injection rules:
// the value is spliced into template source, not into the page.
//
// KNOWN LIMITS. jQuery `.html(x)` is not read: on the dev split none of its
// uses was labelled, and most built markup from the page's own data. PHP
// `echo` is not read.

import (
	"path/filepath"
	"regexp"
	"strings"

	"github.com/nox-hq/nox/core/findings"
	"github.com/nox-hq/nox/core/source"
	"github.com/nox-hq/nox/core/srcfile"
)

// ruleCodeHTML is HTML built in code and sent unescaped.
const ruleCodeHTML = "XSS-002"

// RuleCodeHTML is XSS-002, exported for the scan's yield to taint flows.
const RuleCodeHTML = ruleCodeHTML

type codeLang int

const (
	codeNone codeLang = iota
	codePython
	codeJS
	codeJava
	codeGo
	codeCSharp
	codeRuby
	codeDOM // inline scripts of an HTML or EJS page
)

// codeLangOf names the language a path's extension belongs to.
func codeLangOf(path string) codeLang {
	switch strings.ToLower(filepath.Ext(path)) {
	case ".py":
		return codePython
	case ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts", ".vue", ".svelte":
		return codeJS
	case ".java", ".kt":
		return codeJava
	case ".go":
		return codeGo
	case ".cs":
		return codeCSharp
	case ".rb":
		return codeRuby
	case ".html", ".htm", ".ejs":
		return codeDOM
	}
	return codeNone
}

var codeSkipDirs = map[string]bool{
	"node_modules": true, "vendor": true, "vendors": true, "dist": true, "build": true, "test": true, "tests": true,
	"__tests__": true, "spec": true, "e2e": true, "site-packages": true, "third_party": true, "fixtures": true,
	"testdata": true, "coverage": true, "target": true, "out": true, "migrations": true, "venv": true,
	"bower_components": true, "plugins": true, "lib": true, "libs": true, "generated": true, "jar-resources": true,
	"external": true,
}

// libFile is a vendored library or a build artifact by its file name.
var libFile = regexp.MustCompile(`(?i)^(?:jquery|bootstrap|angular|react-dom|vue\.|d3|chart|moment|lodash|underscore|backbone|` +
	`ckeditor|tinymce|summernote|select2|datatables|highcharts|echarts|swiper|codemirror|materialize|jq[A-Z])|bundle|\.min\.|[-.][A-Za-z0-9_]{8,}\.js$`)

// codeSkipped is test code, vendored or generated code, and build output.
func codeSkipped(path string) bool {
	norm := strings.ToLower(strings.ReplaceAll(path, "\\", "/"))
	if strings.HasSuffix(norm, ".d.ts") || source.IsTestPath(path) {
		return true
	}
	segs := strings.Split(norm, "/")
	if libFile.MatchString(filepath.Base(path)) {
		return true
	}
	for _, s := range segs[:len(segs)-1] {
		if codeSkipDirs[s] || strings.HasPrefix(s, ".") || strings.HasSuffix(s, "_tests") || strings.HasSuffix(s, "_test") {
			return true
		}
	}
	return false
}

const htmlElement = `(?:html|head|body|title|meta|link|div|span|p|a|h[1-6]|td|tr|th|table|thead|tbody|li|ul|ol|dl|dt|dd|b|i|u|` +
	`em|strong|small|br|hr|img|script|style|form|input|button|label|pre|code|article|section|main|header|footer|nav|` +
	`select|option|textarea|iframe|svg|blockquote|figure|figcaption|center|font)`

var (
	// markup is an HTML element: a tag, or an opening tag with an attribute.
	markup = regexp.MustCompile(`(?i)</?` + htmlElement + `(?:\s[^<>]*)?/?>|<` + htmlElement + `\s+[\w-]+=`)

	// Splices: a value spliced into a string; the first group is the value.
	fString     = regexp.MustCompile(`\bf(?:'''|"""|"|')[^\n]*?\{\s*([A-Za-z_][\w.\[\]'"]*)[^}]*\}`)
	percentFmt  = regexp.MustCompile(`["']\s*%\s*\(?\s*([A-Za-z_][\w.\[\]'"]*)`) // "..." % x
	dotFormat   = regexp.MustCompile(`["']\s*\.format\s*\(\s*([A-Za-z_][\w.]*)`)
	dollarBrace = regexp.MustCompile(`\$\{\s*([A-Za-z_][\w.\[\]'"?]*)[^}]*\}`) // JS, Kotlin
	concatAfter = regexp.MustCompile("[\"'`]\\s*\\+\\s*\\(?\\s*([A-Za-z_][\\w.\\[\\]]*)")
	concatBefor = regexp.MustCompile("([A-Za-z_][\\w.\\[\\]]*\\)?)\\s*\\+\\s*[\"'`]")
	hashBrace   = regexp.MustCompile(`#\{\s*([A-Za-z_][\w.]*)[^}]*\}`) // Ruby
	goFprintf   = regexp.MustCompile("Fprintf\\s*\\(\\s*\\w+\\s*,\\s*[\"`][^\"`]*%[sv][^\"`]*[\"`]\\s*,\\s*([A-Za-z_][\\w.]*)")
	javaFormat  = regexp.MustCompile(`String\.format\s*\(\s*"[^"]*%s[^"]*"\s*,\s*([A-Za-z_][\w.]*)`)
	csInterp    = regexp.MustCompile(`\$@?"[^"]*\{\s*([A-Za-z_][\w.]*)[^}]*\}`) // C# $"...{x}"

	// splices are the splice forms each language has: a Go format string's
	// "%v" is not Python's % operator.
	splices = map[codeLang][]*regexp.Regexp{
		codePython: {fString, percentFmt, dotFormat, concatAfter, concatBefor},
		codeJS:     {dollarBrace, concatAfter, concatBefor},
		codeDOM:    {dollarBrace, concatAfter, concatBefor},
		codeJava:   {javaFormat, dollarBrace, concatAfter, concatBefor},
		codeGo:     {goFprintf, concatAfter, concatBefor},
		codeCSharp: {csInterp, concatAfter, concatBefor},
		codeRuby:   {hashBrace, concatAfter, concatBefor},
	}

	// noMarkup is a value that cannot carry markup by its name.
	noMarkup = regexp.MustCompile(`(?i)(?:^|[._])(?:id|ids|count|length|size|index|idx|status|total|width|height|px)$|` +
		`(?-i:^[A-Z][A-Z0-9_]+$|(?:Id|Ids|Count|Length|Size|Index|Total|Status)$)|(?:^|[._])(?:price|amount|cost|qty|quantity)$|toFixed|className|style|color|icon|url|href|src|path`)
	// escaped is an escaping or sanitizing call, or text-only DOM output.
	// sanitizedName is a value named for having been cleaned already.
	sanitizedName = regexp.MustCompile(`(?i)^(?:clean|safe)\w*$|sanitized|purified`)
	// literalTernary picks between two literals.
	literalTernary = regexp.MustCompile("^[^?\"'`]*\\?\\s*(?:\"[^\"$]*\"|'[^'$]*'|`[^`$]*`)\\s*:\\s*(?:\"[^\"$]*\"|'[^'$]*'|`[^`$]*`)\\s*;?\\s*$")
	numberLiteral  = regexp.MustCompile(`^\s*-?\d[\d.]*\s*;?\s*$`)
	// pageHTML is markup already in the page, copied from another element.
	pageHTML = regexp.MustCompile(`\.(?:inner|outer)HTML\s*;?\s*$`)
	escaped  = regexp.MustCompile(`(?i)escape|sanitiz|DOMPurify|encode|textContent|quote\(|bleach|StringEscapeUtils|HtmlUtils|` +
		`Encode\.forHtml|xss\(|purify|htmlspecialchars`)

	// responseSink is a call that sends its argument as the response body.
	responseSink = map[codeLang]*regexp.Regexp{
		codeJS: regexp.MustCompile(`\b(?:res|response|reply|ctx|c)\s*\.\s*(?:type\([^)]*\)\s*\.\s*)?(?:status\([^)]*\)\s*\.\s*)?` +
			`(?:send|write|end)\s*\(|new\s+(?:Next)?Response\s*\(|ctx\.body\s*=`),
		codePython: regexp.MustCompile(`\b(?:wfile\.write|self\.write|self\.finish|HttpResponse|HTMLResponse|make_response|Response|` +
			`Markup|mark_safe)\s*\(`),
		codeJava: regexp.MustCompile(`\.body\s*\(|ResponseEntity\s*\.\s*ok\s*\(|getWriter\s*\(\s*\)\s*\.\s*(?:print|println|write|append)\s*\(|` +
			`\bnew\s+Html\s*\(|HttpResponse\s*\.\s*ok\s*\(`),
		codeGo: regexp.MustCompile(`fmt\.Fprint(?:f|ln)?\s*\(\s*(?:w|rw|resp|writer|res)\b|io\.WriteString\s*\(\s*(?:w|rw|resp|writer|res)\b|` +
			`\b(?:w|rw|writer)\.Write\s*\(|\bc\.(?:HTML|String|Data)\s*\(|template\.HTML\s*\(`),
		codeCSharp: regexp.MustCompile(`\bContent\s*\([^;]*text/html|Response\.Write\s*\(|new\s+HtmlString\s*\(|Html\.Raw\s*\(`),
		codeRuby:   regexp.MustCompile(`\.html_safe\b|\braw\s*\(|render\s+(?:html|inline):`),
	}
	// htmlHandlers marks a file whose handlers return HTML text.
	htmlHandlers = map[codeLang]*regexp.Regexp{
		codePython: regexp.MustCompile(`@\w+\.(?:route|get|post|put|delete|patch)\s*\(`),
		codeJava:   regexp.MustCompile(`TEXT_HTML|text/html|@ResponseBody|@RestController`),
	}
	// domSink is a DOM sink; the group is the value given to it.
	domSink = regexp.MustCompile(`(?:\.(?:inner|outer)HTML\s*\+?=|__html\s*:|insertAdjacentHTML\s*\([^,]*,|document\.write(?:ln)?\s*\(|` +
		`setProperty\s*\(\s*"innerHTML"\s*,)\s*(.*)`)
	domTarget  = regexp.MustCompile(`([\w.$\[\]'"()#-]+)\.(?:inner|outer)HTML\s*\+?=`)
	function   = regexp.MustCompile(`^\s*(?:function\b|\(?[\w,\s]*\)?\s*=>)`)
	quoted     = regexp.MustCompile("^\\s*[\"'`]")
	wfileWrite = regexp.MustCompile(`wfile\.write\s*\(`)
	codeAssign = regexp.MustCompile(`^\s*(?:(?:const|let|var|val|final|String|string|auto|private|public)\s+)*(?:[\w<>\[\],]+\s+)?` +
		`([A-Za-z_]\w*)\s*(?::\s*[\w<>\[\]]+\s*)?\+?=(?:[^=]|$)`)
)

// codeSkipRoots are values that are counters, numbers or globals by name.
var codeSkipRoots = map[string]bool{
	"len": true, "int": true, "str": true, "Math": true, "Number": true, "JSON": true, "i": true, "j": true, "k": true,
	"index": true, "idx": true, "count": true, "total": true, "Date": true, "new": true, "this": true, "self": true,
	"String": true, "Integer": true, "window": true, "document": true,
}

// splicedValues returns the values spliced into s that can carry markup.
func splicedValues(s string, lang codeLang) []string {
	var out []string
	for _, rx := range splices[lang] {
		for _, m := range rx.FindAllStringSubmatch(s, -1) {
			v := strings.TrimRight(m[1], ")")
			root := v
			if k := strings.IndexAny(v, ".["); k >= 0 {
				root = v[:k]
			}
			if (codeSkipRoots[root] && !strings.Contains(v, ".")) || noMarkup.MatchString(v) {
				continue
			}
			out = append(out, v)
		}
	}
	return out
}

// scanCodeHTML returns the XSS-002 findings in one source file.
func scanCodeHTML(path string, content []byte) []findings.Finding {
	lang := codeLangOf(path)
	if lang == codeNone || codeSkipped(path) || source.IsGenerated(content) {
		return nil
	}
	text := string(content)
	lines := strings.Split(text, "\n")
	if minified(lines) {
		return nil
	}
	handlers := htmlHandlers[lang] != nil && htmlHandlers[lang].MatchString(text)
	// A raw http.server handler sends HTML only where it says so.
	servesHTML := strings.Contains(text, "text/html")
	seen := map[int]bool{}
	var out []findings.Finding
	report := func(line int, vals []string, what string) {
		if seen[line] {
			return
		}
		seen[line] = true
		out = append(out, codeFinding(path, line, vals, what))
	}
	for i, l := range lines {
		t := strings.TrimSpace(l)
		if len(l) > 400 || strings.HasPrefix(t, "//") || strings.HasPrefix(t, "#") || strings.HasPrefix(t, "*") || strings.HasPrefix(t, "/*") {
			continue
		}
		if m := domSink.FindStringSubmatchIndex(l); m != nil && (lang == codeJS || lang == codeDOM || lang == codeJava) {
			if vals, ok := domValue(l, l[m[2]:m[3]], lang); ok && len(notEscapedBefore(lines, i, vals)) > 0 {
				report(i+1, vals, "written into the page as HTML")
			}
			continue
		}
		if lang == codeDOM {
			continue
		}
		stmt := codeStatement(lines, i, lang)
		if lang == codePython && wfileWrite.MatchString(l) && servesHTML {
			if vals := notEscapedBefore(lines, i, splicedValues(l, lang)); len(vals) > 0 && !escaped.MatchString(l) {
				report(i+1, vals, "sent as the response")
			}
			continue
		}
		if !markup.MatchString(stmt) {
			continue
		}
		vals := notEscapedBefore(lines, i, splicedValues(stmt, lang))
		if len(vals) == 0 || escaped.MatchString(stmt) {
			continue
		}
		if responseSink[lang].MatchString(stmt) {
			report(i+1, vals, "sent as the response")
			continue
		}
		if at := sentLater(lines, i, lang, handlers); at > 0 {
			report(at, vals, "sent as the response")
		}
	}
	return out
}

// notEscapedBefore drops the values named for being clean, and those whose
// name was assigned from an escaping or sanitizing call in the 25 lines
// before line i (`safe = html.escape(name)`, `msg = escapeHtml4(raw)`).
func notEscapedBefore(lines []string, i int, vals []string) []string {
	var out []string
	for _, v := range vals {
		root := v
		if k := strings.IndexAny(v, ".["); k >= 0 {
			root = v[:k]
		}
		if sanitizedName.MatchString(root) || escapedEarlier(lines, i, root) {
			continue
		}
		out = append(out, v)
	}
	return out
}

// escapedEarlier reports whether name was assigned from an escaping call in
// the 25 lines before line i.
func escapedEarlier(lines []string, i int, name string) bool {
	assigned := regexp.MustCompile(`\b` + srcfile.Quote(name) + `\s*(?::[^=]*)?=[^=]`)
	for j := i - 1; j >= max(0, i-25); j-- {
		if loc := assigned.FindStringIndex(lines[j]); loc != nil {
			return escaped.MatchString(lines[j][loc[1]:])
		}
	}
	return false
}

// codeStatement is line i, joined with up to three following lines when it
// continues onto them (a trailing operator, or a next line that starts one),
// up to the line that ends the statement with a semicolon.
func codeStatement(lines []string, i int, lang codeLang) string {
	l := strings.TrimRight(lines[i], " \t\r")
	cont := hasAnySuffix(l, "+", "(", ",", "=", "?") || (lang != codePython && strings.HasSuffix(l, ":"))
	if !cont && i+1 < len(lines) {
		next := strings.TrimSpace(lines[i+1])
		cont = hasAnyPrefix(next, "?", ":", "+", ".")
	}
	if !cont {
		return l
	}
	end := i
	for end+1 < min(len(lines), i+4) && !strings.HasSuffix(strings.TrimSpace(lines[end]), ";") {
		end++
	}
	return strings.Join(lines[i:end+1], "\n")
}

// sentLater returns the 1-based line, within the next 25, where the name
// line i assigns is sent as a response or returned from an HTML handler; 0
// when there is none.
func sentLater(lines []string, i int, lang codeLang, handlers bool) int {
	m := codeAssign.FindStringSubmatch(lines[i])
	if m == nil {
		return 0
	}
	name := regexp.MustCompile(`\b` + srcfile.Quote(m[1]) + `\b`)
	ret := regexp.MustCompile(`^\s*return\s+` + srcfile.Quote(m[1]) + `\b`)
	for j := i + 1; j < min(len(lines), i+25); j++ {
		if responseSink[lang].MatchString(lines[j]) && name.MatchString(lines[j]) {
			return j + 1
		}
		if handlers && ret.MatchString(lines[j]) {
			return j + 1
		}
	}
	return 0
}

// domValue reports whether the value given to a DOM sink can carry markup,
// and the values it holds.
func domValue(line, rhs string, lang codeLang) ([]string, bool) {
	r := strings.TrimSpace(rhs)
	if r == "" || escaped.MatchString(rhs) || function.MatchString(rhs) || literalTernary.MatchString(rhs) ||
		numberLiteral.MatchString(rhs) || pageHTML.MatchString(rhs) {
		return nil, false
	}
	if t := domTarget.FindStringSubmatch(line); len(t) > 1 && strings.HasPrefix(r, t[1]) {
		return nil, false
	}
	if vals := splicedValues(rhs, lang); len(vals) > 0 {
		return vals, true
	}
	// A quoted value with nothing spliced in is a literal (or empty).
	if quoted.MatchString(rhs) {
		return nil, false
	}
	first := strings.FieldsFunc(r, func(c rune) bool { return c == ';' || c == ' ' || c == '}' || c == ')' || c == '\t' })
	if len(first) == 0 || noMarkup.MatchString(first[0]) || sanitizedName.MatchString(first[0]) {
		return nil, false
	}
	return []string{first[0]}, true
}

// minified is a file with a line no one wrote by hand: a bundle, a minified
// or obfuscated library.
func minified(lines []string) bool {
	for _, l := range lines {
		if len(l) > 1000 {
			return true
		}
	}
	return false
}

func hasAnySuffix(s string, xs ...string) bool {
	for _, x := range xs {
		if strings.HasSuffix(s, x) {
			return true
		}
	}
	return false
}

func hasAnyPrefix(s string, xs ...string) bool {
	for _, x := range xs {
		if strings.HasPrefix(s, x) {
			return true
		}
	}
	return false
}

func codeFinding(path string, line int, vals []string, what string) findings.Finding {
	seen := map[string]bool{}
	var names []string
	for _, v := range vals {
		if !seen[v] {
			seen[v] = true
			names = append(names, v)
		}
	}
	list := strings.Join(names, ", ")
	if len(list) > 60 {
		list = list[:60] + "..."
	}
	return findings.Finding{
		RuleID:     ruleCodeHTML,
		Severity:   findings.SeverityMedium,
		Confidence: findings.ConfidenceLow,
		Message:    "HTML built from " + list + " is " + what + " without escaping: markup in the value runs in the reader's browser (CWE-79)",
		Location:   findings.Location{FilePath: path, StartLine: line, EndLine: line},
		Metadata:   map[string]string{"cwe": "CWE-79"},
	}
}
