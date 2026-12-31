package outbound

import (
	"regexp"
	"strings"

	"github.com/nox-hq/nox/core/lexctx"
)

// formChecks answers for one file whether a function named like a check of a URL
// (validateUrl) looks only at the address's form: its scheme, its length,
// whether it has a host. Such a function lets http://169.254.169.254 pass
// (#1417).
//
// It is one only if every word and every text of its body is on the lists below.
// For anything else the name counts as a check: what nox can't read may well be
// the check.
type formChecks struct {
	lang lexctx.Lang
	mask []byte
	text string
	code string           // mask, once it is needed
	at   map[string][]int // where each such name stands
	seen map[string]bool
	// plain is text without its comments, once it is needed.
	plain string
}

// withoutComments is the text of the file with its comments blank.
func (c *formChecks) withoutComments() string {
	if c.plain == "" {
		c.plain = string(lexctx.WithoutComments(c.lang, []byte(c.text)))
	}
	return c.plain
}

// urlCheckName is a function that promises to check a URL.
var urlCheckName = regexp.MustCompile(`[\w$]*(?i:validate_?(?:url|uri|webhook|callback|destination|target)|assert_?safe|safe_?url)[\w$]*`)

// only reports whether the function called name in this file checks only the form.
func (c *formChecks) only(name string) bool {
	if c == nil || !urlCheckName.MatchString(name) {
		return false
	}
	if c.seen == nil {
		c.seen, c.at, c.code = map[string]bool{}, map[string][]int{}, string(c.mask)
		for _, m := range urlCheckName.FindAllStringIndex(c.code, -1) {
			c.at[c.code[m[0]:m[1]]] = append(c.at[c.code[m[0]:m[1]]], m[0])
		}
	}
	if known, ok := c.seen[name]; ok {
		return known
	}
	params, from, to, ok := c.definition(name)
	c.seen[name] = ok && c.formOnly(params, from, to)
	return c.seen[name]
}

// calledAt is the name of the form check that is called at at, a position in the
// name, on w; "" if there is none. guard.validateUrl(u) is another object's.
func (c *formChecks) calledAt(w string, at int) string {
	from, to := at, at
	for from > 0 && isIdentByte(w[from-1]) {
		from--
	}
	for to < len(w) && isIdentByte(w[to]) {
		to++
	}
	if !strings.HasPrefix(strings.TrimLeft(w[to:], " \t"), "(") {
		return ""
	}
	if from > 0 && w[from-1] == '.' {
		if owner := exprBefore(w, from-1); owner != "this" && owner != "self" {
			return ""
		}
	}
	if name := w[from:to]; c.only(name) {
		return name
	}
	return ""
}

// checkedValue is what a form check is given, if e is nothing but its call:
// webhook.url for validateUrl(webhook.url).
func (c *formChecks) checkedValue(e string) (string, bool) {
	m := formCall.FindStringSubmatch(e)
	if len(m) < 2 || !c.only(m[1]) {
		return "", false
	}
	return strings.CutSuffix(e[len(m[0]):], ")")
}

var formCall = regexp.MustCompile(`^(?:await\s+)?(?:(?:this|self)\.)?([A-Za-z_$][\w$]*)\s*\(`)

// bodyLimit is how long a body may be to be read.
const bodyLimit = 4000

var (
	// bodyFollows stands between a parameter list and its body.
	bodyFollows = regexp.MustCompile(`^\s*(?:throws\s+[\w.,\s]+|:\s*[\w<>.?|\[\] ]+)?(?:=>\s*)?\{`)
	arrowNext   = regexp.MustCompile(`^\s*=\s*(?:async\s+)?(?:function\s*)?\(`)
	pyBody      = regexp.MustCompile(`^\s*(?:->\s*[^:\n]+)?:`)
	// declares is what precedes the name where a function is declared.
	declares = regexp.MustCompile(`(?:^|[;{}\n])([^;{}\n()=]*)$`)
	// replaceable marks a function another one may stand in for, or one that
	// something else wraps.
	replaceable = regexp.MustCompile(`@|\b(?:abstract|open|override|native|external|default)\b`)
	startWord   = regexp.MustCompile(`^[A-Za-z_$][\w$]*`)
	wordRe      = regexp.MustCompile(`[A-Za-z_$][\w$]*`)
)

// notDeclaring are words before a call that is not a declaration.
var notDeclaring = map[string]bool{
	"return": true, "await": true, "else": true, "do": true, "try": true, "new": true, "not": true, "and": true, "or": true,
	"if": true, "elif": true, "in": true, "is": true, "yield": true, "assert": true, "throw": true, "raise": true, "case": true,
	"import": true, "from": true,
}

// definition finds the one function called name: its parameters, and its body in
// c.code[from:to]. Two of them, or one without a body to read, give none.
func (c *formChecks) definition(name string) (params string, from, to int, ok bool) {
	found := 0
	for _, at := range c.at[name] {
		end := at + len(name)
		head := ""
		if d := declares.FindStringSubmatch(c.code[max(0, at-200):at]); d != nil {
			head = strings.TrimSpace(d[1])
		}
		open := skipSpace(c.code, end)
		if a := arrowNext.FindStringIndex(c.code[end:min(len(c.code), end+80)]); a != nil {
			open = end + a[1] - 1 // const validateUrl = (url) => {
		}
		if open == len(c.code) || c.code[open] != '(' {
			if c.namedAgain(at, open) {
				return "", 0, 0, false
			}
			continue
		}
		shut := closeParen(c.code[:min(len(c.code), open+bodyLimit)], open)
		if shut < 0 {
			return "", 0, 0, false
		}
		rest := c.code[shut+1 : min(len(c.code), shut+1+bodyLimit)]
		words := strings.Fields(head)
		last := ""
		if len(words) > 0 {
			last = words[len(words)-1]
		}
		var body []int
		if c.lang == lexctx.LangPython {
			if last != "def" {
				continue
			}
			body = pyBody.FindStringIndex(rest)
		} else {
			body = bodyFollows.FindStringIndex(rest)
			if body == nil && (last == "" || notDeclaring[last] || !isIdentByte(last[len(last)-1]) && !strings.HasSuffix(last, ">") && !strings.HasSuffix(last, "]")) {
				continue // a call
			}
		}
		found++
		if body == nil {
			return "", 0, 0, false
		}
		if replaceable.MatchString(head) || annotatedAbove(c.code, at) || strings.Contains(c.code[open:shut], "@") {
			return "", 0, 0, false
		}
		params, from = c.code[open+1:shut], shut+1+body[1]
		if c.lang == lexctx.LangPython {
			near := c.code[:min(len(c.code), from+bodyLimit+1)]
			to = indentedEnd(near, lineBreakAfter(near, from), lineIndent(near, at))
		} else {
			to = matchBrace(c.code[:min(len(c.code), from+bodyLimit)], from-1)
		}
		if to < from || to-from > bodyLimit {
			return "", 0, 0, false
		}
	}
	return params, from, to, found == 1
}

// namedAgain reports whether the name at at, which ends before next, stands there
// for something else than the function: it is set, or it is a parameter.
func (c *formChecks) namedAgain(at, next int) bool {
	rest := c.code[next:min(len(c.code), next+bodyLimit)]
	if setAgain.MatchString(rest) {
		return true
	}
	near := c.code[max(0, at-bodyLimit):min(len(c.code), at+bodyLimit)]
	open := openBefore(near, min(at, bodyLimit))
	if open < 0 {
		return false
	}
	shut := closeParen(near, open)
	return shut >= 0 && takesParams.MatchString(near[shut+1:])
}

var (
	// setAgain follows a name that is set, typed, or taken out of an object:
	// validateUrl = strict, validateUrl: (String) -> Unit, const { validateUrl } = deps.
	setAgain = regexp.MustCompile(`^(?:[=:]|[^{}();=]*\}\s*=[^=])`)
	// takesParams follows a parameter list, or a condition.
	takesParams = regexp.MustCompile(`^\s*(?:=>|[{:])`)
)

func lineBreakAfter(w string, i int) int {
	if n := strings.IndexByte(w[i:], '\n'); n >= 0 {
		return i + n
	}
	return len(w)
}

// annotatedAbove reports whether the line above the one that holds at is an
// annotation or a decorator.
func annotatedAbove(w string, at int) bool {
	above := strings.TrimRight(w[:lineStart(w, at)], " \t\r\n")
	return strings.HasPrefix(strings.TrimSpace(above[lineStart(above, len(above)):]), "@")
}

// harmless are the words a body may use that say nothing about where an address
// leads. A word after a dot is a member, and listed with the dot.
var harmless = words(`
if else elif try catch except finally return and or not is in pass typeof instanceof new const let var val final
None null undefined true false True False
String str string boolean bool URI URL Uri urlparse urlsplit urllib isinstance len java net
as Locale .ROOT .ENGLISH .US Objects StringUtils require requireNotNull
.parse .create .urlparse .urlsplit .net .URI .URL .toURI .toURL .toString .trim .strip .toLowerCase .lower .lowercase .length
.isBlank .isEmpty .isNullOrBlank .isNullOrEmpty .hasText .requireNonNull
.startsWith .startswith .equals .equalsIgnoreCase .getScheme .getProtocol .scheme .protocol
.match re .getHost .host .hostname .netloc .getAuthority .test .matches
`)

func words(s string) map[string]bool {
	out := map[string]bool{}
	for _, w := range strings.Fields(s) {
		out[w] = true
	}
	return out
}

var (
	// schemeText is a text or a pattern that names only schemes.
	schemeText = regexp.MustCompile(`^(?:\^?\(?(?:\?:)?https?\??(?:\|https?)*\)?(?::(?:\\?/\\?/)?)?(?:\.[*+]\$?)?|string)?$`)
	schemeName = regexp.MustCompile(`(?i)(?:^|_|[a-z])(?:schemes?|protocols?)$`)
	logCall    = regexp.MustCompile(`^(?i:log|logger|logging|console)\.\w+\s*\(|^print(?:ln)?\s*\(`)
	errorName  = regexp.MustCompile(`(?:Exception|Error)$`)
	leaveWord  = regexp.MustCompile(`^(?:throw|raise)\b`)
	// localType precedes the name of a local where it is declared.
	localType = map[string]bool{"String": true, "URI": true, "URL": true, "var": true, "val": true, "const": true, "let": true, "boolean": true}
)

// formOnly reads the body in c.code[from:to] word by word.
func (c *formChecks) formOnly(params string, from, to int) bool {
	names, ok := paramNames(params)
	if !ok {
		return false
	}
	if !closed(c.code[from:to]) {
		return false // the file is cut off
	}
	locals, used := map[string]bool{}, ""
	prev := "" // the token before, a word with the dot before it
	first := true
	for i := from; i < to; {
		ch := c.code[i]
		pattern := false
		if ch == ' ' && strings.IndexByte(" \t", c.text[i]) < 0 {
			// Masked: a comment, or a pattern in JavaScript.
			if end := c.commentEnd(i, to); end > i {
				i = end
				continue
			}
			if pattern = c.text[i] == '/'; !pattern {
				return false // no input is known for this; unread text must not pass for harmless
			}
		}
		if !pattern && strings.IndexByte(" \t\r\n;,()[]!<>=&|?:.{}", ch) >= 0 {
			if strings.IndexByte(" \t\r\n", ch) < 0 {
				prev = string(ch)
			}
			i++
			continue
		}
		rest := c.code[i:to]
		switch {
		case leaveWord.MatchString(rest):
			if first {
				return false // a stub that always throws
			}
			end := c.leaveEnd(i, to)
			if c.callsWith(i, end, func(args string) bool { return mentionsPath(args, names) || mentionsPath(args, locals) }) {
				return false
			}
			i, prev = end, ";"
			continue
		case logCall.MatchString(rest):
			shut := closeParen(c.code[:to], i+strings.IndexByte(rest, '('))
			if shut < 0 || c.callsWith(i, shut, func(string) bool { return true }) {
				return false
			}
			i, prev, first = shut+1, ")", false
			continue
		}
		if first && c.lang == lexctx.LangPython && docstring.MatchString(rest) {
			i += 3 + strings.Index(rest[3:], rest[:3]) + 3
			continue
		}
		first = false
		if ch == '"' || ch == '\'' || pattern {
			end, body, ok := c.literal(i, to)
			if !ok || !schemeText.MatchString(body) && !messageBlock(c.code[from:i], c.code[end:to]) {
				return false
			}
			i, prev = end, "text"
			for pattern && i < to && isIdentByte(c.text[i]) {
				i++ // the flags of a pattern
			}
			continue
		}
		if ch >= '0' && ch <= '9' {
			for i < to && isIdentByte(c.code[i]) {
				i++
			}
			prev = "0"
			continue
		}
		word := startWord.FindString(rest)
		if word == "" {
			return false
		}
		next := strings.TrimLeft(rest[len(word):], " \t")
		before := prev
		i += len(word)
		prev = word
		if word == "r" && len(rest) > 1 && (rest[1] == '\'' || rest[1] == '"') {
			continue // a raw text in Python
		}
		if before == "." {
			prev = "." + word
			if !harmless[prev] {
				return false
			}
			continue
		}
		sets := strings.HasPrefix(next, "=") && !strings.HasPrefix(next, "==")
		if strings.HasPrefix(next, "(") && !harmless[word] {
			return false // a call: of a parameter, a local, checkScheme
		}
		switch {
		case names[word]:
			// Another parameter may be the list the address is looked up in.
			if used != "" && used != word {
				return false
			}
			used = word
		case locals[word] || harmless[word] || errorName.MatchString(word):
		case localType[strings.TrimPrefix(before, ".")] || c.lang == lexctx.LangPython && sets,
			// The caught error: catch (IOException e), except ValueError as e, catch (e).
			errorName.MatchString(before) || before == "as" || caught.MatchString(c.code[from:i-len(word)]):
			locals[word] = true
		case schemeName.MatchString(word):
		case limited.MatchString(c.code[from : i-len(word)]):
		default:
			return false
		}
	}
	return true
}

var (
	docstring = regexp.MustCompile(`^(?:"""[^"]*"""|'''[^']*''')`)
	caught    = regexp.MustCompile(`\bcatch\s*\($`)
	// limited stands before a number a length is compared with: url.length() > MAX.
	limited = regexp.MustCompile(`[<>]=?\s*$`)
)

// closed reports whether every bracket in body is closed.
func closed(body string) bool {
	depth := 0
	for i := 0; i < len(body); i++ {
		switch body[i] {
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			depth--
		}
	}
	return depth == 0
}

// callsWith reports whether the call at from is given the result of another one, not
// harmless, whose arguments are of interest: log.info(enforceHost(url)).
func (c *formChecks) callsWith(from, to int, interest func(args string) bool) bool {
	span := c.code[from:to]
	outer := strings.IndexByte(span, '(') + 1
	for _, m := range innerCall.FindAllStringSubmatchIndex(span[outer:], -1) {
		open := outer + m[1] - 1
		args := span[open+1:]
		if shut := closeParen(span, open); shut >= 0 {
			args = span[open+1 : shut]
		}
		if !harmless[span[outer+m[2]:outer+m[3]]] && interest(args) {
			return true
		}
	}
	return false
}

var innerCall = regexp.MustCompile(`(\.?[A-Za-z_$][\w$]*)\s*\(`)

// messageBlock reports whether a text is the message of Kotlin's require(…) { "…" }.
func messageBlock(before, after string) bool {
	return messageOpen.MatchString(before) && strings.HasPrefix(strings.TrimLeft(after, " \t\r\n"), "}")
}

var messageOpen = regexp.MustCompile(`\)\s*\{\s*$`)

// leaveEnd is the end of the throw or raise at i.
func (c *formChecks) leaveEnd(i, to int) int {
	depth := 0
	for ; i < to; i++ {
		switch c.code[i] {
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			if depth == 0 {
				return i
			}
			depth--
		case ';', '\n':
			if depth == 0 {
				return i
			}
		}
	}
	return to
}

// commentEnd is the end of the comment at i, or i if there is none.
func (c *formChecks) commentEnd(i, to int) int {
	rest := c.text[i:to]
	switch {
	case strings.HasPrefix(rest, "/*"):
		if n := strings.Index(rest, "*/"); n >= 0 {
			return i + n + 2
		}
	case strings.HasPrefix(rest, "//"), rest[0] == '#' && c.lang == lexctx.LangPython:
		return min(lineBreakAfter(c.text, i), to)
	}
	return i
}

// literal reads the text or pattern that starts at i: its end and its content.
func (c *formChecks) literal(i, to int) (end int, body string, ok bool) {
	quote := c.text[i]
	if strings.HasPrefix(c.text[i:to], strings.Repeat(string(quote), 3)) {
		return 0, "", false
	}
	for j := i + 1; j < to; j++ {
		switch c.text[j] {
		case '\\':
			j++
		case quote:
			return j + 1, c.text[i+1 : j], true
		}
	}
	return 0, "", false
}

// paramNames are the names in a parameter list: String url, url: String, url = None.
func paramNames(params string) (map[string]bool, bool) {
	names := map[string]bool{}
	for _, p := range strings.Split(params, ",") {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		name, _, _ := strings.Cut(p, ":")
		name, _, _ = strings.Cut(name, "=")
		ws := wordRe.FindAllString(name, -1)
		if len(ws) == 0 {
			return nil, false
		}
		names[ws[len(ws)-1]] = true
	}
	return names, true
}
