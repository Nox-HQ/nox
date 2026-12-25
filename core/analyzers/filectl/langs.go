package filectl

import (
	"regexp"
	"strings"

	"github.com/nox-hq/nox/core/lexctx"
	"github.com/nox-hq/nox/core/srcfile"
)

// write is one call that creates, overwrites or appends to a file.
type write struct {
	re   *regexp.Regexp // through the call's '('; for a receiver form, the method name and its '('
	arg  int            // the path argument; -1 is the receiver (File(p).writeText())
	mode *regexp.Regexp // when set, a later argument must open the file for writing
	pair bool           // (directory, name) as two arguments: $file->move($dir, $name)
	// pathOnly: the method name is generic (.save), so a string literal
	// argument is a message, not a path; only a built path counts.
	pathOnly bool
}

// spec is what one language writes with, reads the request with, and how its
// functions and string joins look.
type spec struct {
	pre       *regexp.Regexp
	writes    []write
	request   *regexp.Regexp
	concat    func(e string) []string
	functions func(code string) []fn
}

func w(re string, arg int) write { return write{re: regexp.MustCompile(re), arg: arg} }

func wm(re string, arg int, mode string) write {
	return write{re: regexp.MustCompile(re), arg: arg, mode: regexp.MustCompile(mode)}
}

func prefilter(ws []write) *regexp.Regexp {
	parts := make([]string, len(ws))
	for i, x := range ws {
		parts[i] = "(?:" + x.re.String() + ")"
	}
	return regexp.MustCompile(strings.Join(parts, "|"))
}

func newSpec(ws []write, request string, concat func(string) []string, functions func(string) []fn) *spec {
	return &spec{pre: prefilter(ws), writes: ws, request: regexp.MustCompile(request), concat: concat, functions: functions}
}

var (
	jsSpec = newSpec([]write{
		w(`\b(?:writeFileSync|writeFile|appendFileSync|appendFile|createWriteStream|outputFileSync|outputFile|outputJsonSync|outputJson|writeJsonSync|writeJson)\s*\(`, 0),
		w(`\b(?:copyFileSync|copyFile|renameSync|rename|cpSync)\s*\(`, 1),
		w(`\.\s*mv\s*\(`, 0),
	}, `\b(?:req|request|ctx\s*\.\s*request|c\s*\.\s*req)\s*(?:\.|\?\.)\s*(?:body|query|params|file|files)\b(?:\s*(?:\.|\?\.|!\.)\s*\w+|\s*\[[^\]]*\])*|`+
		`\bsearchParams\s*\.\s*get\s*\([^)]*\)|\bc\s*\.\s*req\s*\.\s*(?:param|query)\s*\([^)]*\)`,
		plusConcat, jsFunctions)

	pySpec = newSpec([]write{
		wm(`(?:^|[^\w.])(?:open|aiofiles\s*\.\s*open|io\s*\.\s*open|codecs\s*\.\s*open)\s*\(`, 0, `^(?:mode\s*=\s*)?[bBrRuU]?['"][^'"]*[wax+]`),
		w(`\bshutil\s*\.\s*(?:copy|copy2|copyfile|move|copytree)\s*\(`, 1),
		w(`\.\s*(?:write_text|write_bytes|touch)\s*\(`, -1),
		{re: regexp.MustCompile(`\.\s*save\s*\(`), arg: 0, pathOnly: true},
	}, `\brequest\s*\.\s*(?:args|form|values|json|files|FILES|POST|GET|data|query_params|path_params)\b(?:\s*\.\s*get\s*\([^)]*\)|\s*\[[^\]]*\]|\s*\.\s*\w+)*|`+
		`\brequest\s*\.\s*get_json\s*\(\s*\)(?:\s*\[[^\]]*\]|\s*\.\s*get\s*\([^)]*\))*`,
		pyConcat, pyFunctions)

	javaWrites = []write{
		w(`\bFiles\s*\.\s*(?:write|writeString|newOutputStream|newBufferedWriter|createFile)\s*\(`, 0),
		w(`\bFiles\s*\.\s*(?:copy|move)\s*\(`, 1),
		w(`\bnew\s+(?:java\.io\.)?(?:FileOutputStream|FileWriter|PrintWriter|PrintStream)\s*\(`, 0),
		wm(`\bnew\s+(?:java\.io\.)?RandomAccessFile\s*\(`, 0, `"rw`),
		w(`\.\s*transferTo\s*\(`, 0),
		w(`\bFileUtils\s*\.\s*(?:writeStringToFile|writeByteArrayToFile|writeLines|write|openOutputStream|touch)\s*\(`, 0),
		w(`\bFileUtils\s*\.\s*(?:copyInputStreamToFile|copyToFile|copyFile|moveFile)\s*\(`, 1),
		w(`\.\s*createNewFile\s*\(`, -1),
	}
	javaRequest = `\b\w*[rR]equest\s*\.\s*(?:getParameter|getHeader)\s*\([^)]*\)`
	javaSpec    = newSpec(javaWrites, javaRequest, plusConcat, javaFunctions)
	ktSpec      = newSpec(append(append([]write{}, javaWrites...),
		w(`\.\s*(?:writeText|writeBytes|appendText|appendBytes|outputStream|bufferedWriter|printWriter|writer)\s*\(`, -1)),
		javaRequest+`|\bcall\s*\.\s*parameters\s*\[[^\]]*\]`, plusConcat, ktFunctions)

	goSpec = newSpec([]write{
		w(`\b(?:os|ioutil)\s*\.\s*(?:WriteFile|Create)\s*\(`, 0),
		wm(`\bos\s*\.\s*OpenFile\s*\(`, 0, `O_(?:WRONLY|RDWR|CREATE|APPEND|TRUNC)`),
		w(`\.\s*SaveUploadedFile\s*\(`, 1),
		w(`\bos\s*\.\s*Rename\s*\(`, 1),
	}, `\b(?:r|req|request)\s*\.\s*(?:FormValue|PostFormValue|URL\s*\.\s*Query\s*\(\s*\)\s*\.\s*Get)\s*\([^)]*\)|`+
		`\b(?:c|ctx)\s*\.\s*(?:Param|Query|PostForm|FormValue|DefaultQuery|DefaultPostForm|Params\s*\.\s*ByName)\s*\([^)]*\)|`+
		`\bmux\s*\.\s*Vars\s*\([^)]*\)\s*\[[^\]]*\]|\b\w+\s*\.\s*Filename\b`,
		plusConcat, goFunctions)

	csSpec = newSpec([]write{
		w(`\bFile\s*\.\s*(?:WriteAllTextAsync|WriteAllText|WriteAllBytesAsync|WriteAllBytes|WriteAllLinesAsync|WriteAllLines|AppendAllTextAsync|AppendAllText|AppendAllLines|CreateText|Create|OpenWrite|AppendText)\s*\(`, 0),
		w(`\bFile\s*\.\s*(?:Copy|Move)\s*\(`, 1),
		w(`\bnew\s+(?:System\.IO\.)?StreamWriter\s*\(`, 0),
		wm(`\bnew\s+(?:System\.IO\.)?FileStream\s*\(`, 0, `FileMode\s*\.\s*(?:Create|CreateNew|OpenOrCreate|Append|Truncate)`),
		w(`\.\s*SaveAs\s*\(`, 0),
	}, `\bRequest\s*\.\s*(?:Query|Form|RouteValues|Headers)\s*\[[^\]]*\]|\b\w+\s*\.\s*FileName\b`,
		plusConcat, csFunctions)

	phpSpec = newSpec([]write{
		w(`\bfile_put_contents\s*\(`, 0),
		wm(`\bfopen\s*\(`, 0, `^['"][^'"]*[waxc+]`),
		w(`\bmove_uploaded_file\s*\(`, 1),
		w(`(?:^|[^\w>])(?:copy|rename)\s*\(`, 1),
		{re: regexp.MustCompile(`->\s*(?:move|storeAs)\s*\(`), pair: true},
		w(`->\s*moveTo\s*\(`, 0),
	}, `\$_(?:GET|POST|REQUEST|FILES|COOKIE)\s*\[[^\]]*\](?:\s*\[[^\]]*\])*|\$request\s*->\s*(?:input|get|query|post|file|route)\s*\([^)]*\)|->\s*getClientOriginalName\s*\(\s*\)`,
		phpConcat, phpFunctions)

	rbSpec = newSpec([]write{
		w(`\b(?:File|IO)\s*\.\s*(?:write|binwrite)\s*\(`, 0),
		wm(`\bFile\s*\.\s*(?:open|new)\s*\(`, 0, `^['"][^'"]*[wa+]`),
		w(`\bFileUtils\s*\.\s*(?:cp|mv|copy|move|copy_file|install)\s*\(`, 1),
		w(`\bFileUtils\s*\.\s*touch\s*\(`, 0),
	}, `\bparams\s*\[[^\]]*\](?:\s*\[[^\]]*\])*|\bparams\s*\.\s*(?:require|fetch)\s*\([^)]*\)(?:\s*\.\s*\w+(?:\s*\([^)]*\))?)*|\.\s*original_filename\b`,
		plusConcat, rbFunctions)
)

func specFor(lang lexctx.Lang) *spec {
	switch lang {
	case lexctx.LangJavaScript:
		return jsSpec
	case lexctx.LangPython:
		return pySpec
	case lexctx.LangJava:
		return javaSpec
	case lexctx.LangKotlin:
		return ktSpec
	case lexctx.LangGo:
		return goSpec
	case lexctx.LangCSharp:
		return csSpec
	case lexctx.LangPHP:
		return phpSpec
	case lexctx.LangRuby:
		return rbSpec
	}
	return nil
}

// splitOp splits e at top-level occurrences of op, where accept says an
// occurrence at i is the operator.
func splitOp(e string, accept func(i int) bool) []string {
	var out []string
	depth, start := 0, 0
	for i := 0; i < len(e); i++ {
		switch e[i] {
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			depth--
		default:
			if depth == 0 && accept(i) {
				out = append(out, strings.TrimSpace(e[start:i]))
				start = i + 1
			}
		}
	}
	if len(out) == 0 {
		return nil
	}
	return append(out, strings.TrimSpace(e[start:]))
}

// plusConcat: base + leaf, not ++ and not a unary plus.
func plusConcat(e string) []string {
	return splitOp(e, func(i int) bool {
		if e[i] != '+' {
			return false
		}
		if i+1 < len(e) && (e[i+1] == '+' || e[i+1] == '=') || i > 0 && e[i-1] == '+' {
			return false
		}
		return strings.TrimSpace(e[:i]) != ""
	})
}

// pyConcat: base + leaf, and pathlib's base / leaf.
func pyConcat(e string) []string {
	if p := plusConcat(e); p != nil {
		return p
	}
	return splitOp(e, func(i int) bool {
		return e[i] == '/' && (i+1 >= len(e) || e[i+1] != '/') && (i == 0 || e[i-1] != '/') && strings.TrimSpace(e[:i]) != ""
	})
}

// phpConcat: $base . $leaf -- a dot that is not a decimal point, not ->, not
// ... and not .=.
func phpConcat(e string) []string {
	return splitOp(e, func(i int) bool {
		if e[i] != '.' {
			return false
		}
		prevDigit := i > 0 && e[i-1] >= '0' && e[i-1] <= '9'
		nextDigit := i+1 < len(e) && e[i+1] >= '0' && e[i+1] <= '9'
		if prevDigit && nextDigit || i+1 < len(e) && (e[i+1] == '.' || e[i+1] == '=') || i > 0 && e[i-1] == '.' {
			return false
		}
		return strings.TrimSpace(e[:i]) != ""
	})
}

// ---- functions and their parameters ----

// notAName are parameters that carry a framework object, not a name.
var notAName = map[string]bool{
	"req": true, "res": true, "request": true, "response": true, "next": true, "ctx": true, "context": true, "reply": true,
	"w": true, "r": true, "c": true, "e": true, "err": true, "evt": true, "event": true, "self": true, "cls": true, "this": true,
	"args": true, "kwargs": true, "env": true, "logger": true, "log": true, "db": true, "tx": true, "conn": true, "session": true,
	"user": true, "principal": true, "actor": true, "auth": true, "authentication": true, "model": true, "data": true,
	"content": true, "body": true, "bytes": true, "buffer": true, "buf": true, "stream": true, "input": true, "csv": true, "text": true,
}

// idType is a parameter type that cannot carry a path.
var idType = regexp.MustCompile(`(?i)^(?:final\s+)?(?:int|long|short|byte|integer|number|bigint|uuid|guid|bool|boolean|date|localdate|localdatetime|` +
	`instant|datetime|datetimeoffset|double|float|decimal|int64|int32|int16|uint|uint64|uint32|java\.util\.uuid|objectid|bson\.objectid|time\.time)\??$`)

func addParam(ps map[string]bool, name, typ string) {
	name = strings.TrimPrefix(strings.TrimSpace(name), "$")
	if name == "" || notAName[name] || idType.MatchString(strings.TrimSpace(typ)) {
		return
	}
	ps[name] = true
}

var (
	annotationRe = regexp.MustCompile(`@[\w.]+(?:\s*\((?:[^()]|\([^()]*\))*\))?`)
	attributeRe  = regexp.MustCompile(`\[[^\[\]]*\]`)
	wordRe       = regexp.MustCompile(`[A-Za-z_$][\w$]*`)
)

// typedLast: Java/C# `Type name` -- the name is the last word.
func typedLast(list string, attrs *regexp.Regexp) map[string]bool {
	ps := map[string]bool{}
	for _, p := range splitTop(list) {
		p = attrs.ReplaceAllString(p, " ")
		p = strings.Split(p, "=")[0]
		ws := wordRe.FindAllString(p, -1)
		var keep []string
		for _, x := range ws {
			switch x {
			case "final", "ref", "out", "in", "params", "this", "scoped", "readonly":
				continue
			}
			keep = append(keep, x)
		}
		if len(keep) == 0 {
			continue
		}
		addParam(ps, keep[len(keep)-1], strings.Join(keep[:len(keep)-1], "."))
	}
	return ps
}

// namedFirst: `name: Type = default` (TypeScript, Kotlin, Python), `name`,
// `*args`, a destructured `{ a, b }: Dto`.
func namedFirst(list string) map[string]bool {
	ps := map[string]bool{}
	for _, p := range splitTop(list) {
		p = annotationRe.ReplaceAllString(p, " ")
		p = strings.TrimSpace(p)
		for _, mod := range []string{"public ", "private ", "protected ", "readonly ", "override ", "val ", "var ", "vararg ", "...", "**", "*", "&"} {
			p = strings.TrimPrefix(strings.TrimSpace(p), mod)
		}
		if strings.HasPrefix(p, "{") || strings.HasPrefix(p, "[") {
			cl := matchClose(p, 0, p[0], map[byte]byte{'{': '}', '[': ']'}[p[0]])
			if cl > 0 {
				for _, part := range splitTop(p[1:cl]) {
					names := wordRe.FindAllString(strings.Split(part, "=")[0], -1)
					if len(names) > 0 {
						addParam(ps, names[len(names)-1], "")
					}
				}
			}
			continue
		}
		head := strings.Split(p, "=")[0]
		name, typ := head, ""
		if i := strings.IndexByte(head, ':'); i >= 0 {
			name, typ = head[:i], head[i+1:]
		}
		name = strings.TrimSuffix(strings.TrimSpace(name), "?")
		if ws := wordRe.FindAllString(name, -1); len(ws) > 0 {
			addParam(ps, ws[0], typ)
		}
	}
	return ps
}

// goParams: `a, b string, c int` -- a lone word takes the next typed part's type.
func goParams(list string) map[string]bool {
	ps := map[string]bool{}
	parts := splitTop(list)
	typ := ""
	for i := len(parts) - 1; i >= 0; i-- {
		ws := strings.Fields(parts[i])
		if len(ws) == 0 {
			continue
		}
		if len(ws) >= 2 {
			typ = strings.Join(ws[1:], " ")
		}
		addParam(ps, ws[0], typ)
	}
	return ps
}

// phpParams: `?Type $name = default`.
func phpParams(list string) map[string]bool {
	ps := map[string]bool{}
	for _, p := range splitTop(list) {
		p = attributeRe.ReplaceAllString(strings.Split(p, "=")[0], " ")
		i := strings.IndexByte(p, '$')
		if i < 0 {
			continue
		}
		if ws := wordRe.FindAllString(p[i+1:], 1); len(ws) == 1 {
			addParam(ps, ws[0], strings.Trim(strings.Fields(p[:i] + " x")[0], "?&."))
		}
	}
	return ps
}

// identParen is a name followed by a parameter list, generics allowed.
var identParen = regexp.MustCompile(`([A-Za-z_$][\w$]*)\s*(?:<[^<>()]*(?:<[^<>()]*>[^<>()]*)*>)?\s*\(`)

var callKeywords = map[string]bool{
	"if": true, "for": true, "while": true, "switch": true, "catch": true, "return": true, "new": true, "throw": true,
	"typeof": true, "await": true, "function": true, "super": true, "this": true, "sizeof": true, "using": true, "lock": true,
	"foreach": true, "synchronized": true, "else": true, "do": true, "try": true, "when": true, "elif": true, "with": true,
	"assert": true, "yield": true, "import": true, "require": true, "case": true, "in": true, "is": true, "as": true, "not": true,
}

// headerFunctions finds brace-bodied functions: a name and parameter list
// (accepted by before, the text preceding the name) followed by a body brace
// (found by after, the text following the list).
func headerFunctions(code string, before func(prefix, name string) bool, after *regexp.Regexp, params func(string) map[string]bool) []fn {
	var out []fn
	for _, m := range identParen.FindAllStringSubmatchIndex(code, -1) {
		name := code[m[2]:m[3]]
		if callKeywords[name] && name != "function" {
			continue
		}
		open := m[1] - 1
		cl := matchClose(code, open, '(', ')')
		if cl < 0 {
			continue
		}
		prefix := code[max(0, m[2]-160):m[2]]
		if !before(prefix, name) {
			continue
		}
		rest := code[cl+1 : min(len(code), cl+400)]
		am := after.FindStringSubmatchIndex(rest)
		if am == nil {
			continue
		}
		bodyAt := cl + 1 + am[1] - 1
		var end int
		if code[bodyAt] == '{' {
			end = matchClose(code, bodyAt, '{', '}')
		} else {
			end = bodyAt + rhsEnd(code[bodyAt:], 1)
		}
		if end < 0 {
			continue
		}
		out = append(out, fn{start: m[0], end: end + 1, params: params(code[open+1 : cl])})
	}
	return out
}

var (
	typedPrefix = regexp.MustCompile(`[\w>\]?]\s+$`)
	lastWord    = regexp.MustCompile(`([A-Za-z_]\w*)\s+$`)
	notDeclare  = map[string]bool{"new": true, "return": true, "throw": true, "await": true, "else": true, "case": true, "in": true, "is": true, "as": true, "yield": true, "goto": true, "echo": true, "print": true}
)

func typedBefore(prefix, name string) bool {
	if callKeywords[name] || !typedPrefix.MatchString(prefix) {
		return false
	}
	if m := lastWord.FindStringSubmatch(prefix); len(m) > 1 && notDeclare[m[1]] {
		return false
	}
	// a call statement `foo.bar(x) {` is not a declaration; a member access is
	return !strings.HasSuffix(strings.TrimRight(prefix, " \t"), ".")
}

var (
	javaAfter = regexp.MustCompile(`^\s*(?:throws\s+[\w.,\s<>]+?)?\s*\{`)
	csAfter   = regexp.MustCompile(`^\s*(?:where\s+[^{;]+?)?\s*(?:\{|=>\s*)`)
	jsAfter   = regexp.MustCompile(`^\s*(?::\s*[^{};=]+?)?\s*\{`)
	ktAfter   = regexp.MustCompile(`^\s*(?::\s*[^={};]+?)?\s*(?:\{|=\s*)`)
	goAfter   = regexp.MustCompile(`^[^{\n;]*\{`)
	phpAfter  = regexp.MustCompile(`^\s*(?:use\s*\([^)]*\)\s*)?(?::\s*\??[\w\\|]+\s*)?\{`)
	arrowJS   = regexp.MustCompile(`^\s*(?::\s*[^=;{}()]+?)?\s*=>\s*`)
)

func javaFunctions(code string) []fn {
	return headerFunctions(code, typedBefore, javaAfter, func(s string) map[string]bool { return typedLast(s, annotationRe) })
}

func csFunctions(code string) []fn {
	fns := headerFunctions(code, typedBefore, csAfter, func(s string) map[string]bool { return typedLast(s, attributeRe) })
	return append(fns, arrowFunctions(code, func(s string) map[string]bool { return typedLast(s, attributeRe) })...)
}

var ktFun = regexp.MustCompile(`\bfun\s+(?:<[^>]*>\s*)?(?:[\w.]+\.)?$`)

func ktFunctions(code string) []fn {
	return headerFunctions(code, func(prefix, name string) bool { return ktFun.MatchString(prefix) }, ktAfter, namedFirst)
}

var goFunc = regexp.MustCompile(`\bfunc\s*(?:\([^()]*\)\s*)?$`)

var goMethodName = regexp.MustCompile(`^\s*[A-Za-z_]\w*\s*(?:\[[^\]]*\])?\s*\(`)

func goFunctions(code string) []fn {
	all := headerFunctions(code, func(prefix, name string) bool {
		return name == "func" || goFunc.MatchString(prefix)
	}, goAfter, goParams)
	// `func (s *Store) Save(` also reads as an anonymous func whose
	// parameter is the receiver; the receiver is the function's own, not a
	// name it was handed.
	out := all[:0]
	for _, f := range all {
		if strings.HasPrefix(code[f.start:], "func") {
			if open := strings.IndexByte(code[f.start:], '('); open >= 0 {
				if cl := matchClose(code, f.start+open, '(', ')'); cl > 0 && goMethodName.MatchString(code[cl+1:min(len(code), cl+200)]) {
					continue
				}
			}
		}
		out = append(out, f)
	}
	return out
}

var phpFunc = regexp.MustCompile(`\bfunction\s*&?\s*$`)

func phpFunctions(code string) []fn {
	return headerFunctions(code, func(prefix, name string) bool {
		return name == "function" || phpFunc.MatchString(prefix)
	}, phpAfter, phpParams)
}

var (
	jsFunc   = regexp.MustCompile(`\bfunction\s*\*?\s*$`)
	jsMethod = regexp.MustCompile(`(?:^|[;{}\n,])\s*(?:(?:public|private|protected|static|async|override|readonly|get|set|export|default)\s+)*$`)
)

func jsFunctions(code string) []fn {
	fns := headerFunctions(code, func(prefix, name string) bool {
		if name == "function" || jsFunc.MatchString(prefix) {
			return true
		}
		return !callKeywords[name] && jsMethod.MatchString(prefix)
	}, jsAfter, namedFirst)
	return append(fns, arrowFunctions(code, namedFirst)...)
}

var bareArrow = regexp.MustCompile(`(?:^|[^\w$.])([A-Za-z_$][\w$]*)\s*=>\s*`)

// arrowFunctions finds (params) => body and name => body.
func arrowFunctions(code string, params func(string) map[string]bool) []fn {
	var out []fn
	body := func(at int) int {
		if at < len(code) && code[at] == '{' {
			return matchClose(code, at, '{', '}')
		}
		return at + rhsEnd(code[at:], 0)
	}
	for i := 0; i < len(code); i++ {
		if code[i] != '(' {
			continue
		}
		cl := matchClose(code, i, '(', ')')
		if cl < 0 {
			continue
		}
		am := arrowJS.FindStringIndex(code[cl+1 : min(len(code), cl+300)])
		if am == nil {
			continue
		}
		at := cl + 1 + am[1]
		end := body(at)
		if end < 0 {
			continue
		}
		out = append(out, fn{start: i, end: end + 1, params: callbackParams(code, i, params(code[i+1:cl]))})
	}
	for _, m := range bareArrow.FindAllStringSubmatchIndex(code, -1) {
		end := body(m[1])
		if end < 0 {
			continue
		}
		out = append(out, fn{start: m[2], end: end + 1, params: callbackParams(code, m[2], params(code[m[2]:m[3]]))})
	}
	return out
}

var asyncTail = regexp.MustCompile(`\basync\s*$`)

// callbackParams drops the parameters of an arrow passed as an argument --
// files.reduce(async (acc, file) => ...), names.map(n => ...): the caller
// iterates its own values into them, nothing hands them in. A route
// handler's (req, res) are not names either way; the request is read
// directly.
func callbackParams(code string, start int, ps map[string]bool) map[string]bool {
	prefix := strings.TrimRight(asyncTail.ReplaceAllString(strings.TrimRight(code[max(0, start-40):start], " \t\n"), ""), " \t\n")
	if strings.HasSuffix(prefix, "(") || strings.HasSuffix(prefix, ",") {
		return map[string]bool{}
	}
	return ps
}

var pyDef = regexp.MustCompile(`(?m)^([ \t]*)(?:async[ \t]+)?def[ \t]+\w+\s*\(`)

func pyFunctions(code string) []fn {
	var out []fn
	for _, m := range pyDef.FindAllStringSubmatchIndex(code, -1) {
		indent := m[3] - m[2]
		open := m[1] - 1
		cl := matchClose(code, open, '(', ')')
		if cl < 0 {
			continue
		}
		end := len(code)
		lineStart := strings.IndexByte(code[cl:], '\n')
		if lineStart >= 0 {
			pos := cl + lineStart + 1
			for pos < len(code) {
				nl := strings.IndexByte(code[pos:], '\n')
				line := code[pos:]
				if nl >= 0 {
					line = code[pos : pos+nl]
				}
				trimmed := strings.TrimLeft(line, " \t")
				if trimmed != "" && len(line)-len(trimmed) <= indent {
					end = pos
					break
				}
				if nl < 0 {
					break
				}
				pos += nl + 1
			}
		}
		out = append(out, fn{start: m[0], end: end, params: namedFirst(code[open+1 : cl])})
	}
	return out
}

var rbDef = regexp.MustCompile(`(?m)^([ \t]*)def[ \t]+(?:self\.)?[\w?!=]+[ \t]*(\(|[^\n]*)`)

func rbFunctions(code string) []fn {
	var out []fn
	for _, m := range rbDef.FindAllStringSubmatchIndex(code, -1) {
		indent := code[m[2]:m[3]]
		var list string
		if code[m[4]:m[5]] == "(" {
			cl := matchClose(code, m[4], '(', ')')
			if cl < 0 {
				continue
			}
			list = code[m[4]+1 : cl]
		} else {
			list = code[m[4]:m[5]]
		}
		endRe := regexp.MustCompile(`(?m)^` + srcfile.Quote(indent) + `end\b`)
		end := len(code)
		if loc := endRe.FindStringIndex(code[m[1]:]); loc != nil {
			end = m[1] + loc[1]
		}
		ps := map[string]bool{}
		for _, p := range splitTop(list) {
			p = strings.TrimLeft(strings.TrimSpace(p), "*&")
			if ws := wordRe.FindAllString(strings.Split(strings.Split(p, "=")[0], ":")[0], 1); len(ws) == 1 {
				addParam(ps, ws[0], "")
			}
		}
		out = append(out, fn{start: m[0], end: end, params: ps})
	}
	return out
}
