package upload

import (
	"regexp"
	"sort"
	"strings"

	"github.com/nox-hq/nox/core/lexctx"
)

// fn is one function under analysis: the names bound to an upload, and the
// names a file opened for writing is bound to.
type fn struct {
	lang lexctx.Lang
	code string
	text string
	base int

	names   map[string]bool // bound to an upload
	body    map[string]bool // JavaScript: values of req.body, an upload once decoded from base64
	forms   map[string]bool // Python: a form built with request.FILES
	writers map[string]bool // a file or stream opened for writing
	cache   map[bool]*regexp.Regexp
}

// assign is one binding: `name = rhs`, `for name in rhs`.
type assign struct {
	name string
	rhs  string
}

var hints = map[lexctx.Lang]*regexp.Regexp{
	lexctx.LangPython:     regexp.MustCompile(`request\.(?:files|FILES|body|data|get_data)|UploadFile`),
	lexctx.LangJavaScript: regexp.MustCompile(`\b(?:req|request)\.(?:files?|body)\b|formData|[fF]orm\.get|UploadedFile|Multer\.File|\.formData\s*\(|\}\s*=\s*(?:req|request)\b`),
	lexctx.LangJava:       regexp.MustCompile(`MultipartFile|getPart`),
}

// langBases are the expressions that are an upload without being bound.
var langBases = map[lexctx.Lang][]string{
	lexctx.LangPython:     {`request\.(?:files|FILES)`, `request\.(?:body|data)`, `request\.get_data`},
	lexctx.LangJavaScript: {`(?:req|request)\.files?`, `ctx\.request\.files?`, `ctx\.file`},
	lexctx.LangJava:       {`\w+\.getPart\s*\([^()]*\)`, `\w+\.getParts\s*\(\s*\)`},
}

// seg is one step of an access chain: an index, a property, a call.
const seg = `(?:\[[^\]]*\]|[?!]?\.\s*\w+(?:\s*\((?:[^()]|\([^()]*\))*\))?|\(\s*\))`

var (
	segRe = regexp.MustCompile(seg)
	// metaProps are properties of an upload that describe it without being
	// its content: writing one of them is not writing the file.
	metaProps = map[string]bool{
		"name": true, "filename": true, "originalname": true, "original_filename": true, "originalfilename": true,
		"getoriginalfilename": true, "getname": true, "getsubmittedfilename": true, "submittedfilename": true,
		"mimetype": true, "mime_type": true, "content_type": true, "contenttype": true, "getcontenttype": true,
		"type": true, "size": true, "getsize": true, "headers": true, "isempty": true, "encoding": true,
		"fieldname": true, "charset": true, "content_length": true, "length": true, "lastmodified": true,
		"path": true, "content_type_extra": true,
	}
	propRe = regexp.MustCompile(`\.\s*(\w+)`)

	wrapperRe = regexp.MustCompile(`^(?:new\s+)?(ContentFile|(?:io\.)?BytesIO|bytes|bytearray|memoryview|Buffer\.from|Uint8Array|Readable\.from|Blob|\w*InputStream|\w*Reader)\s*\(`)
	castRe    = regexp.MustCompile(`\s+as\s+[\w.<>\[\]|]+$`)
	bodyRe    = regexp.MustCompile(`^(?:req|request)\.body` + seg + `*$`)
	base64Re  = regexp.MustCompile(`(?i)base64`)

	// formDataRe: formData.get(...), which is a File or a string field.
	formDataRe = regexp.MustCompile(`^(?:\(\s*await\s+\w+\.formData\s*\(\s*\)\s*\)|\w*[fF]orm(?:[dD]ata)?|fd)\.get(?:All)?\s*\(`)
	fileCastRe = regexp.MustCompile(`\bas\s+(?:File|Blob)\b|<\s*File\s*>`)
)

func analyze(v view, r region, fileLevel bool) []int {
	f := &fn{
		lang: v.lang, code: v.code[r.start:r.end], text: v.text[r.start:r.end], base: r.start,
		names: map[string]bool{}, body: map[string]bool{}, forms: map[string]bool{}, writers: map[string]bool{},
		cache: map[bool]*regexp.Regexp{},
	}
	if h := hints[v.lang]; h == nil || !h.MatchString(f.code) {
		return nil
	}
	f.seed()
	f.propagate()
	sinks := f.sinks()
	if len(sinks) == 0 || fileLevel || f.hasCheck() {
		return nil
	}
	out := make([]int, len(sinks))
	for i, s := range sinks {
		out[i] = s + f.base
	}
	return out
}

func (f *fn) add(name string) {
	if name == "" || f.names[name] {
		return
	}
	f.names[name] = true
	f.cache = map[bool]*regexp.Regexp{}
}

// propagate binds names derived from an upload, to a fixpoint.
func (f *fn) propagate() {
	as := f.assigns()
	for pass := 0; pass < 5; pass++ {
		changed := false
		for _, a := range as {
			rhs := norm(a.rhs)
			if f.names[a.name] {
				continue
			}
			switch {
			case f.isUp(rhs) || f.formDataFile(a.name, a.rhs):
				f.add(a.name)
				changed = true
			case f.lang == lexctx.LangJavaScript && bodyRe.MatchString(rhs) && !f.body[a.name]:
				f.body[a.name] = true
				f.cache = map[bool]*regexp.Regexp{}
				changed = true
			}
		}
		if !changed {
			return
		}
	}
}

// formDataFile: formData.get(...) is a File only when the code says so.
func (f *fn) formDataFile(name, rhs string) bool {
	if f.lang != lexctx.LangJavaScript || !formDataRe.MatchString(norm(rhs)) {
		return false
	}
	if fileCastRe.MatchString(rhs) {
		return true
	}
	use := regexp.MustCompile(`\b` + regexp.QuoteMeta(name) + `\s*(?:\.\s*(?:arrayBuffer|stream|name|size|type|slice)\b|\s+as\s+File\b|\s+instanceof\b)`)
	return use.MatchString(f.text)
}

// isUp reports whether an expression is an upload, or content read from one.
func (f *fn) isUp(e string) bool { return f.isUpB(e, false, 0) }

func (f *fn) isUpB(e string, body bool, depth int) bool {
	if depth > 6 {
		return false
	}
	e = norm(e)
	if e == "" {
		return false
	}
	if m := wrapperRe.FindStringSubmatchIndex(e); m != nil {
		open := m[1] - 1
		if cl := matchClose(e, open, '(', ')'); cl == len(e)-1 {
			args := splitTop(e[open+1 : cl])
			if len(args) > 0 {
				b := body
				if e[m[2]:m[3]] == "Buffer.from" && len(args) > 1 && base64Re.MatchString(args[1]) {
					b = true
				}
				return f.isUpB(args[0], b, depth+1)
			}
		}
	}
	if !f.chainRe(body).MatchString(e) {
		return false
	}
	for _, p := range propRe.FindAllStringSubmatch(e, -1) {
		if metaProps[strings.ToLower(p[1])] {
			return false
		}
	}
	return true
}

// chainRe matches an access chain whose root is an upload.
func (f *fn) chainRe(body bool) *regexp.Regexp {
	if re := f.cache[body]; re != nil {
		return re
	}
	bases := append([]string{}, langBases[f.lang]...)
	for _, set := range []map[string]bool{f.names, map[bool]map[string]bool{true: f.body}[body]} {
		var ns []string
		for n := range set {
			ns = append(ns, regexp.QuoteMeta(n))
		}
		sort.Strings(ns)
		bases = append(bases, ns...)
	}
	if body && f.lang == lexctx.LangJavaScript {
		bases = append(bases, `(?:req|request)\.body`)
	}
	re := regexp.MustCompile(`^(?:` + strings.Join(bases, "|") + `)` + seg + `*$`)
	f.cache[body] = re
	return re
}

// norm strips what does not change what an expression is: whitespace, a
// trailing separator, await, a TypeScript cast, a non-null assertion,
// enclosing parentheses.
func norm(e string) string {
	for {
		e0 := e
		e = strings.TrimSpace(strings.TrimRight(strings.TrimSpace(e), ";,"))
		e = strings.TrimPrefix(e, "await ")
		e = castRe.ReplaceAllString(e, "")
		e = strings.TrimSuffix(e, "!")
		if strings.HasPrefix(e, "(") && matchClose(e, 0, '(', ')') == len(e)-1 {
			e = e[1 : len(e)-1]
		}
		if e == e0 {
			return e
		}
	}
}

// splitTop splits a call's argument text at top-level commas, and drops a
// `name=` keyword prefix.
func splitTop(s string) []string {
	var out []string
	depth, start := 0, 0
	var quote byte
	for i := 0; i < len(s); i++ {
		c := s[i]
		if quote != 0 {
			if c == '\\' {
				i++
			} else if c == quote {
				quote = 0
			}
			continue
		}
		switch c {
		case '\'', '"', '`':
			quote = c
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			depth--
		case ',':
			if depth == 0 {
				out = append(out, kwarg(s[start:i]))
				start = i + 1
			}
		}
	}
	if t := strings.TrimSpace(s[start:]); t != "" {
		out = append(out, kwarg(s[start:]))
	}
	return out
}

var kwargRe = regexp.MustCompile(`^\s*[A-Za-z_]\w*\s*=`)

func kwarg(a string) string {
	if loc := kwargRe.FindStringIndex(a); loc != nil && (loc[1] >= len(a) || a[loc[1]] != '=') {
		return a[loc[1]:]
	}
	return a
}

// callArgs returns the arguments of the call whose opening parenthesis is at
// open.
func (f *fn) callArgs(open int) []string {
	cl := matchClose(f.code, open, '(', ')')
	if cl < 0 {
		return nil
	}
	return splitTop(f.text[open+1 : cl])
}

func (f *fn) anyUp(args []string) bool {
	for _, a := range args {
		if f.isUp(a) {
			return true
		}
	}
	return false
}

// receiver returns the expression before the dot at dot.
func (f *fn) receiver(dot int) string {
	depth := 0
	i := dot - 1
	for ; i >= 0; i-- {
		c := f.code[i]
		switch c {
		case ')', ']', '}':
			depth++
			continue
		case '(', '[', '{':
			if depth == 0 {
				return strings.TrimSpace(f.text[i+1 : dot])
			}
			depth--
			continue
		}
		if depth > 0 || c == '.' || c == '_' || c == '$' || c == '!' || c == '?' ||
			c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' {
			continue
		}
		if c == ' ' || c == '\t' {
			// `await x.save(`: stop at the space, but allow it inside brackets.
			break
		}
		break
	}
	return strings.TrimSpace(f.text[i+1 : dot])
}

// rhsEnd returns where the right-hand side starting at start ends: a
// semicolon, a comma or closing bracket at the top level, or (for languages
// without semicolons) the line's end.
func (f *fn) rhsEnd(start int, newline bool) int {
	depth := 0
	for i := start; i < len(f.code); i++ {
		switch c := f.code[i]; c {
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			depth--
			if depth < 0 {
				return i
			}
		case ';', ',':
			if depth == 0 {
				return i
			}
		case '\n':
			if depth == 0 && newline {
				return i
			}
		}
	}
	return len(f.code)
}

// bindAll records every name in the comma-separated binding list, minus any
// type or default, as an upload.
func (f *fn) bindAll(re *regexp.Regexp) {
	for _, m := range re.FindAllStringSubmatch(f.code, -1) {
		f.add(m[1])
	}
}

func writerNames(f *fn, re *regexp.Regexp, text bool, modeOK func(string) bool, nameGroup, argGroup int) {
	src := f.code
	if text {
		src = f.text
	}
	for _, m := range re.FindAllStringSubmatch(src, -1) {
		if modeOK == nil || modeOK(m[argGroup]) {
			f.writers[m[nameGroup]] = true
		}
	}
}
