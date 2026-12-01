package upload

import (
	"regexp"
	"strings"
)

var (
	jsFuncRe   = regexp.MustCompile(`\bfunction\b\s*\*?\s*[\w$]*\s*(?:<[^>\n]*>)?\s*\(`)
	jsMethodRe = regexp.MustCompile(`(?m)^[ \t]*(?:(?:static|async|public|private|protected|readonly|override)\s+)*\*?\s*(?:(?:get|set)\s+)?([A-Za-z_$][\w$]*)\s*(?:<[^>\n]*>)?\s*\(`)
	jsBodyRe   = regexp.MustCompile(`^\s*(?::\s*[^{;=]+?)?\s*\{`)
	jsKeywords = map[string]bool{"if": true, "for": true, "while": true, "switch": true, "catch": true, "with": true, "function": true,
		"return": true, "else": true, "do": true, "try": true, "typeof": true, "await": true, "new": true, "super": true, "import": true}

	jsAssignRe   = regexp.MustCompile(`(?:\b(?:const|let|var)\s+|[\n;{(,]\s*)([A-Za-z_$][\w$]*)\s*(?::\s*[\w.<>\[\]|]+\s*)?=`)
	jsDestructRe = regexp.MustCompile(`\b(?:const|let|var)\s*\{([^}]*)\}\s*=\s*([^;\n]+)`)
	jsForOfRe    = regexp.MustCompile(`\bfor\s*(?:await\s*)?\(\s*(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s+of\s+`)
	jsEachRe     = regexp.MustCompile(`\.\s*(?:forEach|map)\s*\(\s*(?:async\s*)?\(?\s*([A-Za-z_$][\w$]*)`)

	jsNestRe   = regexp.MustCompile(`@UploadedFiles?\s*\([^)]*\)\s*([A-Za-z_$][\w$]*)`)
	jsMulterRe = regexp.MustCompile(`([A-Za-z_$][\w$]*)\s*\??:\s*(?:Express\.)?Multer\.File\b`)
	jsStreamRe = regexp.MustCompile(`\b([A-Za-z_$][\w$]*)\s*=\s*[\w.]*createWriteStream\s*\(`)

	jsWriteFileRe = regexp.MustCompile(`\b(?:writeFile|writeFileSync|appendFile|appendFileSync|outputFile|outputFileSync|writeFileAtomic)\s*\(`)
	jsMethodSink  = regexp.MustCompile(`\.\s*(mv|save|transferTo|write|end)\s*\(`)
	jsPipeRe      = regexp.MustCompile(`\.\s*pipe\s*\(\s*([\w.$]*createWriteStream\b|[A-Za-z_$][\w$]*)`)
	jsPipelineRe  = regexp.MustCompile(`\bpipeline\s*\(`)
)

func jsRegions(v view) []region {
	var out []region
	code := v.code
	add := func(start, open int) {
		cl := matchClose(code, open, '(', ')')
		if cl < 0 {
			return
		}
		if loc := jsBodyRe.FindStringIndex(code[cl+1:]); loc != nil {
			bo := cl + loc[1] - 1
			if be := matchClose(code, bo, '{', '}'); be > 0 {
				out = append(out, region{start, be + 1})
			}
		}
	}
	for _, m := range jsFuncRe.FindAllStringIndex(code, -1) {
		add(m[0], m[1]-1)
	}
	for _, m := range jsMethodRe.FindAllStringSubmatchIndex(code, -1) {
		if jsKeywords[code[m[2]:m[3]]] {
			continue
		}
		add(m[2], m[1]-1)
	}
	// Arrow functions with a block body.
	for i := 0; i+1 < len(code); i++ {
		if code[i] != '=' || code[i+1] != '>' {
			continue
		}
		j := i + 2
		for j < len(code) && strings.ContainsRune(" \t\r\n", rune(code[j])) {
			j++
		}
		if j >= len(code) || code[j] != '{' {
			continue
		}
		be := matchClose(code, j, '{', '}')
		if be < 0 {
			continue
		}
		start := jsArrowParamsStart(code, i)
		if start < 0 {
			continue
		}
		out = append(out, region{start, be + 1})
	}
	return out
}

// jsArrowParamsStart returns where the parameter list of the arrow at arrow
// begins: its opening parenthesis, or the single bare parameter.
func jsArrowParamsStart(code string, arrow int) int {
	i := arrow - 1
	for i >= 0 && (code[i] == ' ' || code[i] == '\t' || code[i] == '\n' || code[i] == '\r') {
		i--
	}
	if i < 0 {
		return -1
	}
	if code[i] == ')' {
		depth := 0
		for ; i >= 0; i-- {
			switch code[i] {
			case ')':
				depth++
			case '(':
				depth--
				if depth == 0 {
					return i
				}
			}
		}
		return -1
	}
	end := i
	for i >= 0 && (code[i] == '_' || code[i] == '$' || code[i] >= '0' && code[i] <= '9' || code[i] >= 'a' && code[i] <= 'z' || code[i] >= 'A' && code[i] <= 'Z') {
		i--
	}
	if i == end {
		return -1
	}
	return i + 1
}

func (f *fn) seedJS() {
	f.bindAll(jsNestRe)
	f.bindAll(jsMulterRe)
	for _, m := range jsStreamRe.FindAllStringSubmatch(f.code, -1) {
		f.writers[m[1]] = true
	}
	for _, m := range jsDestructRe.FindAllStringSubmatch(f.text, -1) {
		rhs := norm(m[2])
		for _, n := range destructured(m[1]) {
			switch {
			case bodyRe.MatchString(rhs):
				f.body[n] = true
			case rhs == "req" || rhs == "request":
				if n == "file" || n == "files" {
					f.add(n)
				}
			case f.isUp(rhs) && !metaProps[strings.ToLower(n)]:
				f.add(n)
			}
		}
	}
	f.cache = map[bool]*regexp.Regexp{}
}

// destructured returns the names a `{ a, b: c = 1 }` pattern binds.
func destructured(list string) []string {
	var out []string
	for _, part := range strings.Split(list, ",") {
		if i := strings.IndexByte(part, '='); i >= 0 {
			part = part[:i]
		}
		if i := strings.IndexByte(part, ':'); i >= 0 {
			part = part[i+1:]
		}
		if p := strings.TrimSpace(part); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func (f *fn) jsAssigns() []assign {
	var out []assign
	for _, m := range jsAssignRe.FindAllStringSubmatchIndex(f.code, -1) {
		if m[1] < len(f.code) && (f.code[m[1]] == '=' || f.code[m[1]] == '>') {
			continue
		}
		out = append(out, assign{f.code[m[2]:m[3]], f.text[m[1]:f.rhsEnd(m[1], true)]})
	}
	for _, m := range jsForOfRe.FindAllStringSubmatchIndex(f.code, -1) {
		out = append(out, assign{f.code[m[2]:m[3]], f.text[m[1]:f.rhsEnd(m[1], false)]})
	}
	for _, m := range jsEachRe.FindAllStringSubmatchIndex(f.code, -1) {
		out = append(out, assign{f.code[m[2]:m[3]], f.receiver(m[0])})
	}
	return out
}

func (f *fn) jsSinks() []int {
	var out []int
	for _, m := range jsWriteFileRe.FindAllStringIndex(f.code, -1) {
		if f.anyUp(f.callArgs(m[1] - 1)) {
			out = append(out, m[0])
		}
	}
	for _, m := range jsMethodSink.FindAllStringSubmatchIndex(f.code, -1) {
		verb := f.code[m[2]:m[3]]
		recv := f.receiver(m[0])
		switch verb {
		case "mv", "save", "transferTo", "write":
			if f.isUp(recv) || verb == "write" && f.writers[recv] && f.anyUp(f.callArgs(m[1]-1)) {
				out = append(out, m[0])
			}
		case "end":
			if f.writers[recv] && f.anyUp(f.callArgs(m[1]-1)) {
				out = append(out, m[0])
			}
		}
	}
	for _, m := range jsPipeRe.FindAllStringSubmatchIndex(f.code, -1) {
		target := f.code[m[2]:m[3]]
		if strings.HasSuffix(target, "createWriteStream") || f.writers[target] {
			if f.isUp(f.receiver(m[0])) {
				out = append(out, m[0])
			}
		}
	}
	for _, m := range jsPipelineRe.FindAllStringIndex(f.code, -1) {
		args := f.callArgs(m[1] - 1)
		if len(args) >= 2 && f.isUp(args[0]) && strings.Contains(strings.Join(args[1:], ","), "createWriteStream") {
			out = append(out, m[0])
		}
	}
	return out
}
