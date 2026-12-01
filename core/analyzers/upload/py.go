package upload

import (
	"regexp"
	"strings"
)

var (
	pyDefRe       = regexp.MustCompile(`(?m)^([ \t]*)(?:async[ \t]+)?def[ \t]+\w+[ \t]*\(`)
	pyUploadParam = regexp.MustCompile(`([A-Za-z_]\w*)\s*:\s*(?:Optional\[\s*)?(?:(?:List|list|Sequence|Iterable)\[\s*)?(?:\w+\.)*UploadFile\b`)
	pyFormRe      = regexp.MustCompile(`(?m)^[ \t]*([A-Za-z_]\w*)\s*=\s*[\w.]+\s*\([^\n]*\brequest\.FILES\b`)
	pyAssignRe    = regexp.MustCompile(`(?m)^[ \t]*([A-Za-z_]\w*)\s*(?::[^=\n]+)?=`)
	pyForRe       = regexp.MustCompile(`(?m)^[ \t]*(?:async[ \t]+)?for[ \t]+([A-Za-z_]\w*)[ \t]+in[ \t]+([^\n]+?):[ \t]*$`)

	// A file opened for writing: with open(p, "wb") as f, f = open(p, "wb").
	pyWithOpenRe = regexp.MustCompile(`\bwith\s+(?:[\w.]+(?:\([^()\n]*\))?\.)*open\s*\(([^)\n]*)\)\s*as\s+(\w+)`)
	pyAssignOpen = regexp.MustCompile(`\b(\w+)\s*=\s*(?:[\w.]+(?:\([^()\n]*\))?\.)*open\s*\(([^)\n]*)\)`)
	pyInlineOpen = regexp.MustCompile(`\bopen\s*\(([^)\n]*)\)\s*\.\s*write\s*\(`)
	pyWriteMode  = regexp.MustCompile(`['"][wax][bt+]*['"]`)

	pySinkRe     = regexp.MustCompile(`\.\s*(save|write|write_bytes|write_text|writelines)\s*\(`)
	pyCopyObjRe  = regexp.MustCompile(`\bshutil\s*\.\s*copyfileobj\s*\(`)
	pyDefTrailer = regexp.MustCompile(`^\s*(?:->[^:]*)?:`)
)

func isWriteMode(args string) bool { return pyWriteMode.MatchString(args) }

// pyRegions returns every def, header and body.
func pyRegions(v view) []region {
	var out []region
	for _, m := range pyDefRe.FindAllStringSubmatchIndex(v.code, -1) {
		open := m[1] - 1
		cl := matchClose(v.code, open, '(', ')')
		if cl < 0 {
			continue
		}
		hdr := pyDefTrailer.FindStringIndex(v.code[cl+1:])
		if hdr == nil {
			continue
		}
		indent := m[3] - m[2]
		bodyStart := cl + 1 + hdr[1]
		out = append(out, region{m[0], pyBlockEnd(v.code, bodyStart, indent)})
	}
	return out
}

// pyBlockEnd returns the offset where the block that begins after offset from
// ends: the first non-blank line indented no deeper than the def.
func pyBlockEnd(code string, from, indent int) int {
	i := strings.IndexByte(code[from:], '\n')
	if i < 0 {
		return len(code)
	}
	pos := from + i + 1
	for pos < len(code) {
		end := strings.IndexByte(code[pos:], '\n')
		line := code[pos:]
		if end >= 0 {
			line = code[pos : pos+end]
		}
		if t := strings.TrimLeft(line, " \t"); t != "" {
			if len(line)-len(t) <= indent {
				return pos
			}
		}
		if end < 0 {
			return len(code)
		}
		pos += end + 1
	}
	return len(code)
}

func (f *fn) seedPython() {
	f.bindAll(pyUploadParam)
	for _, m := range pyFormRe.FindAllStringSubmatch(f.code, -1) {
		f.forms[m[1]] = true
	}
	for _, m := range pyWithOpenRe.FindAllStringSubmatch(f.text, -1) {
		if isWriteMode(m[1]) {
			f.writers[m[2]] = true
		}
	}
	for _, m := range pyAssignOpen.FindAllStringSubmatch(f.text, -1) {
		if isWriteMode(m[2]) {
			f.writers[m[1]] = true
		}
	}
}

func (f *fn) pyAssigns() []assign {
	var out []assign
	for _, m := range pyAssignRe.FindAllStringSubmatchIndex(f.code, -1) {
		if m[1] < len(f.code) && f.code[m[1]] == '=' {
			continue
		}
		out = append(out, assign{f.code[m[2]:m[3]], f.text[m[1]:f.rhsEnd(m[1], true)]})
	}
	for _, m := range pyForRe.FindAllStringSubmatch(f.text, -1) {
		out = append(out, assign{m[1], m[2]})
	}
	return out
}

func (f *fn) pySinks() []int {
	var out []int
	for _, m := range pySinkRe.FindAllStringSubmatchIndex(f.code, -1) {
		verb := f.code[m[2]:m[3]]
		recv := f.receiver(m[0])
		args := f.callArgs(m[1] - 1)
		switch verb {
		case "save":
			if f.forms[recv] || f.isUp(recv) || f.anyUp(args) {
				out = append(out, m[0])
			}
		case "write_bytes", "write_text":
			if f.anyUp(args) {
				out = append(out, m[0])
			}
		default:
			if f.isUp(recv) || f.writers[recv] && f.anyUp(args) {
				out = append(out, m[0])
			}
		}
	}
	for _, m := range pyCopyObjRe.FindAllStringIndex(f.code, -1) {
		if f.anyUp(f.callArgs(m[1] - 1)) {
			out = append(out, m[0])
		}
	}
	for _, m := range pyInlineOpen.FindAllStringSubmatchIndex(f.text, -1) {
		if isWriteMode(f.text[m[2]:m[3]]) && f.anyUp(f.callArgs(m[1]-1)) {
			out = append(out, m[0])
		}
	}
	return out
}
