package upload

import (
	"regexp"
	"strings"
)

var (
	javaMethodRe = regexp.MustCompile(`(?m)^[ \t]*(?:@[\w.]+(?:\([^()\n]*\))?[ \t]+)*(?:(?:public|private|protected|static|final|synchronized|abstract|default)\s+)*(?:<[^>\n]*>\s*)?([\w][\w<>\[\],.? ]*?)\s+([A-Za-z_]\w*)\s*\(`)
	javaBodyRe   = regexp.MustCompile(`^\s*(?:throws\s+[\w.,\s]+?)?\s*\{`)
	javaNotType  = map[string]bool{"return": true, "new": true, "else": true, "throw": true, "case": true, "if": true, "for": true, "while": true, "switch": true, "catch": true, "try": true}

	javaMultipartRe = regexp.MustCompile(`\b(?:MultipartFile|CompletedFileUpload|StreamingFileUpload)\s*(?:>|\[\]|\.{3})?\s*([A-Za-z_]\w*)\s*[,)=;:]`)
	javaPartRe      = regexp.MustCompile(`\bPart\s*(?:>|\[\]|\.{3})?\s*([A-Za-z_]\w*)\s*[,)=;:]`)
	javaServletPart = regexp.MustCompile(`\bgetParts?\s*\(|servlet\.http\.Part\b`)
	javaAssignRe    = regexp.MustCompile(`(?:^|[;{}(\s])([A-Za-z_]\w*)\s*=`)
	javaForRe       = regexp.MustCompile(`\bfor\s*\(\s*(?:final\s+)?[\w<>\[\].?]+\s+([A-Za-z_]\w*)\s*:\s*`)
	javaStreamRe    = regexp.MustCompile(`\b([A-Za-z_]\w*)\s*=\s*new\s+[^;]*?\bFileOutputStream\s*\(|\b([A-Za-z_]\w*)\s*=\s*(?:\w+\.)*newOutputStream\s*\(`)

	javaMethodSink = regexp.MustCompile(`\.\s*(transferTo|write)\s*\(`)
	javaFilesRe    = regexp.MustCompile(`\bFiles\s*\.\s*(?:copy|write|writeString|move)\s*\(`)
	javaUtilsRe    = regexp.MustCompile(`\b(?:FileCopyUtils|IOUtils|FileUtils|StreamUtils)\s*\.\s*(?:copy|copyInputStreamToFile|writeByteArrayToFile|write|copyToFile|copyBytes)\s*\(`)
)

func javaRegions(v view) []region {
	var out []region
	code := v.code
	for _, m := range javaMethodRe.FindAllStringSubmatchIndex(code, -1) {
		typ, name := strings.TrimSpace(code[m[2]:m[3]]), code[m[4]:m[5]]
		if javaNotType[typ] || javaNotType[name] {
			continue
		}
		open := m[1] - 1
		cl := matchClose(code, open, '(', ')')
		if cl < 0 {
			continue
		}
		loc := javaBodyRe.FindStringIndex(code[cl+1:])
		if loc == nil {
			continue
		}
		bo := cl + loc[1]
		if be := matchClose(code, bo, '{', '}'); be > 0 {
			out = append(out, region{m[0], be + 1})
		}
	}
	return out
}

func (f *fn) seedJava() {
	f.bindAll(javaMultipartRe)
	if javaServletPart.MatchString(f.code) {
		f.bindAll(javaPartRe)
	}
	for _, m := range javaStreamRe.FindAllStringSubmatch(f.code, -1) {
		f.writers[m[1]+m[2]] = true
	}
}

func (f *fn) javaAssigns() []assign {
	var out []assign
	for _, m := range javaAssignRe.FindAllStringSubmatchIndex(f.code, -1) {
		if m[1] < len(f.code) && f.code[m[1]] == '=' {
			continue
		}
		out = append(out, assign{f.code[m[2]:m[3]], f.text[m[1]:f.rhsEnd(m[1], false)]})
	}
	for _, m := range javaForRe.FindAllStringSubmatchIndex(f.code, -1) {
		out = append(out, assign{f.code[m[2]:m[3]], f.text[m[1]:f.rhsEnd(m[1], false)]})
	}
	return out
}

func (f *fn) javaSinks() []int {
	var out []int
	for _, m := range javaMethodSink.FindAllStringSubmatchIndex(f.code, -1) {
		recv := f.receiver(m[0])
		if f.isUp(recv) || f.code[m[2]:m[3]] == "write" && f.writers[recv] && f.anyUp(f.callArgs(m[1]-1)) {
			out = append(out, m[0])
		}
	}
	for _, re := range []*regexp.Regexp{javaFilesRe, javaUtilsRe} {
		for _, m := range re.FindAllStringIndex(f.code, -1) {
			if f.anyUp(f.callArgs(m[1] - 1)) {
				out = append(out, m[0])
			}
		}
	}
	return out
}
