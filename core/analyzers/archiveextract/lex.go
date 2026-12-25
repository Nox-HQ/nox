package archiveextract

import (
	"regexp"
	"strings"

	"github.com/nox-hq/nox/core/findings"
	"github.com/nox-hq/nox/core/lexctx"
	"github.com/nox-hq/nox/core/source"
	"github.com/nox-hq/nox/core/srcfile"
)

// sink is a call that writes at a path. head matches up to and including the
// call's opening parenthesis. When receiver is set, head's first group is the
// value the call writes at (out.mkdirs()); otherwise any argument naming a
// derived path makes it a write. mode, when set, must match the argument
// text (Python's open is a write only with a w, a or x mode).
type sink struct {
	head     *regexp.Regexp
	receiver bool
	mode     *regexp.Regexp
}

// lexSpec is one language's reading of archive extraction.
type lexSpec struct {
	// trigger: the file uses an archive library. Nothing else is read.
	trigger *regexp.Regexp
	// entries capture, in group 1, a variable holding an archive entry.
	entries []*regexp.Regexp
	// names capture, in group 1, a variable holding an entry's name.
	names []*regexp.Regexp
	// nameOf is the entry's name read from entry variable v, as a regexp.
	nameOf func(v string) string
	sinks  []sink
	// textual: a containment check on the path's text.
	textual *regexp.Regexp
	// resolving: a check on the resolved path (canonical or real path),
	// which a created link does not get past.
	resolving *regexp.Regexp
	// linkers create a link from the archive.
	linkers *regexp.Regexp
	// base reduces a name to its last element.
	base *regexp.Regexp
	// extra reports a library call that extracts a whole archive unsafely.
	extra func(text string, inCode func(int) bool) []int
}

// assignment is a variable given a value: `x = …`, `const x = …`,
// `File x = …`, `val x: T = …`, `$x = …`. The value runs to the end of the
// line.
var assignment = regexp.MustCompile(`(\$?\b[A-Za-z_]\w*)\s*(?::\s*[\w.<>\[\]?, ]+?\s*)?=\s*([^=>~\n][^\n]*)`)

func memberOf(fields string) func(string) string {
	return func(v string) string { return varRe(v) + `\s*\.\s*(?:` + fields + `)` }
}

// varRe matches variable v as a whole token.
func varRe(v string) string {
	return `(?:^|[^\w$])` + srcfile.Quote(v) + `\b`
}

var specs = map[lexctx.Lang]*lexSpec{
	lexctx.LangPython: {
		trigger: regexp.MustCompile(`\b(?:tarfile|zipfile)\b`),
		entries: []*regexp.Regexp{regexp.MustCompile(`\bfor\s+(\w+)\s+in\s+[\w.]+\.(?:getmembers|infolist)\(\)`)},
		names:   []*regexp.Regexp{regexp.MustCompile(`\bfor\s+(\w+)\s+in\s+[\w.]+\.(?:namelist|getnames)\(\)`)},
		nameOf:  memberOf(`name\b|filename\b|path\b`),
		sinks: []sink{
			{head: regexp.MustCompile(`\bopen\s*\(`), mode: regexp.MustCompile(`["'][wax]b?\+?["']|mode\s*=\s*["'][wax]`)},
			{head: regexp.MustCompile(`\bos\.(?:makedirs|mkdir|symlink|link|rename|replace)\s*\(`)},
			{head: regexp.MustCompile(`\bshutil\.(?:copyfile|copy2?|move)\s*\(`)},
		},
		textual:   regexp.MustCompile(`\.startswith\s*\(|\bcommonpath\b|\bcommonprefix\b|\bis_relative_to\b|\brelpath\b|["']\.\.["']`),
		resolving: regexp.MustCompile(`\brealpath\s*\(|\.resolve\s*\(`),
		linkers:   regexp.MustCompile(`\bos\.(?:symlink|link)\s*\(|\.makelink\s*\(`),
		base:      regexp.MustCompile(`\bbasename\s*\(`),
		extra:     pythonExtractAll,
	},
	lexctx.LangJava:       javaSpec,
	lexctx.LangKotlin:     javaSpec,
	lexctx.LangJavaScript: jsSpec,
	lexctx.LangCSharp: {
		trigger: regexp.MustCompile(`System\.IO\.Compression|\bZipArchive\b|\bTarReader\b|SharpCompress|ICSharpCode\.SharpZipLib`),
		entries: []*regexp.Regexp{
			regexp.MustCompile(`\b(?:ZipArchiveEntry|TarEntry|IArchiveEntry|ZipEntry)\s+(\w+)\b`),
			regexp.MustCompile(`\bforeach\s*\(\s*var\s+(\w+)\s+in\s+[\w.]+\.Entries\b`),
		},
		// Name is the last segment only; FullName and Key are the path.
		nameOf: memberOf(`FullName\b|Key\b`),
		sinks: []sink{
			{head: regexp.MustCompile(`\.ExtractToFile\s*\(`)},
			{head: regexp.MustCompile(`\bFile\.(?:Create|WriteAllBytes|WriteAllText|OpenWrite|Open|Move|Copy|CreateSymbolicLink)\s*\(`)},
			{head: regexp.MustCompile(`\bDirectory\.(?:CreateDirectory|CreateSymbolicLink)\s*\(`)},
			{head: regexp.MustCompile(`\bnew\s+FileStream\s*\(`)},
		},
		textual:   regexp.MustCompile(`\.StartsWith\s*\(|"\.\."`),
		resolving: regexp.MustCompile(`\bResolveLinkTarget\b`),
		linkers:   regexp.MustCompile(`\bCreateSymbolicLink\s*\(|\bCreateHardLink\s*\(`),
		base:      regexp.MustCompile(`\bPath\.GetFileName\s*\(`),
	},
	lexctx.LangPHP: {
		trigger: regexp.MustCompile(`\bZipArchive\b|\bPharData\b|\bArchive_Tar\b`),
		names: []*regexp.Regexp{
			regexp.MustCompile(`(\$\w+)\s*=\s*\$\w+->getNameIndex\s*\(`),
			regexp.MustCompile(`(\$\w+)\s*=\s*\$\w+->statIndex\s*\([^)]*\)\s*\[\s*['"]name['"]\s*\]`),
		},
		sinks: []sink{
			{head: regexp.MustCompile(`\b(?:file_put_contents|fopen|mkdir|copy|rename|symlink|link|touch)\s*\(`)},
		},
		textual:   regexp.MustCompile(`['"]\.\.['"]|\bstr_starts_with\s*\(|\bstrncmp\s*\(|\bstrpos\s*\(`),
		resolving: regexp.MustCompile(`\brealpath\s*\(`),
		linkers:   regexp.MustCompile(`\bsymlink\s*\(|\blink\s*\(`),
		base:      regexp.MustCompile(`\bbasename\s*\(`),
	},
	lexctx.LangRuby: {
		trigger: regexp.MustCompile(`require\s*\(?\s*['"](?:zip|rubygems/package|minitar|archive/tar/minitar)['"]|\bZip::File\b|\bGem::Package::TarReader\b|\bMinitar\b`),
		entries: []*regexp.Regexp{regexp.MustCompile(`\.each(?:_entry)?\s*(?:do\s*|\{\s*)\|\s*(\w+)\s*\|`)},
		nameOf:  memberOf(`full_name\b|name\b`),
		sinks: []sink{
			{head: regexp.MustCompile(`\bFile\.open\s*\(`), mode: regexp.MustCompile(`["'][wa]b?\+?["']`)},
			{head: regexp.MustCompile(`\bFile\.(?:write|binwrite|symlink|link|rename)\s*\(`)},
			{head: regexp.MustCompile(`\bFileUtils\.(?:mkdir_p|mkdir|cp|mv|ln_s|ln)\s*\(`)},
			{head: regexp.MustCompile(`\bDir\.mkdir\s*\(`)},
			{head: regexp.MustCompile(`\.extract\s*\(`)},
		},
		textual:   regexp.MustCompile(`\bstart_with\?\s*\(|['"]\.\.['"]`),
		resolving: regexp.MustCompile(`\brealpath\b`),
		linkers:   regexp.MustCompile(`\bFile\.(?:symlink|link)\s*\(|\bFileUtils\.ln(?:_s)?\s*\(`),
		base:      regexp.MustCompile(`\bFile\.basename\s*\(`),
	},
}

var javaSpec = &lexSpec{
	trigger: regexp.MustCompile(`java\.util\.zip|java\.util\.jar|commons\.compress|\b(?:ZipEntry|JarEntry|TarArchiveEntry|ZipArchiveEntry)\b`),
	entries: []*regexp.Regexp{
		regexp.MustCompile(`\b(?:ZipEntry|JarEntry|TarArchiveEntry|ArchiveEntry|ZipArchiveEntry)\s+(\w+)\b`),
		regexp.MustCompile(`\b(\w+)\s*=\s*\w+\s*\.\s*(?:nextEntry|nextTarEntry|getNextEntry\s*\(\s*\)|getNextTarEntry\s*\(\s*\))`),
	},
	nameOf: memberOf(`getName\s*\(\s*\)|name\b`),
	sinks: []sink{
		{head: regexp.MustCompile(`\b(?:new\s+)?(?:FileOutputStream|FileWriter|RandomAccessFile)\s*\(`)},
		{head: regexp.MustCompile(`\bFiles\s*\.\s*(?:copy|write|writeString|newOutputStream|newBufferedWriter|createDirectories|createDirectory|createFile|move|createSymbolicLink|createLink)\s*\(`)},
		{head: regexp.MustCompile(`\b(\w+)\s*\.\s*(?:mkdirs|mkdir|createNewFile|outputStream|writeBytes|writeText|bufferedWriter)\s*\(`), receiver: true},
	},
	textual:   regexp.MustCompile(`\.startsWith\s*\(|\.normalize\s*\(|"\.\."`),
	resolving: regexp.MustCompile(`\bgetCanonical(?:Path|File)\b|\bcanonicalPath\b|\bcanonicalFile\b|\btoRealPath\b`),
	linkers:   regexp.MustCompile(`\bcreateSymbolicLink\s*\(|\bcreateLink\s*\(`),
	base:      regexp.MustCompile(`\bgetFileName\s*\(|\bnew\s+File\s*\([^,()]*\)\s*\.\s*getName\s*\(`),
}

var jsSpec = &lexSpec{
	trigger: regexp.MustCompile(`['"](?:unzipper|yauzl|adm-zip|tar-stream|node-stream-zip|unzip-stream)['"]`),
	entries: []*regexp.Regexp{
		regexp.MustCompile(`\.on\s*\(\s*['"]entry['"]\s*,\s*(?:async\s*)?(?:function\s*\w*\s*)?\(?\s*(\w+)`),
		regexp.MustCompile(`\bfor\s*\(\s*(?:const|let|var)\s+(\w+)\s+of\s+[\w.]+\.getEntries\s*\(\s*\)`),
		regexp.MustCompile(`\.getEntries\s*\(\s*\)\s*\.\s*forEach\s*\(\s*(?:async\s*)?\(?\s*(\w+)`),
	},
	nameOf: memberOf(`path\b|fileName\b|entryName\b|name\b`),
	sinks: []sink{
		{head: regexp.MustCompile(`\b(?:fs\w*\s*\.\s*(?:promises\s*\.\s*)?)?(?:createWriteStream|writeFile|writeFileSync|mkdir|mkdirSync|symlink|symlinkSync|link|linkSync|rename|renameSync|copyFile|copyFileSync|outputFile|outputFileSync)\s*\(`)},
	},
	textual:   regexp.MustCompile(`\.startsWith\s*\(|\bpath\s*\.\s*relative\s*\(|['"]\.\.['"]`),
	resolving: regexp.MustCompile(`\brealpath(?:Sync)?\s*\(`),
	linkers:   regexp.MustCompile(`\b(?:symlink|symlinkSync|link|linkSync)\s*\(`),
	base:      regexp.MustCompile(`\bbasename\s*\(`),
}

// pythonTarOpen binds a variable to an open tar archive.
var pythonTarOpen = regexp.MustCompile(`(?:\b(\w+)\s*=\s*tarfile\.(?:open|TarFile)\s*\(|\bwith\s+tarfile\.(?:open|TarFile)\s*\([^\n]*?\)\s+as\s+(\w+))`)

var pythonExtractCall = regexp.MustCompile(`(?:\b(\w+)|tarfile\.open\s*\([^()\n]*\))\s*\.\s*extract(?:all)?\s*\(`)

// pythonExtractAll reports tarfile's extract and extractall without a filter,
// or with the filter that trusts the archive: they create the archive's links
// and follow its names as given. zipfile's extractall drops absolute and ".."
// components itself, so it is not reported.
func pythonExtractAll(text string, inCode func(int) bool) []int {
	tars := map[string]bool{}
	for _, m := range pythonTarOpen.FindAllStringSubmatch(text, -1) {
		for _, g := range m[1:] {
			if g != "" {
				tars[g] = true
			}
		}
	}
	var out []int
	for _, m := range pythonExtractCall.FindAllStringSubmatchIndex(text, -1) {
		if !inCode(m[0]) {
			continue
		}
		if m[2] >= 0 && !tars[text[m[2]:m[3]]] {
			continue
		}
		args := callArgs(text, m[1]-1)
		if strings.Contains(args, "filter") && !strings.Contains(args, "fully_trusted") {
			continue
		}
		out = append(out, m[0])
	}
	return out
}

// callArgs returns the text between the parenthesis at open and its match.
func callArgs(text string, open int) string {
	depth := 0
	var quote byte
	for i := open; i < len(text); i++ {
		c := text[i]
		if quote != 0 {
			switch c {
			case '\\':
				i++
			case quote:
				quote = 0
			}
			continue
		}
		switch c {
		case '"', '\'', '`':
			quote = c
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			depth--
			if depth == 0 {
				return text[open+1 : i]
			}
		}
	}
	return text[open+1:]
}

// ScanFile reports archive extraction in one source file of a language other
// than Go, read lexically.
func ScanFile(path string, lang lexctx.Lang, content []byte) []findings.Finding {
	spec := specs[lang]
	if spec == nil || source.IsTestPath(path) || !spec.trigger.Match(content) {
		return nil
	}
	text := string(content)
	mask := lexctx.MaskNonCode(lang, content)
	inCode := func(at int) bool { return at < len(mask) && mask[at] == content[at] }

	var sinkAt []int
	if spec.extra != nil {
		sinkAt = spec.extra(text, inCode)
	}
	for _, sd := range seeds(spec, lang, text, mask, inCode) {
		sinkAt = append(sinkAt, sd.writes(spec, text, inCode)...)
	}
	if len(sinkAt) == 0 {
		return nil
	}
	first := sinkAt[0]
	for _, at := range sinkAt {
		first = min(first, at)
	}
	rule, msg, cwe := RuleNoContainment, msgNoContainment, "CWE-22"
	code := string(mask)
	switch {
	case spec.resolving.MatchString(code):
		return nil
	case !spec.textual.MatchString(text):
	case spec.linkers.MatchString(code):
		rule, msg, cwe = RuleTextualWithLinks, msgTextualWithLinks, "CWE-59"
	default:
		return nil
	}
	line := lexctx.LineForOffset(content, first)
	return []findings.Finding{newFinding(rule, msg, cwe, path, line, lang.String())}
}

// leadCall is the call a value starts with: its callee and the offset of
// its opening parenthesis.
var leadCall = regexp.MustCompile(`^\s*(?:new\s+|await\s+)?([A-Za-z_$][\w.$]*(?:->\w+)?)\s*\(`)

// pathBuilders are the standard ways each language builds a path from
// pieces. A value built with one of them is the pieces joined, no more.
var pathBuilders = regexp.MustCompile(`^(?:os\.path\.\w+|posixpath\.\w+|ntpath\.\w+|pathlib\.\w+|Pure\w*Path|Path|str|File|Paths\.get|Path\.\w+|String\.format|path\.\w+|join|resolve|File\.\w+|sprintf|implode|\w+\.(?:resolve|join|joinpath|normalize|toPath|concat|format))$`)

// declares finds a function or method declared in this file under a name.
func declares(text, name string) bool {
	short := name[strings.LastIndexAny(name, ".>")+1:]
	re := regexp.MustCompile(`\b(?:def|function|func|fun|sub)\s+` + srcfile.Quote(short) + `\b|\b` + srcfile.Quote(short) + `\s*\([^;{}()]*\)\s*(?:throws\s+[\w.,\s]+)?\{`)
	return re.MatchString(text)
}

// unseenCall reports whether value starts with a call nox cannot read from
// this file, given two or more arguments: a helper imported from elsewhere
// (safe_join(dst, name)) may confine the path it returns, so its result is
// not treated as an unchecked path. The cost: a helper elsewhere that joins
// without checking goes unreported.
func unseenCall(text, value string) bool {
	m := leadCall.FindStringSubmatchIndex(value)
	if m == nil {
		return false
	}
	callee := value[m[2]:m[3]]
	if pathBuilders.MatchString(callee) || declares(text, callee) {
		return false
	}
	args := callArgs(value, m[1]-1)
	return topLevelArgs(args) >= 2
}

// topLevelArgs counts the arguments in an argument list.
func topLevelArgs(args string) int {
	if strings.TrimSpace(args) == "" {
		return 0
	}
	n, depth := 1, 0
	var quote byte
	for i := 0; i < len(args); i++ {
		c := args[i]
		if quote != 0 {
			switch c {
			case '\\':
				i++
			case quote:
				quote = 0
			}
			continue
		}
		switch c {
		case '"', '\'', '`':
			quote = c
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			depth--
		case ',':
			if depth == 0 {
				n++
			}
		}
	}
	return n
}

// seed is one entry (or entry-name) variable and the block it lives in:
// what is derived from it, and the writes that use it, are read only there.
// A name variable is a local, so the same identifier in another function is
// another variable.
type seed struct {
	re         string // the entry's name, as a regexp
	start, end int
}

// indentScoped languages end a block where the indentation drops.
var indentScoped = map[lexctx.Lang]bool{lexctx.LangPython: true, lexctx.LangRuby: true}

// seeds returns every entry and entry-name variable the file declares.
func seeds(spec *lexSpec, lang lexctx.Lang, text string, mask []byte, inCode func(int) bool) []seed {
	var out []seed
	add := func(re string, at int) {
		out = append(out, seed{re: re, start: at, end: blockEnd(lang, text, mask, at)})
	}
	for _, re := range spec.entries {
		for _, m := range re.FindAllStringSubmatchIndex(text, -1) {
			if inCode(m[2]) && spec.nameOf != nil {
				add(spec.nameOf(text[m[2]:m[3]]), m[0])
			}
		}
	}
	for _, re := range spec.names {
		for _, m := range re.FindAllStringSubmatchIndex(text, -1) {
			if inCode(m[2]) {
				add(varRe(text[m[2]:m[3]]), m[0])
			}
		}
	}
	return out
}

// blockEnd is the end of the block that holds offset at: the brace closing
// it, or in Python and Ruby the first line indented less than at's line.
func blockEnd(lang lexctx.Lang, text string, mask []byte, at int) int {
	if indentScoped[lang] {
		lineStart := strings.LastIndexByte(text[:at], '\n') + 1
		ind := indentOf(text[lineStart:])
		for i := strings.IndexByte(text[at:], '\n'); i >= 0; {
			next := at + i + 1
			line := text[next:]
			if nl := strings.IndexByte(line, '\n'); nl >= 0 {
				line = line[:nl]
			}
			if strings.TrimSpace(line) != "" && indentOf(line) < ind {
				return next
			}
			at = next
			i = strings.IndexByte(text[at:], '\n')
		}
		return len(text)
	}
	depth := 0
	for i := at; i < len(mask); i++ {
		switch mask[i] {
		case '{':
			depth++
		case '}':
			depth--
			if depth < 0 {
				return i
			}
		}
	}
	return len(text)
}

func indentOf(line string) int {
	n := 0
	for n < len(line) && (line[n] == ' ' || line[n] == '\t') {
		n++
	}
	return n
}

// writes returns the offsets of the calls in the seed's block that write at
// a path derived from its entry's name.
func (sd seed) writes(spec *lexSpec, text string, inCode func(int) bool) []int {
	in := func(at int) bool { return at >= sd.start && at < sd.end && inCode(at) }
	vars := map[string]bool{}
	build := func() *regexp.Regexp {
		all := []string{sd.re}
		for v := range vars {
			all = append(all, varRe(v))
		}
		return regexp.MustCompile(strings.Join(all, "|"))
	}
	path := build()
	for changed := true; changed; {
		changed = false
		for _, m := range assignment.FindAllStringSubmatchIndex(text, -1) {
			lhs, rhs := text[m[2]:m[3]], text[m[4]:m[5]]
			if vars[lhs] || !in(m[2]) || !path.MatchString(rhs) || spec.base.MatchString(rhs) || unseenCall(text, rhs) {
				continue
			}
			vars[lhs] = true
			changed = true
		}
		if changed {
			path = build()
		}
	}
	var out []int
	for _, s := range spec.sinks {
		for _, m := range s.head.FindAllStringSubmatchIndex(text, -1) {
			if !in(m[0]) {
				continue
			}
			args := callArgs(text, m[1]-1)
			if s.mode != nil && !s.mode.MatchString(args) {
				continue
			}
			target := args
			if s.receiver {
				target = text[m[2]:m[3]]
			}
			if path.MatchString(target) && !spec.base.MatchString(target) {
				out = append(out, m[0])
			}
		}
	}
	return out
}

const (
	msgNoContainment    = "Archive entry written to a path built from its name with no check that the path stays inside the destination"
	msgTextualWithLinks = "Archive extraction confines entry paths by their text while also creating links from the archive"
)
