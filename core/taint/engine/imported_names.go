package engine

import (
	"maps"
	"regexp"
	"slices"
	"strings"

	"github.com/nox-hq/nox/core/lexctx"
	"github.com/nox-hq/nox/core/taint"
)

// A name from an import stands for what it names inside an argument too (#1617):
//
//	import sys as s
//	os.system(s.argv[1])
//
// This table recognizes sources. The stricter proof for shell quoting is in argument_quote.go.
//
// A statement's own calls are resolved when it is read (applyImportAliases). What stands in
// an argument is read again from its text, so the engine needs the names there.

// requestModules hold the request of a framework, which the catalog names without them.
var requestModules = map[string][]string{
	"python": {"flask", "quart", "bottle"},
}

// attachImported gives each function the names of the file's imports that mean the same in
// it: not one that the function or the file gives another value, or a function of the file.
func attachImported(units []taint.Unit, lang lexctx.Lang, content []byte) {
	attachOwnNumbers(units, lang, content)
	if lang == lexctx.LangRuby {
		attachRailsRequire(units, content)
		attachRubyNumbers(units, content)
	}
	read := pythonAliases
	switch lang {
	case lexctx.LangPython:
	case lexctx.LangJavaScript:
		read = javascriptAliases
	default:
		return
	}
	lines, code := codeLines(lang, content)
	names := read(inABlock.ReplaceAll([]byte(strings.Join(lines, "\n")), nil))
	maps.DeleteFunc(names, func(name, stands string) bool { return stands == name })
	if len(names) == 0 {
		return
	}
	// A name that anything else in the file may give stands for none, and all stays as it was
	// without it: a function that imports something else by it, for one.
	for i, line := range code {
		imports := bindsNames.MatchString(line) && !jsPromisify.MatchString(lines[i])
		if !imports { // with open(path) as f
			for _, m := range namedAs.FindAllStringSubmatch(line, -1) {
				delete(names, m[1])
			}
			continue
		}
		for name, stands := range read([]byte(strings.TrimSpace(lines[i]))) {
			if names[name] != stands {
				delete(names, name)
			}
		}
	}
	file := boundOnOneLine(lang, content)
	for i := range units {
		file[units[i].FuncName] = true
		if units[i].FuncName == "" {
			boundIn(&units[i], names, file)
		}
	}
	maps.DeleteFunc(names, func(name, _ string) bool { return file[name] })
	for i := range units {
		own := map[string]bool{}
		boundIn(&units[i], names, own)
		maps.DeleteFunc(own, func(name string, _ bool) bool { return names[name] == "" })
		units[i].Imported, units[i].Rebound = names, own
	}
}

// codeLines are the lines of a file that begin with code, since an import in a text is none,
// and the same with texts and comments blanked.
func codeLines(lang lexctx.Lang, content []byte) (lines, code []string) {
	code = strings.Split(blanked(content, lexctx.Classify(lang, content), true), "\n")
	lines = strings.Split(string(content), "\n")
	for i := range lines {
		if strings.TrimSpace(code[i]) == "" {
			lines[i] = ""
		}
	}
	return lines, code
}

var (
	// const q = require('shell-quote') and const run = promisify(exec) are imports too.
	jsNotSet = regexp.MustCompile(`^(?:require|(?:[\w$]+\.)?promisify)\(`)
	// Parameters whose function goes on in the same line: it is no unit of its own.
	jsInline = regexp.MustCompile(`(\b(?:if|while|for|switch|with)\s*)?(?:\(([^()]*)\)\s*(?:=>\s*[^\s{]|(?:=>\s*)?\{[ \t]*\S)|([\w$]+)\s*=>\s*(?:[^\s{]|\{[ \t]*\S))`)
	pyInline = regexp.MustCompile(`()\blambda\b([^:\n]*):|\bfor\b([^\n]*?)\bin\b`)
	// Lines inside a block: an import there gives its name to that block only.
	inABlock = regexp.MustCompile(`(?m)^[ \t].*$`)
	// Lines that import, and "name as other" in one that goes on.
	bindsNames = regexp.MustCompile(`\bimport\b|\brequire\s*\(|^\s*(?:[\w.]+(?:\s+as\s+\w+)?\s*,\s*)*[\w.]+\s+as\s+\w`)
	namedAs    = regexp.MustCompile(`\bas\s+(\w+)`)
	aName      = regexp.MustCompile(`[A-Za-z_$][\w$]*`)
)

// boundOnOneLine returns the names that a function or a loop inside one line gives a meaning
// of its own. In doubt they stand for no import in the whole file.
func boundOnOneLine(lang lexctx.Lang, content []byte) map[string]bool {
	inline := jsInline
	if lang == lexctx.LangPython {
		inline = pyInline
	}
	names := map[string]bool{}
	for _, m := range inline.FindAllStringSubmatch(blanked(content, lexctx.Classify(lang, content), true), -1) {
		if m[1] != "" {
			continue // if (p) { … }
		}
		for _, name := range aName.FindAllString(m[2]+" "+m[3], -1) {
			names[name] = true
		}
	}
	return names
}

// boundIn notes the names that a function gives a value, other than by an import.
func boundIn(u *taint.Unit, imports map[string]string, names map[string]bool) {
	for _, p := range u.Params {
		names[p] = true
	}
	for i := range u.Stmts {
		st := &u.Stmts[i]
		if st.Assigns == "" || jsNotSet.MatchString(st.Expr) {
			continue
		}
		// const s = require('process') is read as s = process.
		if from := imports[st.Assigns]; st.Expr == "" || from != st.Expr && !strings.HasPrefix(from, st.Expr+".") {
			names[st.Assigns] = true
		}
	}
}

// meant is what a chain stands for if it begins with a name from an import, else "".
func (e *StructuralEngine) meant(chain string) string {
	if len(e.imported) == 0 {
		return ""
	}
	if head, _, _ := strings.Cut(chain, "."); e.rebound[head] {
		return ""
	}
	return expandChain(chain, aliasTable{names: e.imported, sep: "."})
}

// sourceCalled is sourceForChain for a call inside an argument.
func (e *StructuralEngine) sourceCalled(lang, callee string) (taint.Source, bool) {
	if s, ok := e.sourceForChain(lang, callee); ok {
		return s, true
	}
	return e.importedSource(lang, callee)
}

// importedSource is the source that a name from an import stands for. Its module has to be
// the one the catalog means: another one may have a function of the same name.
func (e *StructuralEngine) importedSource(lang, chain string) (taint.Source, bool) {
	name := e.meant(chain)
	if name == "" {
		return taint.Source{}, false
	}
	s, ok := e.sourceForChain(lang, name)
	if !ok {
		return s, false
	}
	module, _, _ := strings.Cut("."+name+".", "."+s.Call+".")
	module = strings.TrimPrefix(module, ".")
	return s, module == "" || slices.Contains(requestModules[lang], module) || slices.Contains(functionNames[lang][s.Call], module)
}
