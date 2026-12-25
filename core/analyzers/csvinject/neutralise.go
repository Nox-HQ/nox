package csvinject

import (
	"regexp"
	"strings"

	"github.com/nox-hq/nox/core/lexctx"
)

var (
	// optionRe is a CSV library's own protection, with the value it is given.
	optionRe    = regexp.MustCompile(`(?i)\w*escape_?formula(?:s|e)?\b["']?\s*(?:[:=]>?\s*|\(\s*)?(\w*)`)
	optionOnRe  = regexp.MustCompile(`InjectionOptions\s*\.\s*(?:Escape|Strip|Exception)|(?i:SanitizeForInjection)`)
	optionOffRe = regexp.MustCompile(`(?i)^(?:false|none|null|nil|0|no)$`)
	// defusedRe is a drop-in csv module that neutralises every cell.
	defusedRe = regexp.MustCompile(`(?m)^\s*(?:from|import)\s+defusedcsv\b`)

	// punctRe is a run of punctuation long enough to list the formula
	// characters: ("=", "+", "-", "@"), "=+-@", [=+\-@\t\r], (=|\+|-|@).
	punctRe = regexp.MustCompile(`(?:[^\w\n\\]|\\[a-z]?(?:\d\w)?){4,}`)
	// quotedRe is one of those characters on its own, as in c == '='.
	quotedRe   = regexp.MustCompile("[\"'`][=+@-][\"'`]")
	constantRe = regexp.MustCompile(`(\w+)\s*(?::[^=\n]{0,60})?=[^=]`)
	// carrierRe names a function that may pass cells on to a neutraliser.
	carrierRe = regexp.MustCompile(`(?i)csv|cell|row|sanit|escape|neutral|defus|safe|clean|quote|format|serial`)
	// functionValueRe follows a name that is given a function: cell = (v) => ...
	functionValueRe = regexp.MustCompile(`^\s*(?::[^=;{}]*)?=\s*(?:async\s*)?(?:function\b|(?:\([^()]*\)|\w+)\s*(?::[^=;{}]*)?=>)`)
)

// neutral reports whether fn neutralises what it writes: it tests for the
// characters itself, turns on the library's option, or uses a function or a
// constant that does.
func (f *file) neutral(fn span, safe *neutralisers) bool {
	whole := f.view[fn.start:min(fn.end, fn.start+maxBody)]
	return listsFormulaChars(whole) || optionOn(whole) || f.usesNeutraliser(fn, safe)
}

func optionOn(s string) bool {
	if optionOnRe.MatchString(s) {
		return true
	}
	for _, m := range optionRe.FindAllStringSubmatch(s, -1) {
		if !optionOffRe.MatchString(m[1]) {
			return true
		}
	}
	return false
}

func (f *file) usesNeutraliser(fn span, safe *neutralisers) bool {
	for _, m := range identRe.FindAllStringIndex(f.code[fn.body:min(fn.end, fn.body+maxBody)], -1) {
		name := f.code[fn.body+m[0] : fn.body+m[1]]
		if safe.clears(f, name, fn.body+m[0]) {
			return true
		}
	}
	return false
}

func listsFormulaChars(s string) bool { return len(formulaChars(s, 1)) > 0 }

// formulaChars returns where s tests for the characters that start a formula,
// at most limit places, or all of them when limit is negative.
func formulaChars(s string, limit int) []int {
	if !strings.Contains(s, "=") || !strings.Contains(s, "@") {
		return nil
	}
	var out []int
	for _, m := range punctRe.FindAllStringIndex(s, -1) {
		run := listed(s[m[0]:m[1]])
		// A password policy lists them too, among other symbols.
		if !strings.ContainsAny(run, "#%&*") && strings.Contains(run, "=") && strings.Contains(run, "+") && strings.Contains(run, "-") && strings.Contains(run, "@") {
			if out = append(out, m[0]); len(out) == limit {
				return out
			}
		}
	}
	// One at a time, in any order: c === '@' || c === '=' ...
	start, end, seen := -1, 0, 0
	for _, m := range quotedRe.FindAllStringIndex(s, -1) {
		if start < 0 || m[0]-end > 60 || strings.ContainsAny(s[end:m[0]], ";{}#%*") {
			start, seen = m[0], 0
		}
		end = m[1]
		seen |= 1 << strings.IndexByte("=+-@", s[m[0]+1])
		if seen == 1<<4-1 {
			if out = append(out, start); len(out) == limit {
				return out
			}
			start = -1
		}
	}
	return out
}

// listed is the part of run that lists formula characters: from the quote or
// bracket before the first of them to the last. The = of an assignment before
// any quote or bracket is not one.
func listed(run string) string {
	open := strings.IndexAny(run, `"'[(/`)
	if open < 0 {
		return ""
	}
	first := strings.IndexAny(run[open:], "=+-@")
	if first < 0 {
		return ""
	}
	return run[open+strings.LastIndexAny(run[open:open+first], `"'[(/`) : strings.LastIndexAny(run, "=+-@")+1]
}

// neutralisers is what the scan's files declare that neutralises a cell. A
// name means what the file that uses it declares; only a name it does not
// declare is looked for in other files, and there in the same language.
type neutralisers struct {
	functions map[nameKey]map[*file]bool
	sources   map[nameKey]map[string]bool // where they are declared, as sameSource
	constants map[nameKey]bool
}

type nameKey struct {
	lang lexctx.Lang
	name string
}

// keyOf is the name as other files see it. Java and Kotlin call each other.
func keyOf(f *file, name string) nameKey {
	if f.lang == lexctx.LangKotlin {
		return nameKey{lexctx.LangJava, name}
	}
	return nameKey{f.lang, name}
}

// commonNames are functions and methods of the languages themselves: a use in
// another file is far more likely one of those.
var commonNames = wordSet("format get set replace replaceAll sub gsub test match matches search find join split map filter reduce apply call toString valueOf " +
	"str repr escape quote encode decode trim strip append push add write print check validate parse read next value values includes contains startsWith startswith indexOf")

// clears reports whether local, as f uses it at at, neutralises.
func (s *neutralisers) clears(f *file, local string, at int) bool {
	receiver, method := f.receiver(at)
	name, from := local, f.wildcards
	brought, isImported := f.imports[local]
	switch {
	case method:
		if module, ok := f.imports[receiver]; ok {
			receiver = module.name
		}
		from = []string{receiver}
	case isImported:
		name, from = brought.name, []string{brought.from}
	}
	key := keyOf(f, name)
	if s.constants[key] {
		return true
	}
	files := s.functions[key]
	if files == nil {
		return false
	}
	known := false // the use says where the function comes from, and it does
	for _, source := range from {
		known = known || (source != "" && s.sources[key][sameSource(source)])
	}
	own := method && ownReceivers[receiver]
	switch {
	case known:
	case files[f]:
		if method && !own && commonNames[name] {
			return false // "{}".format(v) beside a function called format
		}
	case commonNames[name], name != local, f.declares(name):
		return false
	}
	if f.called(at, local) {
		return true
	}
	// A variable may have the name of another file's function.
	return (!method || own || known) && (known || files[f] || carrierRe.MatchString(name)) && f.passed(at, local)
}

// ownReceivers stand for the object or class itself.
var ownReceivers = map[string]bool{"this": true, "self": true, "Self": true, "static": true}

var receiverRe = regexp.MustCompile(`(\w*)\s*(?:\?\.|!\.|&\.|\.|->|::)\s*$`)

// receiver reports whether the name at at is a method, or a function of a
// module, and what it is called on.
func (f *file) receiver(at int) (receiver string, method bool) {
	m := receiverRe.FindStringSubmatch(f.code[max(0, at-80):at])
	if m == nil {
		return "", false
	}
	return m[1], true
}

// called reports whether the name at at is called.
func (f *file) called(at int, name string) bool { return strings.HasPrefix(f.after(at, name), "(") }

// passed reports whether the name at at is handed to a call that will call it:
// map(csvCell), map(Cells::cell).
func (f *file) passed(at int, name string) bool {
	after := f.after(at, name)
	before := strings.TrimRight(f.code[max(0, at-40):at], " \t\r\n")
	return (strings.HasPrefix(after, ")") || strings.HasPrefix(after, ",")) &&
		before != "" && strings.ContainsRune("(,:.", rune(before[len(before)-1]))
}

func (f *file) after(at int, name string) string {
	return strings.TrimLeft(f.code[at+len(name):min(len(f.code), at+len(name)+40)], " \t\r\n")
}

// declares reports whether this file has a function of that name.
func (f *file) declares(name string) bool {
	known, ok := f.declared[name]
	if !ok {
		_, known = f.declaration(name)
		for _, at := range f.idents[name] {
			if known {
				break
			}
			known = functionValueRe.MatchString(f.code[at+len(name) : min(len(f.code), at+len(name)+200)])
		}
		f.declared[name] = known
	}
	return known
}

// findNeutralisers names every function that tests for the formula
// characters, directly, through a constant, or by calling one that does.
func findNeutralisers(files []*file) *neutralisers {
	safe := &neutralisers{functions: map[nameKey]map[*file]bool{}, sources: map[nameKey]map[string]bool{}, constants: map[nameKey]bool{}}
	found := map[nameKey]bool{} // names whose uses are still to be followed
	add := func(f *file, fn span) {
		key := keyOf(f, fn.name)
		if safe.functions[key] == nil {
			safe.functions[key], safe.sources[key] = map[*file]bool{}, map[string]bool{}
		}
		if !safe.functions[key][f] {
			safe.functions[key][f], found[key] = true, true
		}
		for _, source := range f.sources(fn) {
			if source = sameSource(source); !safe.sources[key][source] {
				safe.sources[key][source], found[key] = true, true
			}
		}
	}
	for _, f := range files {
		for _, i := range formulaChars(f.view, -1) {
			if fn := f.functionAt(i); fn.name != "" {
				add(f, fn)
			} else if fn.top { // a variable of an unnamed handler says nothing outside it
				if m := constantRe.FindStringSubmatch(f.view[strings.LastIndexByte(f.view[:i], '\n')+1 : lineEnd(f.view, i)]); len(m) == 2 {
					safe.constants[keyOf(f, m[1])] = true
					found[keyOf(f, m[1])] = true
				}
			}
		}
	}
	for len(found) > 0 {
		follow := found
		found = map[nameKey]bool{}
		for _, f := range files {
			for key := range follow {
				if key == keyOf(f, key.name) {
					f.follow(key.name, safe, add)
				}
			}
		}
	}
	return safe
}

// follow adds the functions of f that pass cells on to the neutraliser name.
func (f *file) follow(name string, safe *neutralisers, add func(*file, span)) {
	for _, local := range append([]string{name}, f.aliases[name]...) {
		for _, at := range f.idents[local] {
			if fn := f.functionAt(at); carrierRe.MatchString(fn.name) && at >= fn.body && safe.clears(f, local, at) {
				add(f, fn)
			}
		}
	}
}
