package shellcmd

import (
	"bytes"
	"regexp"
	"slices"
	"sort"

	"github.com/nox-hq/nox/core/internal/workcount"
	"github.com/nox-hq/nox/core/lexctx"
)

// optionsReach is how far above a call its options are looked for.
const optionsReach = 4000

// optionSets are the objects and dicts that a file keeps in variables. They are read once,
// at the first call that names one, and each is judged once.
type optionSets struct {
	lang   lexctx.Lang
	mask   []byte
	text   string
	sets   map[string][]*optionSet // by variable, in the order of the file
	params map[string][]*function  // by parameter, in the order of the file
}

// optionSet is what one assignment gives a variable.
type optionSet struct {
	from, at int // the variable, and what follows the equals sign
	judged   bool
	end      int  // of the object or dict; -1 if it is none
	on, says bool // the shell is on; there is a word about it at all
}

// function is where a function begins, where its body does, and where that ends: 0 until
// a call asks.
type function struct{ from, body, end int }

// bodyEnd is where the body of f ends. One that is longer than optionsReach has no end here.
func (o *optionSets) bodyEnd(f *function) int {
	if f.end == 0 {
		if o.lang == lexctx.LangPython {
			f.end = o.pyBodyEnd(f)
		} else {
			f.end = o.jsBodyEnd(f)
		}
	}
	return f.end
}

// jsBodyEnd: the closing brace, or without braces the end of the expression.
func (o *optionSets) jsBodyEnd(f *function) int {
	limit := min(len(o.mask), f.body+optionsReach)
	at := f.body + len(o.mask[f.body:limit]) - len(bytes.TrimLeft(o.mask[f.body:limit], " \t\r\n"))
	if at < limit && o.mask[at] == '{' {
		if end := matchClose(o.mask, at); end >= 0 {
			return end
		}
		return len(o.mask)
	}
	depth := 0
	for i := at; i < limit; i++ {
		switch c := o.mask[i]; {
		case bytes.IndexByte([]byte("([{"), c) >= 0:
			depth++
		case bytes.IndexByte([]byte(")]}"), c) >= 0:
			depth--
			if depth < 0 {
				return i
			}
		case depth == 0 && (c == ';' || c == ','):
			return i
		case depth == 0 && c == '\n':
			// A line that begins like this goes on with the one above.
			if next := bytes.TrimLeft(o.mask[i:limit], " \t\r\n"); len(next) == 0 || bytes.IndexByte([]byte(".?:+&|"), next[0]) < 0 {
				return i
			}
		}
	}
	return len(o.mask)
}

// pyBodyEnd: the first line that is indented no more than the line of the def.
func (o *optionSets) pyBodyEnd(f *function) int {
	head := o.mask[bytes.LastIndexByte(o.mask[:f.from], '\n')+1 : f.from] // with async, if it is there
	indent := len(head) - len(bytes.TrimLeft(head, " \t"))
	limit := min(len(o.mask), f.body+optionsReach)
	for i := f.body; i < limit; {
		n := bytes.IndexByte(o.mask[i:limit], '\n')
		if n < 0 {
			break
		}
		i += n + 1
		line := o.mask[i:limit]
		text := bytes.TrimLeft(line, " \t")
		if len(text) > 0 && text[0] != '\n' && text[0] != '\r' && len(line)-len(text) <= indent {
			return i
		}
	}
	return len(o.mask)
}

var pyDef = regexp.MustCompile(`\bdef\s+\w+\s*\(`)

// lookup is the object or dict that name was last set to above at, or nil. A parameter of
// that name, in a function that begins in between, hides it.
func (o *optionSets) lookup(name string, at int) *optionSet {
	if o.sets == nil {
		o.read()
	}
	all := o.sets[name]
	i := sort.Search(len(all), func(i int) bool { return all[i].at > at })
	if i == 0 || all[i-1].from < at-optionsReach {
		return nil
	}
	set, params := all[i-1], o.params[name]
	// No more than fit in optionsReach.
	for p := sort.Search(len(params), func(i int) bool { return params[i].from >= set.at }); p < len(params) && params[p].body <= at; p++ {
		if at < o.bodyEnd(params[p]) {
			return nil
		}
	}
	o.judge(set)
	if set.end < 0 || set.end > at {
		return nil
	}
	return set
}

// judge reads the object of an assignment. What it spreads was set above it, so this
// comes to an end also for `options = { ...options, shell: true }`.
func (o *optionSets) judge(set *optionSet) {
	if set.judged {
		return
	}
	set.judged, set.end = true, -1
	rest := o.mask[set.at:min(len(o.mask), set.at+optionsReach)]
	value := set.at + len(rest) - len(bytes.TrimLeft(rest, " \t\r\n"))
	open := value
	if bytes.HasPrefix(o.mask[value:], []byte("dict(")) {
		open += len("dict")
	} else if !bytes.HasPrefix(o.mask[value:], []byte("{")) {
		return
	}
	if set.end = matchClose(o.mask, open); set.end < 0 {
		return
	}
	from := options{o.lang, o, set.from}
	if literal := o.text[value : set.end+1]; o.lang == lexctx.LangPython {
		set.on, set.says = from.pyDict(literal)
	} else {
		set.on, set.says = from.jsObject(literal)
	}
}

func (o *optionSets) read() {
	workcount.Add(workcount.Rescan, len(o.mask))
	o.sets, o.params = map[string][]*optionSet{}, map[string][]*function{}
	for i, c := range o.mask {
		if c != '=' || i+1 < len(o.mask) && (o.mask[i+1] == '=' || o.mask[i+1] == '>') {
			continue
		}
		// `options =`, and with its type, `options: SpawnOptions =`.
		for k := i; k == i || k >= 0 && !bytes.ContainsRune([]byte("=\n;,()"), rune(o.mask[k])); k-- {
			if k < i && o.mask[k] != ':' {
				continue
			}
			end := len(bytes.TrimRight(o.mask[:k], " \t\r\n"))
			if from := wordStart(o.mask, end); from < end && (from == 0 || o.mask[from-1] != '.') {
				name := string(o.mask[from:end])
				o.sets[name] = append(o.sets[name], &optionSet{from: from, at: i + 1})
			}
		}
	}
	if o.lang == lexctx.LangPython {
		for _, m := range pyDef.FindAllIndex(o.mask, -1) {
			if n := bytes.IndexAny(o.mask[m[1]:], "()"); n >= 0 {
				// The body begins behind the parameters' closing bracket.
				o.addParams(function{from: m[0], body: m[1] + n + 1}, m[1], m[1]+n)
			}
		}
		return
	}
	open := -1
	for i, c := range o.mask {
		switch c {
		case '(':
			open = i
		case ')':
			if open >= 0 {
				if body := o.bodyOf(open, i); body >= 0 {
					o.addParams(function{from: open, body: body}, open+1, i)
				}
			}
			open = -1
		}
	}
}

// notFunctions stand before a parenthesis with a brace behind it, too.
var notFunctions = []string{"if", "for", "while", "switch", "with"}

// bodyOf is where the body begins if the parentheses hold the parameters of a function,
// or -1: `(a) =>`, `f(a) {`, and with a type for the result, `f(a): void {`.
func (o *optionSets) bodyOf(open, end int) int {
	before := len(bytes.TrimRight(o.mask[:open], " \t\r\n"))
	if slices.Contains(notFunctions, string(o.mask[wordStart(o.mask, before):before])) {
		return -1
	}
	rest := bytes.TrimLeft(o.mask[end+1:], " \t\r\n")
	if bytes.HasPrefix(rest, []byte(":")) {
		n := bytes.IndexAny(rest, "={;,()\n")
		if n < 0 {
			return -1
		}
		rest = rest[n:]
	}
	body := len(o.mask) - len(rest)
	switch {
	case bytes.HasPrefix(rest, []byte("{")):
		return body
	case bytes.HasPrefix(rest, []byte("=>")):
		return body + len("=>")
	}
	return -1
}

// addParams notes every name between from and to as a parameter of f.
func (o *optionSets) addParams(f function, from, to int) {
	for i := from; i < to; i++ {
		start := i
		for i < to && isIdent(o.mask[i]) {
			i++
		}
		if i > start && o.mask[start-1] != '.' {
			name := string(o.mask[start:i])
			o.params[name] = append(o.params[name], &f)
		}
	}
}

// wordStart is where the name that ends at end begins.
func wordStart(mask []byte, end int) int {
	for end > 0 && isIdent(mask[end-1]) {
		end--
	}
	return end
}
