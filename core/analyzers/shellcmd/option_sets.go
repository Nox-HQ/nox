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
	params map[string][]span       // by parameter, in the order of the file
}

// optionSet is what one assignment gives a variable.
type optionSet struct {
	from, at int // the variable, and what follows the equals sign
	judged   bool
	end      int  // of the object or dict; -1 if it is none
	on, says bool // the shell is on; there is a word about it at all
}

// span is a function's head around one of its parameters.
type span struct{ from, to int }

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
	if p := sort.Search(len(params), func(i int) bool { return params[i].from >= set.at }); p < len(params) && params[p].to <= at {
		return nil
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
	o.sets, o.params = map[string][]*optionSet{}, map[string][]span{}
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
				o.addParams(m[0], m[1], m[1]+n)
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
			if open >= 0 && o.isHead(open, i) {
				o.addParams(open, open+1, i)
			}
			open = -1
		}
	}
}

// notFunctions stand before a parenthesis with a brace behind it, too.
var notFunctions = []string{"if", "for", "while", "switch", "with"}

// isHead reports whether the parentheses hold the parameters of a function: `(a) =>`,
// `f(a) {`, and with a type for the result, `f(a): void {`.
func (o *optionSets) isHead(open, end int) bool {
	before := len(bytes.TrimRight(o.mask[:open], " \t\r\n"))
	if slices.Contains(notFunctions, string(o.mask[wordStart(o.mask, before):before])) {
		return false
	}
	rest := bytes.TrimLeft(o.mask[end+1:], " \t\r\n")
	if bytes.HasPrefix(rest, []byte(":")) {
		n := bytes.IndexAny(rest, "={;,()\n")
		if n < 0 {
			return false
		}
		rest = rest[n:]
	}
	return bytes.HasPrefix(rest, []byte("{")) || bytes.HasPrefix(rest, []byte("=>"))
}

// addParams notes every name between from and to for a function whose head begins at head.
func (o *optionSets) addParams(head, from, to int) {
	for i := from; i < to; i++ {
		start := i
		for i < to && isIdent(o.mask[i]) {
			i++
		}
		if i > start && o.mask[start-1] != '.' {
			name := string(o.mask[start:i])
			o.params[name] = append(o.params[name], span{head, to})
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
