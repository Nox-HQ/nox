package shellcmd

import (
	"bytes"
	"regexp"
	"strings"

	"github.com/nox-hq/nox/core/lexctx"
)

// Whether the options of a call switch the shell on: shell=True, { shell: true }, or the
// same in a dict or an object that is written in the call (#1423) or kept in a variable
// (option_names.go).

var (
	pyShellArg   = regexp.MustCompile(`^shell\s*=[^=]`)
	pyShellEntry = regexp.MustCompile(`^(?:'shell'|"shell")\s*:\s*([\s\S]*)$`)
	pyShellOff   = map[string]bool{"False": true, "0": true, "None": true, "''": true, `""`: true}
)

// options reads the options of a call.
type options struct {
	lang lexctx.Lang
	// at is where the call stands, and where the object does that is read. held gives the
	// object or dict a name holds there.
	at   int
	held func(name string, at int) (object string, start int, ok bool)
	// known holds the answers so far, by where the object is set.
	known map[int]spreadAnswer
	depth int // how many objects lead here
	// cut is set when that was too many to go on.
	cut *bool
}

// spreadAnswer says whether an object switches the shell on. A no that was cut short at a
// depth holds from there on only.
type spreadAnswer struct {
	on    bool
	cutAt int // 0 if it was not
}

// maxSpreads is how many objects are followed that spread another one.
const maxSpreads = 32

// named reports whether the options kept under a name switch the shell on. Only a yes
// counts: what else might have changed them is too much to know for a no.
func (o options) named(name string) bool {
	if o.lang != lexctx.LangPython && strings.Contains(name, "/") {
		name = string(lexctx.WithoutComments(lexctx.LangJavaScript, []byte(name)))
	}
	name = strings.TrimSpace(name)
	o.depth++
	if o.held == nil || !isName(name) {
		return false
	}
	if o.cut == nil {
		o.cut = new(bool)
	}
	if o.depth > maxSpreads {
		*o.cut = true
		return false
	}
	object, start, ok := o.held(name, o.at)
	if !ok {
		return false
	}
	if a, seen := o.known[start]; seen && (a.cutAt == 0 || o.depth >= a.cutAt) {
		*o.cut = *o.cut || a.cutAt > 0
		return a.on
	}
	known, before := start, *o.cut
	*o.cut = false
	o.at = start // what it spreads was set above it
	on := false
	if o.lang == lexctx.LangPython {
		on, _ = o.pyDict(object)
	} else {
		on, _ = o.jsObject(object)
	}
	if o.known != nil {
		a := spreadAnswer{on: on}
		if *o.cut && !on {
			a.cutAt = o.depth
		}
		o.known[known] = a
	}
	*o.cut = *o.cut || before
	return on
}

// on reports whether any of the arguments behind the command switches the shell on.
func (o options) on(args []string) bool {
	if o.lang == lexctx.LangPython {
		on, _ := o.pyArgs(args)
		return on
	}
	for _, a := range args {
		if on, _ := o.jsObject(a); on {
			return true
		}
		if o.named(a) {
			return true
		}
	}
	return false
}

// pyArgs reads keyword arguments; the last one that says something about the shell counts.
func (o options) pyArgs(args []string) (on, set bool) {
	for _, a := range args {
		a = string(lexctx.WithoutComments(lexctx.LangPython, []byte(a)))
		mask := lexctx.MaskNonCode(lexctx.LangPython, []byte(a))
		start := len(mask) - len(bytes.TrimLeft(mask, " \t\r\n"))
		code := string(mask[start:])
		switch {
		case pyShellArg.MatchString(code):
			eq := strings.IndexByte(code, '=') + 1
			value := strings.TrimSpace(code[eq:])
			if value == "" { // a text, which the mask blanks
				value = strings.TrimSpace(a[start+eq:])
			}
			on, set = !pyShellOff[value], true
		case strings.HasPrefix(code, "**"):
			dict := strings.TrimSpace(a[start+2:])
			dictOn, dictSet := o.pyDict(dict)
			if o.named(dict) {
				dictOn, dictSet = true, true
			}
			if dictSet {
				on, set = dictOn, true
			}
		}
	}
	return on, set
}

// pyDict reads {'shell': True} or dict(shell=True).
func (o options) pyDict(dict string) (on, set bool) {
	open := strings.IndexAny(dict, "{(")
	if open < 0 || len(dict) < open+2 {
		return false, false
	}
	dict = string(lexctx.WithoutComments(lexctx.LangPython, []byte(dict)))
	entries := splitTop(lexctx.MaskNonCode(lexctx.LangPython, []byte(dict)), dict, open+1, len(dict)-1)
	if dict[open] == '(' {
		if strings.TrimSpace(dict[:open]) != "dict" {
			o.held = nil // what another call makes of them is not known
		}
		return o.pyArgs(entries)
	}
	for _, e := range entries {
		if m := pyShellEntry.FindStringSubmatch(strings.TrimSpace(e)); m != nil {
			on, set = !pyShellOff[strings.TrimSpace(m[1])], true
		} else if spread, ok := strings.CutPrefix(strings.TrimSpace(e), "**"); ok {
			if o.named(spread) {
				on, set = true, true
			}
		}
	}
	return on, set
}

// jsObject reads { shell: true }. The last shell entry decides; a spread after it may
// turn the shell on. Any value that is not plainly off counts as on.
func (o options) jsObject(object string) (on, set bool) {
	mask := lexctx.MaskNonCode(lexctx.LangJavaScript, []byte(object))
	code := strings.TrimSpace(string(mask))
	if !strings.HasPrefix(code, "{") || !strings.HasSuffix(code, "}") {
		on = jsShellOpt.Match(mask)
		return on, on
	}
	from, to := bytes.IndexByte(mask, '{')+1, bytes.LastIndexByte(mask, '}')
	for _, masked := range splitTop(mask, string(mask), from, to) {
		// The entry without the comments around it, which the mask blanks.
		start := from + len(masked) - len(strings.TrimLeft(masked, " \t\r\n"))
		end := from + len(strings.TrimRight(masked, " \t\r\n"))
		from += len(masked) + 1
		if start > end {
			continue
		}
		entry := object[start:end]
		if m := jsShellEntry.FindStringSubmatch(entry); m != nil {
			on, set = !jsShellOff[m[1]], true
		} else if strings.HasPrefix(entry, "...") {
			if o.named(entry[len("..."):]) {
				set = true
			}
			on = on || set
		}
	}
	return on, set
}
