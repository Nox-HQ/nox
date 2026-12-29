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
	jsPlainEntry = regexp.MustCompile(`^(?:[\w$]+|'[^'\\]*'|"[^"\\]*")\s*(?::|$)`)
)

// options reads the options of a call.
type options struct {
	lang lexctx.Lang
	// held reports whether the options that a variable holds switch the shell on.
	held func(name string) bool
}

func (o options) named(name string) bool {
	code := string(lexctx.WithoutComments(o.lang, []byte(name)))
	return o.held(unwrapOptionParens(o.lang, strings.TrimSpace(code)))
}

// unwrapOptionParens removes parentheses enclosing a trimmed expression.
func unwrapOptionParens(lang lexctx.Lang, expr string) string {
	if !strings.HasPrefix(expr, "(") {
		return expr
	}
	mask := lexctx.MaskNonCode(lang, []byte(expr))
	start, end := 0, len(mask)-1
	for start < end && mask[start] == '(' && mask[end] == ')' && matchClose(mask, start) == end {
		start = end - len(bytes.TrimLeft(mask[start+1:end], " \t\r\n"))
		end = start + len(bytes.TrimRight(mask[start:end], " \t\r\n")) - 1
	}
	return strings.TrimSpace(expr[start : end+1])
}

// on reports whether any of the arguments behind the command switches the shell on.
func (o options) on(args []string) bool {
	if o.lang == lexctx.LangPython {
		on, _ := o.pyArgs(args)
		return on
	}
	for _, a := range args {
		if on, _ := o.jsObject(a); on || o.named(a) {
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
			dict := a[start+2:]
			if dictOn, dictSet := o.pyDict(dict); dictSet {
				on, set = dictOn, true
			} else if o.named(dict) {
				on, set = true, true
			}
		}
	}
	return on, set
}

// pyDictCall recognizes the spelling of Python's dict constructor.
func pyDictCall(expr string) bool {
	rest, ok := strings.CutPrefix(expr, "dict")
	return ok && strings.HasPrefix(strings.TrimLeft(rest, " \t\r\n"), "(")
}

// pyDict reads {'shell': True}, dict(shell=True), or dict(base, ...).
func (o options) pyDict(dict string) (on, set bool) {
	raw := strings.TrimSpace(dict)
	dict = unwrapOptionParens(o.lang, raw)
	open := strings.IndexAny(dict, "{(")
	if open < 0 || len(dict) < open+2 {
		return false, false
	}
	mask := lexctx.MaskNonCode(lexctx.LangPython, []byte(dict))
	isCopy := pyDictCall(dict) && matchClose(mask, open) == len(dict)-1
	if dict != raw && !isCopy && (open != 0 || dict[0] != '{' || matchClose(mask, open) != len(dict)-1) {
		return false, false // a wrapped expression whose value is unknown
	}
	entries := splitTop(mask, dict, open+1, len(dict)-1)
	if dict[open] == '(' {
		on, set = o.pyArgs(entries)
		if isCopy && !set && len(entries) > 0 {
			base := unwrapOptionParens(o.lang, strings.TrimSpace(entries[0]))
			if pyDictCall(base) || strings.HasPrefix(base, "{") {
				return o.pyDict(base)
			}
			on = o.held(base)
			set = on
		}
		return on, set
	}
	for _, e := range entries {
		if m := pyShellEntry.FindStringSubmatch(strings.TrimSpace(e)); m != nil {
			on, set = !pyShellOff[strings.TrimSpace(m[1])], true
		} else if spread, ok := strings.CutPrefix(strings.TrimSpace(e), "**"); ok && o.named(spread) {
			on, set = true, true
		}
	}
	return on, set
}

// jsObject reads { shell: true }. The last shell entry decides; a spread after it may
// turn the shell on. Any value that is not plainly off counts as on.
func (o options) jsObject(object string) (on, set bool) {
	raw := strings.TrimSpace(string(lexctx.WithoutComments(o.lang, []byte(object))))
	inner := unwrapOptionParens(o.lang, raw)
	wrapped := inner != raw
	if wrapped {
		object = inner
	}
	mask := lexctx.MaskNonCode(lexctx.LangJavaScript, []byte(object))
	code := strings.TrimSpace(string(mask))
	if !strings.HasPrefix(code, "{") || !strings.HasSuffix(code, "}") || wrapped && matchClose(mask, 0) != len(mask)-1 {
		on = jsShellOpt.Match(mask)
		return on, on
	}
	from, to := bytes.IndexByte(mask, '{')+1, bytes.LastIndexByte(mask, '}')
	opaque := false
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
			value := m[1]
			if wrapped {
				value = unwrapOptionParens(o.lang, strings.TrimSpace(value))
			}
			on, set = !jsShellOff[value], true
		} else if strings.HasPrefix(entry, "...") {
			set = set || o.named(entry[len("..."):])
			on = on || set
			opaque = opaque || wrapped && jsShellOpt.MatchString(masked)
		} else if wrapped && entry != "" && !jsPlainEntry.MatchString(entry) {
			opaque = true
		}
	}
	if wrapped && opaque && jsShellOpt.Match(mask) {
		return true, true // keep the old fallback for entries we cannot read
	}
	return on, set
}
