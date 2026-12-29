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

var jsPlainEntry = regexp.MustCompile(`^(?:[\w$]+|'[^'\\]*'|"[^"\\]*")\s*(?::|$)`)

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
	mask := string(lexctx.MaskNonCode(lang, []byte(expr)))
	start, end := optionParens(mask, optionCloses(mask), 0, len(expr))
	return strings.TrimSpace(expr[start:end])
}

// optionCloses indexes the end (one past the closing bracket) of each bracketed
// expression. Like matchClose, it counts all kinds of brackets together.
func optionCloses(mask string) []int {
	closes := make([]int, len(mask))
	var opens []int
	for i := 0; i < len(mask); i++ {
		switch mask[i] {
		case '(', '[', '{':
			opens = append(opens, i)
		case ')', ']', '}':
			if n := len(opens); n > 0 {
				closes[opens[n-1]] = i + 1
				opens = opens[:n-1]
			}
		}
	}
	return closes
}

func optionParens(mask string, closes []int, start, end int) (innerStart, innerEnd int) {
	for start < end && mask[start] == '(' && mask[end-1] == ')' && closes[start] == end {
		start = end - 1 - len(strings.TrimLeft(mask[start+1:end-1], " \t\r\n"))
		end = start + len(strings.TrimRight(mask[start:end-1], " \t\r\n"))
	}
	return start, end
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
