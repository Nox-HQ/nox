package shellcmd

import (
	"bytes"
	"regexp"
	"strings"

	"github.com/nox-hq/nox/core/lexctx"
)

// Whether the options of a call switch the shell on: shell=True, { shell: true }, or the
// same in a dict or an object kept in a variable of the function (#1423). Options the
// file does not show, such as a parameter, switch nothing on as far as this can tell.

// optionsReach is how far above a call its options are looked for.
const optionsReach = 4000

var (
	pyShellArg   = regexp.MustCompile(`^shell\s*=[^=]`)
	pyShellEntry = regexp.MustCompile(`^(?:'shell'|"shell")\s*:\s*([\s\S]*)$`)
	pyShellOff   = map[string]bool{"False": true, "0": true, "None": true, "''": true, `""`: true}
	plainName    = regexp.MustCompile(`^[A-Za-z_$][\w$]*$`)
)

// options reads the options of the call at at.
type options struct {
	lang lexctx.Lang
	mask []byte
	text string
	at   int
}

// on reports whether any of the arguments behind the command switches the shell on.
func (o options) on(args []string) bool {
	if o.lang == lexctx.LangPython {
		on, _ := o.pyArgs(args)
		return on
	}
	for _, a := range args {
		if name := strings.TrimSpace(a); plainName.MatchString(name) {
			a = o.literal(name)
		}
		if on, _ := o.jsObject(a); on {
			return true
		}
	}
	return false
}

// pyArgs reads keyword arguments; the last one that says something about the shell counts.
func (o options) pyArgs(args []string) (on, set bool) {
	for _, a := range args {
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
			value := strings.TrimSpace(a[start+2:])
			if plainName.MatchString(value) {
				value = o.literal(value)
			}
			if dictOn, dictSet := o.pyDict(value); dictSet {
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
	entries := splitTop(lexctx.MaskNonCode(lexctx.LangPython, []byte(dict)), dict, open+1, len(dict)-1)
	if dict[open] == '(' {
		return o.pyArgs(entries)
	}
	for _, e := range entries {
		if m := pyShellEntry.FindStringSubmatch(strings.TrimSpace(e)); m != nil {
			on, set = !pyShellOff[strings.TrimSpace(m[1])], true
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
		} else if name, ok := strings.CutPrefix(entry, "..."); ok {
			spread := ""
			if plainName.MatchString(name) {
				spread = o.literal(name)
			}
			if spread == "" {
				on = on || set
			} else if spreadOn, spreadSet := o.jsObject(spread); spreadSet {
				on, set = spreadOn, true
			}
		}
	}
	return on, set
}

// literal is the object or dict that name was last set to above the call, or "".
func (o options) literal(name string) string {
	from := max(0, o.at-optionsReach)
	above, quoted := o.mask[from:o.at], regexp.QuoteMeta(name)
	set, taken := `(?:^|[^\w$.])`+quoted+`\s*(?::[^=\n;,()]*)?=(?:[^=>]|$)`, `\bdef\s+\w+\s*\([^()]*\b`+quoted+`\b`
	if o.lang == lexctx.LangJavaScript {
		taken = `\([^()]*(?:^|[^\w$.])` + quoted + `\b[^()]*\)\s*(?:=>|\{|:)`
	}
	all := regexp.MustCompile(set).FindAllIndex(above, -1)
	if all == nil {
		return ""
	}
	at := all[len(all)-1][1] - 1
	if regexp.MustCompile(taken).Match(above[at:]) {
		return "" // a parameter of the same name
	}
	value := from + at + len(above[at:]) - len(bytes.TrimLeft(above[at:], " \t\r\n"))
	if rest := o.mask[value:o.at]; !bytes.HasPrefix(rest, []byte("{")) && !bytes.HasPrefix(rest, []byte("dict(")) {
		return ""
	}
	end := matchClose(o.mask, value+bytes.IndexAny(o.mask[value:], "{("))
	if end < 0 || end > o.at {
		return ""
	}
	return o.text[value : end+1]
}
