package shellcmd

import (
	"regexp"
	"strings"
	"unicode"

	"github.com/nox-hq/nox/core/lexctx"
)

var (
	pyShellArg   = regexp.MustCompile(`^shell\s*=[^=]`)
	pyShellEntry = regexp.MustCompile(`^(?:'shell'|"shell")\s*:\s*([\s\S]*)$`)
	pyPlainKey   = regexp.MustCompile(`^(?:'[^'\\]*'|"[^"\\]*")\s*(?::|$)`)
	pyShellOff   = map[string]bool{"False": true, "0": true, "None": true, "''": true, `""`: true}
)

// pyArgs reads keyword arguments; the last one that says something about the shell counts.
func (o options) pyArgs(args []string) (on, set bool) {
	for i := len(args) - 1; i >= 0; i-- {
		arg := strings.TrimLeft(string(lexctx.WithoutComments(lexctx.LangPython, []byte(args[i]))), " \t\r\n")
		if dict, ok := strings.CutPrefix(arg, "**"); ok {
			if on, set := o.pyDict(dict); set {
				return on, true
			}
		} else if strings.HasPrefix(arg, "shell") {
			mask := string(lexctx.MaskNonCode(lexctx.LangPython, []byte(arg)))
			if on, set := pyShellKeyword(arg, mask); set {
				return on, true
			}
		}
	}
	return false, false
}

func pyShellKeyword(text, mask string) (on, set bool) {
	if !pyShellArg.MatchString(mask) {
		return false, false
	}
	eq := strings.IndexByte(mask, '=') + 1
	value := strings.TrimSpace(mask[eq:])
	if value == "" {
		value = strings.TrimSpace(text[eq:])
	}
	return !pyShellOff[value], true
}

// pyDictCall recognizes the spelling of Python's dict constructor.
func pyDictCall(expr string) bool {
	rest, ok := strings.CutPrefix(expr, "dict")
	return ok && strings.HasPrefix(strings.TrimLeft(rest, " \t\r\n"), "(")
}

type pyOptionKind uint8

const (
	pyMapping       pyOptionKind = iota // **expression in a call
	pyKeyword                           // an argument of a call
	pyCopyBase                          // the first argument of dict(...)
	pyPair                              // an entry of a dictionary literal
	pyLiteralSpread                     // **expression in a dictionary literal
)

type pyOptionEntry struct {
	start, end int
	kind       pyOptionKind
	fromSpread bool
}

// pyDict reads a mapping behind **. Its entries are visited from last to first,
// so a definite shell setting overrides earlier values, including a dict copy's
// positional base. Pending ranges live on a slice, even for deeply nested input.
func (o options) pyDict(text string) (on, set bool) {
	text = strings.TrimSpace(text)
	if !strings.ContainsAny(text, "{(") {
		on := o.held(text)
		return on, on
	}
	mask := string(lexctx.MaskNonCode(lexctx.LangPython, []byte(text)))
	closes := optionCloses(mask)
	commas := optionCommas(mask)
	pending := []pyOptionEntry{{end: len(text), kind: pyMapping}}
	opaque := false
	for len(pending) > 0 {
		entry := pending[len(pending)-1]
		pending = pending[:len(pending)-1]
		start, end := entry.start, entry.end
		switch entry.kind {
		case pyKeyword, pyCopyBase:
			start = end - len(strings.TrimLeft(mask[start:end], " \t\r\n"))
			if on, set := pyShellKeyword(text[start:end], mask[start:end]); set {
				return on, true
			}
			if strings.HasPrefix(mask[start:end], "**") {
				start += 2
				entry.kind = pyMapping
			} else if entry.kind == pyKeyword {
				continue
			}
		case pyPair:
			start, end = trimPyOption(text, start, end)
			pair := text[start:end]
			if m := pyShellEntry.FindStringSubmatch(pair); m != nil {
				on := !pyShellOff[strings.TrimSpace(m[1])]
				if on || !entry.fromSpread || !opaque {
					return on, true
				}
				continue // a later opaque entry may override this newly recognized False
			}
			if !strings.HasPrefix(pair, "**") {
				opaque = opaque || pair != "" && !pyPlainKey.MatchString(pair)
				continue
			}
			start += 2
			entry.kind = pyLiteralSpread
		}

		start, end = trimPyOption(text, start, end)
		rawStart := start
		start, end = optionParens(mask, closes, start, end)
		start, end = trimPyOption(text, start, end)
		expr := text[start:end]
		open := strings.IndexAny(expr, "{(")
		if open < 0 {
			if o.held(expr) {
				return true, true
			}
			opaque = opaque || entry.kind == pyLiteralSpread
			continue
		}
		open += start
		dictCall := pyDictCall(expr)
		paired := closes[open] == end
		isCopy := dictCall && paired
		literal := text[start] == '{'
		switch entry.kind {
		case pyCopyBase:
			if !literal && !dictCall || !paired {
				continue // a | b and the like: its value is unknown
			}
		case pyLiteralSpread:
			if !literal || !paired {
				opaque = true
				continue
			}
		case pyMapping:
			if rawStart != start && !isCopy && (!literal || !paired) {
				continue // a wrapped expression whose value is unknown
			}
		}
		if end < open+2 {
			continue
		}

		kind := pyPair
		if text[open] == '(' {
			kind = pyKeyword
		}
		for from, first := open+1, true; from < end-1; first = false {
			to := end - 1
			if comma := commas[from]; comma > 0 {
				to = min(to, comma-1)
			}
			entryKind := kind
			if first && isCopy {
				entryKind = pyCopyBase
			}
			pending = append(pending, pyOptionEntry{from, to, entryKind, entry.fromSpread || entry.kind == pyLiteralSpread})
			from = to + 1
		}
	}
	return false, false
}

func trimPyOption(text string, start, end int) (trimmedStart, trimmedEnd int) {
	left := strings.TrimLeftFunc(text[start:end], unicode.IsSpace)
	right := strings.TrimSpace(left)
	start = end - len(left)
	return start, start + len(right)
}

// optionCommas indexes the next comma at the depth just before each byte.
// Signed depth preserves splitTop's behavior even on incomplete expressions.
func optionCommas(mask string) []int {
	next := make([]int, len(mask))
	atDepth := map[int]int{}
	depth := 0
	for i := len(mask) - 1; i >= 0; i-- {
		switch mask[i] {
		case '(', '[', '{':
			depth--
		case ')', ']', '}':
			depth++
		case ',':
			atDepth[depth] = i + 1
		}
		next[i] = atDepth[depth]
	}
	return next
}
