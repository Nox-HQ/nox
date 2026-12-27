package hardening

import (
	"net/netip"
	"regexp"
	"strings"

	"github.com/nox-hq/nox/core/lexctx"
)

// HARDEN-001 warns about someone on the network who poses as the server. A
// Python context that is only ever used to call this machine meets nobody on
// the network (#1519). contextStaysLocal proves that for a setting on a
// context, and gives up, which leaves the finding, on everything it does not
// read:
//
//   - the context is made and used in one function, in a name of its own;
//   - besides its settings, the name appears only as `context=ctx` of urlopen
//     or HTTPSConnection;
//   - each of those calls is given an address in 127.0.0.0/8 or ::1, written
//     into the call or into a name the function sets once.
//
// `localhost` is a name that is looked up, so it does not count.

var (
	pyContextSetRe = regexp.MustCompile(`^(\w+)\.(?:check_hostname|verify_mode)\s*=[^=]`)
	pyContextNewRe = regexp.MustCompile(`^\s*=\s*(?:ssl\.)?(?:create_default_context|SSLContext|_create_unverified_context)\s*\(`)
	pyAttrSetRe    = regexp.MustCompile(`^\.(?:check_hostname|verify_mode|minimum_version|maximum_version|options)\s*\|?=[^=]`)
	pyContextArgRe = regexp.MustCompile(`\bcontext\s*=\s*$`)
	pyDefRe        = regexp.MustCompile(`^(?:async[ \t]+)?def[ \t]+\w+`)
	// pyLocalURLRe is a string that is an https address: the text before the
	// port, the port, which may be filled in, and nothing more before the path.
	pyLocalURLRe = regexp.MustCompile(`^[fF]?["']https://(\[[0-9a-fA-F:.]+\]|[0-9.]+)(?::(?:\d+|\{[^{}"']*\}))?(?:[/?#][^"'\\]*)?["']$`)
	pyLocalIPRe  = regexp.MustCompile(`^["']([0-9a-fA-F:.]+)["']$`)
)

// contextStaysLocal reports whether the setting at off is on such a context.
// code is content with its comments blanked, at the same offsets.
func contextStaysLocal(content []byte, code string, off int) bool {
	from := strings.LastIndexAny(code[:off], "\n;") + 1 // the statement off stands in
	for from < off && (code[from] == ' ' || code[from] == '\t') {
		from++
	}
	m := pyContextSetRe.FindStringSubmatch(code[from:])
	if m == nil {
		return false
	}
	start, end, ok := pyFunctionAround(code, off)
	if !ok {
		return false
	}
	fn := pyFunction{content: content, code: code, start: start, end: end, regions: lexctx.Classify(lexctx.LangPython, content)}
	made, calls := 0, 0
	for _, at := range fn.uses(m[1]) {
		after := code[at+len(m[1]) : end]
		switch {
		case pyContextNewRe.MatchString(after) && fn.startsStatement(at):
			made++
		case pyAttrSetRe.MatchString(after) && fn.startsStatement(at):
		case pyContextArgRe.MatchString(code[start:at]) && fn.callsLoopback(at):
			calls++
		default:
			return false
		}
	}
	return made == 1 && calls > 0
}

// pyFunction is one function of a file.
type pyFunction struct {
	content    []byte
	code       string
	start, end int
	regions    []lexctx.Region
}

// uses returns where name stands as a word in the function's code. Text in a
// string does not count; a name in an f-string's braces does.
func (fn pyFunction) uses(name string) []int {
	var out []int
	for at := fn.start; ; {
		i := strings.Index(fn.code[at:fn.end], name)
		if i < 0 {
			return out
		}
		at += i
		before := at > 0 && isWordByte(fn.code[at-1])
		after := at+len(name) < len(fn.code) && isWordByte(fn.code[at+len(name)])
		attribute := at > 0 && fn.code[at-1] == '.'
		if !before && !after && !attribute && lexctx.KindAt(fn.regions, at) == lexctx.KindCode {
			out = append(out, at)
		}
		at += len(name)
	}
}

// startsStatement reports whether nothing but blanks stands before at on its
// line, or after the last `;`.
func (fn pyFunction) startsStatement(at int) bool {
	line := fn.code[strings.LastIndexByte(fn.code[:at], '\n')+1 : at]
	return strings.TrimSpace(line[strings.LastIndexByte(line, ';')+1:]) == ""
}

// callsLoopback reports whether the call whose argument stands at `at` is
// urlopen or HTTPSConnection with an address of this machine.
func (fn pyFunction) callsLoopback(at int) bool {
	open := fn.openBracket(at)
	if open < 0 {
		return false
	}
	calls := callees{code: fn.code}
	callee, ok := calls.enclosing(open + 1)
	if !ok {
		return false
	}
	arg := fn.firstArgument(open)
	switch callee[strings.LastIndexByte(callee, '.')+1:] {
	case "urlopen":
		return fn.isLoopbackURL(arg)
	case "HTTPSConnection":
		m := pyLocalIPRe.FindStringSubmatch(arg)
		return len(m) == 2 && isLoopback(m[1])
	}
	return false
}

// openBracket is the round bracket that at stands in, or -1.
func (fn pyFunction) openBracket(at int) int {
	depth := 0
	for i := at - 1; i >= fn.start; i-- {
		if lexctx.KindAt(fn.regions, i) != lexctx.KindCode {
			continue
		}
		switch fn.code[i] {
		case ')', ']', '}':
			depth++
		case '(', '[', '{':
			if depth == 0 {
				if fn.code[i] == '(' {
					return i
				}
				return -1
			}
			depth--
		}
	}
	return -1
}

// firstArgument is the text of the first argument after the bracket at open.
func (fn pyFunction) firstArgument(open int) string {
	return strings.TrimSpace(fn.code[open+1 : fn.expressionEnd(open+1)])
}

// expressionEnd is where the expression that begins at from ends: at a comma or
// a closing bracket of its own level, a `;`, or the end of a line outside brackets.
func (fn pyFunction) expressionEnd(from int) int {
	depth := 0
	for i := from; i < fn.end; i++ {
		if lexctx.KindAt(fn.regions, i) == lexctx.KindString {
			continue
		}
		switch fn.code[i] {
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			if depth == 0 {
				return i
			}
			depth--
		case ',', ';':
			if depth == 0 {
				return i
			}
		case '\n':
			if depth == 0 && strings.TrimSpace(fn.code[from:i]) != "" {
				return i
			}
		}
	}
	return fn.end
}

var pyNameRe = regexp.MustCompile(`^[A-Za-z_]\w*$`)

// isLoopbackURL reads an address written out, or a name the function sets once,
// to such an address, before anything else can set it.
func (fn pyFunction) isLoopbackURL(expr string) bool {
	if !pyNameRe.MatchString(expr) {
		m := pyLocalURLRe.FindStringSubmatch(expr)
		return len(m) == 2 && isLoopback(strings.Trim(m[1], "[]"))
	}
	set := -1
	for _, at := range fn.uses(expr) {
		rest := fn.code[at+len(expr) : fn.end]
		trimmed := strings.TrimLeft(rest, " \t")
		if fn.startsStatement(at) && strings.HasPrefix(trimmed, "=") && !strings.HasPrefix(trimmed, "==") {
			if set >= 0 {
				return false
			}
			set = at + len(expr) + len(rest) - len(trimmed) + 1
			continue
		}
		// Only a use that hands the value on: as an argument, or in a text.
		if line := fn.code[strings.LastIndexByte(fn.code[:at], '\n')+1 : at]; !strings.ContainsAny(line, "({") {
			return false
		}
		if strings.HasPrefix(trimmed, ":=") || strings.HasPrefix(trimmed, "=") && !strings.HasPrefix(trimmed, "==") {
			return false
		}
	}
	if set < 0 {
		return false
	}
	value := strings.TrimSpace(fn.code[set:fn.expressionEnd(set)])
	return !pyNameRe.MatchString(value) && fn.isLoopbackURL(value)
}

func isLoopback(host string) bool {
	ip, err := netip.ParseAddr(host)
	return err == nil && ip.IsLoopback()
}

// pyFunctionAround returns the innermost function that off stands in, from its
// def to the end of its block.
func pyFunctionAround(code string, off int) (start, end int, ok bool) {
	indent := func(line string) int { return len(line) - len(strings.TrimLeft(line, " \t")) }
	lineAt := func(i int) string {
		if n := strings.IndexByte(code[i:], '\n'); n >= 0 {
			return code[i : i+n]
		}
		return code[i:]
	}
	at := strings.LastIndexByte(code[:off], '\n') + 1
	level := indent(lineAt(at))
	for at > 0 && level > 0 {
		at = strings.LastIndexByte(code[:at-1], '\n') + 1
		line := lineAt(at)
		if text := strings.TrimSpace(line); text == "" || indent(line) >= level || strings.HasPrefix(text, ")") {
			continue // blank, deeper, or the end of a def written over several lines
		}
		level = indent(line)
		if !pyDefRe.MatchString(line[level:]) {
			continue
		}
		for end = at + len(line); end < len(code); {
			next := lineAt(end + 1)
			if strings.TrimSpace(next) != "" && indent(next) <= level && !strings.HasPrefix(strings.TrimSpace(next), ")") {
				break
			}
			end += 1 + len(next)
		}
		return at, min(end, len(code)), true
	}
	return 0, 0, false
}
