package hardening

import (
	"net/netip"
	"regexp"
	"slices"
	"strings"

	"github.com/nox-hq/nox/core/internal/workcount"
	"github.com/nox-hq/nox/core/lexctx"
)

// HARDEN-001 warns about someone on the network who poses as the server. A
// Python context that is only ever used to call this machine meets nobody on
// the network (#1519). staysLocal proves that for a setting on a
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
	pyContextNewRe = regexp.MustCompile(`^\s*=\s*((?:ssl\.)?(create_default_context|SSLContext|_create_unverified_context))\s*\(`)
	pyAttrSetRe    = regexp.MustCompile(`^\.(?:check_hostname|verify_mode|minimum_version|maximum_version|options)\s*\|?=[^=]`)
	pyContextArgRe = regexp.MustCompile(`\bcontext\s*=\s*$`)
	// pyInnerRe is code of its own inside a function, or a way to its variables without
	// their names.
	pyInnerRe   = regexp.MustCompile(`\b(?:def|class|lambda|locals|vars|globals|eval|exec|_getframe|currentframe)\b`)
	pyHostSetRe = regexp.MustCompile(`\.host\b|\bsetattr\b`)
	pyCaseRe    = regexp.MustCompile(`(?m)^[ \t]*case\b`)
	pyDefRe     = regexp.MustCompile(`^(?:async[ \t]+)?def[ \t]+\w+`)
	// pyLocalURLRe is a string that is an https address: the text before the
	// port, the port, and nothing more before the path. A port may be filled in
	// from a value that is called one; any other text could hold `@` and a host.
	pyLocalURLRe = regexp.MustCompile(`^[fF]?["']https://(\[[0-9a-fA-F:.]+\]|[0-9.]+)(?::(?:\d+|\{(?:[\w.()]*[pP][oO][rR][tT](?:\(\))?|[\w.]*server_address\[1\]|[\w.]*getsockname\(\)\[1\])\}))?(?:[/?#][^"'\\]*)?["']$`)
	pyLocalIPRe  = regexp.MustCompile(`^["']([0-9a-fA-F:.]+)["']$`)
)

// maxLocalFunction bounds the function read for each setting in it. What is longer
// than people write stays reported.
const maxLocalFunction = 16 << 10

// pyFile is a file as staysLocal reads it. What concerns the whole file is read once,
// for its first setting.
type pyFile struct {
	content []byte
	code    string // content with its comments blanked, at the same offsets
	read    bool
	regions []lexctx.Region
	tunnel  bool // a connection may go through to another host
	setHost bool // a host may be set on something
	imports map[string]bool
	local   map[localKey]bool // the answer for each context
	reads   int               // for the test
}

// localKey is a context by its name and the function that makes it.
type localKey struct {
	function int
	name     string
}

func (f *pyFile) readOnce() {
	if f.read {
		return
	}
	f.read = true
	f.reads++
	f.imports = map[string]bool{}
	f.local = map[localKey]bool{}
	f.regions = lexctx.Classify(lexctx.LangPython, f.content)
	f.tunnel = strings.Contains(f.code, "set_tunnel")
	f.setHost = pyHostSetRe.MatchString(f.code)
}

// staysLocal reports whether the setting at off is on such a context.
func (f *pyFile) staysLocal(off int) bool {
	code := f.code
	from := strings.LastIndexAny(code[:off], "\n;") + 1 // the statement off stands in
	for from < off && (code[from] == ' ' || code[from] == '\t') {
		from++
	}
	m := pyContextSetRe.FindStringSubmatch(code[from:])
	if m == nil {
		return false
	}
	f.readOnce()
	regions := f.regions
	start, end, ok := pyFunctionAround(code, regions, off)
	if !ok || end-start > maxLocalFunction {
		return false
	}
	key := localKey{start, m[1]}
	answer, known := f.local[key]
	if !known {
		fn := pyFunction{code: code, start: start, end: end, regions: regions, imports: f.imports, urls: map[string]bool{}}
		answer = f.onlyLocal(fn, m[1])
		f.local[key] = answer
	}
	return answer
}

// onlyLocal reports whether fn makes the context called name and uses it for this machine
// alone.
func (f *pyFile) onlyLocal(fn pyFunction, name string) bool {
	code, start, end := fn.code, fn.start, fn.end
	if fn.hasInner() || f.tunnel || f.setHost && strings.Contains(code[start:end], "HTTPSConnection") { // the connection ends at another host
		return false
	}
	made, calls := 0, 0
	for _, at := range fn.uses(name) {
		after := code[at+len(name) : end]
		switch {
		case fn.isParameter(at):
			return false
		case fn.makesContext(after) && fn.startsStatement(at) && fn.isOneCall(at+len(name)):
			made++
		case pyAttrSetRe.MatchString(after) && fn.startsStatement(at) && fn.isOneTarget(at):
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
	code       string
	start, end int
	regions    []lexctx.Region
	imports    map[string]bool // what the file takes from a module, as far as asked
	urls       map[string]bool // the names that hold an address of this machine, as far as asked
}

// uses returns where name stands as a word in the function's code. Text in a
// string does not count; a name in an f-string's braces does.
func (fn pyFunction) uses(name string) []int {
	workcount.Add(workcount.UseScan, fn.end-fn.start)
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
// line, or after the last `;`, and no bracket is open.
func (fn pyFunction) startsStatement(at int) bool {
	if fn.openBracket(at) >= 0 {
		return false
	}
	start := strings.LastIndexByte(fn.code[:at], '\n') + 1
	line := fn.code[start:at]
	if strings.HasSuffix(strings.TrimRight(fn.code[:start], "\r\n"), "\\") {
		return false // it goes on from the line before
	}
	return strings.TrimSpace(line[strings.LastIndexByte(line, ';')+1:]) == ""
}

// hasInner reports whether a function, a class or a lambda stands inside fn, where a
// name can mean something else, or one that reaches its variables by locals().
func (fn pyFunction) hasInner() bool {
	for _, m := range pyInnerRe.FindAllStringIndex(fn.code[fn.start:fn.end], -1) {
		if at := fn.start + m[0]; strings.TrimSpace(fn.code[fn.start:at]) != "" && strings.TrimSpace(fn.code[fn.start:at]) != "async" &&
			lexctx.KindAt(fn.regions, at) == lexctx.KindCode {
			return true
		}
	}
	return false
}

// isParameter reports whether at stands in the head of fn: the name is then what a
// caller hands over.
func (fn pyFunction) isParameter(at int) bool {
	return at <= fn.headEnd(fn.start)
}

// headEnd is the colon that ends the head which begins at from: that of a def or a case.
func (fn pyFunction) headEnd(from int) int {
	depth := 0
	for i := from; i < fn.end; i++ {
		if lexctx.KindAt(fn.regions, i) != lexctx.KindCode {
			continue
		}
		switch fn.code[i] {
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			depth--
		case ':':
			if depth == 0 {
				return i
			}
		}
	}
	return fn.end
}

// isOneCall reports whether the value set after the `=` behind at is one call and
// nothing more: `a() if x else b` is not.
func (fn pyFunction) isOneCall(at int) bool {
	at += strings.IndexByte(fn.code[at:], '=') + 1
	end := at + len(strings.TrimRight(fn.code[at:fn.expressionEnd(at, false)], " \t\r"))
	return end > at && fn.code[end-1] == ')' && fn.openBracket(end-1) == at+strings.IndexByte(fn.code[at:], '(')
}

// isOneTarget reports whether the assignment to the name at at sets nothing else:
// `ctx.verify_mode = other.verify_mode = x` does.
func (fn pyFunction) isOneTarget(at int) bool {
	from := at + strings.IndexByte(fn.code[at:], '=') + 1
	end := fn.expressionEnd(from, false)
	depth := 0
	for i := from; i < end; i++ {
		if lexctx.KindAt(fn.regions, i) != lexctx.KindCode {
			continue
		}
		switch fn.code[i] {
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			depth--
		case '=':
			compares := i+1 < end && fn.code[i+1] == '=' || strings.IndexByte("=!<>", fn.code[i-1]) >= 0
			if depth == 0 && !compares {
				return false
			}
		}
	}
	return true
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
	switch {
	case fn.isFrom(callee, "urllib.request", "urlopen"):
		return fn.isLoopbackURL(arg)
	case fn.isFrom(callee, "http.client", "HTTPSConnection"):
		m := pyLocalIPRe.FindStringSubmatch(arg)
		return len(m) == 2 && isLoopback(m[1])
	}
	return false
}

// makesContext reports whether what follows a name sets it to a new context of the ssl
// module: a function of one's own can hand out one that is used elsewhere too.
func (fn pyFunction) makesContext(after string) bool {
	m := pyContextNewRe.FindStringSubmatch(after)
	return len(m) == 3 && fn.isFrom(m[1], "ssl", m[2])
}

// isFrom reports whether callee is that function of Python's own module: by its full
// name, or by the name an import takes from it. The name has to mean that all through
// the file: besides imports from there, it is only called or read from. An import under
// another name, and a function replaced while the program runs, are not followed.
func (fn pyFunction) isFrom(callee, module, name string) bool {
	parent, last, _ := strings.Cut(module, ".")
	root, _, _ := strings.Cut(callee, ".")
	from := "" // the module that root is taken from; "" for `import urllib.request`
	switch callee {
	case module + "." + name:
	case last + "." + name:
		from = parent
	case name:
		from = module
	default:
		return false
	}
	key := from + " " + root + " " + name
	known, ok := fn.imports[key]
	if !ok {
		known = fn.meansOnly(root, from, name)
		fn.imports[key] = known
	}
	return known
}

var pyImportRe = regexp.MustCompile(`(?m)^[ \t]*(?:from[ \t]+([\w.]+)[ \t]+import\b[ \t]*(?:\([^)]*\)|[^\n;(]*)|import[ \t]+[^\n;]*)`)

// meansOnly reports whether root stands for what is imported from there and nothing else.
func (fn pyFunction) meansOnly(root, from, name string) bool {
	if regexp.MustCompile(`\bimport[ \t]*\*|\.` + name + `\s*=[^=]|\bas[ \t]+` + root + `\b`).MatchString(fn.code) {
		return false
	}
	imports := pyImportRe.FindAllStringSubmatchIndex(fn.code, -1)
	file := pyFunction{code: fn.code, end: len(fn.code), regions: fn.regions}
	imported := false
	for _, at := range file.uses(root) {
		k, in := slices.BinarySearchFunc(imports, at, func(m []int, at int) int {
			if at < m[0] {
				return 1
			} else if at >= m[1] {
				return -1
			}
			return 0
		})
		if in {
			of := ""
			if imports[k][2] >= 0 {
				of = fn.code[imports[k][2]:imports[k][3]]
			}
			// `from urllib.request import x` names urllib and binds nothing to it.
			if namesModule := at < imports[k][3]; !namesModule && of != from {
				return false
			} else if !namesModule {
				imported = true
			}
			continue
		}
		after := strings.TrimLeft(fn.code[at+len(root):], " \t")
		before := strings.TrimRight(fn.code[:at], " \t")
		if !strings.HasPrefix(after, ".") && !strings.HasPrefix(after, "(") ||
			strings.HasSuffix(before, "def") || strings.HasSuffix(before, "class") {
			return false
		}
	}
	return imported
}

// openBracket is the round bracket that at stands in, or -1.
func (fn pyFunction) openBracket(at int) int {
	depth := 0
	workcount.Add(workcount.UseScan, at-fn.start)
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
	return strings.TrimSpace(fn.code[open+1 : fn.expressionEnd(open+1, true)])
}

// expressionEnd is where the expression that begins at from ends: at a comma or
// a closing bracket of its own level, a `;`, or the end of a line outside brackets.
func (fn pyFunction) expressionEnd(from int, inBrackets bool) int {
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
			if depth == 0 && !inBrackets && strings.TrimSpace(fn.code[from:i]) != "" {
				return i
			}
		}
	}
	return fn.end
}

var pyNameRe = regexp.MustCompile(`^[A-Za-z_]\w*$`)

// isLoopbackURL reads an address written out, or a name that holds one.
func (fn pyFunction) isLoopbackURL(expr string) bool {
	if !pyNameRe.MatchString(expr) {
		m := pyLocalURLRe.FindStringSubmatch(expr)
		return len(m) == 2 && isLoopback(strings.Trim(m[1], "[]"))
	}
	known, ok := fn.urls[expr]
	if !ok {
		known = fn.holdsLoopbackURL(expr)
		fn.urls[expr] = known
	}
	return known
}

// holdsLoopbackURL reports whether fn sets that name once, to such an address, before
// anything else can set it.
func (fn pyFunction) holdsLoopbackURL(expr string) bool {
	set := -1
	for _, at := range fn.uses(expr) {
		if fn.isParameter(at) {
			return false
		}
		rest := fn.code[at+len(expr) : fn.end]
		trimmed := strings.TrimLeft(rest, " \t")
		assigns := strings.HasPrefix(trimmed, "=") && !strings.HasPrefix(trimmed, "==")
		if assigns && fn.openBracket(at) >= 0 {
			continue // the name of an argument, f(url=…), and no variable
		}
		if fn.startsStatement(at) && assigns {
			if set >= 0 {
				return false
			}
			set = at + len(expr) + len(rest) - len(trimmed) + 1
			continue
		}
		if !fn.isHandedOn(at, trimmed) {
			return false
		}
	}
	for _, m := range pyCaseRe.FindAllStringIndex(fn.code[fn.start:fn.end], -1) {
		pattern := fn.code[fn.start+m[1] : fn.headEnd(fn.start+m[1])]
		if regexp.MustCompile(`\b` + expr + `\b`).MatchString(pattern) {
			return false // a pattern sets the names in it
		}
	}
	if set < 0 {
		return false
	}
	value := strings.TrimSpace(fn.code[set:fn.expressionEnd(set, false)])
	return !pyNameRe.MatchString(value) && fn.isLoopbackURL(value)
}

// pyKeywordRe is a word that stands before a bracket and calls nothing: `for(url, x) in`
// and `as(url, x)` set the names in it.
var pyKeywordRe = regexp.MustCompile(`\b(?:for|as|del|in|is|and|or|not|if|elif|else|while|with|return|yield|await|assert|raise|case|match|lambda)$`)

// isHandedOn reports whether the name at `at` is only read: as an argument of a call,
// or in the braces of a text. after is what follows it.
func (fn pyFunction) isHandedOn(at int, after string) bool {
	before := strings.TrimRight(fn.code[fn.start:at], " \t\r\n")
	if strings.HasSuffix(before, "{") {
		return strings.HasPrefix(after, "}") || strings.HasPrefix(after, ":") && !strings.HasPrefix(after, ":=")
	}
	open := fn.openBracket(at)
	return open > fn.start && !pyKeywordRe.MatchString(fn.code[fn.start:open]) && (isWordByte(fn.code[open-1]) || fn.code[open-1] == ')' || fn.code[open-1] == ']') &&
		strings.ContainsAny(before[len(before)-1:], "(,=") && strings.ContainsAny(after[:min(1, len(after))], "),\n")
}

func isLoopback(host string) bool {
	ip, err := netip.ParseAddr(host)
	return err == nil && ip.IsLoopback()
}

// pyFunctionAround returns the innermost function that off stands in, from its
// def to the end of its block. A line that begins inside a string is no line of
// code, however far it is indented.
func pyFunctionAround(code string, regions []lexctx.Region, off int) (start, end int, ok bool) {
	indent := func(line string) int { return len(line) - len(strings.TrimLeft(line, " \t")) }
	lineAt := func(i int) string {
		if n := strings.IndexByte(code[i:], '\n'); n >= 0 {
			return code[i : i+n]
		}
		return code[i:]
	}
	inString := func(i int) bool {
		return i > 0 && i < len(code) && lexctx.KindAt(regions, i) == lexctx.KindString && lexctx.KindAt(regions, i-1) == lexctx.KindString
	}
	at := strings.LastIndexByte(code[:off], '\n') + 1
	level := indent(lineAt(at))
	for at > 0 && level > 0 {
		at = strings.LastIndexByte(code[:at-1], '\n') + 1
		if off-at > maxLocalFunction {
			return 0, 0, false
		}
		line := lineAt(at)
		if text := strings.TrimSpace(line); inString(at) || text == "" || indent(line) >= level || strings.HasPrefix(text, ")") {
			continue // blank, deeper, or the end of a def written over several lines
		}
		level = indent(line)
		if !pyDefRe.MatchString(line[level:]) {
			continue
		}
		depth := 0 // a line inside brackets goes on, however far it is indented
		count := func(from, to int) {
			for i := from; i < min(to, len(code)); i++ {
				if strings.IndexByte("()[]{}", code[i]) >= 0 && lexctx.KindAt(regions, i) == lexctx.KindCode {
					if strings.IndexByte("([{", code[i]) >= 0 {
						depth++
					} else {
						depth--
					}
				}
			}
		}
		end = at + len(line)
		for count(at, end); end < len(code) && end-at <= maxLocalFunction; {
			next := lineAt(end + 1)
			goesOn := strings.HasSuffix(strings.TrimRight(code[:end], "\r"), "\\")
			if depth <= 0 && !goesOn && !inString(end+1) && strings.TrimSpace(next) != "" && indent(next) <= level {
				break
			}
			count(end+1, end+1+len(next))
			end += 1 + len(next)
		}
		return at, min(end, len(code)), true
	}
	return 0, 0, false
}
