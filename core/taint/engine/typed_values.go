package engine

import (
	"go/ast"
	"go/parser"
	"go/token"
	"maps"
	"regexp"
	"strconv"
	"strings"

	"github.com/nox-hq/nox/core/lexctx"
)

// A value declared as a number, a date or a UUID holds no text a sink could read
// as syntax, whatever it was read from (#1413). Only a declaration that states
// such a type counts, in a language that holds the value to it. In one function,
// a name is clean only when every binding of it is such a declaration: the same
// name may hold text in another block.
//
// A call is spared only where the number itself is written out, in a form known
// here. In every other form the value is followed as before: names[id],
// find(id).getText() and (char) id all lead from a number to some text.

// langGo stands for Go here. Its files are read with go/ast and never recognized
// line by line, so it has no langKind of its own.
const langGo langKind = -1

// textlessTypes are the types, by simple name, in each language.
var textlessTypes = map[langKind]map[string]bool{
	langJava: wordSet("byte short int long float double boolean Byte Short Integer Long Float Double Boolean " +
		"BigDecimal BigInteger UUID LocalDate LocalTime LocalDateTime OffsetDateTime ZonedDateTime Instant Date"),
	langKotlin: wordSet("Byte Short Int Long UByte UShort UInt ULong Float Double Boolean " +
		"BigDecimal BigInteger UUID LocalDate LocalTime LocalDateTime OffsetDateTime ZonedDateTime Instant Date"),
	langCSharp: wordSet("sbyte byte short ushort int uint long ulong float double decimal bool " +
		"Version Int16 Int32 Int64 UInt16 UInt32 UInt64 Single Double Decimal Boolean Guid DateTime DateTimeOffset DateOnly TimeOnly TimeSpan"),
}

var goTextlessTypes = wordSet("int int8 int16 int32 int64 uint uint8 uint16 uint32 uint64 float32 float64 bool time.Time time.Duration uuid.UUID")

func wordSet(words string) map[string]bool {
	set := map[string]bool{}
	for _, w := range strings.Fields(words) {
		set[w] = true
	}
	return set
}

// knownPackages hold those types. A Date from any other package may hold text.
var knownPackages = map[string]map[string]bool{
	"java.util": wordSet("Date UUID"),
	"java.sql":  wordSet("Date"),
	"java.math": wordSet("BigDecimal BigInteger"),
	"java.time": wordSet("LocalDate LocalTime LocalDateTime OffsetDateTime ZonedDateTime Instant"),
	"java.lang": wordSet("Byte Short Integer Long Float Double Boolean"),
	"kotlin":    wordSet("Byte Short Int Long UByte UShort UInt ULong Float Double Boolean"),
	"System":    textlessTypes[langCSharp],
}

// needsImport are the types Java and Kotlin know only by an import. Without one,
// the name is a type of the file's own package.
var needsImport = wordSet("BigDecimal BigInteger UUID LocalDate LocalTime LocalDateTime OffsetDateTime ZonedDateTime Instant Date")

// textless returns the name that decl, a parameter or the left side of an
// assignment, declares with one of those types, and the type as it is written,
// without its known package: `final long id`, `val id: Long?`.
func textless(lang langKind, decl string) (name, typ string) {
	decl = strings.TrimSpace(decl)
	switch lang {
	case langJava:
		_, decl = leadingAnnotations(decl)
		fields := strings.Fields(strings.TrimPrefix(decl, "final "))
		if len(fields) != 2 {
			return "", ""
		}
		typ, name = fields[0], fields[1]
	case langCSharp:
		for strings.HasPrefix(decl, "[") {
			end := strings.IndexByte(decl, ']')
			if end < 0 {
				return "", ""
			}
			decl = strings.TrimSpace(decl[end+1:])
		}
		fields := strings.Fields(decl)
		if len(fields) != 2 {
			return "", ""
		}
		typ, name = fields[0], fields[1]
	case langKotlin:
		colon := topLevelColon(decl)
		if colon < 0 {
			return "", ""
		}
		words := strings.Fields(decl[:colon])
		if len(words) == 0 {
			return "", ""
		}
		typ, name = strings.TrimSpace(decl[colon+1:]), words[len(words)-1]
	default:
		return "", ""
	}
	typ = strings.TrimSuffix(typ, "?")
	pkg, simple := "", typ
	if dot := strings.LastIndexByte(typ, '.'); dot >= 0 {
		pkg, simple = typ[:dot], typ[dot+1:]
	}
	if !textlessTypes[lang][simple] || (pkg != "" && !knownPackages[pkg][simple]) {
		return "", ""
	}
	return name, typ
}

// textlessParams maps the parameters in slots, a header's parameters, that are
// declared with one of those types to the type.
func textlessParams(lang langKind, slots []string) map[string]string {
	names := map[string]string{}
	for _, slot := range slots {
		if eq := topLevelAssignIndex(slot); eq >= 0 {
			slot = slot[:eq]
		}
		if name, typ := textless(lang, slot); typ != "" {
			names[name] = typ
		}
	}
	return names
}

// textlessBinding returns the type with which an assignment's line declares its
// target, if it is one of those: `long n = count(q)`.
func textlessBinding(lang langKind, code string) string {
	if textlessTypes[lang] == nil {
		return ""
	}
	left, _, _ := strings.Cut(code, "=")
	_, typ := textless(lang, left)
	return typ
}

var (
	importLine = regexp.MustCompile(`^\s*import\s+(?:([\w.]+)\.)?(\w+|\*)(?:\s+as\s+(\w+))?\s*;?\s*$`)
	usingAlias = regexp.MustCompile(`^\s*(?:global\s+)?using\s+(\w+)\s*=`)
	ownType    = regexp.MustCompile(`\b(?:class|interface|record|enum|struct|object|typealias)\s+(\w+)`)
)

// otherPackages are often imported whole and have no type of such a name.
var otherPackages = regexp.MustCompile(`^(?:java\.(?:io|net|nio|util|text)(?:\.|$)|org\.springframework\.web\.bind\.annotation$)`)

// typeNames is what the bare name of a type means in a file.
type typeNames struct {
	imported map[string]bool // whether a name is imported from a known package
	packages []string        // the packages imported whole
}

func readTypeNames(lines []logicalLine) typeNames {
	names := typeNames{imported: map[string]bool{}}
	own := map[string]bool{}
	for _, ll := range lines {
		if m := importLine.FindStringSubmatch(ll.code); m != nil {
			pkg, name, as := m[1], m[2], m[3]
			switch known := knownPackages[pkg][name]; {
			case name == "*":
				names.packages = append(names.packages, pkg)
			case as != "":
				names.imported[as] = known
			default:
				names.imported[name] = known
			}
		}
		if m := usingAlias.FindStringSubmatch(ll.code); m != nil {
			own[m[1]] = true
		}
		for _, m := range ownType.FindAllStringSubmatch(ll.code, -1) {
			own[m[1]] = true
		}
	}
	for name := range own {
		names.imported[name] = false
	}
	return names
}

// holdsNoText reports whether typ, as textless returned it, is the type meant.
func (n typeNames) holdsNoText(typ string) bool {
	if typ == "" || strings.Contains(typ, ".") {
		return typ != ""
	}
	if known, found := n.imported[typ]; found {
		return known
	}
	if !needsImport[typ] {
		return true
	}
	found := false
	for _, pkg := range n.packages {
		if knownPackages[pkg] == nil && !otherPackages.MatchString(pkg) {
			return false // it may have a type of that name
		}
		found = found || knownPackages[pkg][typ]
	}
	return found
}

// markTextless marks, on each call, the names that hold no text where the value
// itself is passed. holdsNoText says whether a declared type is the one meant.
func markTextless(lang langKind, u *unitDraft, holdsNoText func(typ string) bool) {
	clean := map[string]bool{}
	for name, typ := range u.textless {
		clean[name] = holdsNoText(typ)
	}
	for i := range u.stmts {
		if typ := u.stmts[i].textless; typ != "" {
			if _, set := clean[u.stmts[i].assigns]; !set {
				clean[u.stmts[i].assigns] = true
			}
			clean[u.stmts[i].assigns] = clean[u.stmts[i].assigns] && holdsNoText(typ)
		}
	}
	for _, p := range u.params {
		if u.textless[p] == "" {
			delete(clean, p)
		}
	}
	for i := range u.stmts {
		if u.stmts[i].textless == "" {
			delete(clean, u.stmts[i].assigns)
		}
	}
	for _, line := range u.lines {
		if len(clean) > 0 {
			dropBound(lang, line, clean)
		}
	}
	maps.DeleteFunc(clean, func(_ string, ok bool) bool { return !ok })
	if len(clean) == 0 {
		return
	}
	u.clean = clean
	for i := range u.stmts {
		for call, info := range u.stmts[i].sinkArgs {
			info.textless, info.inHost, info.afterMinus = passedItself(lang == langKotlin, info.argsCode, info.argsRaw, clean)
			u.stmts[i].sinkArgs[call] = info
		}
	}
}

// readAfter are the words after which a name is read. After any other it may be
// declared: String n, val n, from n.
var readAfter = wordSet("return else in throw yield case when if while until downTo step to and or xor shl shr ushr not await is as")

// dropBound removes from clean each name that line mentions where it could be
// bound to something else: by a loop, a lambda, a pattern, a catch. It does not
// look for those forms. A name stays only where it can do nothing but read, and
// scopes do not matter, so that a form nobody thought of keeps the finding. An
// assignment binds nothing: in these languages the name keeps its type.
func dropBound(lang langKind, line string, clean map[string]bool) {
	left, _, _ := strings.Cut(line, "=")
	declared, _ := textless(lang, left)
	arrow := beforeArrow(line)
	type group struct{ bind, loop bool }
	groups := []group{{}}
	word := ""       // the last token, if it is a word or ends a type
	generic := false // a < is open, and only a type has followed it
	for i := 0; i < len(line); i++ {
		c := line[i]
		in := &groups[len(groups)-1]
		switch {
		case isSpace(c):
			continue
		case c == '(':
			inner := group{bind: wordSetBinding[word], loop: word == "for" || word == "foreach"}
			if word == "" {
				inner = *in // for ((a, n) in pairs)
			}
			groups = append(groups, inner)
		case c == ')' && len(groups) > 1:
			groups = groups[:len(groups)-1]
		case isIdentByte(c):
			end := i
			for end < len(line) && isIdentByte(line[end]) {
				end++
			}
			name := line[i:end]
			if clean[name] && (i == 0 || line[i-1] != '.') {
				next := strings.TrimLeft(line[end:], " \t\r\n")
				switch {
				case name == declared:
					declared = "" // its own declaration
				case word != "" && !readAfter[word], in.bind, arrow[end],
					in.loop && (next == "" || !strings.ContainsRune("<>=!;+-*/%.", rune(next[0]))),
					lang == langKotlin && strings.HasPrefix(next, ":"):
					delete(clean, name)
				}
			}
			word, i = name, end-1
			continue
		}
		// List<String> n, String[] n and string? n declare n, too.
		typeEnds := c == ']' || c == '>' && generic || c == '?' && i > 0 && isIdentByte(line[i-1])
		generic = c == '<' || generic && strings.IndexByte(",.?>[]", c) >= 0
		word = ""
		if typeEnds {
			word = string(c)
		}
	}
}

// wordSetBinding are the words whose parentheses bind the names in them.
var wordSetBinding = wordSet("val var catch let")

// beforeArrow tells for each place in line whether the parameters of a lambda, or
// the pattern of a branch, may go on from there to the arrow.
func beforeArrow(line string) []bool {
	arrow := make([]bool, len(line)+1)
	for i := len(line) - 1; i >= 0; i-- {
		switch c := line[i]; {
		case i+1 < len(line) && line[i+1] == '>' && (c == '-' || c == '='):
			arrow[i] = true
		case isIdentByte(c) || isSpace(c) || strings.IndexByte(":,<>?.()[]", c) >= 0:
			arrow[i] = arrow[i+1]
		}
	}
	return arrow
}

// TextlessNames returns, for each line a statement starts on, the parameters that hold no
// text there, for rules that read a file on their own (#1438). Where two functions have a
// statement on one line, it is what both agree on.
func TextlessNames(lang lexctx.Lang, content []byte) map[int]map[string]bool {
	out := map[int]map[string]bool{}
	other := map[string]bool{}
	switch lang {
	case lexctx.LangGo:
		var all bool
		if other, all = goOtherNames(content); all {
			return out
		}
	case lexctx.LangKotlin:
		other["it"] = true // what a block without parameters is called with
	}
	units := ExtractUnits("", lang, content)
	for i := range units {
		// A variable of the function itself holds only from its declaration on, and in its
		// block; before that, the name may be a field.
		names, seen := map[string]bool{}, map[int]bool{}
		for _, p := range units[i].Params {
			names[p] = units[i].Textless[p] && !other[p]
		}
		for j := range units[i].Stmts {
			line := units[i].Stmts[j].Line
			if seen[line] {
				continue
			}
			seen[line] = true
			before, found := out[line]
			if !found {
				out[line] = names
				continue
			}
			both := map[string]bool{}
			for name := range before {
				if names[name] && before[name] {
					both[name] = true
				}
			}
			out[line] = both
		}
	}
	return out
}

// goOtherNames are the names that mean something else in a Go file, too: a time, which Go
// writes out with the name of its zone, any text; or a parameter of a function literal.
// all says that the file can't be read.
func goOtherNames(content []byte) (names map[string]bool, all bool) {
	file, err := parser.ParseFile(token.NewFileSet(), "", content, parser.SkipObjectResolution)
	if err != nil {
		return nil, true
	}
	names = map[string]bool{}
	add := func(fields *ast.FieldList, onlyTimes bool) {
		if fields == nil {
			return
		}
		for _, f := range fields.List {
			sel, ok := f.Type.(*ast.SelectorExpr)
			if onlyTimes && (!ok || sel.Sel.Name != "Time") {
				continue
			}
			for _, n := range f.Names {
				names[n.Name] = true
			}
		}
	}
	ast.Inspect(file, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.FuncLit:
			add(x.Type.Params, false)
			add(x.Type.Results, false)
		case *ast.FuncDecl:
			add(x.Type.Params, true)
		}
		return true
	})
	return names, false
}

// goBound are the names a Go function's body declares, in whatever way but as the
// parameter of a function literal: a literal's body is not read (see walkStmt).
func goBound(body *ast.BlockStmt) map[string]bool {
	bound := map[string]bool{}
	add := func(exprs ...ast.Expr) {
		for _, e := range exprs {
			if id, ok := e.(*ast.Ident); ok {
				bound[id.Name] = true
			}
		}
	}
	ast.Inspect(body, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.AssignStmt:
			if x.Tok == token.DEFINE {
				add(x.Lhs...)
			}
		case *ast.RangeStmt:
			add(x.Key, x.Value)
		case *ast.ValueSpec:
			for _, id := range x.Names {
				bound[id.Name] = true
			}
		}
		return true
	})
	return bound
}

// goTextless maps a Go function's parameters that hold no text to their type.
func goTextless(d *ast.FuncDecl) map[string]string {
	names := map[string]string{}
	if d.Type == nil || d.Type.Params == nil {
		return names
	}
	for _, f := range d.Type.Params.List {
		typ := ""
		switch t := f.Type.(type) {
		case *ast.Ident:
			typ = t.Name
		case *ast.SelectorExpr:
			if pkg, ok := t.X.(*ast.Ident); ok {
				typ = pkg.Name + "." + t.Sel.Name
			}
		}
		if !goTextlessTypes[typ] {
			continue
		}
		for _, n := range f.Names {
			names[n.Name] = typ
		}
	}
	if d.Body != nil && len(names) > 0 {
		for name := range goBound(d.Body) {
			delete(names, name)
		}
	}
	return names
}

// goPackages are the packages of goTextlessTypes. A package called uuid may be
// any, and its UUID a string.
var goPackages = map[string]*regexp.Regexp{
	"time": regexp.MustCompile(`^time$`),
	"uuid": regexp.MustCompile(`^github\.com/(?:google|gofrs|satori)/(?:go\.)?uuid(?:/v\d+)?$`),
}

// goHoldsNoText is holdsNoText for a Go file.
func goHoldsNoText(file *ast.File) func(typ string) bool {
	own := map[string]bool{}
	for _, decl := range file.Decls {
		if d, ok := decl.(*ast.GenDecl); ok {
			for _, spec := range d.Specs {
				if t, ok := spec.(*ast.TypeSpec); ok {
					own[t.Name.Name] = true
				}
			}
		}
	}
	imported := map[string]bool{}
	for _, imp := range file.Imports {
		path, _ := strconv.Unquote(imp.Path.Value)
		for pkg, known := range goPackages {
			if (imp.Name == nil || imp.Name.Name == pkg) && known.MatchString(path) {
				imported[pkg] = true
			}
		}
	}
	return func(typ string) bool {
		pkg, _, qualified := strings.Cut(typ, ".")
		return qualified && imported[pkg] || !qualified && !own[typ]
	}
}

// blankLiterals is Go source text with its string and character literals
// blanked, byte for byte.
func blankLiterals(src string) string {
	out := []byte(src)
	for i := 0; i < len(out); i++ {
		quote := out[i]
		if quote != '"' && quote != '`' && quote != '\'' {
			continue
		}
		out[i] = ' '
		for i++; i < len(out) && out[i] != quote; i++ {
			if out[i] == '\\' && quote != '`' && i+1 < len(out) {
				out[i] = ' '
				i++
			}
			out[i] = ' '
		}
		if i < len(out) {
			out[i] = ' '
		}
	}
	return string(out)
}

var (
	// writesOut are calls that return a number as its digits, or as a number.
	writesOut = wordSet("String.valueOf Long.toString Integer.toString Convert.ToString " +
		"fmt.Sprint strconv.Itoa strconv.FormatInt int int32 int64 uint uint32 uint64 float64")
	// formats do so when their format says it.
	formats = wordSet("String.format string.Format fmt.Sprintf")
	// characterVerb is a format that writes a number as the character it stands for.
	// knownText is a format without an escape that may spell out such a verb.
	knownText     = regexp.MustCompile(`^(?:[^\\]|\\[nt"\\])*$`)
	characterVerb = regexp.MustCompile(`%[^a-zA-Z%]*[cCq]`)
	// keepsNumber are the members of a number, a date or a UUID that return it, or
	// what it is written as.
	keepsNumber = wordSet("toString ToString String longValue intValue shortValue byteValue doubleValue floatValue " +
		"toLong toInt toShort toByte toDouble toFloat getTime toEpochMilli Value Unix UnixMilli")
	// besideName are words that may stand next to a name without being given it.
	// Any other is an infix call in Kotlin: names get id.
	besideName = wordSet("else return ref in out is as instanceof and or xor shl shr ushr new")
)

// passedItself are the names among clean of which a call receives the number as
// it is written out, and nothing else, and those of them that no path stands
// before, or that a minus stands before. code is the text of the call's arguments with its literals blanked, raw
// the same with them.
func passedItself(kotlin bool, code, raw string, clean map[string]bool) (itself, inHost, afterMinus map[string]bool) {
	if len(code) != len(raw) {
		return nil, nil, nil
	}
	r := argReader{code: code, raw: raw}
	r.pair()
	itself, inHost, afterMinus = map[string]bool{}, map[string]bool{}, map[string]bool{}
	leads := map[string]bool{}
	var open []bool // for each open bracket, whether what it holds leads elsewhere
	inside := 0     // how many of them do
	lit := literal{}
	for i := 0; i < len(code); i++ {
		c := code[i]
		if c == ' ' && raw[i] != ' ' {
			if lit.read(raw, i) == '\'' && kotlin {
				return nil, nil, nil // a character moved by a number: 'A' + n
			}
			if isIdentByte(raw[i]) {
				end := r.word(raw, i)
				if name := raw[i:end]; clean[name] && lit.field > 0 {
					leads[name] = true
				}
				i = end - 1
			}
			continue
		}
		switch {
		case isSpace(c):
			continue
		case c == ',' && len(open) == 0:
			lit = literal{}
		case c == ':' || c == '?' && !strings.HasPrefix(code[i:], "?."):
			lit.path = false // a branch, which may start with another host
		case c == '(' || c == '[' || c == '{':
			elsewhere := !r.groups(i)
			open = append(open, elsewhere)
			if elsewhere {
				inside++
			}
		case (c == ')' || c == ']' || c == '}') && len(open) > 0:
			if open[len(open)-1] {
				inside--
			}
			open = open[:len(open)-1]
		case isIdentByte(c):
			end := r.word(code, i)
			name := code[i:end]
			switch {
			case name == "else":
				lit.path = false
			case name == "if":
				lit.vague = true // "x/y" in its condition is no path
			case name == "char" || name == "Char":
				return nil, nil, nil // a cast, of anything in reach
			case !clean[name]:
			case inside > 0 || !r.standsAlone(i) || !r.staysNumber(end):
				leads[name] = true
			default:
				itself[name] = true
				if !lit.path {
					inHost[name] = true
				}
				if lit.minus {
					afterMinus[name] = true
				}
			}
			i = end - 1
		}
		lit.field, lit.quote = 0, 0
	}
	for name := range leads {
		delete(itself, name)
	}
	return itself, inHost, afterMinus
}

// literal is what the literals of an argument have held so far.
type literal struct {
	quote  byte // of the literal that is open
	escape bool // the last byte in it escapes the next
	field  int  // its open braces, those of a template
	path   bool // the text has come to a URL's path or query
	vague  bool // what follows may stand anywhere: behind a value's place in a format, or an if
	minus  bool // a minus has stood where a value follows: "10-", "10-%d"
}

// read takes in the byte at i, and returns the quote if it opens a literal.
func (l *literal) read(raw string, i int) byte {
	c := raw[i]
	if l.quote == 0 {
		if c == '"' || c == '\'' || c == '`' {
			l.quote = c
			return c
		}
		return 0
	}
	escaped := l.escape
	l.escape = c == '\\' && !escaped
	switch {
	case escaped:
	case c == l.quote:
		l.quote = 0
	case c == '{':
		l.field++
	case c == '}':
		l.field = max(l.field-1, 0)
	case c == '-':
		next := raw[i+1 : min(i+2, len(raw))]
		l.minus = l.minus || next == "%" || next == string(l.quote)
	case c == '%':
		l.vague = true
	case c == '/' && raw[i-1] != '/' && raw[i+1:min(i+2, len(raw))] != "/", c == '?' || c == '#' || c == '&' || c == '=':
		l.path = l.path || !l.vague
	}
	return 0
}

// argReader reads a call's arguments; see passedItself.
type argReader struct {
	code, raw string
	shut      []int  // for each opening bracket, its closing one, or -1
	lists     []bool // for each opening bracket, whether a comma stands in it
}

func isSpace(c byte) bool { return c == ' ' || c == '\t' || c == '\n' || c == '\r' }

// pair matches the brackets.
func (r *argReader) pair() {
	r.shut, r.lists = make([]int, len(r.code)), make([]bool, len(r.code))
	var open []int
	for i := 0; i < len(r.code); i++ {
		r.shut[i] = -1
		switch r.code[i] {
		case '(', '[', '{':
			open = append(open, i)
		case ',':
			if len(open) > 0 {
				r.lists[open[len(open)-1]] = true
			}
		case ')', ']', '}':
			if len(open) > 0 {
				r.shut[open[len(open)-1]] = i
				open = open[:len(open)-1]
			}
		}
	}
}

// word returns the end of the identifier at i.
func (r argReader) word(text string, i int) int {
	for i < len(text) && isIdentByte(text[i]) {
		i++
	}
	return i
}

// before returns the end of what stands before i, after any space.
func (r argReader) before(i int) int {
	for i > 0 && isSpace(r.code[i-1]) {
		i--
	}
	return i
}

func (r argReader) after(i int) int {
	for i < len(r.code) && isSpace(r.code[i]) {
		i++
	}
	return i
}

// groups reports whether the bracket at i only groups, or belongs to a call that
// writes a number out: ("n " + n), String.valueOf(n).
func (r argReader) groups(i int) bool {
	at := r.before(i)
	switch r.code[i] {
	case '[':
		return false
	case '{':
		return at > 0 && r.code[at-1] == ']' // new String[]{…}
	}
	if at > 0 && isIdentByte(r.code[at-1]) {
		start := at
		for start > 0 && (isIdentByte(r.code[start-1]) || r.code[start-1] == '.') {
			start--
		}
		callee := r.code[start:at]
		if callee == "String.valueOf" && r.lists[i] {
			return false // the characters at a number
		}
		if callee == "Convert.ToString" && r.lists[i] {
			return false // a format, or the base
		}
		if !writesOut[callee] && (!formats[callee] || !r.formatsNumber(i+1)) {
			return false
		}
	} else if at > 0 && !strings.ContainsRune("(,+-*/%=:?&|<{", rune(r.code[at-1])) {
		return false // find<User>(id), f!!(id), f(x)(id)
	}
	return r.shut[i] >= 0 && r.staysNumber(r.shut[i]+1)
}

// formatsNumber reports whether the format at i is one literal that writes no
// number as a character.
func (r argReader) formatsNumber(i int) bool {
	for i < len(r.raw) && isSpace(r.raw[i]) {
		i++
	}
	start := i
	for i < len(r.raw) && r.raw[i] != ',' && r.raw[i] != ')' || i < len(r.raw) && r.raw[i] != r.code[i] {
		if r.code[i] != ' ' {
			return false // a name, or a literal joined with something
		}
		i++
	}
	return knownText.MatchString(r.raw[start:i]) && !characterVerb.MatchString(r.raw[start:i])
}

// standsAlone reports whether the name at i is no member of something else, and
// no argument of an infix call.
func (r argReader) standsAlone(i int) bool {
	at := r.before(i)
	if at == 0 {
		return true
	}
	if r.code[at-1] == '.' {
		return false
	}
	if !isIdentByte(r.code[at-1]) {
		return true
	}
	start := at
	for start > 0 && isIdentByte(r.code[start-1]) {
		start--
	}
	return besideName[r.code[start:at]]
}

// staysNumber reports whether what follows the value ending at i leaves it the
// number, or its digits: nothing, an operator, .toString().
func (r argReader) staysNumber(i int) bool {
	for {
		i = r.after(i)
		if rest := r.code[i:]; strings.HasPrefix(rest, "!!") {
			i = r.after(i + 2)
		} else if strings.HasPrefix(rest, "?.") {
			i++
		}
		if i == len(r.code) {
			return true
		}
		switch c := r.code[i]; {
		case c == '(' || c == '[' || c == '{':
			return false
		case isIdentByte(c):
			return besideName[r.code[i:r.word(r.code, i)]]
		case c != '.':
			return true
		}
		start := r.after(i + 1)
		i = r.word(r.code, start)
		if !keepsNumber[r.code[start:i]] {
			return false
		}
		if open := r.after(i); open < len(r.code) && r.code[open] == '(' {
			if r.shut[open] != r.after(open+1) {
				return false // n.ToString(format), or cut off
			}
			i = r.shut[open] + 1
		}
	}
}
