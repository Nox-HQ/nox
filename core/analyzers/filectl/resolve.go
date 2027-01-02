package filectl

import (
	"regexp"
	"slices"
	"strings"

	"github.com/nox-hq/nox/core/srcfile"
)

// resolver follows a write's path argument back to base + leaf inside one
// function.
type resolver struct {
	sp     *spec
	code   string
	from   int // the outermost enclosing function's start
	upTo   int // the write
	params map[string]bool
}

const maxDepth = 4

// maxAssignments is how many assignments one name is followed through. Each is looked for from the
// start of the function.
const maxAssignments = 100

var (
	// unwrap is what does not change which file a path names.
	unwrapSuffix = regexp.MustCompile(`\s*\.\s*(?:toFile|toPath|toString|getAbsolutePath|toAbsolutePath|getAbsoluteFile|normalize|getPath|toURI|FullName|absolute|resolve)\s*\(\s*\)\s*$`)
	unwrapCall   = regexp.MustCompile(`^(?:await\s+|new\s+)?(?:String|str|Paths\.get|Path\.of|java\.nio\.file\.Paths\.get|java\.nio\.file\.Path\.of|new\s+(?:java\.io\.)?File|File|Path|pathlib\.Path|filepath\.Clean|path\.normalize|os\.path\.normpath|os\.path\.abspath|Pathname|Pathname\.new|File\.expand_path|path\.Clean)\s*\(`)
	identRe      = regexp.MustCompile(`^\$?[A-Za-z_]\w*$`)
	joinCall     = regexp.MustCompile(`^(?:await\s+)?(?:path\s*\.\s*(?:join|resolve)|posix\s*\.\s*join|join|resolve|os\s*\.\s*path\s*\.\s*join|filepath\s*\.\s*Join|path\s*\.\s*Join|Path\s*\.\s*Combine|System\.IO\.Path\.Combine|(?:java\.nio\.file\.)?Paths\s*\.\s*get|(?:java\.nio\.file\.)?Path\s*\.\s*of|new\s+(?:java\.io\.)?File|File|Path|pathlib\.Path|File\s*\.\s*join|Rails\.root\.join|Pathname\.new)\s*\(`)
	resolveTail  = regexp.MustCompile(`\.\s*(?:resolve|resolveSibling|join|joinpath|Combine)\s*\(`)
	// a name generated here, not handed over
	generated = regexp.MustCompile(`(?i)uuid|nanoid|Date\s*\.\s*now|currentTimeMillis|nanoTime|time\s*\.\s*Now|\btime\s*\(|crypto|random|Guid\s*\.\s*NewGuid|hashlib|digest`)
	// a name that is an identifier, not a file name
	idName  = regexp.MustCompile(`(?i)^(?:id|ids|uuid|guid|key|hash|digest|n|num|number|index|idx|i|j|count|seq|version|timestamp|ts|year|month|day|page|size|limit|offset|status|state|type|kind|format|fmt|ext|extension|lang|locale)$|[a-z0-9](?:Id|ID|Ids|Uuid|UUID|Key|Hash|Count|Index|Number|Num|Type|Format)$|_(?:id|uuid|key|hash|count|num|type|format)$`)
	chainRe = regexp.MustCompile(`\$?[A-Za-z_]\w*(?:\s*(?:\.|->|\?\.)\s*[A-Za-z_]\w*(?:\s*\(\s*\))?|\s*\[\s*(?::?\w+|['"][^'"]*['"])\s*\])*`)
	// argCall is a call with arguments: what it returns is derived, not the name passed in
	argCall = regexp.MustCompile(`([A-Za-z_$][\w$.]*)\s*\(`)
)

// handed returns the handed-in name a path expression joins onto a base the
// function owns, or "". read are the assignments it comes from, as in assigned.
func (r *resolver) handed(e string, depth int, read []int) string {
	if depth > maxDepth {
		return ""
	}
	e = r.trim(e)
	if e == "" {
		return ""
	}
	if identRe.MatchString(e) {
		// a path handed in whole has no base to escape, unless the function
		// joins it onto one first: p = path.join(BASE, p)
		rhs, at := r.assigned(e, read)
		if rhs == "" {
			return ""
		}
		return r.handed(rhs, depth+1, append(read, at))
	}
	if inner, ok := unwrapped(e); ok {
		return r.handed(inner, depth+1, read)
	}
	if m := joinCall.FindStringIndex(e); m != nil {
		if cl := matchClose(e, m[1]-1, '(', ')'); cl == len(e)-1 {
			args := splitTop(e[m[1]:cl])
			if len(args) >= 2 {
				return r.leafOf(args[0], args[1:], read)
			}
		}
	}
	// base.resolve(leaf), base.join(leaf), Path.Combine is covered above
	if locs := resolveTail.FindAllStringIndex(e, -1); len(locs) > 0 {
		last := locs[len(locs)-1]
		if cl := matchClose(e, last[1]-1, '(', ')'); cl == len(e)-1 && topLevel(e, last[0]) {
			return r.leafOf(e[:last[0]], splitTop(e[last[1]:cl]), read)
		}
	}
	// base + leaf, base . leaf (PHP), base / leaf (pathlib)
	if parts := r.sp.concat(e); len(parts) >= 2 {
		return r.leafOf(parts[0], parts[1:], read)
	}
	// one interpolated string: `${base}/${leaf}`, f"{base}/{leaf}", "#{base}/#{leaf}"
	if base, leaves, ok := interpolated(e); ok {
		return r.leafOf(base, leaves, read)
	}
	return ""
}

// unwrapped returns what a single-argument wrapper holds: Paths.get(p), new File(p), String(p).
func unwrapped(e string) (string, bool) {
	m := unwrapCall.FindStringIndex(e)
	if m == nil {
		return "", false
	}
	cl := matchClose(e, m[1]-1, '(', ')')
	if cl != len(e)-1 {
		return "", false
	}
	args := splitTop(e[m[1]:cl])
	if len(args) != 1 {
		return "", false
	}
	return args[0], true
}

// leafOf returns the handed-in name among leaves when base is the function's
// own, or "".
func (r *resolver) leafOf(base string, leaves []string, read []int) string {
	base = r.trim(base)
	if base == "" || r.handedBase(base, 0) {
		return ""
	}
	for _, l := range leaves {
		if n := r.leafName(l, read); n != "" {
			return n
		}
	}
	return ""
}

// handedBase reports whether the base directory itself came from outside: a
// parameter, or a value derived from one.
func (r *resolver) handedBase(base string, depth int) bool {
	base = r.trim(base)
	if r.sp.request.MatchString(base) {
		return true
	}
	root := rootOf(base)
	if root == "" {
		return false // a literal, or a call on nothing named: the function's own
	}
	if r.params[root] {
		return true
	}
	if depth < maxDepth && identRe.MatchString(base) {
		if rhs, _ := r.assigned(base, nil); rhs != "" {
			// the base was built here: owned unless built from a handed-in base
			if m := joinCall.FindStringIndex(r.trim(rhs)); m != nil {
				args := splitTop(r.trim(rhs)[m[1]:max(m[1], len(r.trim(rhs))-1)])
				if len(args) > 0 {
					return r.handedBase(args[0], depth+1)
				}
			}
			return r.handedBase(rhs, depth+1)
		}
	}
	return false
}

// leafName returns the handed-in name in one leaf expression, or "". read are the assignments it
// comes from.
func (r *resolver) leafName(l string, read []int) string {
	l = r.trim(l)
	for range maxDepth {
		inner, ok := unwrapped(l)
		if !ok {
			break
		}
		l = r.trim(inner)
	}
	if l == "" || generated.MatchString(l) {
		return ""
	}
	if identRe.MatchString(l) && !r.params[strings.TrimPrefix(l, "$")] {
		if rhs, at := r.assigned(l, read); rhs != "" {
			return r.leafName(rhs, append(read, at))
		}
	}
	if m := r.sp.request.FindString(l); m != "" {
		return strings.TrimSpace(m)
	}
	// a call with arguments derives a value (a hash, an encoder, Sprintf):
	// its arguments are not the name; a no-argument getter (dto.getName())
	// and a string conversion are.
	stripped := stripArgCalls(l)
	for _, c := range chainRe.FindAllString(stripped, -1) {
		root := rootOf(c)
		if root == "" {
			continue
		}
		if !r.params[root] {
			// a property of a local bound to the request -- f =
			// request.files["doc"]; f.filename -- came from the request
			if c == root {
				continue
			}
			if from, _ := r.assigned(root, read); !r.sp.request.MatchString(from) {
				continue
			}
		}
		last := lastSegment(c)
		if idName.MatchString(last) || idName.MatchString(root) {
			continue
		}
		return strings.Join(strings.Fields(c), "")
	}
	return ""
}

// stripArgCalls blanks every call that takes arguments, keeping string
// conversions (String(x), str(x), x.toString()) whose argument is the name.
func stripArgCalls(l string) string {
	b := []byte(l)
	for _, m := range argCall.FindAllStringSubmatchIndex(l, -1) {
		name := l[m[2]:m[3]]
		open := m[1] - 1
		cl := matchClose(l, open, '(', ')')
		if cl < 0 || strings.TrimSpace(l[open+1:cl]) == "" {
			continue
		}
		switch strings.TrimPrefix(name, "new ") {
		case "String", "str", "String.valueOf", "Objects.toString", "strval", "Convert.ToString", "string":
			continue
		}
		for i := m[0]; i <= cl; i++ {
			if b[i] != '\n' {
				b[i] = ' '
			}
		}
	}
	return string(b)
}

func rootOf(e string) string {
	e = strings.TrimSpace(e)
	e = strings.TrimPrefix(e, "this.")
	e = strings.TrimPrefix(e, "self.")
	if strings.HasPrefix(e, "this") || strings.HasPrefix(e, "self") || strings.HasPrefix(e, "@") {
		return ""
	}
	m := regexp.MustCompile(`^\$?([A-Za-z_]\w*)`).FindStringSubmatch(e)
	if m == nil {
		return ""
	}
	return m[1]
}

var segRe = regexp.MustCompile(`[A-Za-z_]\w*`)

func lastSegment(c string) string {
	s := segRe.FindAllString(c, -1)
	if len(s) == 0 {
		return ""
	}
	last := s[len(s)-1]
	// a getter names its property: getOrgId -> OrgId
	if strings.HasPrefix(last, "get") && len(last) > 3 && last[3] >= 'A' && last[3] <= 'Z' {
		return strings.ToLower(last[3:4]) + last[4:]
	}
	return last
}

// trim strips await, enclosing parentheses, casts and the suffixes that do
// not change which file a path names.
func (r *resolver) trim(e string) string {
	for {
		e0 := e
		e = strings.TrimSpace(strings.TrimRight(strings.TrimSpace(e), ";,"))
		e = strings.TrimPrefix(e, "await ")
		e = strings.TrimSuffix(e, "!")
		e = asCast.ReplaceAllString(e, "")
		e = unwrapSuffix.ReplaceAllString(e, "")
		if strings.HasPrefix(e, "(") && matchClose(e, 0, '(', ')') == len(e)-1 {
			e = e[1 : len(e)-1]
		}
		if e == e0 {
			return e
		}
	}
}

var asCast = regexp.MustCompile(`\s+as\s+[\w.<>\[\]|]+$`)

// topLevel reports whether offset at is outside every bracket of e.
func topLevel(e string, at int) bool {
	depth := 0
	for i := 0; i < at && i < len(e); i++ {
		switch e[i] {
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			depth--
		}
	}
	return depth == 0
}

// assigned returns the right-hand side of the last assignment to name in the
// function before the write, and where it stands, or "". It passes over those in
// read: in name = clean(name) the name inside is the one from before, and
// a = b with b = a would never end.
func (r *resolver) assigned(name string, read []int) (rhs string, at int) {
	if len(read) >= maxAssignments {
		return "", 0
	}
	name = strings.TrimPrefix(name, "$")
	body := r.code[r.from:r.upTo]
	re := regexp.MustCompile(`(?:^|[^\w.$>])\$?` + srcfile.Quote(name) + `\s*(?::\s*[\w.<>\[\]|? ]+?)?\s*(?::=|=)\s*`)
	locs := re.FindAllStringIndex(body, -1)
	for i := len(locs) - 1; i >= 0; i-- {
		start := locs[i][1]
		if slices.Contains(read, start) {
			continue
		}
		if start < len(body) && (body[start] == '=' || body[start] == '>') {
			continue // ==, =>
		}
		if p := locs[i][1] - 1; p > 0 {
			// skip comparisons and compound assignment: !=, <=, >=, +=
			j := strings.LastIndexByte(body[:p+1], '=')
			if j > 0 && strings.ContainsRune("!<>+-*/%&|^", rune(body[j-1])) {
				continue
			}
		}
		end := rhsEnd(body, start)
		return strings.TrimSpace(body[start:end]), start
	}
	return "", 0
}

// rhsEnd returns where an assignment's right-hand side ends: a semicolon, a
// top-level comma or closing bracket, or the line's end at depth zero.
func rhsEnd(s string, start int) int {
	depth := 0
	for i := start; i < len(s); i++ {
		switch s[i] {
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			depth--
			if depth < 0 {
				return i
			}
		case ';':
			if depth == 0 {
				return i
			}
		case '\n':
			if depth == 0 {
				// a continued expression: the next line starts with an operator
				rest := strings.TrimLeft(s[i+1:], " \t")
				if rest != "" && strings.ContainsRune("+.?:", rune(rest[0])) && !strings.HasPrefix(rest, "...") {
					continue
				}
				return i
			}
		}
	}
	return len(s)
}

// interpolated splits one interpolated string into the text before its first
// interpolation (the base; "" when the string starts with one) and the
// interpolations after it. The string body is masked, the interpolations are
// code: `${dir}/${name}.csv` reads as "`${dir}  ${name}    `".
func interpolated(e string) (base string, leaves []string, ok bool) {
	if len(e) < 2 {
		return "", nil, false
	}
	q := e[len(e)-1]
	if q != '`' && q != '"' && q != '\'' {
		return "", nil, false
	}
	open := strings.IndexByte(e, q)
	if open < 0 || open == len(e)-1 {
		return "", nil, false
	}
	prefix := strings.TrimSpace(e[:open])
	if prefix != "" && prefix != "f" && prefix != "$" && prefix != "$@" && prefix != "@$" && prefix != "s" {
		return "", nil, false
	}
	body := e[open+1 : len(e)-1]
	var parts []string
	var firstAt = -1
	for i := 0; i < len(body); i++ {
		if body[i] != '{' {
			continue
		}
		cl := matchClose(body, i, '{', '}')
		if cl < 0 {
			break
		}
		if firstAt < 0 {
			firstAt = i
		}
		parts = append(parts, strings.TrimSpace(body[i+1:cl]))
		i = cl
	}
	if len(parts) == 0 {
		return "", nil, false
	}
	// the body is masked: literal text before the first interpolation is
	// blanks, a string that opens with one has none
	if lead := strings.TrimRight(body[:firstAt], "$#"); lead != "" {
		// literal text before the first interpolation: a base the code wrote
		return `"lit"`, parts, true
	}
	if len(parts) < 2 {
		return "", nil, false
	}
	return parts[0], parts[1:], true
}
