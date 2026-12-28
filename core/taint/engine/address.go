package engine

import (
	"go/ast"
	"go/token"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/nox-hq/nox/core/lexctx"
	"github.com/nox-hq/nox/core/taint"
)

// An address whose host the code writes down itself stays with that host, whatever value
// comes after the first `/`, `?` or `#` behind it (#1526): such a value chooses a path or
// a query, not the server the request goes to.
//
// Two forms count, and nothing else: text that begins with such a host, with more joined
// to its end, and a variable that every assignment in the function gives such text.

// fixedAddress stands for text that begins with a fixed host; any other start is the name
// of the variable the text begins with, or "" for what can't be told.
const fixedAddress = `"`

const hostText = `https?://[A-Za-z0-9.-]+(?::\d+)?(?:[/?]|#(?:[^{@$]|$))`

var (
	hostStart = regexp.MustCompile("^(?:\"\"\"|'''|[\"'`])" + hostText)
	// textPrefixes are what may stand before a text and only say how it is read. In
	// JavaScript, f`…` calls f.
	textPrefixes = map[langKind]*regexp.Regexp{
		langPython: regexp.MustCompile(`^[fFrRbBuU]{1,2}`), langScala: regexp.MustCompile(`^(?:s|f|raw)`),
		langCSharp: regexp.MustCompile(`^(?:\$@?|@\$?)`), langDart: regexp.MustCompile(`^r`), langRust: regexp.MustCompile(`^r`),
	}
	// Not $url: PHP and Perl take a variable that was never set as an empty text.
	nameStart = regexp.MustCompile(`^([A-Za-z_]\w*)\s*`)
	// chooses is what can make the text another one after all: a choice, a comparison,
	// a second value, or arithmetic.
	chooses = regexp.MustCompile(`[?|&<>=,;!{}*/~^-]|\b(?:if|else|or|and|unless|when|match|in|is|as|not|instanceof|rescue|then|for)\b`)
	// wraps are the calls that make an address object of one text. The same name may be any
	// function in another language.
	wraps = map[langKind]*regexp.Regexp{
		langJavaScript: regexp.MustCompile(`^new\s+URL\s*\(`), langCSharp: regexp.MustCompile(`^new\s+(?:System\.)?Uri\s*\(`),
		langJava: jvmAddress, langKotlin: jvmAddress, langScala: jvmAddress, langGroovy: jvmAddress,
		langRuby: regexp.MustCompile(`^URI(?:\.parse)?\s*\(`), langDart: regexp.MustCompile(`^Uri\.parse\s*\(`),
		langSwift: regexp.MustCompile(`^URL(?:\.init|\.string)?\s*\(`), langRust: regexp.MustCompile(`^Url\.parse\s*\(`),
	}
	jvmAddress = regexp.MustCompile(`^(?:new\s+)?(?:(?:java\.net\.)?(?:URL|URI)(?:\.create)?|Uri\.parse)\s*\(`)
	// fillsIn are the calls that fill in a text, their first argument. Rust's format!( is
	// read as format (.
	fillsIn = map[langKind]*regexp.Regexp{
		langJava: javaFormat, langKotlin: javaFormat, langScala: javaFormat, langGroovy: javaFormat, langSwift: regexp.MustCompile(`^String\s*\(format:`),
		langCSharp: regexp.MustCompile(`^(?:[Ss]tring|String)\.Format\s*\(`), langLua: regexp.MustCompile(`^string\.format\s*\(`),
		langRuby: regexp.MustCompile(`^(?:sprintf|format)\s*\(`), langPHP: regexp.MustCompile(`^sprintf\s*\(`), langPerl: regexp.MustCompile(`^sprintf\s*\(`),
		langRust: regexp.MustCompile(`^format \(`),
	}
	javaFormat = regexp.MustCompile(`^String\.format\s*\(`)
	label      = regexp.MustCompile(`^\s*[A-Za-z_]\w*\s*:(?:\s|$)`)
	// joined is all that may stand behind the start, outside brackets: more text and values
	// joined to it, or the values that fill it in.
	joined = regexp.MustCompile(`^(?:(?:[+%]|\.\.|\.\s*[$(])[^,;]*|\.\s*)$`)
	// pyFormat fills in the text before it. In Java, "a".format(b) is b.
	pyFormat = regexp.MustCompile(`^\.format\s*\([^()]*\)`)
)

// addressStart says what a text expression begins with. code is raw with its literals
// blank.
func addressStart(lang langKind, code, raw string) string { return startWithin(lang, code, raw, 3) }

// startWithin is addressStart for a text in at most so many calls, one inside the other.
func startWithin(lang langKind, code, raw string, calls int) string {
	if len(code) != len(raw) || calls == 0 {
		return ""
	}
	cut := len(raw) - len(strings.TrimLeft(raw, " \t\n"))
	code, raw = code[cut:], strings.TrimRight(raw[cut:], " \t\n;")
	code = code[:len(raw)]
	for i, call := range []*regexp.Regexp{wraps[lang], fillsIn[lang]} {
		if call == nil {
			continue
		}
		head := call.FindString(code)
		if head == "" {
			continue
		}
		if closing := matchParen(code, strings.IndexByte(head, '(')); closing != len(strings.TrimRight(code, " \t\n!"))-1 {
			return ""
		}
		end := strings.LastIndexByte(code, ')')
		if i == 1 && label.MatchString(code[len(head):end]) {
			return "" // string.Format(arg0: a, format: b)
		}
		args, _ := startsWithin(lang, code[len(head):end], raw[len(head):end], calls-1)
		if len(args) == 0 || i == 0 && len(args) != 1 {
			return ""
		}
		return args[0]
	}
	start, end, open := "", 0, 0
	if before := textPrefixes[lang]; before != nil {
		open = len(before.FindString(raw))
	}
	if hostStart.MatchString(raw[open:]) {
		if end = textEnd(raw, open); end < 0 {
			return ""
		}
		start = fixedAddress
	} else if m := nameStart.FindStringSubmatch(code); m != nil {
		start, end = m[1], len(m[0])
	} else {
		return ""
	}
	rest := strings.TrimSpace(outsideBrackets(code[end:]))
	rest = strings.ReplaceAll(strings.ReplaceAll(rest, "<>", "+"), "->", ".")
	if lang == langPython {
		rest = strings.TrimSpace(pyFormat.ReplaceAllString(rest, ""))
	}
	if rest != "" && !joined.MatchString(rest) || chooses.MatchString(rest) {
		return ""
	}
	return start
}

// textEnd returns the offset behind the text that starts with the quote at open, -1 if it
// does not end. A quote in a value, `{d["k"]}`, ends it as well: what follows is then no
// text that is joined, and nothing can be told.
func textEnd(raw string, open int) int {
	quote := raw[open : open+1]
	if t := strings.Repeat(quote, 3); strings.HasPrefix(raw[open:], t) {
		quote = t
	}
	for i := open + len(quote); i < len(raw); i++ {
		if raw[i] == '\\' {
			i++
		} else if strings.HasPrefix(raw[i:], quote) {
			return i + len(quote)
		}
	}
	return -1
}

// outsideBrackets blanks what stands in brackets, and keeps the brackets.
func outsideBrackets(code string) string {
	out := []byte(code)
	depth := 0
	for i := range out {
		switch out[i] {
		case '(', '[', '{':
			if depth > 0 {
				out[i] = ' '
			}
			depth++
		case ')', ']', '}':
			depth--
			if depth > 0 {
				out[i] = ' '
			}
		default:
			if depth > 0 {
				out[i] = ' '
			}
		}
	}
	return string(out)
}

// argumentStarts returns addressStart of each positional argument, and of the named ones.
func argumentStarts(lang langKind, code, raw string) (positional []string, named map[string]string) {
	return startsWithin(lang, code, raw, 3)
}

func startsWithin(lang langKind, code, raw string, calls int) (positional []string, named map[string]string) {
	if len(code) != len(raw) {
		return nil, nil
	}
	arg := func(from, to int) {
		c, r := code[from:to], raw[from:to]
		if strings.TrimSpace(r) == "" {
			return
		}
		if !isKeywordArg(c) {
			if name := label.FindString(c); name != "" { // GetAsync(requestUri: url)
				c, r = c[len(name):], r[len(name):]
			}
			positional = append(positional, startWithin(lang, c, r, calls))
			return
		}
		if name, _, ok := keywordParts(c); ok {
			if named == nil {
				named = map[string]string{}
			}
			at := strings.IndexByte(c, '=') + 1
			named[name] = startWithin(lang, c[at:], r[at:], calls)
		}
	}
	depth, from := 0, 0
	for i := 0; i < len(code); i++ {
		switch code[i] {
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			depth--
		case ',':
			if depth == 0 {
				arg(from, i)
				from = i + 1
			}
		}
	}
	arg(from, len(code))
	return positional, named
}

// goAddressStart is addressStart for Go.
func goAddressStart(e ast.Expr) string {
	switch e := e.(type) {
	case *ast.ParenExpr:
		return goAddressStart(e.X)
	case *ast.Ident:
		return e.Name
	case *ast.BinaryExpr:
		if e.Op == token.ADD {
			return goAddressStart(e.X)
		}
	case *ast.BasicLit:
		if text, err := strconv.Unquote(e.Value); err == nil && goHost.MatchString(text) {
			return fixedAddress
		}
	case *ast.CallExpr:
		s, ok := e.Fun.(*ast.SelectorExpr)
		if !ok || s.Sel.Name != "Sprintf" || len(e.Args) == 0 {
			return ""
		}
		if pkg, ok := s.X.(*ast.Ident); ok && pkg.Name == "fmt" && goAddressStart(e.Args[0]) == fixedAddress {
			return fixedAddress
		}
	}
	return ""
}

var goHost = regexp.MustCompile(`^` + hostText)

// outerNames are the variables of the file itself. In a function, their name may mean them.
func outerNames(lang lexctx.Lang, units []unitDraft) map[string]bool {
	outer := map[string]bool{}
	for i := range units {
		if units[i].funcName == "" && !undeclared[lang] {
			for _, name := range units[i].unset {
				outer[name] = true
			}
			for j := range units[i].stmts {
				outer[units[i].stmts[j].assigns] = true
			}
		}
	}
	return outer
}

// undeclared are the languages in which the first assignment makes a variable, or none can
// be empty.
var undeclared = map[lexctx.Lang]bool{lexctx.LangPython: true, lexctx.LangRuby: true, lexctx.LangPHP: true, lexctx.LangElixir: true, lexctx.LangRust: true}

// attachAddresses records the variables of each unit that only ever hold an address with
// a fixed host. Most extractors don't say whether an assignment always runs, so every one
// of them has to give such text, and everywhere else in the function the name is only read
// (see wordUses). Where a variable is declared, it has to be here: one of the file or of an
// object may be empty.
func attachAddresses(lang lexctx.Lang, units []taint.Unit, outer map[string]bool, content []byte) {
	var words *wordUses
	for i := range units {
		u := &units[i]
		// waits counts what has to be known about a name first; -1 is a no.
		waits, usedBy := map[string]int{}, map[string][]string{}
		grounded := map[string]bool{} // by something else than itself
		declared := map[string]bool{}
		for _, p := range append(slices.Clone(u.Params), u.Unset...) {
			waits[p] = -1
		}
		for j := range u.Stmts {
			st := &u.Stmts[j]
			name := st.Assigns
			declared[name] = declared[name] || st.Declares || undeclared[lang]
			if u.FuncName != "" && outer[name] {
				waits[name] = -1
			}
			switch {
			case name == "" || waits[name] < 0:
			case st.Address == "" || st.FieldBinding:
				waits[name] = -1
			case st.Address == name: // more joined to its end
			case st.Address == fixedAddress:
				waits[name] = max(waits[name], 0)
				grounded[name] = true
			default:
				waits[name]++
				grounded[name] = true
				usedBy[st.Address] = append(usedBy[st.Address], name)
			}
		}
		sets := map[string]int{}
		for j := range u.Stmts {
			if name := u.Stmts[j].Assigns; waits[name] >= 0 && grounded[name] {
				sets[name]++
			}
		}
		if len(sets) > 0 && words == nil {
			words = readWords(lang, units, content)
		}
		from, to := 0, 0
		if len(sets) > 0 {
			from, to = words.lines(u)
		}
		for name, n := range sets {
			if !words.onlyRead(from, to, name, n) {
				waits[name] = -1
			}
		}
		var ready []string
		for name, n := range waits {
			if n == 0 && grounded[name] && declared[name] {
				ready = append(ready, name)
			}
		}
		for len(ready) > 0 {
			name := ready[len(ready)-1]
			ready = ready[:len(ready)-1]
			if u.Addresses == nil {
				u.Addresses = map[string]bool{}
			}
			u.Addresses[name] = true
			for _, other := range usedBy[name] {
				if waits[other] > 0 {
					waits[other]--
					if waits[other] == 0 && declared[other] {
						ready = append(ready, other)
					}
				}
			}
		}
	}
}

// inFixedAddress reports whether v, or a source written in the argument itself, only
// stands in arguments that are an address with a fixed host. slots are the arguments that
// count, nil for all, and names the named ones.
func inFixedAddress(unit *taint.Unit, info taint.SinkArgInfo, slots []int, names []string, v string, inline map[string]inlineOperand) bool {
	fixed := func(start string) bool { return start == fixedAddress || unit.Addresses[start] }
	if info.ArgCount == 0 && len(info.KeywordVars) == 0 {
		return unit.Addresses[v] // it is what the call belongs to
	}
	found := false
	for i, vars := range info.PositionalVars {
		op, isInline := inline[v]
		if slots != nil && !slices.Contains(slots, i) || !slices.Contains(vars, v) && (!isInline || op.slot != i) {
			continue
		}
		if i >= len(info.Addresses) || !fixed(info.Addresses[i]) {
			return false
		}
		found = true
	}
	for name, vars := range info.KeywordVars { // in any order: each has to
		if slots == nil && slices.Contains(vars, v) && (names == nil || slices.Contains(names, name)) {
			if !fixed(info.NamedAddresses[name]) {
				return false
			}
			found = true
		}
	}
	return found
}
