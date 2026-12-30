package engine

import (
	"go/ast"
	"go/token"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/nox-hq/nox/core/taint"
)

// An address goes to the server the code names if it begins with a text that holds the
// scheme, the host and the first `/`, `?` or `#` behind it (#1526).
const fixedAuthority = `https?://[A-Za-z0-9.-]+(?::\d+)?`

// In Ruby, `#{`, `#@` and `#$` can put a value where a fragment would start.
const fixedServer = fixedAuthority + `(?:[/?]|#[^{@$])`

var (
	fixedServerRe      = regexp.MustCompile("^[\"'`]" + fixedServer)
	fixedLiteralPrefix = regexp.MustCompile("^" + fixedAuthority + "[/?#]")
	// textMark stands before a text and only says how it is read. In JavaScript, f`…` is a call.
	textMark = map[langKind]*regexp.Regexp{
		langPython: regexp.MustCompile(`^[fFrRuU]{1,2}`), langCSharp: regexp.MustCompile(`^(?:\$@?|@\$?)`), langScala: regexp.MustCompile(`^(?:s|f|raw)`),
	}
	// Behind the text, only more may be joined to it. Brackets are empty here.
	joinedPlus   = joinedBy(`\+`)
	joinedBehind = map[langKind]*regexp.Regexp{
		langPerl: joinedBy(`\.`), langLua: joinedBy(`\.\.`), langElixir: joinedBy(`<>`),
		langPython: regexp.MustCompile(joinedPlus.String() + `|^\s*%` + joinedValue + `$|^\.format\(\s*\)\s*$`),
	}
	// constantRe declares a name that never gets another value, in JavaScript, Java, Kotlin and Dart.
	constantRe = regexp.MustCompile(`^\s*(?:const|val|final)\s+(?:(?:String|var)\s+)?([A-Za-z_$][\w$]*)(?:\s*:\s*[Ss]tring)?\s*=`)
	nameRe     = regexp.MustCompile(`[A-Za-z_$][\w$]*`)
)

const joinedValue = `\s*(?:[\w$@.]|\(\s*\)|\[\s*\])*\s*`

func joinedBy(operator string) *regexp.Regexp {
	return regexp.MustCompile(`^(?:\s*` + operator + joinedValue + `)*$`)
}

// goesToFixedServer reports whether an expression is such an address. code is raw with its
// literals blank.
func goesToFixedServer(lang langKind, code, raw string) bool {
	if len(code) != len(raw) {
		return false
	}
	start := len(raw) - len(strings.TrimLeft(raw, " \t\n"))
	if mark := textMark[lang]; mark != nil {
		start += len(mark.FindString(raw[start:]))
	}
	if !fixedServerRe.MatchString(raw[start:]) {
		return false
	}
	// An escaped quote or one in a value ends the text early. What follows is then blank, or
	// it is code that nothing joins to the text.
	length := strings.IndexByte(raw[start+1:], raw[start])
	if length < 0 {
		return false
	}
	joined := joinedBehind[lang]
	if joined == nil {
		joined = joinedPlus
	}
	return joined.MatchString(emptyBrackets(code[start+length+2:]))
}

// emptyBrackets blanks what stands in brackets.
func emptyBrackets(code string) string {
	out := []byte(code)
	depth := 0
	for i, c := range out {
		if strings.IndexByte(")]}", c) >= 0 {
			depth--
		}
		if depth > 0 {
			out[i] = ' '
		}
		if strings.IndexByte("([{", c) >= 0 {
			depth++
		}
	}
	return string(out)
}

// goGoesToFixedServer is the same for Go, also of fmt.Sprintf.
func goGoesToFixedServer(e ast.Expr) bool {
	e = goAddressLead(e)
	if call, ok := e.(*ast.CallExpr); ok {
		if s, ok := call.Fun.(*ast.SelectorExpr); ok && s.Sel.Name == "Sprintf" && len(call.Args) > 0 {
			pkg, ok := s.X.(*ast.Ident)
			return ok && pkg.Name == "fmt" && goFixedAddressLiteral(call.Args[0])
		}
	}
	return goFixedAddressLiteral(e)
}

func goAddressLead(e ast.Expr) ast.Expr {
	for {
		add, ok := e.(*ast.BinaryExpr)
		if !ok || add.Op != token.ADD {
			return e
		}
		e = add.X
	}
}

func goFixedAddressLiteral(e ast.Expr) bool {
	if lit, ok := e.(*ast.BasicLit); ok && lit.Kind == token.STRING {
		text, err := strconv.Unquote(lit.Value)
		return err == nil && fixedLiteralPrefix.MatchString(text)
	}
	return false
}

// withConstants extracts the units and marks the arguments that are nothing but a constant with such an
// address. Between the constant and the call its name must not come up, nor its block end:
// then no other variable of that name can be meant.
func withConstants(lang langKind, lines []logicalLine, extract func([]logicalLine) []unitDraft) []unitDraft {
	units := extract(lines)
	type constant struct{ depth, block, used int }
	known := map[string]constant{}
	usedAt := map[int]map[string]bool{}
	blocks, last := []int{0}, 0 // the blocks around the line, each with a number of its own
	unended := ""               // the constant of the line before, if that has no semicolon
	for _, ll := range lines {
		if text := strings.TrimSpace(ll.code); text != "" && unended != "" {
			if text[0] != '}' && !isIdentByte(text[0]) {
				delete(known, unended) // it goes on: ? a : b
			}
			unended = ""
		}
		for _, c := range ll.code {
			switch c {
			case '{':
				last++
				blocks = append(blocks, last)
			case '}':
				if blocks = blocks[:len(blocks)-1]; len(blocks) == 0 {
					last++
					blocks = []int{last}
				}
			}
		}
		for _, name := range nameRe.FindAllString(ll.raw, -1) {
			c, ok := known[name]
			switch {
			case !ok:
			case c.used != 0 || c.depth >= len(blocks) || blocks[c.depth] != c.block:
				if c.used == ll.line {
					usedAt[ll.line][name] = false // twice on this line: which one is the constant?
				}
				delete(known, name)
			default:
				if usedAt[ll.line] == nil {
					usedAt[ll.line] = map[string]bool{}
				}
				usedAt[ll.line][name] = true
				known[name] = constant{c.depth, c.block, ll.line}
			}
		}
		if m := constantRe.FindStringSubmatchIndex(ll.code); m != nil && len(ll.code) == len(ll.raw) && goesToFixedServer(lang, ll.code[m[1]:], ll.raw[m[1]:]) {
			name := ll.code[m[2]:m[3]]
			known[name] = constant{len(blocks) - 1, blocks[len(blocks)-1], 0}
			if !ll.ended {
				unended = name
			}
		}
	}
	for i := range units {
		for j := range units[i].stmts {
			st := &units[i].stmts[j]
			names := usedAt[st.line]
			if len(names) == 0 {
				continue
			}
			for call, info := range st.sinkArgs {
				info.each(func(a *sinkArgDraft) {
					for slot, arg := range a.positionalArgs {
						if names[strings.TrimSpace(arg)] {
							a.fixedServer = append(a.fixedServer, slot)
						}
					}
				})
				st.sinkArgs[call] = info
			}
		}
	}
	return units
}

// inFixedServer reports a request whose address is such a one, in each place that counts:
// slots, or without them each argument that is more than a literal.
func inFixedServer(sink *taint.Sink, info taint.SinkArgInfo, slots []int, slotted bool) bool {
	if sink.VulnClass != taint.VulnSSRF || len(info.FixedServer) == 0 || !slotted && len(info.KeywordArgs) > 0 {
		return false
	}
	if !slotted {
		slots = nil
		for i, arg := range info.PositionalArgs {
			if strings.TrimSpace(arg) != "" {
				slots = append(slots, i)
			}
		}
	}
	return !slices.ContainsFunc(slots, func(slot int) bool { return !slices.Contains(info.FixedServer, slot) })
}
