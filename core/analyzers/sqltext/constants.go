package sqltext

import (
	"regexp"
	"strings"

	"github.com/nox-hq/nox/core/lexctx"
)

// SQL put together from constants only is a constant (#1467). Go's own declarations
// answer for Go (golang.go); this file reads the declarations of the other languages,
// which say the same thing: a name the file gives text and never anything else.
//
// A name is a constant when the file declares it with constant text and never writes
// anything else to it: a `let` beside a `const`, a shadowing local of the same name, a
// parameter and a reassignment all take the name back out. Text the reader does not
// follow -- a call, a member, a number, an f-string -- is not constant text.

// constNames answers which of a statement's spliced values are constants.
type constNames interface {
	// only reports whether every one of names, on the lines from first to last, is
	// a constant. False for no answer.
	only(names []string, first, last int) bool
}

// langConsts are one language's constant declarations and the writes that undo them.
type langConsts struct {
	decl *regexp.Regexp   // group 1 the name, group 2 the text it is given
	veto []*regexp.Regexp // group 1 the names written somewhere else
}

// identRE reads the names out of a veto's match: a parameter list, a destructuring
// pattern or a plain name.
var identRE = regexp.MustCompile(`[A-Za-z_$][\w$]*`)

// assignOp is the write a veto rule looks for: `=`, and not `==`.
const assignOp = `\s*(?:[-+*/%]|<<|>>|\*\*)?=(?:[^=]|$)`

var langConstRules = map[lexctx.Lang]*langConsts{
	lexctx.LangJavaScript: {
		decl: regexp.MustCompile(`^\s*(?:export\s+)?const\s+([A-Za-z_$][\w$]*)\s*(?::[^=]+?)?=\s*(.+)$`),
		veto: []*regexp.Regexp{
			regexp.MustCompile(`^\s*(?:export\s+)?(?:let|var)\s+([A-Za-z_$][\w$]*)`),
			regexp.MustCompile(`^\s*(?:export\s+)?(?:const|let|var)\s*[{[](.+)$`),
			regexp.MustCompile(`^\s*([A-Za-z_$][\w$]*)` + assignOp),
			regexp.MustCompile(`^\s*([A-Za-z_$][\w$]*)\s*(?:\+\+|--)`),
			regexp.MustCompile(`\bfunction\b[^(]*\(([^)]*)\)`),
			regexp.MustCompile(`\(([^()]*)\)\s*=>`),
		},
	},
	lexctx.LangJava: {
		decl: regexp.MustCompile(`^\s*(?:(?:public|private|protected|static)\s+)*final\s+(?:[\w<>\[\],.$]+\s+)?([A-Za-z_$][\w$]*)\s*=\s*(.+?);?\s*$`),
		veto: []*regexp.Regexp{
			regexp.MustCompile(`^\s*(?:(?:public|private|protected|static)\s+)*(?:[\w<>\[\],.$]+\s+)?([A-Za-z_$][\w$]*)` + assignOp),
			regexp.MustCompile(`^\s*([A-Za-z_$][\w$]*)` + assignOp),
			regexp.MustCompile(`\(([^()]*)\)\s*(?:throws [\w\s,.]+)?\{`),
		},
	},
	lexctx.LangKotlin: {
		decl: regexp.MustCompile(`^\s*(?:(?:private|internal|public|protected|override)\s+)*(?:const\s+)?val\s+([A-Za-z_]\w*)\s*(?::\s*[^=]+?)?=\s*(.+)$`),
		veto: []*regexp.Regexp{
			regexp.MustCompile(`^\s*(?:(?:private|internal|public|protected|override)\s+)*var\s+([A-Za-z_]\w*)`),
			regexp.MustCompile(`^\s*([A-Za-z_]\w*)` + assignOp),
			regexp.MustCompile(`\bfun\s+[^(]*\(([^)]*)\)`),
		},
	},
	lexctx.LangCSharp: {
		decl: regexp.MustCompile(`^\s*(?:(?:public|private|protected|internal|static)\s+)*const\s+[\w<>\[\],.?]+\s+([A-Za-z_@]\w*)\s*=\s*(.+?);?\s*$`),
		veto: []*regexp.Regexp{
			regexp.MustCompile(`^\s*(?:(?:public|private|protected|internal|static|readonly)\s+)*(?:[\w<>\[\],.?]+\s+)?([A-Za-z_@]\w*)` + assignOp),
			regexp.MustCompile(`^\s*([A-Za-z_@]\w*)` + assignOp),
			regexp.MustCompile(`\(([^()]*)\)\s*(?:where [^{]+)?\{`),
		},
	},
	lexctx.LangPython: {
		decl: regexp.MustCompile(`^([A-Za-z_]\w*)\s*(?::[^=]+)?=\s*(.+)$`),
		veto: []*regexp.Regexp{
			regexp.MustCompile(`^\s+([A-Za-z_]\w*)` + assignOp),
			regexp.MustCompile(`^\s*(?:async\s+)?def\s+\w+\s*\(([^)]*)\)`),
			regexp.MustCompile(`\blambda\s+([^:]+):`),
			regexp.MustCompile(`^\s*for\s+([\w\s,]+)\s+in\b`),
			regexp.MustCompile(`^\s*with\s+.*\s+as\s+([A-Za-z_]\w*)`),
		},
	},
	lexctx.LangRuby: {
		decl: regexp.MustCompile(`^\s*([A-Z]\w*)\s*=\s*(.+)$`),
		veto: []*regexp.Regexp{
			regexp.MustCompile(`\bdef\s+\w+[?!]?\s*\(?([^)\n]*)\)?`),
		},
	},
	lexctx.LangPHP: {
		decl: regexp.MustCompile(`^\s*(?:(?:public|private|protected|static)\s+)*const\s+([A-Za-z_]\w*)\s*=\s*(.+?);?\s*$`),
	},
}

// fileConsts are the names one file declares as text that cannot change.
type fileConsts struct{ names map[string]bool }

// newFileConsts reads a file's declarations. nil when the language has no rule.
func newFileConsts(lang lexctx.Lang, text string) *fileConsts {
	rules := langConstRules[lang]
	if rules == nil {
		return nil
	}
	given := map[string][]string{} // by name: the text each declaration gives it
	writes := map[string]bool{}    // names something else writes
	for _, line := range strings.Split(text, "\n") {
		if comment(line) {
			continue
		}
		if m := rules.decl.FindStringSubmatch(line); m != nil {
			given[m[1]] = append(given[m[1]], strings.TrimRight(m[2], " \t;"))
		}
		for _, rx := range rules.veto {
			for _, m := range rx.FindAllStringSubmatch(line, -1) {
				for _, name := range identRE.FindAllString(m[1], -1) {
					writes[name] = true
				}
			}
		}
	}
	c := &fileConsts{names: map[string]bool{}}
	for range 4 { // a constant may be declared from one declared later
		changed := false
		for name, texts := range given {
			if c.names[name] || writes[name] {
				continue
			}
			if allConstant(texts, c.names) {
				c.names[name] = true
				changed = true
			}
		}
		if !changed {
			break
		}
	}
	return c
}

// only reports whether every one of names is a constant of this file. The whole file
// answers, so a constant declared below the statement still counts.
func (c *fileConsts) only(names []string, _, _ int) bool {
	if c == nil {
		return false
	}
	for _, name := range names {
		if !c.names[name] {
			return false
		}
	}
	return len(names) > 0
}

// allConstant reports whether each of a name's declarations gives it constant text.
func allConstant(texts []string, known map[string]bool) bool {
	for _, t := range texts {
		if !constantText(t, known) {
			return false
		}
	}
	return true
}

// constantText reports whether an expression is string literals, and names that are
// constants, joined by +. Anything else is a value: a call, a member, a number, a
// template value that is not a constant, an f-string.
func constantText(s string, known map[string]bool) bool {
	var names []string
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case c == '\'' || c == '"':
			for i++; i < len(s) && s[i] != c; i++ {
				if s[i] == '\\' {
					i++
				}
			}
		case c == '`':
			i, names = template(s, i, names)
		case identRE.MatchString(s[i : i+1]):
			j := i
			for ; j < len(s) && identRE.MatchString(s[j:j+1]); j++ {
			}
			names = append(names, s[i:j])
			i = j - 1
		case strings.ContainsRune(" \t\r\n+(),", rune(c)):
		default:
			return false // a number, a member, a call, a slice
		}
	}
	for _, n := range names {
		if !known[n] {
			return false
		}
	}
	return true
}

// template reads a template literal at the backtick at i, keeping the expression of
// each `${...}` as a name of its own, and returns the index of its closing backtick.
func template(s string, i int, names []string) (int, []string) {
	for i++; i < len(s) && s[i] != '`'; i++ {
		switch {
		case s[i] == '\\':
			i++
		case s[i] == '$' && i+1 < len(s) && s[i+1] == '{':
			depth, j := 1, i+2
			for ; j < len(s) && depth > 0; j++ {
				switch s[j] {
				case '{':
					depth++
				case '}':
					depth--
				}
			}
			names = append(names, s[i+2:max(i+2, j-1)])
			i = j - 1
		}
	}
	return i, names
}
