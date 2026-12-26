package engine

import (
	"regexp"
	"strings"

	"github.com/nox-hq/nox/core/lexctx"
	"github.com/nox-hq/nox/core/taint"
)

// A host allowlist is the SSRF defence written as a guard rather than a call:
//
//	const u = new URL(process.env.TARGET_URL);
//	if (u.protocol !== 'https:' || u.hostname !== 'raw.githubusercontent.com') {
//	  process.exit(2);
//	}
//	await fetch(u.href);
//
// No sanitizer is called, so the value reaching fetch was never "cleared", and
// TAINT-006 reported every such fetch exactly as it reported the unguarded one
// (Nox-HQ/nox#1096: nox-hq.dev's sync-plugins.mjs, and the same shape in Python
// and in a shell `case`). What makes the guard a defence is not that it reads
// the value but two things together:
//
//  1. its condition pins the HOST to literals: every term compares the parsed
//     URL's host (hostname/host/origin/netloc) or scheme against a string
//     literal, at least one of them the host, joined by OR, so the branch runs
//     whenever the host is anything else; and
//  2. that branch does not fall through: its last statement exits, throws,
//     raises or returns.
//
// Either alone is not a defence. A guard whose branch logs and continues
// validates nothing, and a condition that compares the host to a variable
// pins it to whatever the variable holds. Both are required here, and a
// comparison this does not recognize (an allowlist Set, a regex test) leaves
// the finding as it was: unrecognized is not refuted.
//
// It clears SSRF only. A host pinned to a literal says nothing about the path a
// shell command interpolates or the query an SQL statement concatenates.

// hostAllowlistsFor returns the host allowlist guards in content.
func hostAllowlistsFor(lang lexctx.Lang, content []byte) []taint.HostAllowlist {
	src := newGuardSource(lang, content)
	switch lang {
	case lexctx.LangJavaScript:
		return jsHostAllowlists(src.lines)
	case lexctx.LangPython:
		return pyHostAllowlists(src.lines)
	case lexctx.LangShell:
		return shellHostAllowlists(src)
	}
	return nil
}

// guardSource is the guard text of one file: the lines as the scanners read
// them, plus the regions lexctx found in the original, so a keyword the mask
// had to leave in place can still be required to be code.
type guardSource struct {
	lines   []string
	at      []int // byte offset in the original where each line begins
	regions []lexctx.Region
}

func newGuardSource(lang lexctx.Lang, content []byte) *guardSource {
	regions := lexctx.Classify(lang, content)
	src := &guardSource{
		lines:   strings.Split(string(guardText(lang, content, regions)), "\n"),
		regions: regions,
	}
	off := 0
	for _, l := range src.lines {
		src.at = append(src.at, off)
		off += len(l) + 1 // the line's own bytes and its newline
	}
	return src
}

// code reports whether column col of line i is code in the original content
// rather than a comment or a string.
func (g *guardSource) code(i, col int) bool {
	if i < 0 || i >= len(g.at) {
		return false
	}
	return lexctx.KindAt(g.regions, g.at[i]+col) == lexctx.KindCode
}

var (
	// A string literal in the languages here: '…', "…" or a template with no
	// interpolation. Escapes inside are not needed to recognize a host.
	litRe = `(?:'[^'\\]*'|"[^"\\]*"|` + "`[^`$\\\\]*`" + `)`

	jsHostTermRe = regexp.MustCompile(`^([A-Za-z_$][\w$]*)\.(hostname|host|origin|protocol)\s*!==?\s*` + litRe + `$`)
	jsLitFirstRe = regexp.MustCompile(`^` + litRe + `\s*!==?\s*([A-Za-z_$][\w$]*)\.(hostname|host|origin|protocol)$`)
	jsTermRe     = regexp.MustCompile(`^\s*(?:return\b|throw\b|process\.exit\s*\(|Deno\.exit\s*\(|exit\s*\()`)

	pyHostTermRe = regexp.MustCompile(`^([A-Za-z_]\w*)\.(hostname|netloc|host|scheme)\s*!=\s*` + litRe + `$`)
	pyHostInRe   = regexp.MustCompile(`^([A-Za-z_]\w*)\.(hostname|netloc|host|scheme)\s+not\s+in\s+[\(\[\{]\s*(` + litRe + `(?:\s*,\s*` + litRe + `)*)\s*,?\s*[\)\]\}]$`)
	pyTermRe     = regexp.MustCompile(`^\s*(?:sys\.exit\s*\(|exit\s*\(|os\._exit\s*\(|raise\b|return\b|abort\s*\()`)

	shCaseRe    = regexp.MustCompile(`^\s*case\s+"?\$\{?([A-Za-z_]\w*)\}?"?\s+in\s*$`)
	shArmRe     = regexp.MustCompile(`^\s*\(?([^)]*)\)\s*(.*)$`)
	shFixedHost = regexp.MustCompile(`^['"]?https?://[A-Za-z0-9.\-]+(?::\d+)?/`)
	shExitRe    = regexp.MustCompile(`(?:^|[;\s])(?:exit|return)\b`)
)

// splitTop splits s on sep outside parentheses and string literals.
func splitTop(s, sep string) []string {
	var out []string
	depth, start := 0, 0
	var quote byte
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case quote != 0:
			if c == quote {
				quote = 0
			}
		case c == '\'' || c == '"' || c == '`':
			quote = c
		case c == '(' || c == '[' || c == '{':
			depth++
		case c == ')' || c == ']' || c == '}':
			depth--
		case depth == 0 && strings.HasPrefix(s[i:], sep):
			out = append(out, s[start:i])
			start = i + len(sep)
			i += len(sep) - 1
		}
	}
	return append(out, s[start:])
}

// trimParens strips balanced outer parentheses.
func trimParens(s string) string {
	s = strings.TrimSpace(s)
	for len(s) >= 2 && s[0] == '(' && s[len(s)-1] == ')' && matchingParen(s, 0) == len(s)-1 {
		s = strings.TrimSpace(s[1 : len(s)-1])
	}
	return s
}

// matchingParen returns the index of the ')' closing the '(' at open, or -1.
func matchingParen(s string, open int) int {
	depth := 0
	var quote byte
	for i := open; i < len(s); i++ {
		c := s[i]
		switch {
		case quote != 0:
			if c == quote {
				quote = 0
			}
		case c == '\'' || c == '"' || c == '`':
			quote = c
		case c == '(':
			depth++
		case c == ')':
			depth--
			if depth == 0 {
				return i
			}
		}
	}
	return -1
}

// pinnedVar returns the variable whose host every term of cond pins to a
// literal. match returns a term's variable and property, or ok=false.
func pinnedVar(terms []string, match func(string) (v, prop string, ok bool), hostProps map[string]bool) (string, bool) {
	var v string
	var host bool
	for _, t := range terms {
		tv, prop, ok := match(trimParens(t))
		if !ok || (v != "" && tv != v) {
			return "", false
		}
		v = tv
		host = host || hostProps[prop]
	}
	return v, host && v != ""
}

// guardText returns content with its comments blanked, and outside shell its
// string bodies too, so a check written in a comment or a literal is not read
// as a check (Nox-HQ/nox#1471). Newlines, offsets and string delimiters are
// kept, so the result lines up with content line for line and a quoted host
// literal still reads as one. Shell string bodies are kept: a case arm's
// pattern may be quoted and the host is the pattern. Keeping them means a
// `case` written inside a quoted block still reads as one, so the shell reader
// also asks guardSource.code whether the keyword is really code.
func guardText(lang lexctx.Lang, content []byte, regions []lexctx.Region) []byte {
	masked := lexctx.MaskNonCode(lang, content)
	if lang == lexctx.LangShell {
		for _, r := range regions {
			if r.Kind == lexctx.KindString {
				copy(masked[r.Start:r.End], content[r.Start:r.End])
			}
		}
	}
	return masked
}

// blockEnd returns the line a guard at depths[at] still holds to: the line
// before the first one past end that starts outside the block the guard stands
// in, or the file's last line when nothing leaves it. end is the 0-based line
// the guard's own branch ends on, so the answer reads as a 1-based line.
func blockEnd(depths []int, at, end int) int {
	d := depths[at]
	for j := end + 1; j < len(depths); j++ {
		if depths[j] < d {
			return j
		}
	}
	return len(depths)
}

// braceDepths returns, for each line, the brace depth the line starts at. It
// reads masked text, so a brace in a comment or a string does not count.
func braceDepths(lines []string) []int {
	out := make([]int, len(lines))
	depth := 0
	for i, line := range lines {
		out[i] = depth
		for k := 0; k < len(line); k++ {
			switch line[k] {
			case '{':
				depth++
			case '}':
				if depth > 0 {
					depth--
				}
			}
		}
	}
	return out
}

var jsHostProps = map[string]bool{"hostname": true, "host": true, "origin": true}

func jsTerm(t string) (v, prop string, ok bool) {
	if m := jsHostTermRe.FindStringSubmatch(t); m != nil {
		return m[1], m[2], true
	}
	if m := jsLitFirstRe.FindStringSubmatch(t); m != nil {
		return m[1], m[2], true
	}
	return "", "", false
}

func jsHostAllowlists(lines []string) []taint.HostAllowlist {
	var out []taint.HostAllowlist
	depths := braceDepths(lines)
	for i, line := range lines {
		code := strings.TrimSpace(line)
		code = strings.TrimSpace(strings.TrimPrefix(code, "}"))
		code = strings.TrimSpace(strings.TrimPrefix(code, "else"))
		if !strings.HasPrefix(code, "if") {
			continue
		}
		rest := strings.TrimSpace(code[2:])
		if !strings.HasPrefix(rest, "(") {
			continue
		}
		closeAt := matchingParen(rest, 0)
		if closeAt < 0 {
			continue
		}
		v, ok := pinnedVar(splitTop(rest[1:closeAt], "||"), jsTerm, jsHostProps)
		if !ok {
			continue
		}
		after := strings.TrimSpace(rest[closeAt+1:])
		end, terminates := jsBranchTerminates(lines, i, after)
		if terminates {
			out = append(out, taint.HostAllowlist{Line: end + 1, Until: blockEnd(depths, i, end), Var: v})
		}
	}
	return out
}

// jsBranchTerminates reports whether the branch that follows an if's condition
// ends by leaving, and the 0-based line it ends on. after is the text after
// the condition's closing parenthesis.
func jsBranchTerminates(lines []string, at int, after string) (int, bool) {
	if !strings.HasPrefix(after, "{") {
		// Unbraced: the single statement on this line or the next.
		if after != "" {
			return at, jsTermRe.MatchString(after)
		}
		if at+1 < len(lines) {
			return at + 1, jsTermRe.MatchString(lines[at+1])
		}
		return at, false
	}
	depth := 0
	last := ""
	for j := at; j < len(lines); j++ {
		seg := lines[j]
		if j == at {
			seg = after
		}
		for k := 0; k < len(seg); k++ {
			switch seg[k] {
			case '{':
				depth++
			case '}':
				depth--
				if depth == 0 {
					body := strings.TrimSpace(seg[:k])
					if body != "" && body != "{" {
						last = body
					}
					return j, jsTermRe.MatchString(strings.TrimPrefix(last, "{"))
				}
			}
		}
		if s := strings.TrimSpace(seg); s != "" && s != "{" && !strings.HasPrefix(s, "//") {
			last = s
		}
	}
	return at, false
}

var pyHostProps = map[string]bool{"hostname": true, "netloc": true, "host": true}

func pyTerm(t string) (v, prop string, ok bool) {
	if m := pyHostTermRe.FindStringSubmatch(t); m != nil {
		return m[1], m[2], true
	}
	if m := pyHostInRe.FindStringSubmatch(t); m != nil {
		return m[1], m[2], true
	}
	return "", "", false
}

var pyIfRe = regexp.MustCompile(`^(\s*)(?:el)?if\s+(.+?):\s*(?:#.*)?$`)

func pyHostAllowlists(lines []string) []taint.HostAllowlist {
	var out []taint.HostAllowlist
	for i, line := range lines {
		m := pyIfRe.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		v, ok := pinnedVar(splitTop(m[2], " or "), pyTerm, pyHostProps)
		if !ok {
			continue
		}
		indent := pyIndent(line)
		last, lastLine := "", -1
		for j := i + 1; j < len(lines); j++ {
			s := strings.TrimSpace(lines[j])
			if s == "" {
				continue
			}
			if pyIndent(lines[j]) <= indent {
				break
			}
			last, lastLine = s, j
		}
		if lastLine < 0 || !pyTermRe.MatchString(last) {
			continue
		}
		until := len(lines)
		for j := lastLine + 1; j < len(lines); j++ {
			if strings.TrimSpace(lines[j]) != "" && pyIndent(lines[j]) < indent {
				until = j
				break
			}
		}
		out = append(out, taint.HostAllowlist{Line: lastLine + 1, Until: until, Var: v})
	}
	return out
}

// shellHostAllowlists recognizes
//
//	case "$url" in
//	  https://raw.githubusercontent.com/*) ;;
//	  *) echo "bad host" >&2; exit 2 ;;
//	esac
//
// Every arm but the default must match only URLs on a literal host (the host
// is followed by '/', so `https://good.example*` — which also matches
// good.example.attacker.net — does not count), and the default arm must exit.
func shellHostAllowlists(src *guardSource) []taint.HostAllowlist {
	lines := src.lines
	var out []taint.HostAllowlist
	depths := shellBlockDepths(lines)
	for i := 0; i < len(lines); i++ {
		m := shCaseRe.FindStringSubmatch(lines[i])
		// The shell mask keeps string bodies (see guardText), so a `case`
		// inside a quoted block still reads as one here; only a code `case`
		// is a check.
		if m == nil || !src.code(i, len(lines[i])-len(strings.TrimLeft(lines[i], " \t"))) {
			continue
		}
		v := m[1]
		var (
			armsOK      = true
			defaultExit bool
			sawFixed    bool
			esac        = -1
			inDefault   bool
		)
		for j := i + 1; j < len(lines); j++ {
			s := strings.TrimSpace(lines[j])
			if s == "esac" || strings.HasPrefix(s, "esac ") || strings.HasPrefix(s, "esac;") {
				esac = j
				break
			}
			if s == "" || strings.HasPrefix(s, "#") {
				continue
			}
			if am := shArmRe.FindStringSubmatch(s); am != nil && !strings.HasPrefix(s, ";;") && !inBodyLine(s) {
				pat := strings.TrimSpace(am[1])
				body := am[2]
				inDefault = pat == "*"
				if inDefault {
					defaultExit = defaultExit || shExitRe.MatchString(body)
				} else {
					for _, alt := range strings.Split(pat, "|") {
						if !shFixedHost.MatchString(strings.TrimSpace(alt)) {
							armsOK = false
						}
					}
					sawFixed = true
				}
				continue
			}
			if inDefault && shExitRe.MatchString(s) {
				defaultExit = true
			}
		}
		if esac >= 0 && armsOK && sawFixed && defaultExit {
			out = append(out, taint.HostAllowlist{Line: esac + 1, Until: blockEnd(depths, i, esac), Var: v})
		}
		if esac > i {
			i = esac
		}
	}
	return out
}

// shellBlockDepths returns, for each line, the shell block nesting depth the
// line starts at: `if`/`fi`, `for`/`while`/`until`/`done`, `case`/`esac` and
// `{`/`}`. `then` and `do` belong to the opener they follow and are not counted
// on their own. It reads masked text, so a keyword in a comment or a string
// does not count.
func shellBlockDepths(lines []string) []int {
	out := make([]int, len(lines))
	depth := 0
	for i, line := range lines {
		out[i] = depth
		for _, w := range shellWordRe.FindAllString(line, -1) {
			switch w {
			case "if", "for", "while", "until", "case":
				depth++
			case "fi", "done", "esac":
				if depth > 0 {
					depth--
				}
			}
		}
		depth += strings.Count(line, "{")
		depth -= strings.Count(line, "}")
		if depth < 0 {
			depth = 0
		}
	}
	return out
}

var shellWordRe = regexp.MustCompile(`\b(?:if|for|while|until|case|fi|done|esac)\b`)

// inBodyLine reports whether s is an ordinary command line inside an arm
// rather than a new pattern: a pattern line's ')' precedes any space.
func inBodyLine(s string) bool {
	p := strings.IndexByte(s, ')')
	sp := strings.IndexAny(s, " \t")
	return p < 0 || (sp >= 0 && sp < p && !strings.HasPrefix(s, "("))
}

// attachHostAllowlists gives each guard to the unit holding the closest
// statement at or before it: the guard's own scope, whose assignment of the
// checked value precedes the check.
func attachHostAllowlists(units []taint.Unit, guards []taint.HostAllowlist) {
	for _, g := range guards {
		best, bestLine := -1, 0
		for ui := range units {
			for _, st := range units[ui].Stmts {
				if st.Line <= g.Line && st.Line > bestLine {
					best, bestLine = ui, st.Line
				}
			}
		}
		if best >= 0 {
			units[best].HostAllowlists = append(units[best].HostAllowlists, g)
		}
	}
}

// urlParsers are calls whose result is the parsed form of their argument, so a
// guard on the result pins the argument's host too (`p = urlparse(u)` then
// `if p.hostname != …: sys.exit()` then `urlopen(u)`).
var urlParsers = map[string]bool{
	"URL": true, "new URL": true, "URL.parse": true, "url.parse": true,
	"urlparse": true, "urlsplit": true, "parse.urlparse": true, "parse.urlsplit": true,
	"urllib.parse.urlparse": true, "urllib.parse.urlsplit": true,
}

// hostAllowlistClears returns the variables whose SSRF taint the guard clears:
// the checked variable, and the variable it was parsed from.
func hostAllowlistClears(unit *taint.Unit, g taint.HostAllowlist) []string {
	out := []string{g.Var}
	var assign *taint.Statement
	for i := range unit.Stmts {
		st := &unit.Stmts[i]
		if st.Line < g.Line && st.Assigns == g.Var {
			assign = st
		}
	}
	if assign == nil {
		return out
	}
	for _, c := range assign.Calls {
		if urlParsers[c] || urlParsers[strings.TrimPrefix(c, "new ")] {
			out = append(out, assign.Reads...)
			break
		}
	}
	return out
}
