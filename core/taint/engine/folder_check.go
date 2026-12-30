package engine

import (
	"regexp"
	"slices"
	"strings"

	"github.com/nox-hq/nox/core/lexctx"
	"github.com/nox-hq/nox/core/taint"
)

// A path stays in its folder behind this check (#1543), and only this one counts:
//
//	var root = Path.GetFullPath(folder);
//	var file = Path.GetFullPath(name, root);
//	if (!file.StartsWith(root + Path.DirectorySeparatorChar)) { return null; }
//
// Without the separator, /exports-old passes for /exports. The folder is none that a
// request chose, the branch hands nothing on, and from its declaration to the end of the
// block each of the two names stands only where the lists below know it to do no harm.

var (
	csharpInFolder = regexp.MustCompile(`^!\s?(\w+)\.StartsWith\(\s?(\w+) \+ Path\.DirectorySeparatorChar(?:, StringComparison\.Ordinal)?\s?\)$`)
	handsNothing   = regexp.MustCompile(`^(?:throw\b.*|return(?:\s+(?:null|false|\w+\(\s*\)))?)$`)
	ownPath        = regexp.MustCompile(`\b(?:class|struct|record|interface|enum)\s+Path\b|\busing\s+Path\s*=`)

	// What may stand before and behind a name: it is declared, compared, or an argument of a
	// call that opens it, names it or logs it.
	declaresIt = regexp.MustCompile(`\b(?:var|string)\s+$`)
	compared   = regexp.MustCompile(`^\s*(?:is|is\s+not|[=!]=)\s+null\b`)
	returned   = regexp.MustCompile(`\breturn\s+$`)
	opened     = regexp.MustCompile(`(?:\b(?:File\.\w+|PhysicalFile|new\s+(?:System\.IO\.)?(?:FileInfo|FileStream|StreamReader|StreamWriter)|Path\.(?:GetFileName|GetExtension))|(?:^|[^\w.])_?log(?:ger)?\.\w+)\((?:[^();]*,)?\s*$`)
	inFolder   = regexp.MustCompile(`\bPath\.(?:GetFullPath|Combine)\((?:[^();]*,)?\s*$|\.StartsWith\(\s*$`)
	ends       = regexp.MustCompile(`^\s*[,;)]`)
	separated  = regexp.MustCompile(`^\s*(?:[,;)]|\+ Path\.DirectorySeparatorChar\b)`)
)

// folderChecks returns the checks of a C# file.
func folderChecks(lang lexctx.Lang, content []byte) []taint.HostAllowlist {
	if lang != lexctx.LangCSharp || !strings.Contains(string(content), "DirectorySeparatorChar") {
		return nil
	}
	code := blanked(content, lexctx.Classify(lang, content), true)
	if ownPath.MatchString(code) {
		return nil
	}
	var out []taint.HostAllowlist
	for _, g := range leavingIfs(lang, content) {
		m := csharpInFolder.FindStringSubmatch(strings.Join(strings.Fields(g.cond), " "))
		if m != nil && leavesEmpty(g.body) {
			out = append(out, taint.HostAllowlist{Line: g.line, Offset: taint.CheckAt(g.pos), Until: g.until, Var: m[1], Folder: m[2]})
		}
	}
	if len(out) > maxFolderChecks {
		return nil
	}
	return out
}

// maxFolderChecks is the most checks read in a file: each is held against the lines it covers.
const maxFolderChecks = 20

// leavesEmpty reports a branch whose last statement ends the function and hands nothing on.
// What an earlier one hands on is not checked yet, and is reported.
func leavesEmpty(body string) bool {
	body = strings.TrimRight(body, "; \t\r\n")
	return handsNothing.MatchString(strings.TrimSpace(body[strings.LastIndexByte(body, ';')+1:]))
}

// dropUnprovenFolders takes back the checks whose names may hold something else, and those
// in one of several functions of a name: a caller can't tell which one it gets.
func dropUnprovenFolders(lang lexctx.Lang, units []taint.Unit, content []byte) {
	var lines []string
	named := map[string]int{}
	for i := range units {
		named[units[i].FuncName]++
	}
	for i := range units {
		u := &units[i]
		u.HostAllowlists = slices.DeleteFunc(u.HostAllowlists, func(g taint.HostAllowlist) bool {
			if g.Folder == "" {
				return false
			}
			if lines == nil {
				lines = strings.SplitAfter(blanked(content, lexctx.Classify(lang, content), true), "\n")
			}
			return named[u.FuncName] > 1 || !harmless(u, lines, g, g.Var, opened, ends) || !harmless(u, lines, g, g.Folder, inFolder, separated)
		})
	}
}

// harmless reports whether name is declared once in u, before the check, and stands only
// in known places up to where the check ends.
func harmless(u *taint.Unit, lines []string, g taint.HostAllowlist, name string, before, behind *regexp.Regexp) bool {
	at := 0
	for i := range u.Stmts {
		if st := &u.Stmts[i]; st.Assigns == name {
			expr := strings.TrimSpace(st.Expr)
			if !strings.HasPrefix(expr, "Path.GetFullPath(") || matchParen(expr, len("Path.GetFullPath")) != len(expr)-1 {
				return false
			}
			at = st.Line
		}
	}
	until := min(g.Until, len(lines))
	if at == 0 || at > until {
		return false
	}
	code := strings.Join(lines[at-1:until], "")
	for _, m := range identRE.FindAllStringIndex(code, -1) {
		if code[m[0]:m[1]] != name {
			continue
		}
		head, tail := code[max(0, m[0]-200):m[0]], code[m[1]:min(len(code), m[1]+200)]
		switch {
		case declaresIt.MatchString(head), compared.MatchString(tail), strings.HasPrefix(tail, ".StartsWith("):
		case returned.MatchString(head) && ends.MatchString(tail), before.MatchString(head) && behind.MatchString(tail):
		default:
			return false
		}
	}
	return true
}

// folderChecks are the folder checks that hold where condition has the value truth:
//
//	full.startsWith(base + path.sep)
//	full !== base && !full.startsWith(base + path.sep)
//
// Only the path, and only the code reached that way, get the exemption.
func (j *jsIterationTree) folderChecks(condition int, truth bool) []taint.HostAllowlist {
	c := j.unparen(condition)
	switch j.nodes[c].Kind {
	case "unary_expression":
		if j.nodes[j.field(c, "operator")].Kind == "!" {
			return j.folderChecks(j.field(c, "argument"), !truth)
		}
	case "call_expression":
		if check, ok := j.folderCheck(c); ok && truth {
			return []taint.HostAllowlist{check}
		}
	case "binary_expression":
		op := j.nodes[j.field(c, "operator")].Kind
		if op != "&&" && op != "||" {
			return nil
		}
		left, right := j.field(c, "left"), j.field(c, "right")
		l, r := j.folderChecks(left, truth), j.folderChecks(right, truth)
		if (op == "&&") == truth {
			return append(l, r...) // both sides hold
		}
		// One side does: being the folder itself is as good as being in it.
		return append(j.orFolderItself(l, right, truth), j.orFolderItself(r, left, truth)...)
	}
	return nil
}

// orFolderItself keeps the checks whose path is the folder where other has the value truth.
func (j *jsIterationTree) orFolderItself(checks []taint.HostAllowlist, other int, truth bool) (out []taint.HostAllowlist) {
	other = j.unparen(other)
	if len(checks) == 0 || j.nodes[other].Kind != "binary_expression" {
		return nil
	}
	switch op := j.nodes[j.field(other, "operator")].Kind; {
	case truth && (op == "===" || op == "=="), !truth && (op == "!==" || op == "!="):
	default:
		return nil
	}
	l, r := j.unparen(j.field(other, "left")), j.unparen(j.field(other, "right"))
	if j.nodes[l].Kind != "identifier" || j.nodes[r].Kind != "identifier" {
		return nil
	}
	a, b := j.text(l), j.text(r)
	for i := range checks {
		if c := &checks[i]; c.Var == a && c.Folder == b || c.Var == b && c.Folder == a {
			out = append(out, *c)
		}
	}
	return out
}

var (
	jsSeparator      = regexp.MustCompile("^(?:(?:path\\.)?sep|'/'|\"/\"|`/`|'\\\\\\\\'|\"\\\\\\\\\")$")
	jsFolderTemplate = regexp.MustCompile("^`\\$\\{\\s*([A-Za-z_$][\\w$]*)\\s*\\}(?:/|\\$\\{\\s*(?:path\\.)?sep\\s*\\})`$")
)

// folderCheck reads full.startsWith(base + path.sep). A plain startsWith(base) counts as
// it does outside a loop.
func (j *jsIterationTree) folderCheck(call int) (check taint.HostAllowlist, ok bool) {
	path, method := j.method(call)
	if method != "startsWith" || j.nodes[path].Kind != "identifier" {
		return check, false
	}
	prefix := j.firstNamed(j.field(call, "arguments"))
	for c := j.facts[prefix].next; prefix != 0 && c != 0; c = j.facts[c].next {
		if j.nodes[c].Named && !j.nodes[c].Extra {
			return check, false // a position to start from
		}
	}
	folder := prefix
	name := ""
	switch j.nodes[prefix].Kind {
	case "binary_expression":
		folder = j.field(prefix, "left")
		if j.nodes[j.field(prefix, "operator")].Kind != "+" || !jsSeparator.MatchString(j.text(j.field(prefix, "right"))) {
			return check, false
		}
	case "template_string":
		m := jsFolderTemplate.FindStringSubmatch(j.text(prefix))
		if m == nil {
			return check, false
		}
		name = m[1]
	}
	if name == "" {
		if j.nodes[folder].Kind != "identifier" {
			return check, false
		}
		name = j.text(folder)
	}
	if base := j.names[name]; base != nil && base.request {
		return check, false // the request chose the folder, also before the loop
	}
	if full := j.names[j.text(path)]; full == nil || !full.canonical {
		return check, false
	}
	return taint.HostAllowlist{
		Line: j.facts[call].row, Offset: taint.CheckAt(int(j.nodes[call].Start)), Var: j.text(path), Folder: name,
	}, true
}

// checkFolders lets the checks take effect from here on, in the scope at hand.
func (b *jsIterationBody) checkFolders(checks []taint.HostAllowlist) {
	for i := range checks {
		b.folderGuards = append(b.folderGuards, checks[i])
		b.iterationScopes = append(b.iterationScopes, taint.ScopeEvent{Before: len(b.stmts), Kind: taint.ScopeCheck, Offset: checks[i].Offset})
	}
}

func (j *jsIterationTree) unparen(i int) int {
	for j.nodes[i].Kind == "parenthesized_expression" {
		i = j.firstNamed(i)
	}
	return i
}

func (j *jsIterationTree) rejectsFolder(i int) bool {
	switch j.nodes[j.nodes[i].Parent].Kind {
	case "statement_block", "switch_case", "switch_default":
	default:
		return false
	}
	end := j.field(i, "consequence")
	if j.nodes[end].Kind == "statement_block" {
		block := end
		for child := j.facts[block].first; child != 0; child = j.facts[child].next {
			if j.nodes[child].Named && !j.nodes[child].Extra {
				end = child
			}
		}
	}
	switch j.nodes[end].Kind {
	case "continue_statement", "return_statement", "throw_statement":
		return true
	}
	return false
}
