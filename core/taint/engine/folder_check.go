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
			out = append(out, taint.HostAllowlist{Line: g.line, Until: g.until, Var: m[1], Folder: m[2]})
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
