package engine

import (
	"regexp"
	"slices"
	"strings"

	"github.com/nox-hq/nox/core/internal/workcount"
	"github.com/nox-hq/nox/core/lexctx"
	"github.com/nox-hq/nox/core/taint"
)

// A path that pathlib resolves and the function then refuses outside a folder is safe:
//
//	full = (ROOT / name).resolve()
//	if not full.is_relative_to(ROOT.resolve()):
//	    raise ValueError("outside")
//
// Only whole forms count. The condition holds the check and nothing else, the branch
// leaves, and what is opened stands below it in the same block: behind a try, an error
// that the check raises may have been swallowed. The prefix has to end with a separator,
// or /srv/notes-old would pass for /srv/notes.

const pyFolder = `([A-Za-z_][\w.]*?)(?:\s*\.\s*resolve\(\s*\))?`

var (
	pyPrefixCheck   = regexp.MustCompile(`^if\s+not\s+str\(\s*([A-Za-z_]\w*)\s*\)\.startswith\(\s*str\(\s*` + pyFolder + `\s*\)\s*\+\s*(?:os\.sep|'/'|"/")\s*\)$`)
	pyUnderCheck    = regexp.MustCompile(`^if\s+not\s+([A-Za-z_]\w*)\.is_relative_to\(\s*` + pyFolder + `\s*\)$`)
	pyParentsCheck  = regexp.MustCompile(`^if\s+` + pyFolder + `\s+not\s+in\s+([A-Za-z_]\w*)\.parents$`)
	pyRelativeCheck = regexp.MustCompile(`^([A-Za-z_]\w*)\.relative_to\(\s*` + pyFolder + `\s*\)$`)
	pyExcept        = regexp.MustCompile(`^except\b`)

	pyFieldSet     = regexp.MustCompile(`^([A-Za-z_]\w*(?:\.\w+)+)\s*(?::[^=]*|[-+*/%|&^@]|//)?=(?:[^=]|$)`)
	pyAnyPathCheck = regexp.MustCompile(`\.(?:startswith|is_relative_to|relative_to)\(|\.parents\b`)
	pyResolved     = regexp.MustCompile(`\.resolve\(\s*(?:strict\s*=\s*(?:True|False)\s*)?\)$`)
)

// pathRow is a statement or the header of a block. For a header, tail is what stands on its line.
type pathRow struct {
	line, end, block int
	code, text, tail string
	opens            int // the block below it, or -1
}

// pathBlock is the rows of one indentation, to line until, with the last of them.
type pathBlock struct{ until, indent, last int }

// pathRows reads the statements of a file and the blocks they stand in, in one pass.
func pathRows(text, mask string) ([]pathRow, []pathBlock) {
	var rows []pathRow
	var blocks []pathBlock
	var open []int // blocks
	lines := lineStartsOf([]byte(mask))
	for l := 0; l < len(lines); l++ {
		first, start, depth := l, lines[l], 0
		var end int
		for ; ; l++ {
			if end = len(mask); l+1 < len(lines) {
				end = lines[l+1] - 1
			}
			code := strings.TrimRight(mask[lines[l]:end], " \t\r")
			if depth += bracketBalance(code); depth <= 0 && !strings.HasSuffix(code, `\`) || l+1 == len(lines) {
				break
			}
		}
		code := strings.TrimLeft(mask[start:end], " \t")
		indent := end - start - len(code)
		if code = strings.TrimSpace(code); code == "" {
			continue
		}
		for len(open) > 0 && blocks[open[len(open)-1]].indent > indent {
			blocks[open[len(open)-1]].until = first
			open = open[:len(open)-1]
		}
		if len(open) == 0 || blocks[open[len(open)-1]].indent < indent {
			if len(rows) > 0 && len(open) > 0 {
				rows[len(rows)-1].opens = len(blocks)
			}
			open = append(open, len(blocks))
			blocks = append(blocks, pathBlock{indent: indent})
		}
		in := open[len(open)-1]
		blocks[in].last = len(rows)
		row := pathRow{line: first + 1, end: l + 1, block: in, code: code, text: strings.TrimSpace(text[start:end]), opens: -1}
		if at := headerColon(mask[start:end]); at >= 0 {
			row.text, row.tail = strings.TrimSpace(text[start:start+at]), strings.TrimSpace(mask[start+at+1:end])
		}
		rows = append(rows, row)
	}
	for _, b := range open {
		blocks[b].until = len(lines)
	}
	return rows, blocks
}

// headerColon is the place of the colon that ends the header of a block, or -1.
func headerColon(code string) int {
	word := strings.TrimLeft(code, " \t")
	if !strings.HasPrefix(word, "if") && !strings.HasPrefix(word, "except") && !strings.HasPrefix(word, "try") {
		return -1
	}
	depth := 0
	for i := 0; i < len(code); i++ {
		switch code[i] {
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
	return -1
}

// pyPathChecks returns the whole checks of a resolved path in a Python file.
func pyPathChecks(content []byte) []taint.PathCheck {
	if !pyAnyPathCheck.Match(content) || !canonicalizers.Match(content) {
		return nil
	}
	regions := lexctx.Classify(lexctx.LangPython, content)
	mask, text := blanked(content, regions, true), blanked(content, regions, false)
	rows, blocks := pathRows(text, mask)
	abort := importsAbort.MatchString(mask) && !strings.Contains(mask, "def abort")
	leave := func(code string) bool {
		return leaves[lexctx.LangPython].MatchString(code) || abort && strings.HasPrefix(code, "abort(")
	}
	// branch reports whether the block below row i leaves, and the last line of it.
	branch := func(i int) (until int, leaving bool) {
		if rows[i].tail != "" {
			return rows[i].end, leave(rows[i].tail)
		}
		if rows[i].opens < 0 {
			return 0, false
		}
		b := blocks[rows[i].opens]
		return b.until, leave(rows[b.last].code)
	}
	var out []taint.PathCheck
	fields := map[string]int{} // the last line each was set on
	for i, r := range rows {
		if m := pyFieldSet.FindStringSubmatch(r.code); m != nil {
			fields[m[1]] = r.line
		}
		c := taint.PathCheck{At: r.line, Until: blocks[r.block].until}
		if m := pyRelativeCheck.FindStringSubmatch(r.text); m != nil {
			c.Name, c.Folder, c.From, c.FolderSet = m[1], m[2], r.end+1, fields[m[2]]
			out = append(out, c)
			if c, ok := checkInTry(rows, blocks, i, branch); ok {
				c.Name, c.Folder, c.FolderSet = m[1], m[2], fields[m[2]]
				out = append(out, c)
			}
			continue
		}
		if m := pyPrefixCheck.FindStringSubmatch(r.text); m != nil {
			c.Name, c.Folder = m[1], m[2]
		} else if m := pyUnderCheck.FindStringSubmatch(r.text); m != nil {
			c.Name, c.Folder = m[1], m[2]
		} else if m := pyParentsCheck.FindStringSubmatch(r.text); m != nil {
			c.Name, c.Folder = m[2], m[1]
		} else {
			continue
		}
		if until, ok := branch(i); ok {
			c.From, c.FolderSet = until+1, fields[c.Folder]
			out = append(out, c)
		}
	}
	slices.SortFunc(out, func(a, b taint.PathCheck) int { return a.At - b.At })
	return out
}

// attachPathChecks gives each unit the checks among its own lines.
func attachPathChecks(units []taint.Unit, checks []taint.PathCheck) {
	if len(checks) == 0 {
		return
	}
	at := func(c taint.PathCheck, line int) int { return c.At - line }
	for i := range units {
		u := &units[i]
		if len(u.Stmts) == 0 {
			continue
		}
		first, last := u.Stmts[0].Line, u.Stmts[0].Line
		for j := range u.Stmts {
			first, last = min(first, u.Stmts[j].Line), max(last, u.Stmts[j].Line)
		}
		from, _ := slices.BinarySearchFunc(checks, first, at)
		until, _ := slices.BinarySearchFunc(checks, last+1, at)
		u.PathChecks = checks[from:until]
	}
}

// checkInTry reads a check that a try begins with, where every except leaves: it covers what
// comes after them.
func checkInTry(rows []pathRow, blocks []pathBlock, i int, branch func(int) (int, bool)) (taint.PathCheck, bool) {
	if i == 0 || rows[i-1].text != "try" || rows[i-1].opens != rows[i].block {
		return taint.PathCheck{}, false
	}
	around := rows[i-1].block
	c := taint.PathCheck{At: rows[i-1].line, Until: blocks[around].until}
	for j := i + 1; j < len(rows); j++ {
		workcount.Add(workcount.UseScan, 1)
		if blocks[rows[j].block].indent > blocks[around].indent {
			continue // in the branch of an except
		}
		if rows[j].block != around {
			break // the try was the last of its block
		}
		if !pyExcept.MatchString(rows[j].code) {
			break
		}
		until, ok := branch(j)
		if !ok {
			return c, false
		}
		c.From = until + 1
	}
	return c, c.From > 0
}

// pathChecks are the checks of a unit by the name they check, with the lines each name is set on.
type pathChecks struct {
	of  map[string][]taint.PathCheck
	set map[string][]int
	// line is where the unit begins.
	line int
}

func pathChecksOf(unit *taint.Unit) *pathChecks {
	if len(unit.PathChecks) == 0 {
		return nil
	}
	workcount.Add(workcount.UseScan, len(unit.PathChecks))
	p := &pathChecks{map[string][]taint.PathCheck{}, map[string][]int{}, unit.Line}
	for _, c := range unit.PathChecks {
		p.of[c.Name] = append(p.of[c.Name], c)
	}
	for i := range unit.Stmts {
		if st := &unit.Stmts[i]; st.Assigns != "" {
			p.set[st.Assigns] = append(p.set[st.Assigns], st.Line)
		}
	}
	for _, lines := range p.set {
		slices.Sort(lines)
	}
	return p
}

// setBetween reports whether name is set on a line after from and before to.
func (p *pathChecks) setBetween(name string, from, to int) bool {
	i, _ := slices.BinarySearch(p.set[name], from+1)
	return i < len(p.set[name]) && p.set[name][i] < to
}

// admit clears path traversal on what st resolves, where a check covers it. A folder that
// comes from the value, or from a client, holds nothing.
func (p *pathChecks) admit(cleared map[taint.VulnClass]bool, checkedAt map[taint.VulnClass][]lineSpan, st *taint.Statement, tainted map[string]taintInfo) {
	const class = taint.VulnPathTraversal
	if p == nil || cleared[class] || !resolvesAll(st.Expr) {
		return
	}
	checks := p.of[st.Assigns]
	i, _ := slices.BinarySearchFunc(checks, st.Line+1, func(c taint.PathCheck, line int) int { return c.At - line })
	var spans []lineSpan
	for _, c := range checks[i:] {
		workcount.Add(workcount.UseScan, 1)
		if p.setBetween(st.Assigns, st.Line, c.At) {
			break
		}
		owner, _, _ := strings.Cut(c.Folder, ".")
		_, dirty := tainted[owner]
		if dirty || p.setBetween(owner, st.Line-1, c.At) || c.FolderSet >= max(p.line, 1) {
			continue
		}
		spans = append(spans, lineSpan{c.From, c.Until})
	}
	if len(spans) > 0 {
		cleared[class], checkedAt[class] = true, spans
	}
}

// resolvesAll reports whether expr is one value that pathlib resolves as a whole:
// (ROOT / name).resolve(), and not ROOT / name.resolve().
func resolvesAll(expr string) bool {
	expr = strings.TrimSpace(expr)
	if !pyResolved.MatchString(expr) {
		return false
	}
	depth := 0
	for i := 0; i < len(expr); i++ {
		switch c := expr[i]; {
		case c == '(' || c == '[' || c == '{':
			depth++
		case c == ')' || c == ']' || c == '}':
			depth--
		case depth == 0 && c != '.' && !isIdentPart(c):
			return false
		}
	}
	return true
}

// keepsPath reports whether every call of a Python statement hands its value on, those of
// pathlib among them: (ROOT / name).resolve() is still the name.
func keepsPath(st *taint.Statement) bool {
	for _, call := range st.Calls {
		if handsOn([]string{call}) {
			continue
		}
		switch name := call[strings.LastIndexByte(call, '.')+1:]; name {
		case "Path", "PurePath", "joinpath":
		case "resolve", "absolute", "expanduser":
			if args, ok := st.SinkArgs[call]; !ok || len(args.PositionalArgs) > 0 {
				return false
			}
		default:
			return false
		}
	}
	return true
}
