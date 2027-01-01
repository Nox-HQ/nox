package engine

import (
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/nox-hq/nox/core/internal/workcount"
	"github.com/nox-hq/nox/core/lexctx"
)

// A value keeps every field the client sent through more than a plain copy.
// This file reads those forms: a merge into another object, the rest of a
// destructuring, a loop over all keys and an upload's parts. A list of allowed
// names, a check on the key or a validating parse is none of them.

// jsEndsValue ends a value stored as it arrived: a conversion or a comparison
// after it makes another value.
const jsEndsValue = `(?:[ \t]+as[ \t]+\w+)?[ \t]*(?:[;}\r\n]|$)`

var (
	// jsFromEntries is an object built again from all entries of another.
	jsFromEntries = regexp.MustCompile(`Object\.fromEntries\(\s*(?:Object\.entries\(\s*([\w.$]+)\s*\)|([\w.$]+)(?:\.entries\(\))?)\s*\)`)
	// jsCopyKeys is `for (const k in src) { dst[k] = src[k]`, also over
	// Object.keys(src), with nothing between the loop and the assignment.
	jsCopyKeys = regexp.MustCompile(`for\s*\(\s*(?:const|let|var)\s+([\w$]+)\s+(?:in\s+([\w.$]+)|of\s+Object\.keys\(\s*([\w.$]+)\s*\))\s*\)\s*\{?\s*([\w$]+)\[([\w$]+)\]\s*=\s*([\w.$]+)\[([\w$]+)\]` + jsEndsValue)
	// jsCopyEntries is `for (const [k, v] of src.entries()) { dst[k] = v`,
	// also over Object.entries(src).
	jsCopyEntries = regexp.MustCompile(`for\s*\(\s*(?:const|let|var)\s+\[\s*([\w$]+)\s*,\s*([\w$]+)\s*\]\s*of\s+(?:Object\.entries\(\s*([\w.$]+)\s*\)|([\w.$]+)\.entries\(\))\s*\)\s*\{?\s*([\w$]+)\[([\w$]+)\]\s*=\s*([\w$]+)\b` + jsEndsValue)
	// jsCopyParts is a loop over a multipart upload that stores each part
	// under its field name. Only a check of the part's type may stand between:
	// a check of the name chooses the fields.
	jsCopyParts = regexp.MustCompile(`for\s+await\s*\(\s*(?:const|let|var)\s+([\w$]+)\s+of\s+(?:req|request)\.parts\(\)\s*\)\s*\{\s*(?:if\s*\(\s*([\w$]+)\.type\s*(?:===|!==|==|!=)[^&|?()]*\)\s*\{?\s*)?([\w$]+)\[([\w$]+)\.fieldname\]\s*=\s*(?:String\(\s*)?\(?\s*([\w$]+)(?:\s+as\s+\w+\s*\))?\.value\b\s*\)?` + jsEndsValue)
)

// jsCopyLoops reads a loop that copies every key as one more thing its target
// may hold: after the assignment inside it, `dst = src` that only adds. What
// the loop and its line already say is kept, and dst keeps what it held. The
// patterns read code only, never a comment or a string.
func jsCopyLoops(drafts []unitDraft, content []byte) {
	text := string(lexctx.MaskNonCode(lexctx.LangJavaScript, content))
	type copied struct{ dst, src string }
	at := map[int]copied{}
	var lines []int // where each line after the first begins, found once
	line := func(pos int) int {
		if lines == nil {
			workcount.Add(workcount.Rescan, len(text))
			lines = []int{}
			for i := 0; i < len(text); i++ {
				if text[i] == '\n' {
					lines = append(lines, i+1)
				}
			}
		}
		return 1 + sort.SearchInts(lines, pos+1)
	}
	find := func(re *regexp.Regexp, read func(g []string) (dst, src string)) {
		for _, m := range re.FindAllStringSubmatchIndex(text, -1) {
			g := make([]string, len(m)/2)
			for i := range g {
				if m[2*i] >= 0 {
					g[i] = text[m[2*i]:m[2*i+1]]
				}
			}
			dst, src := read(g)
			if dst == "" {
				continue
			}
			// The line of the assignment: where the target's name stands.
			pos := m[0] + strings.LastIndex(g[0], dst+"[")
			at[line(pos)] = copied{dst, src}
		}
	}
	find(jsCopyKeys, func(g []string) (string, string) {
		key, from := g[1], g[2]+g[3]
		if g[5] != key || g[7] != key || g[6] != from {
			return "", ""
		}
		return g[4], from
	})
	find(jsCopyEntries, func(g []string) (string, string) {
		if g[6] != g[1] || g[7] != g[2] {
			return "", ""
		}
		return g[5], g[3] + g[4]
	})
	find(jsCopyParts, func(g []string) (string, string) {
		if (g[2] != "" && g[2] != g[1]) || g[4] != g[1] || g[5] != g[1] {
			return "", ""
		}
		return g[3], "req.body"
	})
	if len(at) == 0 {
		return
	}
	for i := range drafts {
		// Which statement of a line takes the copy: the last that names the
		// target, so they are asked from the end.
		add := map[int]stmtDraft{}
		for j := len(drafts[i].stmts) - 1; j >= 0; j-- {
			st := drafts[i].stmts[j]
			c, ok := at[st.line]
			if !ok || st.assigns != c.dst && !slices.Contains(st.reads, c.dst) {
				continue
			}
			code := c.dst + " = " + c.src
			whole, ok := recognizeStatement(langJavaScript, logicalLine{line: st.line, code: code, raw: code})
			if !ok {
				continue
			}
			whole.conditional, whole.adds = true, true
			add[j] = whole
			delete(at, st.line)
		}
		if len(add) == 0 {
			continue
		}
		// The list is written once, however many statements it gains.
		out := make([]stmtDraft, 0, len(drafts[i].stmts)+len(add))
		for j := range drafts[i].stmts {
			out = append(out, drafts[i].stmts[j])
			if whole, ok := add[j]; ok {
				out = append(out, whole)
			}
		}
		workcount.Add(workcount.Rescan, len(out))
		drafts[i].stmts = out
	}
}

// mergeAsSpread writes the merges that keep every field as object spreads:
// Object.assign(a, b) is { ...a, ...b }, and Object.fromEntries of all entries
// of x is x.
func mergeAsSpread(expr string) string {
	e := jsFromEntries.ReplaceAllString(expr, "$1$2")
	const assign = "Object.assign("
	if !strings.Contains(e, assign) {
		return e
	}
	workcount.Add(workcount.Rescan, len(e))
	// Which bracket closes each one, and the commas that stand in it, found
	// once: the expression is then written from left to right.
	closing, commas := map[int]int{}, map[int][]int{}
	var open []int
	for i := 0; i < len(e); i++ {
		switch e[i] {
		case '(', '[', '{':
			open = append(open, i)
		case ')', ']', '}':
			if n := len(open); n > 0 {
				closing[open[n-1]], open = i, open[:n-1]
			}
		case ',':
			if n := len(open); n > 0 {
				commas[open[n-1]] = append(commas[open[n-1]], i)
			}
		}
	}
	var out strings.Builder
	var write func(from, to int)
	write = func(from, to int) {
		for i := from; i < to; i++ {
			at := i + len(assign) - 1 // the merge's own bracket
			end, closed := closing[at]
			if !closed || end >= to || !strings.HasPrefix(e[i:], assign) {
				out.WriteByte(e[i])
				continue
			}
			out.WriteString("{ ")
			start, written := at+1, false
			ends := append(slices.Clip(commas[at]), end)
			for _, stop := range ends {
				a, b := start, stop
				for a < b && strings.IndexByte(" \t\r\n", e[a]) >= 0 {
					a++
				}
				for b > a && strings.IndexByte(" \t\r\n", e[b-1]) >= 0 {
					b--
				}
				start = stop + 1
				if a == b || e[a:b] == "{}" {
					continue
				}
				if written {
					out.WriteString(", ")
				}
				written = true
				out.WriteString("...")
				write(a, b)
			}
			out.WriteString(" }")
			i = end
		}
	}
	write(0, len(e))
	return out.String()
}

// objectEntries returns the entries of an expression that is one object
// literal, or nil.
func objectEntries(e string) []string {
	if !strings.HasPrefix(e, "{") || matchParen(e, 0) != len(e)-1 {
		return nil
	}
	entries := splitTopLevelArgs(e[1 : len(e)-1])
	for i := range entries {
		entries[i] = strings.TrimSpace(entries[i])
	}
	return entries
}

// spreadParts returns the values whose every field an object literal takes:
// its top-level spreads (`...x`, Python `**x`), and theirs.
func spreadParts(e string) []string { return spreadsWithin(e, maxSpreadDepth) }

// spreadBeside counts every tainted value spread into the expression: in
// `{ category, ...filter }` the value carried is category's, and filter still
// hands on all it holds.
func spreadBeside(carried *taintInfo, expr string, reads []string, tainted map[string]taintInfo) {
	if len(expr) > maxReadExpr {
		return
	}
	spread := map[string]bool{}
	for _, part := range spreadParts(wholeExpr(mergeAsSpread(expr))) {
		spread[part] = true
	}
	for _, v := range reads {
		ti, ok := tainted[v]
		if !ok || !spread[v] {
			continue
		}
		open := ti.open && opensAsFilter(expr, false, isOrUnder(v)) // not past an owner set after it
		if !ti.whole && !open {
			continue
		}
		if !carried.whole && !carried.open {
			carried.src, carried.srcLine, carried.srcFile = ti.src, ti.srcLine, ti.srcFile
		}
		carried.whole = carried.whole || ti.whole
		carried.parsed = carried.parsed || ti.parsed
		carried.open = carried.open || open
	}
}

// maxSpreadDepth bounds the spreads followed inside spreads: each level reads
// the expression again.
const maxSpreadDepth = 8

// maxReadExpr bounds an expression that is read once for each tainted value in
// it. A longer one is left as it is.
const maxReadExpr = 4000

func spreadsWithin(e string, depth int) []string {
	if depth == 0 {
		return nil
	}
	workcount.Add(workcount.Rescan, len(e))
	var out []string
	for _, entry := range objectEntries(e) {
		part, ok := strings.CutPrefix(entry, "...")
		if !ok {
			part, ok = strings.CutPrefix(entry, "**")
		}
		if ok {
			part = wholeExpr(part)
			out = append(append(out, part), spreadsWithin(part, depth-1)...)
		}
	}
	return out
}

// writesWholeRequest reports whether an expression hands on the whole request
// object: itself, or merged into another.
func writesWholeRequest(lang, code string) bool {
	if isWholeExpr(lang, code) {
		return true
	}
	e := wholeExpr(mergeAsSpread(code))
	whole := func(part string) bool { return isWholeExpr(lang, part) }
	return whole(e) || slices.ContainsFunc(spreadParts(e), whole)
}

// writesDataOption reports whether the argument of a write carries the whole
// request as its `data` option: Prisma's { where, data }. Without such an
// option `data` is a column like any other, so the call has to be Prisma's or
// the object has to say which rows it writes.
func writesDataOption(lang, rawCall, arg string) bool {
	if lang != "javascript" {
		return false
	}
	entries := objectEntries(wholeExpr(arg))
	option := slices.Contains(strings.Split(rawCall, "."), "prisma") ||
		slices.ContainsFunc(entries, func(e string) bool { return e == "where" || strings.HasPrefix(e, "where:") })
	return option && slices.ContainsFunc(entries, func(e string) bool {
		data, ok := strings.CutPrefix(e, "data:")
		return ok && writesWholeRequest(lang, strings.TrimSpace(data))
	})
}

// jsRestName returns the name the object pattern of a line binds to
// everything it does not name, or "". Only a top-level entry of the pattern
// does: a rest inside a nested pattern holds a part.
func jsRestName(ll logicalLine) string {
	workcount.Add(workcount.Rescan, len(ll.code))
	open := strings.IndexAny(ll.code, "{[")
	if open < 0 || ll.code[open] != '{' {
		return ""
	}
	end := matchParen(ll.code, open)
	if end < 0 {
		return ""
	}
	for _, entry := range splitTopLevel(ll.code[open+1:end], ',') {
		if name, ok := strings.CutPrefix(strings.TrimSpace(entry), "..."); ok && isSimpleIdent(strings.TrimSpace(name)) {
			return strings.TrimSpace(name)
		}
	}
	return ""
}

// jsReadOfValue is a value read as a whole out of a form field or an uploaded
// file: form.get("patch"), await file.text(), also inside String().
var jsReadOfValue = regexp.MustCompile(`^(?:await\s+)?(?:String\(\s*)?(?:await\s+)?([\w$]+)\.(?:get|text)\(`)

// jsFormDataParam is a parameter declared as a form: `formData: FormData`.
var jsFormDataParam = regexp.MustCompile(`([\w$]+)\??\s*:\s*FormData\b`)

// jsFormParams returns the parameters a function header declares as FormData.
func jsFormParams(header string) []string {
	var out []string
	for _, m := range jsFormDataParam.FindAllStringSubmatch(header, -1) {
		out = append(out, m[1])
	}
	return out
}
