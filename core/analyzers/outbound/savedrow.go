package outbound

import (
	"regexp"
	"strconv"
	"strings"

	"github.com/nox-hq/nox/core/lexctx"
	"github.com/nox-hq/nox/core/srcfile"
)

// An address a user saved is often read back from the database by position or by column:
// r.getString(2), row["url"], for id, url in rows (#1439). The value says nothing about
// itself then; the query does. So the row is followed to the one literal SELECT it comes
// from, and the column at that place has to be called an address. Wherever a step is not
// plain -- a value set in a branch, SELECT *, a query put together -- it is no saved
// address.

// rowReader follows a row through the lines above a request. Everything is an offset into
// them; code is text with strings blank, and in both the comments are.
type rowReader struct {
	lang       lexctx.Lang
	text, code string
	left       int // how many steps more
}

type span struct{ from, to int }

func (r *rowReader) str(s span) string { return r.code[s.from:s.to] }

var (
	urlColumn = regexp.MustCompile(`(?i)^(?:url|uri|\w+_ur[li])$`)
	// operatorColumn and operatorTable hold what the operator set, not a user.
	operatorColumn = regexp.MustCompile(`(?i)^(?:base|api)_ur[li]$`)
	operatorTable  = regexp.MustCompile(`(?i)config|setting|propert|parameter|preference`)

	columnRead = regexp.MustCompile(`\.\s*(?:getString|getNString|getObject|get)\s*\(["'\s]*(\d*)["'\s]*(?:,\s*String(?:\.class|::class\.java)\s*)?\)$`)
	indexRead  = regexp.MustCompile(`\[["'\s]*(\d*)["'\s]*\]$`)
	literalKey = regexp.MustCompile(`["']([A-Za-z_]\w*)["']`)
)

// savedURL reports whether the expression, read at an offset, is the address column of a
// row of the database.
func savedURL(e string, up above) bool {
	if up.later || len(up.text) != len(up.code) || up.at <= 0 || up.at > len(up.code) {
		return false
	}
	r := &rowReader{lang: up.forms.lang, text: up.forms.withoutComments()[up.start : up.start+len(up.text)+len(up.next)], code: up.code + up.nextCode, left: 12}
	if identRe.MatchString(e) {
		return r.unpacked(e, up.at)
	}
	e = strings.TrimSpace(string(lexctx.WithoutComments(up.forms.lang, []byte(e))))
	at := strings.Index(r.text[up.at:], e)
	if at < 0 {
		return false
	}
	whole := r.trim(span{up.at + at, up.at + at + len(e)})
	for _, re := range []*regexp.Regexp{columnRead, indexRead} {
		m := re.FindStringSubmatchIndex(r.str(whole))
		if m == nil {
			continue
		}
		row := span{whole.from, whole.from + m[0]}
		read := r.text[whole.from+m[0] : whole.to]
		cols, ok := r.columns(row, up.at)
		if !ok || r.replaced(row, read, up.at) {
			return false
		}
		if place := r.str(whole)[m[2]:m[3]]; place != "" {
			n, err := strconv.Atoi(place)
			if re == columnRead && (r.lang == lexctx.LangJava || r.lang == lexctx.LangKotlin) {
				n-- // JDBC counts from one
			}
			return err == nil && n >= 0 && n < len(cols) && isURLColumn(cols[n])
		}
		key := literalKey.FindStringSubmatch(read)
		return len(key) > 1 && isURLColumn(key[1]) && named(cols, key[1])
	}
	return false
}

// fixedText is a text without a value in it and nothing else, up to the end of a line.
var fixedText = regexp.MustCompile(`^\s*(?:'[^'\n]*'|"(?:[^"$#\n]|#+[^#{$@"\n])*")[ \t]*(?:[;\r\n]|$)`)

var (
	// oneColumn is a column of a row by its name or number.
	oneColumn = regexp.MustCompile(`^\s*\[\s*(?:["']([^"'\n]*)["']|(\d+))\s*\]`)
	// setTo is what follows a column that is given a value.
	setTo = regexp.MustCompile(`^\s*=(?:[^=>~]|$)`)
)

// replaced reports that the program has given the column of a row a fixed text before:
// row["url"] = "https://…". After that, it may only read single columns of the row, or give
// this one another fixed text: whatever else it does with the row may bring the old one back.
func (r *rowReader) replaced(row span, read string, at int) bool {
	name, key := r.str(row), oneColumn.FindStringSubmatch(read)
	if !identRe.MatchString(name) || key == nil {
		return false
	}
	b, _ := r.bound(name, at)
	from := max(b.at, 0)
	fixed := false
	uses := regexp.MustCompile(`(?:^|[^\w$.])`+srcfile.Quote(name)+`\b`).FindAllStringIndex(r.code[from:at], maxRowUses+1)
	if len(uses) > maxRowUses {
		return false
	}
	for _, m := range uses {
		rest := r.text[from+m[1]:]
		column := oneColumn.FindStringSubmatch(rest)
		if column == nil {
			fixed = false
			continue
		}
		end := from + m[1] + len(column[0])
		plain := setTo.MatchString(r.text[end:min(end+maxStatement, len(r.text))])
		switch {
		case !plain && !r.setsLater(from+m[1]-len(name), end):
		case column[1] != key[1] || column[2] != key[2]:
			// By its number, a column with a name may be the same one.
			fixed = fixed && plain && (column[1] == "") == (key[1] == "")
		default:
			value := end + strings.IndexByte(r.text[end:], '=') + 1
			fixed = plain && fixedText.MatchString(r.text[value:]) && (fixed || r.visible(from+m[0], at) && r.always(from+m[1]-len(name)))
		}
	}
	return fixed
}

// maxRowUses is how many uses of a row are looked at for a fixed text.
const maxRowUses = 64

// always reports that a statement is under no condition written before it without a bracket
// of its own: if a: b = c, if (a) b = c.
func (r *rowReader) always(at int) bool {
	before := strings.TrimRight(r.code[max(0, at-maxStatement):at], " \t")
	line := before == "" && at <= maxStatement || strings.HasSuffix(before, "\n")
	switch r.lang {
	case lexctx.LangPython: // on lines of their own, the indentation tells
		return line
	case lexctx.LangRuby: // if … end has no brackets that tell
		return false
	case lexctx.LangGo:
		return line || strings.HasSuffix(before, ";")
	}
	before = strings.TrimSpace(before)
	if before == "" {
		return at <= maxStatement // else what stands there is too far away
	}
	return !endsCondition(before) && (line || strings.ContainsAny(before[len(before)-1:], ";{}"))
}

var (
	endsElse = regexp.MustCompile(`\b(?:else|do)$`)
	// ofMethod ends what stands before the bracket of a method's call: rows.first(id). No
	// condition and no loop begins so.
	ofMethod = regexp.MustCompile(`(?:\.|->|::)\s*[A-Za-z_]\w*\s*$`)
)

// endsCondition reports whether code may end with the head of a condition or a loop: if (a),
// else. Only the call of a method is known to be none.
func endsCondition(code string) bool {
	if !strings.HasSuffix(code, ")") {
		return endsElse.MatchString(code)
	}
	depth := 0
	for i := len(code) - 1; i >= 0; i-- {
		switch code[i] {
		case ')':
			depth++
		case '(':
			depth--
		}
		if depth == 0 {
			return !ofMethod.MatchString(code[:i])
		}
	}
	return true
}

// maxStatement is how much of a statement is read on either side of a column.
const maxStatement = 400

// setsLater reports whether the statement may give what stands from from to end a value in
// another way than plainly: a += b, a, c = d, (a, c) = d. Which name an assignment sets takes
// more to tell, so any that follows counts, also in if a: b = c. Only a parameter's name in
// Python and Kotlin, f(a, b = c), does not. A statement that goes on beyond its line, or is
// too long, counts as well.
func (r *rowReader) setsLater(from, end int) bool {
	start := max(0, from-maxStatement)
	before := r.code[start:from]
	first := strings.LastIndexAny(before, "\n;") + 1
	if first == 0 && start > 0 {
		return true
	}
	named := r.lang == lexctx.LangPython || r.lang == lexctx.LangKotlin
	depth := 0
	step := func(b byte) {
		switch b {
		case '(', '[':
			depth++
		case ')', ']':
			depth--
		}
	}
	for i := first; i < len(before); i++ {
		step(before[i])
	}
	for i := end; i < len(r.code) && r.code[i] != '\n' && r.code[i] != ';'; i++ {
		if i-end > maxStatement {
			return true
		}
		step(r.code[i])
		if r.code[i] != '=' {
			continue
		}
		if i+1 < len(r.code) && (r.code[i+1] == '=' || r.code[i+1] == '>') {
			i++ // a == b, a => b
			continue
		}
		if last := r.code[i-1]; last == '!' || last == '=' || (last == '<' || last == '>') && r.code[i-2] != last {
			continue // a != b, a <= b, but not a <<= b
		}
		if depth == 0 || !named || strings.IndexByte("+-*/%&|^<>@:", r.code[i-1]) >= 0 {
			return true
		}
	}
	return depth != 0
}

func isURLColumn(name string) bool {
	return urlColumn.MatchString(name) && !operatorColumn.MatchString(name)
}

func named(cols []string, name string) bool {
	found := 0
	for _, c := range cols {
		if strings.EqualFold(c, name) {
			found++
		}
	}
	return found == 1
}

// unpacked reports a name that a row was taken apart into: id, url = row,
// for id, url in rows, const { url } = row.
func (r *rowReader) unpacked(name string, at int) bool {
	q := srcfile.Quote(name)
	list := `((?:[A-Za-z_$][\w$]*\s*,\s*)*` + q + `(?:\s*,\s*[A-Za-z_$][\w$]*)*)`
	var re *regexp.Regexp
	switch r.lang {
	case lexctx.LangPython:
		re = regexp.MustCompile(`(?m)(?:^[ \t]*|\bfor[ \t]+)\(?` + list + `\)?(?:[ \t]*=[ \t]*|[ \t]+in[ \t]+)`)
	case lexctx.LangJavaScript:
		re = regexp.MustCompile(`[\[{]\s*` + list + `\s*[\]}]\s*(?:=\s*|of\s+)`)
	default:
		return false
	}
	all := re.FindAllStringSubmatchIndex(r.code[:at], -1)
	last, ok := r.bound(name, at)
	if len(all) == 0 || !ok {
		return false
	}
	m := all[len(all)-1]
	names := strings.Split(r.code[m[2]:m[3]], ",")
	object := strings.Contains(r.code[m[0]:m[2]], "{")
	if last.at > m[3] || len(names) < 2 && r.lang == lexctx.LangPython || !r.visible(m[0], at) {
		return false
	}
	cols, ok := r.columns(r.expression(m[1]), m[0])
	if !ok {
		return false
	}
	if object {
		return isURLColumn(name) && named(cols, name)
	}
	for i, n := range names {
		if strings.TrimSpace(n) == name {
			return i < len(cols) && isURLColumn(cols[i])
		}
	}
	return false
}

// columns are the names of what the query behind a row selects.
func (r *rowReader) columns(row span, at int) ([]string, bool) {
	sql, ok := r.query(row, at)
	if !ok {
		return nil, false
	}
	return selected(sql)
}

var (
	// oneOf takes a row, or the rows, out of a result.
	oneOf = regexp.MustCompile(`^(?:fetchone|fetchall|fetchmany|first|one|one_or_none|all|get|mappings|iterate|next)$`)
	// runs are the calls that take a query first.
	runs    = regexp.MustCompile(`^(?:executeQuery|prepareStatement|prepare|query|queryForObject|queryForList|queryForMap|queryForRowSet|queryForStream|execute|all|get|each|fetch|fetchrow|fetchone|fetchall|iterate)$`)
	eachOf  = regexp.MustCompile(`^(?:forEach|map|flatMap|filter|use|let|also|for_each)$`)
	callEnd = regexp.MustCompile(`([A-Za-z_$][\w$]*)\s*(?:<[^<>()]*>\s*)?$`)
	oneRow  = regexp.MustCompile(`(?:\[\s*0\s*\]|\.\s*rows)$`)
)

// query is the text of the query that a row, its result or its statement comes from.
func (r *rowReader) query(e span, at int) (string, bool) {
	r.left--
	e = r.trim(e)
	if r.left < 0 || e.from >= e.to {
		return "", false
	}
	code := r.str(e)
	if identRe.MatchString(code) {
		return r.queryOf(code, at)
	}
	if m := oneRow.FindStringIndex(code); m != nil {
		return r.query(span{e.from, e.from + m[0]}, at)
	}
	if !strings.HasSuffix(code, ")") {
		return "", false
	}
	open := r.opening(e.to - 1)
	if open <= e.from {
		return "", false
	}
	m := callEnd.FindStringSubmatchIndex(r.code[e.from:open])
	if m == nil {
		return "", false
	}
	method := r.code[e.from+m[2] : e.from+m[3]]
	receiver := r.trim(span{e.from, e.from + m[0]})
	receiver.to = max(receiver.from, strings.LastIndexByte(r.code[:receiver.to], '.'))
	if oneOf.MatchString(method) {
		// stmt.get('abc') binds a value: the query is in the statement.
		if sql, ok := r.query(receiver, at); ok {
			return sql, true
		}
	}
	if first := r.trim(r.firstArgument(open + 1)); first.from < first.to && runs.MatchString(method) {
		if sql, ok := r.literal(first, at); ok && selects.MatchString(sql) {
			return sql, true
		}
	}
	if method == "executeQuery" && r.trim(span{open + 1, e.to - 1}).from >= e.to-1 {
		return r.query(receiver, at)
	}
	return "", false
}

// binding is where a name gets its value: from an expression, or as the parameter of a
// function value.
type binding struct {
	at     int
	from   int // where the expression begins
	lambda bool
	loop   bool
}

// bound returns the last binding of a name before an offset.
func (r *rowReader) bound(name string, at int) (last binding, ok bool) {
	q := srcfile.Quote(name)
	last.at = -1
	sets := `(?:^|[^\w$.])`
	if r.lang == lexctx.LangPython {
		sets = `(?m)(?:^|;)[ \t]*` // audit(row=x) sets nothing
	}
	for i, pattern := range []string{
		sets + q + `(?:\s*:\s*[A-Z][\w.<>?]*)?\s*=()[^=>]`,
		`\bfor\s*\(?\s*(?:(?:const|let|var|val|final)\s+)?(?:[\w.<>]+\s+)?` + q + `\s*(?:\bin\b|\bof\b|:)()`,
		`(?:\(\s*(?:[\w.$]+\s*,\s*)?(?:[\w.]+\s+)?` + q + `\s*(?:,[^()]*)?\)|\b` + q + `(?:\s*,\s*\w+)?)()\s*(?:->|=>)`,
		`(?:^|[^\w$)\]])[\[{]\s*` + q + `\s*[\]}]\s*=()[^=>]`, // seen[url] = x sets seen
		`\bas\s+` + q + `\b()\s*:`,
	} {
		all := regexp.MustCompile(pattern).FindAllStringSubmatchIndex(r.code[:at], -1)
		if len(all) == 0 {
			continue
		}
		if m := all[len(all)-1]; m[0] > last.at {
			last = binding{at: m[0], from: m[2], lambda: i == 2, loop: i == 1}
			if i == 4 { // with connect() as c: only what c runs counts
				last.from = -1
			}
		}
	}
	return last, true
}

// queryOf is query for a name.
func (r *rowReader) queryOf(name string, at int) (string, bool) {
	b, _ := r.bound(name, at)
	// A cursor holds the rows of what it ran last.
	if all := regexp.MustCompile(`(?:^|[^\w$.])`+srcfile.Quote(name)+`\s*\.\s*execute\s*\(`).FindAllStringIndex(r.code[:at], -1); len(all) > 0 && all[len(all)-1][0] > b.at {
		run := all[len(all)-1]
		if !r.visible(run[0], at) {
			return "", false
		}
		return r.literal(r.trim(r.firstArgument(run[1])), run[0])
	}
	if b.at < 0 || b.from < 0 || !r.visible(b.at, at) {
		return "", false
	}
	if !b.lambda {
		return r.query(r.expression(b.from), b.at)
	}
	return r.handed(b.at, at)
}

// handed is the query whose rows the call around a function value hands to it.
func (r *rowReader) handed(lambda, at int) (string, bool) {
	before := len(strings.TrimRight(r.code[:lambda], " \t\r\n"))
	if before == 0 {
		return "", false
	}
	if r.code[before-1] == '{' { // Kotlin: rows.use { r -> … }, query(sql) { r, _ -> … }
		end := len(strings.TrimRight(r.code[:before-1], " \t\r\n"))
		from := r.chainStart(end)
		call := span{from, end}
		if m := callEnd.FindStringSubmatchIndex(r.str(call)); m != nil && !strings.HasSuffix(r.str(call), ")") {
			if !eachOf.MatchString(r.str(call)[m[2]:m[3]]) {
				return "", false
			}
			call.to = max(from, strings.LastIndexByte(r.code[:end], '.'))
		}
		return r.query(call, from)
	}
	open := before - 1
	if r.code[open] == ',' {
		open = openBefore(r.code, open)
	}
	if open < 0 || r.code[open] != '(' {
		return "", false
	}
	from := r.chainStart(open)
	m := callEnd.FindStringSubmatchIndex(r.code[from:open])
	if m == nil {
		return "", false
	}
	if eachOf.MatchString(r.code[from+m[2] : from+m[3]]) {
		return r.query(span{from, max(from, strings.LastIndexByte(r.code[:open], '.'))}, from)
	}
	if !runs.MatchString(r.code[from+m[2] : from+m[3]]) {
		return "", false
	}
	return r.literal(r.trim(r.firstArgument(open+1)), from)
}

var (
	sqlWrapper = regexp.MustCompile(`^(?:\w+\.)?(?:text|sql)\s*\($`)
	between    = regexp.MustCompile(`^[\s+\\]*$`)
	textTail   = regexp.MustCompile(`\.\s*(?:trimIndent|trimMargin|strip|trim|stripIndent)\s*\(\s*\)$`)
)

// addedTo reports that a name gets more between two offsets: sql += table.
func (r *rowReader) addedTo(name string, from, to int) bool {
	return regexp.MustCompile(`(?:^|[^\w$.])` + srcfile.Quote(name) + `\s*(?:[-+*/%.&|^]|\|\||&&|\?\?|<<)=`).MatchString(r.code[from:to])
}

// literal is the text of an expression made of nothing but text literals, or of a name for
// one.
func (r *rowReader) literal(e span, at int) (string, bool) {
	r.left--
	e = r.trim(e)
	if r.left < 0 || e.from >= e.to {
		return "", false
	}
	code := r.str(e)
	if identRe.MatchString(code) {
		b, _ := r.bound(code, at)
		if b.at < 0 || b.from < 0 || b.lambda || b.loop || !r.visible(b.at, at) || r.addedTo(code, b.at, at) {
			return "", false
		}
		return r.literal(r.expression(b.from), b.at)
	}
	if m := textTail.FindStringIndex(code); m != nil {
		return r.literal(span{e.from, e.from + m[0]}, at)
	}
	if open := strings.IndexByte(code, '('); open >= 0 {
		if !sqlWrapper.MatchString(code[:open+1]) || !strings.HasSuffix(code, ")") {
			return "", false
		}
		return r.literal(span{e.from + open + 1, e.to - 1}, at)
	}
	var out strings.Builder
	for i := e.from; i < e.to; {
		c := r.text[i]
		if c != '"' && c != '\'' && c != '`' {
			if !between.MatchString(r.text[i : i+1]) {
				return "", false // f"…", a name, a number
			}
			i++
			continue
		}
		quote := string(c)
		if t := strings.Repeat(quote, 3); strings.HasPrefix(r.text[i:e.to], t) {
			quote = t
		}
		body := r.text[i+len(quote) : e.to]
		end := strings.Index(body, quote)
		if end < 0 || strings.ContainsAny(body[:end], "\\") ||
			c == '`' && strings.Contains(body[:end], "${") || r.lang == lexctx.LangKotlin && kotlinValue.MatchString(body[:end]) {
			return "", false
		}
		out.WriteString(body[:end])
		i += end + 2*len(quote)
	}
	return out.String(), out.Len() > 0
}

// kotlinValue is a value in a text. $1 is a place of the query.
var kotlinValue = regexp.MustCompile(`\$[{A-Za-z_]`)

var (
	selects  = regexp.MustCompile(`(?is)^\s*select\s+(?:(?:distinct|all)\s+)?`)
	fromWord = regexp.MustCompile(`(?i)^from\s`)
	ends     = regexp.MustCompile(`(?i)\b(?:where|group|order|limit|having)\b`)
	column   = regexp.MustCompile("(?is)^(?:.*\\sas\\s+|[\\w.\"`]*\\.)?[\"`]?([A-Za-z_]\\w*)[\"`]?$")
	aSelect  = regexp.MustCompile(`(?i)\b(?:select|union|into)\b`)
)

// selected returns the names of the columns that a query selects, "" for one without.
func selected(sql string) ([]string, bool) {
	head := selects.FindString(sql)
	if head == "" || strings.Contains(sql, "--") || strings.Contains(sql, "/*") {
		return nil, false
	}
	rest := sql[len(head):]
	if aSelect.MatchString(rest) {
		return nil, false
	}
	var cols []string
	depth, from := 0, 0
	add := func(to int) bool {
		item := strings.TrimSpace(rest[from:to])
		if strings.HasSuffix(item, "*") {
			return false
		}
		name := ""
		if m := column.FindStringSubmatch(item); m != nil && fromColumn(item) {
			name = m[1]
		}
		cols = append(cols, name)
		from = to + 1
		return true
	}
	for i := 0; i < len(rest); i++ {
		switch c := rest[i]; {
		case c == '\'' || c == '"' || c == '`': // a text, or a name
			end := strings.IndexByte(rest[i+1:], c)
			if end < 0 {
				return nil, false
			}
			i += end + 1
		case c == '(':
			depth++
		case c == ')':
			depth--
		case c == ',' && depth == 0:
			if !add(i) {
				return nil, false
			}
		case depth == 0 && i > 0 && isSpaceByte(rest[i-1]) && fromWord.MatchString(rest[i:]):
			tables := rest[i:]
			if m := ends.FindStringIndex(tables); m != nil {
				tables = tables[:m[0]]
			}
			return cols, add(i) && !operatorTable.MatchString(joinedOn.ReplaceAllString(tables, " $1"))
		}
	}
	return nil, false
}

var (
	// joinedOn is the condition of a join, which names columns.
	joinedOn = regexp.MustCompile(`(?is)\b(?:on\b.*?|using\s*\([^()]*\)\s*)(\bjoin\b|,|$)`)
	// sqlType is one of SQL's own types. A name that is none may be a column.
	sqlType = regexp.MustCompile(`(?i)(?:\s+as\s+|::\s*)(?:text|n?varchar2?|n?char|character(?:\s+varying)?|string|citext|int(?:eger|[248])?|bigint|smallint|numeric|decimal|` +
		`real|float[48]?|double(?:\s+precision)?|bool(?:ean)?|date|time|timestamp(?:tz)?|jsonb?|uuid|bytea|xml|binary|signed|unsigned)\b(?:\s*\([\d\s,]*\))?(?:\[\])?`)
	sqlLiteral = regexp.MustCompile(`'[^']*'`)
	sqlWords   = regexp.MustCompile(`(?i)\s+as\s+\S+$|\b(?:null|true|false|case|when|then|else|end|and|or|not|is)\b|\w+\s*\(`)
	sqlName    = regexp.MustCompile(`[A-Za-z_]`)
)

// fromColumn reports an item that reads a column. 'https://example.com/' AS url doesn't.
func fromColumn(item string) bool {
	item = sqlLiteral.ReplaceAllString(item, "")
	item = sqlType.ReplaceAllString(item, "") // a type is no column either
	return sqlName.MatchString(sqlWords.ReplaceAllString(item, ""))
}

func isSpaceByte(c byte) bool { return c == ' ' || c == '\t' || c == '\n' || c == '\r' }

var awaits = regexp.MustCompile(`^(?:await|new)\s+`)

// trim takes spaces, await, a type's ! and enclosing parentheses off an expression. What
// is blank in the code but not in the text is a literal, and stays.
func (r *rowReader) trim(e span) span {
	var closedAt map[int]int // by offset, for the brackets of e
	for {
		before := e
		for e.from < e.to && isSpaceByte(r.text[e.from]) {
			e.from++
		}
		for e.from < e.to && (isSpaceByte(r.text[e.to-1]) || r.text[e.to-1] == '!') {
			e.to--
		}
		e.from += len(awaits.FindString(r.str(e)))
		if e.from < e.to && r.code[e.from] == '(' && r.code[e.to-1] == ')' {
			if closedAt == nil {
				closedAt = r.closings(e)
			}
			if at, ok := closedAt[e.from]; !ok || at != e.to-1 {
				return e
			}
			e.from, e.to = e.from+1, e.to-1
		}
		if e == before {
			return e
		}
	}
}

// closings are the brackets within e, and where each closes.
func (r *rowReader) closings(e span) map[int]int {
	out := map[int]int{}
	var open []int
	for i := e.from; i < e.to; i++ {
		switch r.code[i] {
		case '(', '[', '{':
			open = append(open, i)
		case ')', ']', '}':
			if len(open) > 0 {
				out[open[len(open)-1]] = i
				open = open[:len(open)-1]
			}
		}
	}
	return out
}

// opening is the offset of the bracket that the one at i closes, -1 if it is not here.
func (r *rowReader) opening(i int) int {
	depth := 0
	for ; i >= 0; i-- {
		switch r.code[i] {
		case ')', ']', '}':
			depth++
		case '(', '[', '{':
			depth--
			if depth == 0 {
				return i
			}
		}
	}
	return -1
}

// chainStart is where the call chain that ends at end begins: db.prepare(q).query.
func (r *rowReader) chainStart(end int) int {
	i := end
	for i > 0 {
		switch c := r.code[i-1]; {
		case c == ')' || c == ']':
			open := r.opening(i - 1)
			if open < 0 {
				return i
			}
			i = open
		case isIdentByte(c) || c == '.' || c == '?' || c == '!':
			i--
		case isSpaceByte(c):
			// Only before a dot, or behind one.
			j := len(strings.TrimRight(r.code[:i], " \t\r\n"))
			if i < end && r.code[i] == '.' || j > 0 && r.code[j-1] == '.' {
				i = j
				continue
			}
			return i
		default:
			return i
		}
	}
	return i
}

// firstArgument is the argument that begins at from.
func (r *rowReader) firstArgument(from int) span {
	depth := 0
	for i := from; i < len(r.code); i++ {
		switch r.code[i] {
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			depth--
			if depth < 0 {
				return span{from, i}
			}
		case ',':
			if depth == 0 {
				return span{from, i}
			}
		}
	}
	return span{from, from}
}

var goesOnBehind = regexp.MustCompile(`(?:[=+.(,\\]|\bawait)\s*$`)

// expression is the one that begins at from: up to the end of the statement, or of the
// bracket it stands in.
func (r *rowReader) expression(from int) span {
	depth := 0
	for i := from; i < len(r.code); i++ {
		switch r.code[i] {
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			depth--
			if depth < 0 {
				return span{from, i}
			}
		case ';', ',':
			if depth == 0 {
				return span{from, i}
			}
		case ':':
			if depth == 0 && r.lang == lexctx.LangPython {
				return span{from, i}
			}
		case '\n':
			next := strings.TrimLeft(r.text[i:], " \t\r\n")
			if depth > 0 || strings.TrimSpace(r.text[from:i]) == "" || r.inText(i) || goesOnBehind.MatchString(r.code[from:i]) ||
				r.lang != lexctx.LangPython && strings.ContainsAny(next[:min(1, len(next))], ".+") {
				continue
			}
			return span{from, i}
		}
	}
	return span{from, len(r.code)}
}

// inText reports a line break inside a literal of several lines.
func (r *rowReader) inText(i int) bool {
	line := r.text[i+1:]
	if end := strings.IndexByte(line, '\n'); end >= 0 {
		line = line[:end]
	}
	code := r.code[i+1:]
	return strings.TrimSpace(line) != "" && strings.TrimSpace(code[:len(line)]) == "" && !strings.HasPrefix(strings.TrimSpace(line), "\"") ||
		strings.HasPrefix(strings.TrimSpace(line), `"""`) || strings.HasPrefix(strings.TrimSpace(line), "`")
}

var pyRunsAlways = regexp.MustCompile(`^(?:(?:async\s+)?with\b|try\s*:)`)

// visible reports whether what is set at i holds at at: the block it stands in is still
// open there.
func (r *rowReader) visible(i, at int) bool {
	if r.lang != lexctx.LangPython {
		depth := 0
		for ; i < at; i++ {
			switch r.code[i] {
			case '{':
				depth++
			case '}':
				depth--
				if depth < 0 {
					return false
				}
			}
		}
		return true
	}
	if i < len(r.code) && r.code[i] == '\n' {
		i++
	}
	start := lineStart(r.code, i)
	indent := lineIndent(r.code, start)
	for from := start; from >= 0 && from <= at; {
		line := r.code[from:]
		if end := strings.IndexByte(line, '\n'); end >= 0 {
			line = line[:end]
		}
		if strings.TrimSpace(line) != "" {
			for lineIndent(r.code, from) < indent {
				// Out of the block. The body of a with has run.
				header := start
				for header > 0 && (lineIndent(r.code, header) >= indent || strings.TrimSpace(r.code[header:lineStop(r.code, header)]) == "") {
					header = lineStart(r.code, header-1)
				}
				if lineIndent(r.code, header) >= indent || !pyRunsAlways.MatchString(strings.TrimSpace(r.code[header:lineStop(r.code, header)])) {
					return false
				}
				start, indent = header, lineIndent(r.code, header)
			}
		}
		from += len(line) + 1
	}
	return true
}

func lineStop(s string, i int) int {
	if end := strings.IndexByte(s[i:], '\n'); end >= 0 {
		return i + end
	}
	return len(s)
}
