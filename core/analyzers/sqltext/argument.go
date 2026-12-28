package sqltext

import (
	"regexp"
	"strings"
	"unicode"
)

// runner is a method that runs SQL text and binds the arguments after it, up to its opening
// bracket. A function of that name may as well put a text together.
var runner = regexp.MustCompile(`(?:\.|->|::)\s*(?:execute|executemany|executeQuery|executeUpdate|executeLargeUpdate|query|queryForList|` +
	`queryForObject|queryForMap|queryForRowSet|\$queryRawUnsafe|\$executeRawUnsafe|createNativeQuery|createQuery|createSQLQuery|` +
	`prepareStatement|exec|Exec|ExecContext|Query|QueryContext|QueryRow|QueryRowContext|rawQuery|execSQL|whereRaw|orderByRaw|` +
	`havingRaw|selectRaw)\s*(?:<[^<>()\n]*>)?\s*$`)

var (
	// onlyLooks is what may stand around a query's result and not run it: a function that
	// counts or lists rows, a keyword, or nothing. Any other call may run what it gets.
	onlyLooks = regexp.MustCompile(`(?:^|[^\w.$>:\])\s])\s*$|^\s*$|(?:^|[^\w.$>:])(?:list|len|tuple|set|next|iter|sorted|enumerate|bool|any|count|expect|` +
		`if|elif|elsif|while|for|foreach|switch|return|await|yield|in|and|or|not)\s*$|(?:^|[^\w.$])Promise\.all\s*$`)
	// placeholder is where a text takes a bound value: ?, $1, :name, @name, %s, %(name)s.
	placeholder = regexp.MustCompile(`\?|\$\d+|(?:^|[^:\w]):[A-Za-z_]\w*|@[A-Za-z_]\w*|%s|%\([A-Za-z_]\w*`)
	callee      = regexp.MustCompile(`([\w\x{80}-\x{10ffff}]+)\s*(?:<[^<>()\n]*>)?\s*\(`)
	// indirect is a call of something without a plain name: db["run"](q), db.run?.(q),
	// db.run<Array<Row>>(q).
	// db.run!(q)
	indirect = regexp.MustCompile("[\\])}>.\"'`!]\\s*\\(")
	// function is a function value, which may make SQL of its own: {toSqlString: () => q}.
	// Not a key: ":n" => n.
	function = regexp.MustCompile(`[\w)]\s*=>|\b(?:function|lambda|fn)\b`)
	word     = regexp.MustCompile(`\w+|\S`)
	quoted   = regexp.MustCompile("\"[^\"]*\"|'[^']*'|`[^`]*`")
	// first is what may stand before the text in its call: a context, the parameter's name.
	first  = regexp.MustCompile(`^\s*(?:[\w.]+(?:\(\))?\s*,\s*)?(?:\w+\s*[=:]\s*)?[A-Za-z$@]{0,2}$`)
	remark = regexp.MustCompile(`/[/*]|#|--`)
	// begins is the start of a text that is a statement of its own, not a part of one.
	begins = regexp.MustCompile("^[\"'`]+\\s*(?i:select|insert|update|delete|replace|merge|with|call|exec|execute|create|alter|drop|truncate|pragma)\\b")
	// group opens a list of values: [a, b], (a, b), {"a": b}, new Object[]{a, b}.
	group = regexp.MustCompile(`^\s*(?:new\s+\w+\s*\[\]\s*)?[\[({]`)
	// workedOut is a value in a text that is more than a name: `{'a' if c else b}`. Only
	// the tree can say what is in it.
	workedOut = regexp.MustCompile(`\{[^{}]*[^\w.\s:!{}][^{}]*\}`)
)

// makesValue are the calls that make nothing but a text or a number of what they are given.
// Any other one might run a query.
var makesValue = map[string]bool{
	"str": true, "int": true, "float": true, "bool": true, "len": true, "repr": true, "tuple": true, "list": true, "format": true,
	"String": true, "Number": true, "parseInt": true, "toString": true, "ToString": true, "valueOf": true, "strval": true, "intval": true,
	"lower": true, "upper": true, "strip": true, "lstrip": true, "rstrip": true, "trim": true, "Trim": true, "title": true,
	"toLowerCase": true, "toUpperCase": true, "ToLower": true, "ToUpper": true, "TrimSpace": true, "downcase": true, "upcase": true,
	"strtolower": true, "strtoupper": true, "lowercase": true, "uppercase": true, "join": true, "Join": true, "replace": true,
	"isoformat": true, "strftime": true, "toISOString": true, "dumps": true, "stringify": true, "Sprintf": true, "Itoa": true,
}

// onlyValues reports whether arguments hold values and nothing that could run a query.
func onlyValues(args string) bool {
	if sqlText.MatchString(args) || indirect.MatchString(args) || function.MatchString(args) || handedOver(args) {
		return false
	}
	for _, m := range callee.FindAllStringSubmatch(args, -1) {
		if !makesValue[m[1]] {
			return false
		}
	}
	// Ruby works out what stands in "#{…}".
	inside := inText.FindAllStringSubmatch(args, -1)
	if len(inside) != strings.Count(args, "#{") {
		return false
	}
	for _, m := range inside {
		if callsUnmarked(quoted.ReplaceAllString(m[1], `""`)) {
			return false
		}
	}
	code := quoted.ReplaceAllString(inText.ReplaceAllString(args, ""), `""`)
	// A name in other letters may be a call as well.
	return !remark.MatchString(code) && !callsUnmarked(code) && !strings.ContainsFunc(code, func(r rune) bool { return r > unicode.MaxASCII })
}

var inText = regexp.MustCompile(`#\{([^{}]*)\}`)

// callsUnmarked reports a word right before another one or a text, as in Ruby's
// `db.execute q`.
func callsUnmarked(code string) bool {
	last, end := "", 0
	for _, t := range word.FindAllStringIndex(code, -1) {
		next := code[t[0]:t[1]]
		quote := strings.ContainsAny(next, "\"'")
		if (t[0] > end || quote && !textPrefix[strings.ToLower(last)]) && isWord(last) && (isWord(next) || strings.ContainsAny(next, "\"'$@:")) && !joinsWords[last] && !joinsWords[next] {
			return true
		}
		last, end = next, t[1]
	}
	return false
}

// textPrefix are the letters that may stand right before a text: f"…", rb"…".
var textPrefix = map[string]bool{"f": true, "r": true, "b": true, "u": true, "fr": true, "rf": true, "br": true, "rb": true, "s": true}

func isWord(s string) bool {
	return s != "" && (s[0] == '_' || s[0] >= '0' && s[0] <= '9' || s[0]|32 >= 'a' && s[0]|32 <= 'z')
}

// joinsWords are the words that may stand before another one and call nothing.
var joinsWords = map[string]bool{"new": true, "if": true, "else": true, "and": true, "or": true, "not": true, "is": true, "as": true}

// handedOver reports a template that is handed to a function: db.run`…`.
func handedOver(args string) bool {
	for i := strings.IndexByte(args, '`'); i >= 0; {
		end := quoteEnd(args, i)
		before := strings.TrimRight(args[:i], " \t\r\n")
		if end < 0 || strings.Count(args[i:end], "{") > strings.Count(args[i:end], "}") ||
			before != "" && !strings.ContainsRune("([{,+:?=", rune(before[len(before)-1])) {
			return true
		}
		next := strings.IndexByte(args[end+1:], '`')
		if next < 0 {
			break
		}
		i = end + 1 + next
	}
	return false
}

// sqlArgument returns a statement without the values that the call running its first SQL
// text binds to it: `execute("… VALUES (?)", (f"order_{n}",))`. These are the values in
// brackets right behind the text, or as many arguments as the text has places for one.
// Where that can't be told, it returns the whole statement.
func sqlArgument(stmt string) string {
	loc := sqlText.FindStringIndex(stmt)
	if loc == nil {
		return stmt
	}
	var open []bool // for each open bracket, whether it is of a call that runs the text
	var opened []int
	taken := 0     // how many of them, from the first on, only look at what they are given
	plain := false // whether the text itself is the first argument of that call
	places, named := 0, map[string]bool{}
	text := -1 // how many brackets the text stands in
	for i := 0; i < len(stmt); i++ {
		switch c := stmt[i]; c {
		case '"', '\'', '`':
			end := quoteEnd(stmt, i)
			if end < 0 {
				return stmt
			}
			// A value in the text may hold quotes of its own.
			if t := stmt[i:end]; strings.Count(t, "{") > strings.Count(t, "}") {
				return stmt
			}
			if end > loc[0] {
				if text < 0 {
					text = len(open)
					plain = text > 0 && first.MatchString(stmt[opened[text-1]+1:i])
					if !begins.MatchString(stmt[i:]) {
						return stmt // "(SELECT …)", a table for a query put together of parts
					}
				}
				for _, p := range placeholder.FindAllStringIndex(stmt[i:end], -1) {
					name := stmt[i+p[0] : i+p[1]]
					if name == "?" || name == "%s" || !named[name] {
						places++
					}
					named[name] = true
				}
			}
			i = end
		case '#', '/':
			return stmt // perhaps a comment, or a regular expression
		case '(', '[', '{':
			opened = append(opened[:len(open)], i)
			before := stmt[max(0, i-60):i]
			runs := c == '(' && i < loc[0] && runner.MatchString(before)
			if runs && handedUnmarked(before) {
				return stmt // conn.run b.query("…", n), in Ruby
			}
			if runs && taken < len(open) && !ownStatement(stmt, opened[len(open)-1], before) {
				return stmt // conn.run(b.query("…", n)): what the inner one makes may be run
			}
			if taken == len(open) && (c != '(' || onlyLooks.MatchString(before)) {
				taken++
			}
			open = append(open, runs)
		case ')', ']', '}':
			if len(open) > 0 {
				open = open[:len(open)-1]
				taken = min(taken, len(open))
			}
		case ',':
			if len(open) == 0 || !open[len(open)-1] || text < 0 {
				continue
			}
			if workedOut.MatchString(stmt[loc[0]:i]) || places == 0 {
				return stmt
			}
			from, to := i+1, boundValues(stmt, i+1, places, plain && text == len(open))
			if !onlyValues(stmt[from:to]) {
				return stmt
			}
			return stmt[:from] + stmt[to:]
		}
	}
	return stmt
}

var (
	bodyStarts      = regexp.MustCompile(`(?:=>|\))\s*$`)
	statementStarts = regexp.MustCompile(`[;{}]\s*(?:(?:const|let|var)\s+[\w$]+\s*=\s*)?(?:await\s+)?[\w$.]+$`)
)

// behindWord is a call with a word right before it.
var behindWord = regexp.MustCompile(`([\w!?\x{80}-\x{10ffff}]+)[ \t]+[\w.$@:>\x{80}-\x{10ffff}-]+$`)

// callsNothing are the words that may stand there and are no call without parentheses.
var callsNothing = map[string]bool{"await": true, "return": true, "yield": true, "if": true, "elif": true, "elsif": true, "else": true, "unless": true,
	"while": true, "until": true, "for": true, "foreach": true, "in": true, "of": true, "and": true, "or": true, "not": true, "when": true, "case": true, "switch": true,
	"then": true, "do": true, "begin": true, "with": true, "from": true, "new": true, "go": true, "defer": true, "throw": true, "raise": true, "by": true, "using": true, "async": true, "try": true}

// handedUnmarked reports that the result of a query goes to a call without parentheses.
func handedUnmarked(before string) bool {
	m := behindWord.FindStringSubmatch(before)
	return len(m) > 1 && !callsNothing[m[1]]
}

// ownStatement reports a query that is a statement of a function's body, not what the
// function returns: use(() => { db.query(…); }). at is the bracket it stands in.
func ownStatement(stmt string, at int, before string) bool {
	return stmt[at] == '{' && bodyStarts.MatchString(stmt[max(0, at-20):at]) && statementStarts.MatchString(before)
}

// endsArgument: `[a, b][0]` is one of the values, and may be a query.
var endsArgument = regexp.MustCompile(`^\s*[,)]`)

// boundValues returns the offset behind the values that start at from; from if there are
// none. plain says that the text itself is the argument before, and the first one.
func boundValues(stmt string, from, places int, plain bool) int {
	if m := group.FindString(stmt[from:]); m != "" {
		// Behind execute(text("…")) only a list or an object is sure to hold values.
		if end := closing(stmt, from+len(m)); end >= 0 && (plain || !strings.HasSuffix(m, "(")) && endsArgument.MatchString(stmt[end+1:]) {
			return end
		}
		return from
	}
	end := closing(stmt, from)
	if end < 0 || !plain || arguments(stmt[from:end]) != places {
		return from
	}
	return end
}

// arguments counts what commas divide, outside brackets and quotes.
func arguments(s string) int {
	n, depth := 1, 0
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '"', '\'', '`':
			i = quoteEnd(s, i) // closing has found every one
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			depth--
		case ',':
			if depth == 0 {
				n++
			}
		}
	}
	return n
}

// closing returns the offset of the bracket that closes the one open at from, or -1.
func closing(s string, from int) int {
	depth := 0
	for i := from; i < len(s); i++ {
		switch s[i] {
		case '"', '\'', '`':
			end := quoteEnd(s, i)
			if end < 0 {
				return -1
			}
			i = end
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			if depth == 0 {
				return i
			}
			depth--
		}
	}
	return -1
}

// quoteEnd returns the offset of the quote that ends the text starting at i, or -1.
func quoteEnd(s string, i int) int {
	q := s[i : i+1]
	if t := strings.Repeat(q, 3); strings.HasPrefix(s[i:], t) {
		if end := strings.Index(s[i+3:], t); end >= 0 {
			return i + 3 + end + 2
		}
		return -1
	}
	for j := i + 1; j < len(s); j++ {
		switch s[j] {
		case '\\':
			if q != "`" {
				j++
			}
		case q[0]:
			return j
		}
	}
	return -1
}
