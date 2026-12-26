package ai

import "regexp"

// AI-007's pattern is one line of regex: a print/log callee whose argument text
// names an API key. A regex cannot tell the name of the credential from a value
// read from it, so it also reported a fixed message that tells the reader which
// variables to set (#1487):
//
//	fmt.Println("no AI provider configured. Set OPENAI_API_KEY or use one.")
//
// Nothing there reads a key — the identifiers are text inside the string being
// printed. The same regex on a real leak is indistinguishable to RE2, because
// what differs is what KIND of token the identifier is, not what it spells:
//
//	fmt.Println(os.Getenv("OPENAI_API_KEY"))  // the value of the variable
//	fmt.Println("Key: " + openai_api_key)     // a variable holding the key
//
// So the match is decided here, after the regex has found a candidate. A match
// is kept when at least one of the key identifiers it matched is one of those
// two things: a code reference (an identifier, field or subscript — i.e. not
// inside a string literal), or the name argument of an environment read, whose
// result is the key value itself. A match where every identifier is literal
// text inside the printed message is dropped: no value reaches the call.
//
// The decision reads the match text and nothing else, which is the contract of
// rules.Rule.ValidateMatch.

var (
	// ai007KeyIdent is the identifier alternation of AI-007's pattern. The
	// same list, so the predicate is asked about exactly the tokens the
	// pattern matched on.
	ai007KeyIdent = regexp.MustCompile(`(?i)openai_api_key|anthropic_api_key|api_key|bearer_token`)

	// ai007EnvRead matches what can sit immediately before the opening quote of
	// a literal that NAMES a variable in order to read its value:
	// os.Getenv("X"), os.getenv("X"), os.environ.get("X"), os.environ["X"],
	// process.env["X"], System.getenv("X"), cfg.get("X").
	ai007EnvRead = regexp.MustCompile(`(?i)(?:^|[^\w$])(?:getenv|getenvironmentvariable|environ|env|get)\s*[\[(]\s*$`)
)

// aiKeyIsLoggedValue reports whether an AI-007 match actually routes an API key
// value into the print/log call, rather than merely naming the variable in
// fixed message text.
func aiKeyIsLoggedValue(match string) bool {
	m := ai007Scan(match)
	for _, loc := range ai007KeyIdent.FindAllStringIndex(match, -1) {
		// The identifier is code: a variable, a field, a subscript. That is
		// a value, so the call prints the key.
		if m.code[loc[0]] {
			return true
		}
		// The identifier is a string literal, but the literal names a variable
		// to read: fmt.Println(os.Getenv("OPENAI_API_KEY")). The argument is
		// the environment's value, not the name.
		if open := m.open[loc[0]]; open >= 0 && ai007EnvRead.MatchString(match[:open]) {
			return true
		}
	}
	return false
}

// ai007Mask records, for each byte of a match text, whether it is code and —
// when it is not — which string literal it belongs to.
type ai007Mask struct {
	code []bool // code[i] is true when byte i is code
	open []int  // open[i] is the index of the opening quote of i's literal, -1 for code
}

// ai007Scan classifies a match text into code and string-literal text.
//
// Literal body bytes are not code, with one exception: the interpolated
// expression of a template — Python's f"{x}", JavaScript's `${x}`, C#'s $"{x}"
// — is code, because the value of the variable is what lands in the message.
// Go raw strings (backticks) interpolate nothing, so a brace inside one stays
// literal unless the `${` that only template literals use appears.
func ai007Scan(s string) ai007Mask {
	m := ai007Mask{code: make([]bool, len(s)), open: make([]int, len(s))}
	for i := range m.code {
		m.code[i] = true
		m.open[i] = -1
	}
	for i := 0; i < len(s); {
		quote := s[i]
		if quote != '"' && quote != '\'' && quote != '`' {
			i++
			continue
		}
		template := quote == '`'
		braces := ai007Prefixed(s, i)
		open := i
		i++ // past the opening quote
		for i < len(s) {
			if s[i] == '\\' && quote != '`' {
				m.literal(open, i)
				i++
				if i < len(s) {
					m.literal(open, i)
					i++
				}
				continue
			}
			// Start of an interpolated expression.
			if (template && s[i] == '$' && i+1 < len(s) && s[i+1] == '{') ||
				(!template && braces && s[i] == '{') {
				m.literal(open, i) // the $ or { itself is part of the literal
				start := i
				if template {
					start = i + 1
				}
				end := ai007CloseBrace(s, start)
				if end < 0 {
					// Unterminated: the match text stops before the closing
					// brace, so what is left is part of the expression.
					for k := start; k < len(s); k++ {
						m.code[k], m.open[k] = true, -1
					}
					return m
				}
				for k := start + 1; k < end; k++ {
					m.code[k], m.open[k] = true, -1
				}
				i = end + 1
				continue
			}
			if s[i] == quote {
				i++ // closing quote, itself code
				break
			}
			m.literal(open, i)
			i++
		}
	}
	return m
}

// literal marks byte i as text inside the literal opened at open.
func (m ai007Mask) literal(open, i int) {
	m.code[i] = false
	m.open[i] = open
}

// ai007Prefixed reports whether the quote at i opens a literal whose braces are
// interpolated: Python's f"..." / F"...", C#'s $"...".
func ai007Prefixed(s string, i int) bool {
	if i == 0 {
		return false
	}
	switch s[i-1] {
	case 'f', 'F', '$':
		return true
	case '@':
		return i >= 2 && s[i-2] == '$'
	}
	return false
}

// ai007CloseBrace returns the index of the } closing the { at open, or -1.
func ai007CloseBrace(s string, open int) int {
	depth := 0
	for i := open; i < len(s); i++ {
		switch s[i] {
		case '{':
			depth++
		case '}':
			depth--
			if depth == 0 {
				return i
			}
		}
	}
	return -1
}
