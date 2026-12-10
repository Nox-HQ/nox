package secrets

import "regexp"

// joinedLiterals matches a "quoted value" that is really the code between two
// string literals: it opens and closes with a concatenation or argument
// operator set off by whitespace, as in
//
//	"Password: " + encode(pw) + "..."   (Java, JS, C#, Go)
//	"password=" . $pw . "&"             (PHP)
//	"password: " .. pw .. "\n"          (Lua)
//	"password: ", pw, "\n"              (argument lists)
//
// Here the keyword and separator sit inside the first literal, so the quote the
// pattern reads as opening the value is the one closing that literal. A
// password that both begins and ends with an operator set off by whitespace is
// not a credential anyone types.
var joinedLiterals = regexp.MustCompile(`^(?:\s+` + joinOp + `\s*|\s*` + joinOp + `\s+)[\s\S]*(?:\s+` + joinOp + `\s*|\s*` + joinOp + `\s+)$`)

// joinOp is a concatenation or argument separator. Whitespace on at least one
// side of it, at both ends of the value, is what marks code: `", pw, "` has
// none before the comma, a typed password has none of this shape at all.
const joinOp = `(?:\+|\.\.?|,|&|\|\||<<|~)`

// valueQuoted matches SEC-080's value: the text between the first quote after
// the separator and the closing quote at the end of the match.
var valueQuoted = regexp.MustCompile(`[=:]\s*['"]([^'"\n]*)['"]$`)

// isQuotedPasswordValue vetoes a SEC-080 match whose value is code joining two
// string literals rather than a literal itself.
func isQuotedPasswordValue(match string) bool {
	m := valueQuoted.FindStringSubmatch(match)
	if m == nil {
		return true
	}
	return !joinedLiterals.MatchString(m[1])
}
