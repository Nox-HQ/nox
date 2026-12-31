package engine

import (
	"regexp"
	"slices"
	"strings"

	"github.com/nox-hq/nox/core/taint"
)

var (
	jsonTypeHeader = regexp.MustCompile(`(?i)^\s*["']content-type["']\s*,\s*["']application/json\s*(?:;[^"']*)?["']\s*$`)
	anyTypeHeader  = regexp.MustCompile(`(?i)^\s*(?:[^"'\s]|["']content-type["'])`) // or one whose name is not written out
	noSniffHeader  = regexp.MustCompile(`(?i)^\s*["']x-content-type-options["']\s*,\s*["']nosniff["']\s*$`)
	encodedOrNot   = regexp.MustCompile(`^\s*(?:\.encode\([^()]*\))?\s*$`)
)

// answersJSON reports an answer of Python's http.server in which a browser runs no script
// (#1564): the function sends one answer, with no content type but application/json, and that
// in any case, forbids to guess another, and writes nothing but what json.dumps returns.
func answersJSON(u *taint.Unit, info taint.SinkArgInfo) bool {
	typed, noSniff, ended, written := false, false, false, false
	for i := range u.Stmts {
		for _, call := range u.Stmts[i].Calls {
			switch call[strings.LastIndex(call, ".")+1:] {
			case "end_headers":
				if ended || !typed || !noSniff {
					return false // another answer, or this one before its headers
				}
				ended = true
			case "write":
				if written || !ended {
					return false
				}
				written = true
			}
		}
		for call, header := range u.Stmts[i].SinkArgs {
			if call != "send_header" && !strings.HasSuffix(call, ".send_header") {
				continue
			}
			switch {
			case len(header.Earlier) > 0 || strings.Contains(header.Text, ":="):
				return false
			case jsonTypeHeader.MatchString(header.Text):
				typed = typed || !u.Stmts[i].Conditional
			case header.Text == "" || anyTypeHeader.MatchString(header.Text):
				return false
			case noSniffHeader.MatchString(header.Text):
				noSniff = noSniff || !u.Stmts[i].Conditional
			}
		}
	}
	return written && len(info.PositionalArgs) == 1 && len(info.KeywordArgs) == 0 && onlyJSON(u, info.PositionalArgs[0])
}

// onlyJSON reports an expression that is json.dumps(…), encoded or not, or a variable of the
// function that is never set to anything else.
func onlyJSON(u *taint.Unit, code string) bool {
	code = strings.TrimSpace(code)
	end := 0
	for end < len(code) && isIdentPart(code[end]) {
		end++
	}
	name, rest := code[:end], code[end:]
	if name == "json" && strings.HasPrefix(rest, ".dumps(") {
		_, end := balancedArgs(rest, len(".dumps"))
		return encodedOrNot.MatchString(rest[end:])
	}
	if name == "" || !encodedOrNot.MatchString(rest) || slices.Contains(u.Params, name) {
		return false
	}
	set := false
	for i := range u.Stmts {
		st := &u.Stmts[i]
		switch {
		case st.Assigns == name:
			value := strings.TrimSpace(st.Expr)
			if set = strings.HasPrefix(value, "json.dumps(") && onlyJSON(u, value); !set {
				return false
			}
		case slices.Contains(st.Reads, name) && !onlyRead(st):
			return false // answer, n = …, or with … as answer
		}
	}
	return set
}

// onlyRead reports a statement that is sure to set none of the names in it, apart from the one
// it assigns: a header or a part of the answer that is sent, or a length that is kept.
func onlyRead(st *taint.Statement) bool {
	sends := st.Assigns != ""
	for _, call := range st.Calls {
		switch call[strings.LastIndex(call, ".")+1:] {
		case "send_header", "write":
			sends = true
		case "len", "str", "encode":
		default:
			return false
		}
	}
	return sends && len(st.Calls) > 0 && !strings.Contains(st.Expr, "=") // n = answer = …
}
