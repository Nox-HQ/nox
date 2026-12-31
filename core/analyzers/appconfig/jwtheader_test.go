package appconfig

import (
	"strings"
	"testing"

	"github.com/nox-hq/nox/core/lexctx"
)

// #1551: the key ID has to be read before the signature can be checked. The
// claims must not be, and neither may the sender bring the key.
func TestUnverifiedTokenReadForItsKeyID(t *testing.T) {
	const parse = "tok, _, err := new(jwt.Parser).ParseUnverified(token, jwt.MapClaims{})\n\tif err != nil {\n\t\treturn \"\"\n\t}\n"
	fn := func(sig, body string) string {
		return "package a\n\nfunc f" + sig + " {\n\t" + strings.ReplaceAll(body, "PARSE", parse) + "\n}\n"
	}
	const str = "(token string) string"
	for _, c := range []struct {
		name, src string
		want      bool
	}{
		{"the key ID", fn(str, "PARSE\tkid, _ := tok.Header[\"kid\"].(string)\n\treturn kid"), false},
		{"beside a check for nil", fn(str, "PARSE\tif tok == nil {\n\t\treturn \"\"\n\t}\n\treturn tok.Header[\"kid\"].(string)"), false},
		{"claims of a type of its own", fn(str, "tok, _, err := p.ParseUnverified(token, &Claims{})\n\t_ = err\n\treturn tok.Header[\"kid\"].(string)"), false},
		{"a field with the token's name", fn(str, "PARSE\tlog(s.tok)\n\treturn tok.Header[\"kid\"].(string)"), false},

		{"claims", fn(str, "PARSE\treturn tok.Claims.(jwt.MapClaims)[\"sub\"].(string)"), true},
		{"key ID and claims", fn(str, "PARSE\tkid := tok.Header[\"kid\"]\n\tuse(kid, tok.Claims)\n\treturn \"\""), true},
		{"valid", fn(str, "PARSE\tif tok.Valid {\n\t\treturn \"ok\"\n\t}\n\treturn \"\""), true},
		{"the token is returned", fn("(token string) (*jwt.Token, error)", "tok, _, err := p.ParseUnverified(token, jwt.MapClaims{})\n\treturn tok, err"), true},
		{"the token is handed on", fn(str, "PARSE\treturn subject(tok)"), true},
		{"a named result", fn("(token string) (tok *jwt.Token, err error)", "tok, _, err := p.ParseUnverified(token, jwt.MapClaims{})\n\t_ = tok.Header[\"kid\"]\n\treturn"), true},
		{"the claims are kept", fn(str, "claims := jwt.MapClaims{}\n\ttok, _, err := p.ParseUnverified(token, claims)\n\t_, _ = err, tok.Header[\"kid\"]\n\treturn claims[\"sub\"].(string)"), true},
		{"the parts are kept", fn(str, "tok, parts, err := p.ParseUnverified(token, jwt.MapClaims{})\n\t_, _ = err, tok.Header[\"kid\"]\n\treturn parts[1]"), true},
		{"the sender says where the key is", fn(str, "PARSE\treturn fetch(tok.Header[\"jku\"].(string))"), true},
		{"a field that grants something", fn("(token string) bool", "tok, _, err := p.ParseUnverified(token, jwt.MapClaims{})\n\t_ = err\n\treturn tok.Header[\"admin\"].(bool)"), true},
		{"what the token is", fn("(token string) bool", "tok, _, err := p.ParseUnverified(token, jwt.MapClaims{})\n\treturn err == nil && tok.Header[\"typ\"] == \"JWT\""), true},
		{"how it is checked", fn(str, "PARSE\treturn tok.Header[\"alg\"].(string)"), true},
		{"new of claims that are kept", fn(str, "claims := jwt.MapClaims{}\n\ttok, _, err := p.ParseUnverified(token, new(claims))\n\t_, _ = err, tok.Header[\"kid\"]\n\treturn claims[\"sub\"].(string)"), true},
		{"another one in its receiver", fn(str, "tok, _, err := choose(p.ParseUnverified(token, claims)).ParseUnverified(other, jwt.MapClaims{})\n\t_ = err\n\treturn tok.Header[\"kid\"].(string)"), true},
		{"only whether there is a token", fn("(token string) bool", "tok, _, err := p.ParseUnverified(token, jwt.MapClaims{})\n\treturn err == nil && tok != nil"), true},
		{"the header of another token of that name", fn("(token string) bool", "tok, _, err := p.ParseUnverified(token, jwt.MapClaims{})\n\tif err != nil {\n\t\ttok := other\n\t\t_ = tok.Header[\"kid\"]\n\t}\n\treturn tok != nil"), true},
		{"a field that is only written", fn("(token string) bool", "tok, _, err := p.ParseUnverified(token, jwt.MapClaims{})\n\ttok.Header[\"kid\"] = \"default\"\n\treturn err == nil && tok != nil"), true},
		{"a field that is only written, in brackets", fn("(token string) bool", "tok, _, err := p.ParseUnverified(token, jwt.MapClaims{})\n\t(tok.Header[\"kid\"]) = \"default\"\n\treturn err == nil && tok != nil"), true},
		{"a field that a loop writes", fn("(token string) bool", "tok, _, err := p.ParseUnverified(token, jwt.MapClaims{})\n\tfor tok.Header[\"kid\"] = range values {\n\t}\n\treturn err == nil && tok != nil"), true},
		{"the whole header", fn(str, "PARSE\treturn keyFor(tok.Header)"), true},
		{"does not parse", "tok, _, err := p.ParseUnverified(token, jwt.MapClaims{})\n_ = tok.Header[\"kid\"]\n", true},
	} {
		if got := rulesIn("auth.go", lexctx.LangGo, c.src)[RuleJWTNoVerif]; got != c.want {
			t.Errorf("%s: APPCFG-003 = %v, want %v", c.name, got, c.want)
		}
	}
}
