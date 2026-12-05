// CRYPTO-002 for Ruby: Kernel#rand, Random.rand, Random.new(...).rand and
// .bytes, a local made from Random.new, and Array#sample / #shuffle that build a
// token are predictable. SecureRandom (hex, uuid, urlsafe_base64,
// random_number, alphanumeric), Devise.friendly_token and has_secure_token are
// the fix and never fire. See rand_lang.go.

package weakcrypto

import (
	"regexp"

	"github.com/nox-hq/nox/core/lexctx"
)

var rubyRand = &randLang{
	name:      "ruby",
	lex:       lexctx.LangRuby,
	fix:       "SecureRandom",
	prefilter: func(s string) bool { return containsAny(s, "rand", "andom", "sample", "shuffle") },
	sigils:    "@$",
	split:     rubyStatements,
	draws: []randDraw{
		{re: regexp.MustCompile(`(?:^|[^\w.@$:])(rand)\b`)},
		{re: regexp.MustCompile(`\b(?:Kernel|Random)\s*\.\s*(rand|bytes|random_number)\b`)},
		{re: regexp.MustCompile(`\bRandom\s*\.\s*new\s*(?:\([^()]*\))?\s*\.\s*(rand|bytes)\b`)},
		{re: regexp.MustCompile(`\.\s*(sample|shuffle!?)\b`), pick: true},
	},
	rngDecl: []*regexp.Regexp{regexp.MustCompile(`\b([A-Za-z_]\w*)\s*=\s*Random\s*\.\s*new\b`)},
	rngCall: func(vars string) *regexp.Regexp {
		return regexp.MustCompile(`(?:^|[^\w.])(?:` + vars + `)\s*\.\s*(rand|bytes)\b`)
	},
	headName: func(head string) string {
		if m := rubyDefName.FindStringSubmatch(head); m != nil {
			return m[1]
		}
		return ""
	},
	inlineFn:      rubyDefName,
	builds:        regexp.MustCompile(`\.\s*(?:join|sum)\b|<<`),
	nonProduction: randNonProduction,
}

var rubyDefName = regexp.MustCompile(`^\s*def\s+(?:self\s*\.\s*)?([A-Za-z_]\w*)`)
