// CRYPTO-002 for PHP: rand, mt_rand, lcg_value, uniqid (time-based), str_shuffle,
// array_rand and shuffle are predictable, as is md5/sha1 of the clock used as a
// token. random_bytes, random_int, openssl_random_pseudo_bytes and Laravel's
// Str::random (CSPRNG-backed) are the fix and never fire. See rand_lang.go.

package weakcrypto

import (
	"regexp"

	"github.com/nox-hq/nox/core/lexctx"
)

// A PHP function call is not a method (`->`), a static call (`::`) or a
// variable.
const phpCall = `(?:^|[^\w$>:])`

var phpRand = &randLang{
	name:      "php",
	lex:       lexctx.LangPHP,
	fix:       "random_bytes or random_int",
	prefilter: func(s string) bool { return containsAny(s, "rand", "lcg_value", "uniqid", "shuffle", "time(") },
	sigils:    "$",
	split:     javaStatements,
	draws: []randDraw{
		{re: regexp.MustCompile(phpCall + `(rand|mt_rand|lcg_value|uniqid|str_shuffle|shuffle)\s*\(`)},
		{re: regexp.MustCompile(phpCall + `(array_rand)\s*\(`), pick: true},
		// `md5(time())`, `sha1(microtime())`: a hash of the clock is as
		// guessable as the clock.
		{re: regexp.MustCompile(phpCall + `(?:md5|sha1|crc32)\s*\(\s*(time|microtime)\s*\(`)},
	},
	headName: func(head string) string {
		if m := phpFuncRe.FindStringSubmatch(head); m != nil {
			return m[1]
		}
		return ""
	},
	builds:        regexp.MustCompile(`\bimplode\s*\(|\bjoin\s*\(|\bsubstr\s*\(|\bstr_repeat\s*\(`),
	bufFns:        map[string]bool{"shuffle": true},
	nonProduction: randNonProduction,
}

var phpFuncRe = regexp.MustCompile(`\bfunction\s+&?\s*([A-Za-z_]\w*)\s*\(`)
