package secrets

import (
	"strings"

	"github.com/nox-hq/nox/core/findings"
)

// publishedAlphabets are encoding alphabets printed in their specifications.
// Each has every character distinct, which is the most entropy a string can
// carry over its own symbols, so an entropy rule scores the alphabet itself as
// the most secret-like value in the file: SEC-161 reported BIP-173's bech32
// charset in nox's own checksum code. A secret drawn from one of these repeats
// characters and is never the published string, so the exemption is the exact
// string only, never a pattern.
var publishedAlphabets = map[string]bool{
	"qpzry9x8gf2tvdw0s3jn54khce6mua7l":                           true, // bech32, BIP-173
	"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567":                           true, // base32, RFC 4648 §6
	"0123456789ABCDEFGHIJKLMNOPQRSTUV":                           true, // base32hex, RFC 4648 §7
	"0123456789ABCDEFGHJKMNPQRSTVWXYZ":                           true, // Crockford base32
	"ybndrfg8ejkmcpqxot1uwisza345h769":                           true, // z-base-32
	"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz": true, // base58, Bitcoin
	"rpshnaf39wBUDNEGHJKLM4PQRST7VWXYZ2bcdeCg65jkm8oFqi1tuvAxyz": true, // base58, Ripple
}

// isPublishedAlphabet reports whether an entropy finding's value is exactly a
// published encoding alphabet.
func isPublishedAlphabet(content []byte, f *findings.Finding) bool {
	if !entropyOnlyRules[f.RuleID] {
		return false
	}
	v := strings.Trim(matchedValue(content, f), "\"'`")
	return publishedAlphabets[v]
}
