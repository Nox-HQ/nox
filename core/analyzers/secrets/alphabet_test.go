package secrets

import "testing"

// An encoding's published alphabet has every character distinct, so it scores
// as high entropy as a value can over its own symbols, and SEC-161 reported
// BIP-173's bech32 charset in nox's own checksum code as a possible secret. An
// alphabet is a constant printed in a specification; a secret drawn from it
// repeats characters. Only the published strings themselves are exempt.
func TestSEC161IgnoresPublishedAlphabets(t *testing.T) {
	alphabets := map[string]string{
		"bech32":           "qpzry9x8gf2tvdw0s3jn54khce6mua7l",
		"base32 (RFC4648)": "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567",
		"base32hex":        "0123456789ABCDEFGHIJKLMNOPQRSTUV",
		"crockford base32": "0123456789ABCDEFGHJKMNPQRSTVWXYZ",
		"z-base-32":        "ybndrfg8ejkmcpqxot1uwisza345h769",
		"base58 (bitcoin)": "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz",
		"base58 (ripple)":  "rpshnaf39wBUDNEGHJKLM4PQRST7VWXYZ2bcdeCg65jkm8oFqi1tuvAxyz",
	}
	for name, a := range alphabets {
		if reports(t, "codec.go", "package codec\n\nconst charset = \""+a+"\"\n", "SEC-161") {
			t.Errorf("%s: a published encoding alphabet is reported as a possible secret", name)
		}
	}

	// A value drawn at random from an alphabet (seeded: Python
	// random.Random(161), 40 base62 characters) repeats characters and is not
	// a published string, so it stays reported.
	drawn := "HnJko758OLEcW7SU" + "4EFUdDTdE1N9eMETYa5a1YXq"
	if !reports(t, "codec.go", "package codec\n\nconst token = \""+drawn+"\"\n", "SEC-161") {
		t.Error("a high-entropy value drawn from an alphabet is not reported")
	}
}
