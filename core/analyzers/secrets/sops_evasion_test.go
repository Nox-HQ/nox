package secrets

import (
	"bytes"
	"encoding/base64"
	"hash/crc32"
	"math/rand"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// The tests below are the counterexamples a review of #1285 found: each one is
// a document a ciphertext refiner that checks shapes rather than structure
// would have taken for ciphertext, hiding the secret written into it. Every
// case must still be reported. The secrets are drawn from seeded generators,
// so no credential-shaped literal sits in this file.

const b64StdAlphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"

// signingKeyShaped is a 64-character run of the base64 alphabet: a key with
// no prefix of its own, which only the entropy rules find. (A 40-character
// run cannot reach their 5.0-bit threshold, so it would make every case below
// pass vacuously, refiner or not.)
func signingKeyShaped() string { return seededBody(1284, b64StdAlphabet, 64) }

// githubToken is a ghp_ token whose checksum is consistent, so SEC-003 keeps it.
func githubToken() string {
	body := seededBody(1285, tokAlnum, githubBodyLen)
	return "ghp_" + body + githubChecksum(body)
}

// stripeLiveKey is shaped like a Stripe live secret key.
func stripeLiveKey() string { return "sk_live_" + seededBody(1286, tokAlnum, 32) }

// awsAccessKeyID is shaped like an AWS access key id. It is 20 characters of
// the base64 alphabet, so it also decodes as base64.
func awsAccessKeyID() string {
	return "AKIA" + seededBody(1287, "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567", 16)
}

// rulesAt returns the rules reported on line.
func rulesAt(t *testing.T, path, body string, line int) []string {
	t.Helper()
	var ids []string
	for _, f := range scanAt(t, path, body) {
		if f.Location.StartLine == line {
			ids = append(ids, f.RuleID)
		}
	}
	return ids
}

var fixtureIVTag = regexp.MustCompile(`,iv:([A-Za-z0-9+/=]+),tag:([A-Za-z0-9+/=]+),`)

// envelope writes an ENC[...] value around data with the given iv, tag and
// type. ivTag "" takes the fixture's own, which are valid.
func envelope(t *testing.T, data, iv, tag, typ string) string {
	t.Helper()
	if iv == "" || tag == "" {
		m := fixtureIVTag.FindStringSubmatch(readFixture(t, "secrets.enc.yaml"))
		if m == nil {
			t.Fatal("fixture has no envelope")
		}
		if iv == "" {
			iv = m[1]
		}
		if tag == "" {
			tag = m[2]
		}
	}
	return "ENC[AES256_GCM,data:" + data + ",iv:" + iv + ",tag:" + tag + ",type:" + typ + "]"
}

// withPassword is the age fixture with its password value replaced.
func withPassword(t *testing.T, value string) string {
	return replaceLine(t, readFixture(t, "secrets.enc.yaml"), "password: ", "password: "+value)
}

// fixtureMAC is the fixture's sops.mac value, a well-formed envelope.
func fixtureMAC(t *testing.T) string {
	t.Helper()
	m := regexp.MustCompile(`(?m)^ {4}mac: (.*)$`).FindStringSubmatch(readFixture(t, "secrets.enc.yaml"))
	if m == nil {
		t.Fatal("fixture has no sops.mac")
	}
	return m[1]
}

func TestCiphertextRefinerEvasions(t *testing.T) {
	secret := signingKeyShaped()
	ghp := githubToken()

	// (1) A fake age armor: the markers, a real age header line, then a bare
	// secret that is itself base64-alphabet. Shape checks pass; the body does
	// not decode to an age file. The one-line form is the one a rule fires
	// on: a bare base64 line of a block scalar carries no context.
	fakeArmor := `signing_key: "-----BEGIN AGE ENCRYPTED FILE-----\n` +
		`YWdlLWVuY3J5cHRpb24ub3JnL3YxCi0+IFgyNTUxOSBxeS8zajJpaFB0akRPMktZ\n` +
		secret + `\n-----END AGE ENCRYPTED FILE-----\n"` + "\n"

	// (2) A secret a rule finds only once its base64 is decoded, inside an
	// otherwise well-formed envelope of a genuine SOPS document. A finding on
	// decoded text is evidence of plaintext, whatever the wrapper.
	decoded := withPassword(t, envelope(t,
		base64.StdEncoding.EncodeToString([]byte("aws_secret_access_key = "+secret)), "", "", "str"))

	// (2b) The same, written as a line of an age armor that is not an age
	// file. Only an armor that parses as one is kept from the decoder.
	encodedSecret := base64.StdEncoding.EncodeToString([]byte("aws_secret_access_key = " + secret))
	decodedFromFakeArmor := "key: |\n  -----BEGIN AGE ENCRYPTED FILE-----\n" +
		"  YWdlLWVuY3J5cHRpb24ub3JnL3YxCi0+IFgyNTUxOSBxeS8zajJpaFB0akRPMktZ\n  " +
		encodedSecret + "\n  -----END AGE ENCRYPTED FILE-----\n"

	// (3) A fake four-line sops block makes any file look like a SOPS
	// document; an enc field in it must not vouch for what it holds.
	fakeBlock := func(enc string) string {
		return "app: demo\nsops:\n    age:\n        - enc: " + enc + "\n" +
			"    lastmodified: \"2026-12-14T00:12:52Z\"\n    mac: x\n"
	}
	fakeBlockJSON := `{"app": "demo", "sops": {"age": [{"enc": "` + ghp + `"}], "lastmodified": "x", "mac": "x"}}` + "\n"
	fakeBlockEnv := "APP=demo\nsops_age__list_0__map_enc=" + stripeLiveKey() + "\nsops_lastmodified=x\nsops_mac=x\n"

	// Inside a genuine SOPS document: enc values whose key group does not
	// write that charset, or that sit outside the sops metadata.
	kmsEnc := func(enc string) string { return kmsDocumentWithEnc(t, enc) }
	urlSafe := seededBody(1288, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_", 64)
	ageGroupBareBlob := replaceLine(t, readFixture(t, "secrets.enc.yaml"),
		"        - enc: |", "        - enc: "+secret+"\n          dummy: |")
	encOutsideBlock := strings.Replace(readFixture(t, "secrets.enc.yaml"), "sops:\n",
		"app:\n    enc: "+secret+"\nsops:\n", 1)

	cases := []struct {
		name, path, body, needle string
		// wantRule, when set, must be among the rules reported on the line.
		wantRule string
	}{
		{name: "fake age armor around a bare base64 secret", path: "keys/cosign.key.yaml", body: fakeArmor, needle: "signing_key: "},
		{name: "secret decoded out of a well-formed envelope", path: "deploy/secrets.enc.yaml", body: decoded, needle: "password: ENC["},
		{name: "secret decoded out of an armor that is not an age file", path: "keys/cosign.key.yaml", body: decodedFromFakeArmor, needle: encodedSecret},

		{name: "fake sops block, ghp_ token under enc", path: "config/app.yaml", body: fakeBlock(ghp), needle: ghp, wantRule: "SEC-003"},
		{name: "fake sops block, base64 secret under enc", path: "config/app.yaml", body: fakeBlock(secret), needle: secret},
		{name: "fake sops block in json, ghp_ token under enc", path: "config/app.json", body: fakeBlockJSON, needle: ghp, wantRule: "SEC-003"},
		{name: "fake sops block in dotenv, sk_live_ key under enc", path: "config/app.env", body: fakeBlockEnv, needle: "sk_live_"},
		{name: "genuine sops, kms enc holding a ghp_ token", path: "deploy/kms.enc.yaml", body: kmsEnc(ghp), needle: ghp, wantRule: "SEC-003"},
		{name: "genuine sops, kms enc outside the base64 charset", path: "deploy/kms.enc.yaml", body: kmsEnc(urlSafe), needle: urlSafe},
		{name: "genuine sops, kms enc with spaces", path: "deploy/kms.enc.yaml", body: kmsEnc("password " + plaintextPassword), needle: plaintextPassword},
		{name: "genuine sops, age enc that is not an armor", path: "deploy/secrets.enc.yaml", body: ageGroupBareBlob, needle: secret},
		{name: "genuine sops, enc outside the sops metadata", path: "deploy/secrets.enc.yaml", body: encOutsideBlock, needle: "    enc: " + secret},

		// (4) An envelope is ciphertext only with sops's own iv and tag
		// lengths and one of its value types.
		{name: "envelope with one-character iv and tag", path: "deploy/secrets.enc.yaml", body: withPassword(t, envelope(t, secret, "a", "a", "str")), needle: "password: ENC["},
		{name: "envelope with a 16-byte iv", path: "deploy/secrets.enc.yaml", body: withPassword(t, envelope(t, secret, base64.StdEncoding.EncodeToString(make([]byte, 16)), "", "str")), needle: "password: ENC["},
		{name: "envelope with a 32-byte tag", path: "deploy/secrets.enc.yaml", body: withPassword(t, envelope(t, secret, "", base64.StdEncoding.EncodeToString(make([]byte, 32)), "str")), needle: "password: ENC["},
		{name: "envelope with an unknown type", path: "deploy/secrets.enc.yaml", body: withPassword(t, envelope(t, secret, "", "", "secret")), needle: "password: ENC["},
		{name: "envelope whose data is not base64", path: "deploy/secrets.enc.yaml", body: withPassword(t, envelope(t, secret[:32]+"="+secret[33:], "", "", "str")), needle: "password: ENC["},
		{name: "AKIA id in an envelope with invalid iv and tag", path: "deploy/secrets.enc.yaml", body: withPassword(t, envelope(t, awsAccessKeyID(), "a", "a", "str")), needle: "AKIA"},

		// Vendor rules that anchor a format are never refuted, even inside a
		// span that passes every structural check.
		{name: "AKIA id in a well-formed envelope", path: "deploy/secrets.enc.yaml", body: withPassword(t, envelope(t, awsAccessKeyID(), "", "", "str")), needle: "AKIA"},
		{name: "ghp_ token in a well-formed envelope", path: "deploy/secrets.enc.yaml", body: withPassword(t, envelope(t, ghp, "", "", "str")), needle: ghp, wantRule: "SEC-003"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			line := lineNumberOf(t, tc.body, tc.needle)
			got := rulesAt(t, tc.path, tc.body, line)
			if len(got) == 0 {
				t.Fatalf("nothing reported at line %d (%q): the refiner took it for ciphertext",
					line, excerpt(tc.body, line))
			}
			if tc.wantRule != "" && !slices.Contains(got, tc.wantRule) {
				t.Errorf("%s not reported at line %d; got %v", tc.wantRule, line, got)
			}
		})
	}
}

// TestFakeSOPSBlockDoesNotMakeADocument: the sops block of the evasion
// cases names mac, lastmodified and a key group, which was the whole test of
// a SOPS document. None of its fields is what sops writes.
func TestFakeSOPSBlockDoesNotMakeADocument(t *testing.T) {
	// Each case is a genuine document with ONE field of its metadata
	// broken, so the check it names is the only thing that can reject it.
	genuine := readFixture(t, "secrets.enc.yaml")
	cases := map[string]string{
		"mac not an envelope":            replaceLine(t, genuine, "    mac: ", "    mac: x"),
		"mac with a short iv":            replaceLine(t, genuine, "    mac: ", "    mac: "+fixtureIVTag.ReplaceAllString(fixtureMAC(t), ",iv:YQ==,tag:$2,")),
		"lastmodified not a timestamp":   replaceLine(t, genuine, "    lastmodified: ", `    lastmodified: "yesterday"`),
		"no key group enc that verifies": "sops:\n    age:\n        - enc: x\n    lastmodified: \"2026-12-14T00:12:52Z\"\n    mac: " + fixtureMAC(t) + "\n",
	}
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			if _, ok := parseSOPSDocument([]byte(body)); ok {
				t.Fatal("recognised as a SOPS document")
			}
		})
	}
	for _, name := range []string{"secrets.enc.yaml", "secrets.enc.json", "secrets.enc.env", "secrets.enc.ini", "regex.enc.yaml", "suffix.enc.yaml", "pgp.enc.yaml", "pgp.enc.json"} {
		t.Run("genuine "+name, func(t *testing.T) {
			if _, ok := parseSOPSDocument([]byte(readFixture(t, name))); !ok {
				t.Fatal("not recognised as a SOPS document")
			}
		})
		t.Run("genuine "+name+", CRLF", func(t *testing.T) {
			if _, ok := parseSOPSDocument([]byte(toCRLF(readFixture(t, name)))); !ok {
				t.Fatal("not recognised as a SOPS document with CRLF line endings")
			}
		})
	}
	t.Run("genuine kms", func(t *testing.T) {
		if _, ok := parseSOPSDocument([]byte(kmsDocument(t))); !ok {
			t.Fatal("not recognised as a SOPS document")
		}
	})
}

// githubChecksum is the six-character checksum GitHub appends to a token body.
func githubChecksum(body string) string {
	return encodeBase62(crc32.ChecksumIEEE([]byte(body)), githubChecksumLen)
}

// TestSOPSMetadataIsBounded: an enc entry only counts inside the sops
// metadata. Each document is genuine, with a KMS-shaped entry added AFTER
// the metadata block, where nothing vouches for it.
func TestSOPSMetadataIsBounded(t *testing.T) {
	secret := signingKeyShaped()
	yamlDoc := kmsDocument(t) + "app:\n    kms:\n        - enc: " + secret + "\n"
	jsonFixture := strings.TrimRight(readFixture(t, "secrets.enc.json"), "\n")
	jsonDoc := strings.TrimSuffix(jsonFixture, "}") +
		",\n\t\"app\": {\"kms\": [{\"enc\": \"" + secret + "\"}]}\n}\n"
	iniDoc := readFixture(t, "secrets.enc.ini") + "\n[app]\nkms__list_0__map_enc = " + secret + "\n"
	for _, tc := range []struct{ name, path, body string }{
		{"yaml", "deploy/kms.enc.yaml", yamlDoc},
		{"json", "deploy/secrets.enc.json", jsonDoc},
		{"ini", "deploy/secrets.enc.ini", iniDoc},
		{"yaml, CRLF", "deploy/kms.enc.yaml", toCRLF(yamlDoc)},
		{"json, CRLF", "deploy/secrets.enc.json", toCRLF(jsonDoc)},
		{"ini, CRLF", "deploy/secrets.enc.ini", toCRLF(iniDoc)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, ok := parseSOPSDocument([]byte(tc.body)); !ok {
				t.Fatal("the genuine document is no longer recognised")
			}
			line := lineNumberOf(t, tc.body, secret)
			if len(rulesAt(t, tc.path, tc.body, line)) == 0 {
				t.Fatalf("nothing reported at line %d (%q): an entry after the sops metadata was taken for a data key",
					line, excerpt(tc.body, line))
			}
		})
	}
}

// TestVerifyDataKey: each key group's data key in the charset its service
// returns, and nothing else.
func TestVerifyDataKey(t *testing.T) {
	blob := make([]byte, 48)
	for i := range blob {
		blob[i] = byte(i*37 + 251) // has bytes that encode to + / in std and - _ in url
	}
	std := base64.StdEncoding.EncodeToString(blob)
	url := base64.RawURLEncoding.EncodeToString(blob)
	if !strings.ContainsAny(std, "+/") || !strings.ContainsAny(url, "-_") {
		t.Fatal("the blob does not exercise the alphabets")
	}
	cases := []struct {
		group, v string
		want     bool
	}{
		{"kms", std, true},
		{"gcp_kms", std, true},
		{"kms", url, false},
		{"kms", base64.StdEncoding.EncodeToString(blob[:16]), false},
		{"azure_kv", url, true},
		{"azure_kv", std, false},
		{"hc_vault", "vault:v1:" + std, true},
		{"hc_vault", std, false},
		{"age", std, false},
		{"pgp", std, false},
	}
	for _, tc := range cases {
		if got := verifyDataKey(tc.group, []byte(tc.v)); got != tc.want {
			t.Errorf("verifyDataKey(%s, %.20s…) = %v, want %v", tc.group, tc.v, got, tc.want)
		}
	}
}

// TestAgeFileStructure breaks one part of a real age file at a time.
func TestAgeFileStructure(t *testing.T) {
	armor := readFixture(t, "key-x25519.age")
	body := armor[len(ageArmorBegin):strings.Index(armor, string(ageArmorEnd))]
	raw, ok := decodeAgeArmorBody([]byte(body))
	if !ok || !isAgeFile(raw) {
		t.Fatal("the fixture is not recognised as an age file")
	}
	header, payload, _ := strings.Cut(string(raw), "\n--- ")
	macLine, payload, _ := strings.Cut(payload, "\n")
	firstStanza := strings.SplitN(header, "\n", 3)

	cases := map[string]string{
		"no stanza":                  ageVersionLine + "--- " + macLine + "\n" + payload,
		"payload shorter than a tag": header + "\n--- " + macLine + "\n" + payload[:ageMinPayload-1],
		"stanza body not base64":     firstStanza[0] + "\n" + firstStanza[1] + "\npassword: hunter2\n--- " + macLine + "\n" + payload,
		"stanza with an empty arg":   strings.Replace(header, "-> X25519 ", "-> X25519  ", 1) + "\n--- " + macLine + "\n" + payload,
		"mac of the wrong length":    header + "\n--- " + macLine[:40] + "\n" + payload,
		"wrong version line":         strings.Replace(header, "/v1", "/v2", 1) + "\n--- " + macLine + "\n" + payload,
	}
	for name, file := range cases {
		t.Run(name, func(t *testing.T) {
			if isAgeFile([]byte(file)) {
				t.Fatal("recognised as an age file")
			}
		})
	}

	t.Run("armor not wrapped at 64 columns", func(t *testing.T) {
		enc := base64.StdEncoding.EncodeToString(raw)
		var b strings.Builder
		for i := 0; i < len(enc); i += 76 {
			b.WriteString(enc[i:min(i+76, len(enc))] + "\n")
		}
		if _, ok := decodeAgeArmorBody([]byte(b.String())); ok {
			t.Fatal("an armor wrapped at 76 columns decoded")
		}
	})
}

// TestOnlyShapeRulesAreRefutableAsCiphertext: the refiner may refute a rule
// whose claim is shape, never one that anchors a vendor's format, and never a
// rule it cannot classify.
func TestOnlyShapeRulesAreRefutableAsCiphertext(t *testing.T) {
	a := NewAnalyzer()
	for id, want := range map[string]bool{
		"SEC-161":        true,  // entropy, assignment
		"SEC-162":        true,  // entropy, base64 blob
		"SEC-629":        true,  // keyword-bound Lob key, the rule #1284 names
		"SEC-951":        true,  // generic fallback
		"SEC-001":        false, // AWS access key id (AKIA...)
		"SEC-002":        false, // aws_secret_access_key = ...
		"SEC-003":        false, // GitHub token, checksummed
		"SEC-077":        false, // age identity
		"SEC-NOT-A-RULE": false,
	} {
		if got := a.refutableAsCiphertext(id); got != want {
			t.Errorf("refutableAsCiphertext(%s) = %v, want %v", id, got, want)
		}
	}
}

// TestPGPMessageStructure breaks one part of a real gpg-written data key at a
// time. A PGP-only SOPS document is recognised by that key alone, so each
// part is what stands between a typed armor and a recognised document.
func TestPGPMessageStructure(t *testing.T) {
	doc := readFixture(t, "pgp.enc.yaml")
	begin := strings.Index(doc, string(pgpArmorBegin)) + len(pgpArmorBegin)
	body := doc[begin:strings.Index(doc, string(pgpArmorEnd))]
	if !isPGPMessageArmorBody([]byte(body)) {
		t.Fatal("the fixture's data key is not recognised")
	}
	lines := strings.Split(body, "\n")
	var data []string
	checksum := ""
	for _, l := range lines[2:] {
		l = strings.TrimSpace(l)
		switch {
		case strings.HasPrefix(l, "="):
			checksum = l
		case l != "":
			data = append(data, l)
		}
	}
	raw, err := base64.StdEncoding.DecodeString(strings.Join(data, ""))
	if err != nil || checksum == "" {
		t.Fatalf("fixture armor: %v, checksum %q", err, checksum)
	}
	armor := func(raw []byte, headers string) string {
		enc := base64.StdEncoding.EncodeToString(raw)
		var b strings.Builder
		b.WriteString("\n")
		if headers != "" {
			b.WriteString(headers + "\n")
		}
		b.WriteString("\n")
		for i := 0; i < len(enc); i += 64 {
			b.WriteString(enc[i:min(i+64, len(enc))] + "\n")
		}
		c := crc24(raw)
		b.WriteString("=" + base64.StdEncoding.EncodeToString([]byte{byte(c >> 16), byte(c >> 8), byte(c)}) + "\n")
		return b.String()
	}
	if !isPGPMessageArmorBody([]byte(armor(raw, ""))) {
		t.Fatal("the re-armored fixture is not recognised")
	}
	if !isPGPMessageArmorBody([]byte(armor(raw, "Comment: written by hand"))) {
		t.Fatal("an armor header is not accepted")
	}
	_, n, rest, ok := nextPGPPacket(raw)
	if !ok {
		t.Fatal("the fixture's first packet does not parse")
	}
	esk := raw[:len(raw)-len(rest)]
	if n == 0 {
		t.Fatal("empty session-key packet")
	}
	literal := append([]byte{0xcb, 0x06}, "bhello"...) // a literal data packet

	cases := map[string]string{
		"checksum does not match":            strings.Replace(body, checksum, "=AAAA", 1),
		"text in place of the data":          "\n\npassword: hunter2\n",
		"no blank line after the marker":     strings.Replace(armor(raw, ""), "\n\n", "\n", 1),
		"text after the checksum":            armor(raw, "") + "password: hunter2\n",
		"session key with no encrypted data": armor(esk, ""),
		"encrypted data with no session key": armor(rest, ""),
		"a literal data packet":              armor(append(append([]byte{}, esk...), literal...), ""),
		"a literal packet between the two":   armor(append(append(append([]byte{}, esk...), literal...), rest...), ""),
		"packet header without its high bit": armor(append([]byte{raw[0] & 0x7f}, raw[1:]...), ""),
		"text after the begin marker":        "garbage" + armor(raw, ""),
		"a header with no blank line after":  strings.Replace(armor(raw, "Comment: x"), "Comment: x\n\n", "Comment: x\nnot a blank line\n", 1),
		"trailing bytes after the message":   armor(append(append([]byte{}, raw...), 0x00), ""),
		"packet longer than the data":        armor(raw[:len(raw)-1], ""),
	}
	for name, b := range cases {
		t.Run(name, func(t *testing.T) {
			if isPGPMessageArmorBody([]byte(b)) {
				t.Fatal("recognised as an encrypted OpenPGP message")
			}
		})
	}

	t.Run("a sops document whose only data key is broken", func(t *testing.T) {
		broken := strings.Replace(doc, checksum, "=AAAA", 1)
		if _, ok := parseSOPSDocument([]byte(broken)); ok {
			t.Fatal("recognised as a SOPS document")
		}
	})
}

// TestNextPGPPacket reads every packet-header form RFC 9580 §4.2 defines.
// The fixtures exercise two of them; gpg chooses among the rest by size.
func TestNextPGPPacket(t *testing.T) {
	const x = 0xEE // the byte after the packet
	twoOctet := append([]byte{0xC1, 0xC0, 0x00}, make([]byte, 192)...)
	cases := []struct {
		name    string
		in      []byte
		tag     byte
		n, rest int
		ok      bool
	}{
		{"legacy, 1-octet length", []byte{0x84, 2, 'a', 'b', x}, 1, 2, 1, true},
		{"legacy, 2-octet length", []byte{0x85, 0, 2, 'a', 'b', x}, 1, 2, 1, true},
		{"legacy, 4-octet length", []byte{0x86, 0, 0, 0, 2, 'a', 'b', x}, 1, 2, 1, true},
		{"legacy, indeterminate length", []byte{0x87, 'a', 'b', 'c'}, 1, 3, 0, true},
		{"legacy, longer than the data", []byte{0x85, 0, 9, 'a'}, 0, 0, 0, false},
		{"new, 1-octet length", []byte{0xC1, 2, 'a', 'b', x}, 1, 2, 1, true},
		{"new, 2-octet length", append(twoOctet, x), 1, 192, 1, true},
		{"new, 5-octet length", []byte{0xC1, 0xFF, 0, 0, 0, 2, 'a', 'b', x}, 1, 2, 1, true},
		{"new, partial lengths", []byte{0xD2, 0xE1, 'a', 'b', 0x01, 'c', x}, 18, 3, 1, true},
		{"new, longer than the data", []byte{0xC1, 5, 'a'}, 0, 0, 0, false},
		{"no packet-header bit", []byte{0x05, 2, 'a', 'b'}, 0, 0, 0, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tag, n, rest, ok := nextPGPPacket(tc.in)
			if ok != tc.ok || (ok && (tag != tc.tag || n != tc.n || len(rest) != tc.rest)) {
				t.Errorf("nextPGPPacket = tag %d, n %d, rest %d, ok %v; want tag %d, n %d, rest %d, ok %v",
					tag, n, len(rest), ok, tc.tag, tc.n, tc.rest, tc.ok)
			}
		})
	}
}

// TestDecodedFindingBelowAnAgeArmorKeepsItsLine: the decoder reads the file
// with its age armors blanked, and must still place what it decodes after
// one on the line it is on.
func TestDecodedFindingBelowAnAgeArmorKeepsItsLine(t *testing.T) {
	encoded := base64.StdEncoding.EncodeToString([]byte("aws_secret_access_key = " + signingKeyShaped()))
	body := readFixture(t, "secrets.enc.yaml") + "extra: " + encoded + "\n"
	line := lineNumberOf(t, body, encoded)
	for _, f := range scanAt(t, "deploy/secrets.enc.yaml", body) {
		if f.Metadata["encoding"] == "base64" {
			if f.Location.StartLine != line {
				t.Fatalf("decoded finding %s placed at line %d, want %d", f.RuleID, f.Location.StartLine, line)
			}
			return
		}
	}
	t.Fatal("nothing decoded out of the appended line")
}

// forgedAgeArmor wraps payload in an armor whose age header is the
// key-x25519.age fixture's own: a header that parses, ahead of a payload that
// is not ciphertext. age's MAC cannot be checked without the file key, so the
// header alone proves nothing about what follows it.
func forgedAgeArmor(t *testing.T, payload []byte) (armor string, headerLen int) {
	t.Helper()
	fixture := readFixture(t, "key-x25519.age")
	body := fixture[len(ageArmorBegin):strings.Index(fixture, string(ageArmorEnd))]
	raw, ok := decodeAgeArmorBody([]byte(body))
	if !ok {
		t.Fatal("the fixture armor does not decode")
	}
	headerLen, ok = ageHeaderLen(raw)
	if !ok {
		t.Fatal("the fixture is not an age file")
	}
	enc := base64.StdEncoding.EncodeToString(append(raw[:headerLen:headerLen], payload...))
	var b strings.Builder
	b.WriteString(string(ageArmorBegin) + "\n")
	for i := 0; i < len(enc); i += ageColumns {
		b.WriteString(enc[i:min(i+ageColumns, len(enc))] + "\n")
	}
	b.WriteString(string(ageArmorEnd) + "\n")
	armor = b.String()
	if len(ageArmorSpans([]byte(armor))) != 1 {
		t.Fatal("the forged armor is not taken for an age file: the test would pass vacuously")
	}
	return armor, headerLen
}

// inYAML puts an armor in a YAML block scalar, as sops writes one: a file
// the entropy rules read, which a .age or .txt file is not.
func inYAML(armor string) string {
	return "key: |\n  " + strings.ReplaceAll(strings.TrimSuffix(armor, "\n"), "\n", "\n  ") + "\n"
}

// TestAgeHeaderVouchesOnlyForItself is the counterexample of the #1285
// re-review: an armor with a well-formed age header and a payload in clear.
// The secrets in the payload must be reported, vendor format and entropy
// alike, whether the payload is all text or text between binary bytes.
func TestAgeHeaderVouchesOnlyForItself(t *testing.T) {
	akia := awsAccessKeyID()
	key := signingKeyShaped()

	t.Run("plaintext payload", func(t *testing.T) {
		armor, _ := forgedAgeArmor(t, []byte("id = "+akia+"\nsigning_key = "+key+"\n"))
		got := map[string]bool{}
		for _, f := range scanAt(t, "deploy/secret.yaml", inYAML(armor)) {
			got[f.RuleID] = true
		}
		if !got["SEC-001"] {
			t.Errorf("the AKIA id in the payload is not reported; got %v", got)
		}
		entropy := false
		for id := range got {
			entropy = entropy || entropyOnlyRules[id]
		}
		if !entropy {
			t.Errorf("the 64-character key in the payload is not reported; got %v", got)
		}
	})

	// The payload is mostly binary, as a ciphertext is, so it is not text
	// as a whole; one armor line of it decodes to the AKIA id alone, and
	// the decoder must still be given that line.
	t.Run("one line of text between binary bytes", func(t *testing.T) {
		_, headerLen := forgedAgeArmor(t, make([]byte, ageMinPayload))
		const window = ageColumns / 4 * 3 // decoded bytes per armor line
		binary := func(n int) []byte {
			b := make([]byte, n)
			for i := range b {
				b[i] = byte(0x80 + i%0x7f)
			}
			return b
		}
		line := []byte("id = " + akia + "\n")
		line = append(line, bytes.Repeat([]byte{' '}, window-len(line))...)
		payload := append(binary((window-headerLen%window)%window), line...)
		payload = append(payload, binary(4*window)...)
		armor, _ := forgedAgeArmor(t, payload)
		got := map[string]bool{}
		for _, f := range scanAt(t, "deploy/secret.yaml", inYAML(armor)) {
			got[f.RuleID] = true
		}
		if !got["SEC-001"] {
			t.Errorf("the AKIA id on a payload line is not reported; got %v", got)
		}
	})
}

// TestAgeArmorDecoderInput: the header span covers the armor lines that hold
// header bytes alone and no line holding a payload byte; a payload is scanned
// whole only when it is text, and what it finds again is reported once.
func TestAgeArmorDecoderInput(t *testing.T) {
	// Text up to the next armor line, so that the AKIA id sits in one line,
	// where the decoder finds it, as well as in the payload scanned whole.
	_, headerLen := forgedAgeArmor(t, make([]byte, ageMinPayload))
	pad := strings.Repeat(" ", (ageWindow-headerLen%ageWindow)%ageWindow)
	armor, _ := forgedAgeArmor(t, []byte(pad+"id = "+awsAccessKeyID()+"\n"+strings.Repeat("filler text\n", 8)))
	idx := newCiphertextIndex([]byte(armor))
	if len(idx.ageFiles) != 1 {
		t.Fatalf("got %d age files, want 1", len(idx.ageFiles))
	}
	headers := idx.ageHeaders()
	if len(headers) != 1 {
		t.Fatalf("got %d header spans, want 1", len(headers))
	}
	for k, l := range idx.ageFiles[0].lines {
		wantIn := (k+1)*ageWindow <= headerLen
		isIn := l.start >= headers[0].start && l.end <= headers[0].end
		if isIn != wantIn {
			t.Errorf("armor line %d (decoded bytes %d-%d, header %d): in the header span %v, want %v",
				k, k*ageWindow, (k+1)*ageWindow, headerLen, isIn, wantIn)
		}
	}
	segs := idx.agePayloadSegments([]byte(armor))
	if len(segs) != 1 {
		t.Fatalf("a text payload gave %d segments, want 1", len(segs))
	}
	if want := idx.ageFiles[0].lines[headerLen/ageWindow].start; segs[0].StartOffset != want {
		t.Errorf("the payload segment starts at offset %d, want %d: the first armor line holding a payload byte",
			segs[0].StartOffset, want)
	}

	n := 0
	for _, f := range scanAt(t, "deploy/secret.yaml", inYAML(armor)) {
		if f.RuleID == "SEC-001" {
			n++
		}
	}
	if n != 1 {
		t.Errorf("SEC-001 reported %d times, want once", n)
	}

	for _, name := range []string{"key.age", "key-x25519.age"} {
		genuine := readFixture(t, name)
		if segs := newCiphertextIndex([]byte(genuine)).agePayloadSegments([]byte(genuine)); len(segs) != 0 {
			t.Errorf("%s: an encrypted payload was scanned as text", name)
		}
	}
}

// toCRLF gives body Windows line endings, whatever it was checked out with.
func toCRLF(body string) string {
	return strings.ReplaceAll(strings.ReplaceAll(body, "\r\n", "\n"), "\n", "\r\n")
}

// TestKMSOnlyDotenvAndINIAreDocuments: a dotenv or INI document whose only
// key group is AWS KMS is recognised by its data key alone, with LF and with
// CRLF line endings; there is no age armor to recognise it by instead.
func TestKMSOnlyDotenvAndINIAreDocuments(t *testing.T) {
	enc := regexp.MustCompile(`(?m)^ +enc: (\S+)$`).FindStringSubmatch(kmsDocument(t))
	if enc == nil {
		t.Fatal("no KMS data key in kmsDocument")
	}
	const arn = "arn:aws:kms:eu-central-1:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab"
	kmsOnly := func(name, prefix, sep string) string {
		var b strings.Builder
		for _, l := range strings.SplitAfter(readFixture(t, name), "\n") {
			if strings.HasPrefix(l, prefix+"age__list_") {
				continue
			}
			if strings.HasPrefix(l, prefix+"lastmodified") {
				b.WriteString(prefix + "kms__list_0__map_arn" + sep + arn + "\n")
				b.WriteString(prefix + "kms__list_0__map_enc" + sep + enc[1] + "\n")
			}
			b.WriteString(l)
		}
		return b.String()
	}
	for name, doc := range map[string]string{
		"dotenv": kmsOnly("secrets.enc.env", "sops_", "="),
		"ini":    kmsOnly("secrets.enc.ini", "", " = "),
	} {
		if strings.Contains(doc, "AGE ENCRYPTED") {
			t.Fatalf("%s: an age armor is left, which would recognise the document by itself", name)
		}
		for eol, body := range map[string]string{"LF": doc, "CRLF": toCRLF(doc)} {
			t.Run(name+", "+eol, func(t *testing.T) {
				if _, ok := parseSOPSDocument([]byte(body)); !ok {
					t.Fatal("not recognised as a SOPS document")
				}
			})
		}
	}
}

// ageFileWithHeader armors an age file with the given header lines (the
// version line is added) ahead of a MAC line and a random payload.
func ageFileWithHeader(header ...string) string {
	raw := ageVersionLine + strings.Join(header, "\n") + "\n--- " +
		rawB64(1291, ageMACBytes) + "\n" + seededBody(1292, "\x80\x91\xa2\xb3\xc4\xd5\xe6\xf7", 96)
	enc := base64.StdEncoding.EncodeToString([]byte(raw))
	var b strings.Builder
	b.WriteString(string(ageArmorBegin) + "\n")
	for i := 0; i < len(enc); i += ageColumns {
		b.WriteString(enc[i:min(i+ageColumns, len(enc))] + "\n")
	}
	b.WriteString(string(ageArmorEnd) + "\n")
	return b.String()
}

// rawB64 is bytesLen seeded bytes in unpadded, canonical base64.
func rawB64(seed int64, bytesLen int) string {
	return base64.RawStdEncoding.EncodeToString([]byte(seededBody(seed, b64StdAlphabet, bytesLen)))
}

// TestAgeStanzaIsNotFreeText is the counterexample of the second #1285
// re-review: stanza arguments are text the header carries in clear, and a
// header that does not follow a known stanza grammar is no age file. Each
// secret written into one must be reported, as on main.
func TestAgeStanzaIsNotFreeText(t *testing.T) {
	akia, ghp, key := awsAccessKeyID(), githubToken(), signingKeyShaped()
	body43 := rawB64(1293, 32)
	freeArgs := "-> X25519 " + strings.Repeat("a", 30) + " " + akia + " " + ghp + " aws_secret_access_key=" + key + "\n" + body43
	secondStanza := "-> X25519 " + rawB64(1294, 32) + "\n" + body43 + "\n-> password=" + key + " " + akia + "\n" + body43
	// A share of the right length with an AKIA id in it: the grammar holds,
	// and a vendor format is still never withheld. SEC-001 wants a word
	// boundary, which no run of base64 gives it; SEC-508 (AKIA[0-9A-Z]{16},
	// keyword aws) does not. "aws" starts at decoded byte 48 (22 version, 10
	// "-> X25519 ", 16 share), the start of the second armor line, so the
	// per-line decoder sees keyword and id together.
	share := rawB64(1295, ageX25519Share)
	shareWithID := "-> X25519 " + share[:16] + "aws" + akia + share[19+len(akia):] + "\n" + body43

	for _, tc := range []struct{ name, path, body string }{
		{"free stanza arguments, standalone", "keys/stanza.age", ageFileWithHeader(freeArgs)},
		{"free stanza arguments, yaml block scalar", "deploy/stanza.yaml", inYAML(ageFileWithHeader(freeArgs))},
		{"second stanza typed password=", "deploy/stanza2.yaml", inYAML(ageFileWithHeader(secondStanza))},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if len(ageArmorSpans([]byte(tc.body))) != 0 {
				t.Error("a header with a stanza age does not write is taken for an age file")
			}
			got := map[string]bool{}
			for _, f := range scanAt(t, tc.path, tc.body) {
				got[f.RuleID] = true
			}
			if !got["SEC-001"] {
				t.Errorf("the AKIA id in the age header is not reported; got %v", got)
			}
		})
	}
	// Only the grammar stands between this secret and silence: no vendor rule
	// knows its format, so the shape rules must stay awake (#1288).
	t.Run("a password no vendor rule knows", func(t *testing.T) {
		// Most such passwords stay below the entropy rule's threshold once armored,
		// with or without the grammar, so several are tried.
		found := 0
		for seed := range int64(60) {
			password := make([]byte, 32)
			rand.New(rand.NewSource(seed)).Read(password) //nolint:gosec // a repeatable fixture
			pwd := base64.RawStdEncoding.EncodeToString(password)
			body := inYAML(ageFileWithHeader("-> X25519 " + strings.Repeat("a", 18) + " pwd=" + pwd + "\n" + body43))
			for _, f := range scanAt(t, "deploy/pwd.yaml", body) {
				if f.RuleID == "SEC-161" && f.Location.StartLine == 4 {
					found++
				}
			}
		}
		if found == 0 {
			t.Error("no password in the header's free text is reported")
		}
	})
	t.Run("AKIA id inside a well-formed X25519 share", func(t *testing.T) {
		body := inYAML(ageFileWithHeader(shareWithID))
		if len(ageArmorSpans([]byte(body))) != 1 {
			t.Fatal("the armor is not taken for an age file: the case would pass vacuously")
		}
		got := map[string]bool{}
		for _, f := range scanAt(t, "deploy/share.yaml", body) {
			got[f.RuleID] = true
		}
		if !got["SEC-508"] {
			t.Errorf("the AKIA id in the X25519 share is not reported; got %v", got)
		}
	})
}

// TestAgeStanzaGrammar: the stanza types age and its ssh recipients write,
// in their fixed shapes, and nothing else.
func TestAgeStanzaGrammar(t *testing.T) {
	share, tag, salt := rawB64(1, 32), rawB64(2, 4), rawB64(3, 16)
	body32 := rawB64(4, 32)
	rsaBody := rawB64(5, 256)
	wrap := func(b string) string {
		var lines []string
		for len(b) >= ageColumns {
			lines = append(lines, b[:ageColumns])
			b = b[ageColumns:]
		}
		return strings.Join(append(lines, b), "\n")
	}
	good := map[string]string{
		"X25519":         "-> X25519 " + share + "\n" + body32,
		"mlkem768x25519": "-> mlkem768x25519 " + rawB64(6, 1120) + "\n" + body32,
		"scrypt":         "-> scrypt " + salt + " 18\n" + body32,
		"ssh-ed25519":    "-> ssh-ed25519 " + tag + " " + share + "\n" + body32,
		"ssh-rsa":        "-> ssh-rsa " + tag + "\n" + wrap(rsaBody),
		"piv-p256":       "-> piv-p256 " + tag + " " + rawB64(13, 33) + "\n" + body32,
		"rage's grease":  "-> X25519 " + share + "\n" + body32 + "\n-> @1Qz~x!-grease |k 2dRt'9:; (\n" + wrap(rawB64(14, 99)),
		"short grease":   "-> X25519 " + share + "\n" + body32 + "\n-> q-grease\n",
	}
	bad := map[string]string{
		"unknown type":                  "-> other-p256 " + tag + " " + share + "\n" + body32,
		"piv-p256 share too short":      "-> piv-p256 " + tag + " " + share + "\n" + body32,
		"grease alone":                  "-> joint-grease a\n" + body32,
		"grease with a long word":       good["X25519"] + "\n-> joint-grease password=\n" + body32,
		"grease with a long type":       good["X25519"] + "\n-> password-is-grease a\n" + body32,
		"grease with five words":        good["X25519"] + "\n-> joint-grease a b c d e\n" + body32,
		"grease with a text for a body": good["X25519"] + "\n-> joint-grease a\npassword=hunter2",
		"grease with a long body":       good["X25519"] + "\n-> joint-grease a\n" + wrap(rawB64(12, 100)),
		"X25519 with a second arg":      "-> X25519 " + share + " " + share + "\n" + body32,
		"X25519 share too short":        "-> X25519 " + share[:42] + "\n" + body32,
		"X25519 share not canonical":    "-> X25519 " + share[:42] + "B\n" + body32,
		"X25519 body too long":          "-> X25519 " + share + "\n" + rawB64(7, 33),
		"scrypt work factor 0-led":      "-> scrypt " + salt + " 018\n" + body32,
		"scrypt work factor text":       "-> scrypt " + salt + " x\n" + body32,
		"scrypt salt too short":         "-> scrypt " + salt[:21] + " 18\n" + body32,
		"ssh-ed25519 without tag":       "-> ssh-ed25519 " + share + "\n" + body32,
		"ssh-ed25519 tag too long":      "-> ssh-ed25519 " + share + " " + share + "\n" + body32,
		"ssh-rsa body too short":        "-> ssh-rsa " + tag + "\n" + wrap(rawB64(8, 128)),
		"ssh-rsa body too long":         "-> ssh-rsa " + tag + "\n" + wrap(rawB64(11, 2304)),
		"mlkem share too short":         "-> mlkem768x25519 " + rawB64(9, 1088) + "\n" + body32,
	}
	parse := func(stanza string) bool {
		raw := ageVersionLine + stanza + "\n--- " + rawB64(10, 32) + "\n" + strings.Repeat("\x80", ageMinPayload)
		return isAgeFile([]byte(raw))
	}
	for name, s := range good {
		if !parse(s) {
			t.Errorf("%s: a stanza of the shape age writes is rejected", name)
		}
	}
	for name, s := range bad {
		if parse(s) {
			t.Errorf("%s: accepted as an age stanza", name)
		}
	}
	mac := rawB64(10, ageMACBytes)
	nonCanonicalMAC := ageVersionLine + good["X25519"] + "\n--- " + mac[:ageMACLen-1] + "B\n" + strings.Repeat("\x80", ageMinPayload)
	if isAgeFile([]byte(nonCanonicalMAC)) {
		t.Error("a MAC that is not canonical base64 accepted")
	}
}
