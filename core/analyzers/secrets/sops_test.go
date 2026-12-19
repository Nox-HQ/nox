package secrets

import (
	"encoding/base64"
	"math/rand/v2"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/nox-hq/nox/core/findings"
	"github.com/nox-hq/nox/core/lexctx"
)

// The documents under testdata/sops were written by sops 3.13.3 and age 1.4.0
// from throwaway keys, with two recipients each: a classic X25519 one and a
// post-quantum ML-KEM-768 + X25519 hybrid, whose stanza is the long one the
// issue (#1284) reports SEC-629 inside. Nothing in them decrypts without the
// identities, which were discarded; the plaintext they wrap is a made-up
// base64 run and a made-up password. pgp.enc.yaml and pgp.enc.json have one
// PGP recipient (gpg 2.5.24, a throwaway RSA key, also discarded), and
// pq-stanza.enc.yaml is one of 150 fresh encryptions of a made-up cosign key.
//
// nox 1.63.0 (the fleet pin until 2026-12-08), 1.70.0 (the pin since) and main
// all reported SEC-161 and SEC-162 on every ENC[...] value in these files,
// including sops.mac.

// plaintextPassword is the value the fixtures encrypted. It is written back in
// clear where a test needs a SOPS document with a key left unencrypted.
const plaintextPassword = "Xq9vT2mLp8RzK4wN7bYc3HdJ6sFgA1eU"

// plaintextSigningKey is what sops left in clear in regex.enc.yaml:
// encrypted_regex names password and api_token only, so signing_key is not
// encrypted.
const plaintextSigningKey = "c2VjcmV0LXNpZ25pbmcta2V5LW1hdGVyaWFsLWZvci1jb3NpZ24tdGVzdGluZw=="

// ageIdentity is shaped like an age identity: the AGE-SECRET-KEY-1 HRP and 58
// characters of the bech32 alphabet. It is built from a fixed run, so it is
// not a key anyone holds, and the test is worthless without one.
func ageIdentity() string {
	const alphabet = "QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L"
	return "AGE-SECRET-KEY-1" + (alphabet + alphabet)[:58]
}

func readFixture(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", "sops", name))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// replaceLine swaps the first line starting with prefix for repl.
func replaceLine(t *testing.T, body, prefix, repl string) string {
	t.Helper()
	lines := strings.Split(body, "\n")
	for i, l := range lines {
		if strings.HasPrefix(l, prefix) {
			lines[i] = repl
			return strings.Join(lines, "\n")
		}
	}
	t.Fatalf("fixture has no line starting %q", prefix)
	return ""
}

func lineNumberOf(t *testing.T, body, substr string) int {
	t.Helper()
	for i, l := range strings.Split(body, "\n") {
		if strings.Contains(l, substr) {
			return i + 1
		}
	}
	t.Fatalf("fixture has no line containing %q", substr)
	return 0
}

// kmsDocument is the shape sops writes for an AWS KMS key group: the data key
// encrypted by KMS is one base64 line under enc, not an age armor. The
// encrypted values and mac are the age fixture's own; the enc blob is drawn
// from a seeded generator, as a KMS ciphertext blob is uniformly random.
func kmsDocument(t *testing.T) string {
	t.Helper()
	blob := make([]byte, 184)
	_, _ = rand.NewChaCha8([32]byte{12, 84}).Read(blob)
	return kmsDocumentWithEnc(t, base64.StdEncoding.EncodeToString(blob))
}

// kmsDocumentWithEnc is kmsDocument with enc as the KMS data key.
func kmsDocumentWithEnc(t *testing.T, enc string) string {
	t.Helper()
	body := readFixture(t, "secrets.enc.yaml")
	values, _, ok := strings.Cut(body, "sops:\n")
	if !ok {
		t.Fatal("fixture has no sops metadata")
	}
	mac := regexp.MustCompile(`(?m)^ {4}mac: .*$`).FindString(body)
	if mac == "" {
		t.Fatal("fixture has no sops.mac")
	}
	return values + "sops:\n" +
		"    kms:\n" +
		"        - arn: arn:aws:kms:eu-central-1:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab\n" +
		"          created_at: \"2026-12-14T00:12:52Z\"\n" +
		"          enc: " + enc + "\n" +
		"          aws_profile: \"\"\n" +
		"    lastmodified: \"2026-12-14T00:12:52Z\"\n" +
		mac + "\n" +
		"    unencrypted_suffix: _unencrypted\n" +
		"    version: 3.13.3\n"
}

// TestSOPSAndAgeCiphertext is the table #1284 asks for. want lists the lines a
// finding must be reported on; every other finding is a false positive.
func TestSOPSAndAgeCiphertext(t *testing.T) {
	leakYAML := replaceLine(t, readFixture(t, "secrets.enc.yaml"),
		"password: ", "password: "+plaintextPassword)
	identityInSOPS := replaceLine(t, readFixture(t, "secrets.enc.yaml"),
		"api_token: ", "age_identity: "+ageIdentity())
	leakJSON := replaceLine(t, readFixture(t, "secrets.enc.json"),
		"\t\"password\": ", "\t\"password\": \""+plaintextPassword+"\",")
	leakEnv := replaceLine(t, readFixture(t, "secrets.enc.env"),
		"PASSWORD=", "PASSWORD="+plaintextPassword)
	// regex.enc.yaml is stored with signing_key holding a harmless word, so
	// that nox's self-scan of its own testdata stays clean; the secret
	// encrypted_regex left in clear is written back here.
	regexYAML := replaceLine(t, readFixture(t, "regex.enc.yaml"),
		"signing_key: ", "signing_key: "+plaintextSigningKey)
	kmsYAML := kmsDocument(t)

	cases := []struct {
		name string
		path string
		body string
		// wantLines are the lines that must carry a finding; no other line may.
		wantLines []int
		// wantRule, when set, must be among the findings.
		wantRule string
	}{
		{name: "sops yaml, X25519 and post-quantum recipients", path: "deploy/secrets.enc.yaml", body: readFixture(t, "secrets.enc.yaml")},
		{name: "sops json, X25519 and post-quantum recipients", path: "deploy/secrets.enc.json", body: readFixture(t, "secrets.enc.json")},
		{name: "sops dotenv, X25519 and post-quantum recipients", path: "deploy/secrets.enc.env", body: readFixture(t, "secrets.enc.env")},
		{name: "sops ini, X25519 and post-quantum recipients", path: "deploy/secrets.enc.ini", body: readFixture(t, "secrets.enc.ini")},
		{name: "sops yaml, AWS KMS key group", path: "deploy/kms.enc.yaml", body: kmsYAML},
		{name: "sops yaml, PGP key group", path: "deploy/pgp.enc.yaml", body: readFixture(t, "pgp.enc.yaml")},
		// One of 150 fresh encryptions whose post-quantum stanza has an armor
		// line that decodes, on its own, to a run of base64 SEC-162 fires on.
		{name: "sops yaml, post-quantum stanza with a decodable armor line", path: "deploy/cosign.enc.yaml", body: readFixture(t, "pq-stanza.enc.yaml")},
		{name: "sops json, PGP key group", path: "deploy/pgp.enc.json", body: readFixture(t, "pgp.enc.json")},
		{name: "sops unencrypted_suffix leaves a non-secret label", path: "deploy/suffix.enc.yaml", body: readFixture(t, "suffix.enc.yaml")},
		{
			name: "sops encrypted_regex leaves signing_key in clear, still reported",
			path: "deploy/regex.enc.yaml", body: regexYAML,
			wantLines: []int{lineNumberOf(t, regexYAML, plaintextSigningKey)},
		},
		{
			name: "plaintext password left in a sops yaml, still reported",
			path: "deploy/leak.enc.yaml", body: leakYAML,
			wantLines: []int{lineNumberOf(t, leakYAML, plaintextPassword)},
		},
		{
			name: "plaintext password left in a sops json, still reported",
			path: "deploy/leak.enc.json", body: leakJSON,
			wantLines: []int{lineNumberOf(t, leakJSON, plaintextPassword)},
		},
		{
			name: "plaintext password left in a sops dotenv, still reported",
			path: "deploy/leak.enc.env", body: leakEnv,
			wantLines: []int{lineNumberOf(t, leakEnv, plaintextPassword)},
		},
		{
			name: "age identity left in clear in a sops yaml, still reported",
			path: "deploy/identity.enc.yaml", body: identityInSOPS,
			wantLines: []int{lineNumberOf(t, identityInSOPS, "AGE-SECRET-KEY-1")},
			wantRule:  "SEC-077",
		},
		{name: "standalone armored age file, post-quantum recipient", path: "keys/cosign.key.age", body: readFixture(t, "key.age")},
		{name: "standalone armored age file, X25519 recipient", path: "keys/cosign.key.age", body: readFixture(t, "key-x25519.age")},
		{
			name:      "age identity file, still reported",
			path:      "keys/identity.txt",
			body:      "# created: 2026-12-14T01:12:41+01:00\n" + ageIdentity() + "\n",
			wantLines: []int{2},
			wantRule:  "SEC-077",
		},
	}

	// Every case again with CRLF line endings: a repository edited on
	// Windows has them, and git checks dotenv and INI files out that way
	// there.
	crlf := make([]struct {
		name      string
		path      string
		body      string
		wantLines []int
		wantRule  string
	}, 0, len(cases))
	for _, tc := range cases {
		tc.name += ", CRLF"
		tc.body = toCRLF(tc.body)
		crlf = append(crlf, tc)
	}
	cases = append(cases, crlf...)

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := scanAt(t, tc.path, tc.body)
			want := map[int]bool{}
			for _, l := range tc.wantLines {
				want[l] = true
			}
			seen := map[int]bool{}
			sawRule := tc.wantRule == ""
			for _, f := range got {
				seen[f.Location.StartLine] = true
				if f.RuleID == tc.wantRule {
					sawRule = true
				}
				if !want[f.Location.StartLine] {
					t.Errorf("%s reported at line %d: %q is ciphertext or SOPS metadata, not a secret",
						f.RuleID, f.Location.StartLine, excerpt(tc.body, f.Location.StartLine))
				}
			}
			for l := range want {
				if !seen[l] {
					t.Errorf("nothing reported at line %d (%q), which holds a secret in clear",
						l, excerpt(tc.body, l))
				}
			}
			if !sawRule {
				t.Errorf("%s not reported; got %v", tc.wantRule, ruleIDsOf(got))
			}
		})
	}
}

// TestCiphertextShapesOutsideTheirFormatAreStillReported falsifies the
// recognisers: each case is a value that looks like the ciphertext the
// refiner trusts, but whose document does not establish that it is one. A
// recogniser that keyed on the bare marker would drop all of them.
func TestCiphertextShapesOutsideTheirFormatAreStillReported(t *testing.T) {
	sopsYAML := readFixture(t, "secrets.enc.yaml")
	// An ENC envelope copied out of its SOPS document: without sops metadata
	// nothing says the file is a SOPS document at all.
	encLine := strings.SplitN(sopsYAML, "\n", 2)[0]
	// The same document with sops.mac removed is not a SOPS document by the
	// issue's definition (mac, lastmodified and a key group are required).
	noMAC := regexp.MustCompile(`(?m)^ {4}mac: .*\n`).ReplaceAllString(sopsYAML, "")
	// An armor whose body is not age's: an age payload always opens with the
	// "age-encryption.org/v1" header, which base64-encodes to YWdlLWVuY3J5cHRpb24ub3JnL3Yx.
	// The entropy rules do not read *.age at all, so the password variant is a
	// YAML file; the identity variant is a .age file, which the vendor rules
	// (SEC-077 among them) do read.
	fakeArmor := "key: |\n  -----BEGIN AGE ENCRYPTED FILE-----\n  password: " + plaintextPassword +
		"\n  -----END AGE ENCRYPTED FILE-----\n"
	// A real age header line, then plaintext: the header alone must not vouch
	// for what follows it inside the markers.
	headerThenPlaintext := "key: |\n  -----BEGIN AGE ENCRYPTED FILE-----\n  " +
		"YWdlLWVuY3J5cHRpb24ub3JnL3YxCi0+IFgyNTUxOSBxeS8zajJpaFB0akRPMktZ\n" +
		"  password: " + plaintextPassword + "\n  -----END AGE ENCRYPTED FILE-----\n"
	fakeArmorIdentity := "-----BEGIN AGE ENCRYPTED FILE-----\n" + ageIdentity() +
		"\n-----END AGE ENCRYPTED FILE-----\n"

	// A dotenv SOPS document whose enc field holds armor markers around
	// plaintext: being written under enc does not make a value ciphertext.
	encFieldPlaintext := replaceLine(t, readFixture(t, "secrets.enc.env"),
		"sops_age__list_0__map_enc=", `sops_age__list_0__map_enc=-----BEGIN AGE ENCRYPTED FILE-----\npassword=`+
			plaintextPassword+`\n-----END AGE ENCRYPTED FILE-----\n`)

	cases := []struct {
		name string
		path string
		body string
	}{
		{name: "sops enc field with armor markers around plaintext", path: "deploy/secrets.enc.env", body: encFieldPlaintext},
		{name: "ENC envelope outside a SOPS document", path: "config/app.yaml", body: encLine + "\n"},
		{name: "sops block without mac", path: "deploy/secrets.enc.yaml", body: noMAC},
		{name: "age armor markers around a plaintext password", path: "keys/cosign.key.yaml", body: fakeArmor},
		{name: "age header line followed by a plaintext password", path: "keys/cosign.key.yaml", body: headerThenPlaintext},
		{name: "age armor markers around an age identity", path: "keys/cosign.key.age", body: fakeArmorIdentity},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if len(scanAt(t, tc.path, tc.body)) == 0 {
				t.Fatal("nothing reported: the refiner trusted a ciphertext shape its document does not establish")
			}
		})
	}
}

// TestAMatchInsideAgeArmorIsCiphertext covers SEC-629, which #1284 reports
// inside the post-quantum stanza of sops.age[].enc. It did not reproduce on 150
// fresh encryptions, so this asserts the property that covers it whatever the
// bytes: a match that lies inside a verified age armor is inside ciphertext,
// and one outside it is not. Whether the finding is then refuted depends on
// its rule: SEC-629 is a keyword-bound rule and may be (see
// TestOnlyShapeRulesAreRefutableAsCiphertext); a vendor-format rule never is.
func TestAMatchInsideAgeArmorIsCiphertext(t *testing.T) {
	body := readFixture(t, "secrets.enc.yaml")
	doc := newCiphertextIndex([]byte(body))
	defer lexctx.Pin([]byte(body))()

	armorLine := lineNumberOf(t, body, "-----BEGIN AGE ENCRYPTED FILE-----") + 3
	inside := findings.Finding{RuleID: "SEC-629", Location: findings.Location{
		StartLine: armorLine, StartColumn: 13, EndLine: armorLine, EndColumn: 60}}
	if !doc.contains([]byte(body), &inside) {
		t.Errorf("SEC-629 inside the age armor at line %d (%q) is not recognised as ciphertext",
			armorLine, excerpt(body, armorLine))
	}

	// A match that starts inside the armor and runs on past its END marker
	// covers bytes that are not ciphertext.
	endLine := lineNumberOf(t, body, "-----END AGE ENCRYPTED FILE-----")
	across := findings.Finding{RuleID: "SEC-629", Location: findings.Location{
		StartLine: endLine - 1, StartColumn: 13, EndLine: endLine + 1, EndColumn: 20}}
	if doc.contains([]byte(body), &across) {
		t.Errorf("a match running from inside the armor (line %d) out past it (line %d) was treated as ciphertext",
			endLine-1, endLine+1)
	}

	lastmod := lineNumberOf(t, body, "lastmodified:")
	outside := findings.Finding{RuleID: "SEC-629", Location: findings.Location{
		StartLine: lastmod, StartColumn: 5, EndLine: lastmod, EndColumn: 20}}
	if doc.contains([]byte(body), &outside) {
		t.Errorf("a match on sops.lastmodified (line %d) was treated as ciphertext", lastmod)
	}
}

func excerpt(body string, line int) string {
	lines := strings.Split(body, "\n")
	if line < 1 || line > len(lines) {
		return ""
	}
	l := lines[line-1]
	if len(l) > 80 {
		l = l[:80] + "…"
	}
	return l
}
