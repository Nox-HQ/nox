package secrets

import (
	"strings"
	"testing"

	"github.com/nox-hq/nox/core/findings"
)

const lengthPrefixedSrc = "package c\n\nfunc TestEncoding(t *testing.T) {\n\twant := \"example.order/v1\\n\" +\n\t\t\"key=19:pk-0123456789abcdef\\n\" +\n\t\t\"order=16:ord-0123456789ab\\n\"\n\t_ = want\n}\n"

const macTemp = "package c\n\nfunc TestDirs(t *testing.T) {\n\tdirs := []string{\n\t\t\"-private-var-folders-ab-cdefgh12ijk34lmn5opqrs6789tuv0000gn-T-run-worker-1234567890\",\n\t}\n\t_ = dirs\n}\n"

const signedExample = "package c\n\nfunc TestSigned(t *testing.T) {\n\twant := \"AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/service/aws4_request, \" +\n\t\t\"SignedHeaders=host;x-amz-date, Signature=5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31\"\n\t_ = want\n}\n"

const signedOneLine = "package c\n\nvar authorization = \"AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/service/aws4_request, SignedHeaders=host;x-amz-date, Signature=5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31\"\n"

func entropyFindings(t *testing.T, name, src string) (out []string) {
	t.Helper()
	for _, f := range scanOne(t, name, src) {
		if entropyOnlyRules[f.RuleID] {
			out = append(out, f.RuleID)
		}
	}
	return out
}

// Structured strings a test expects are no secrets: a length-prefixed text, a
// macOS temporary folder's name, the signature of a published example request.
func TestStructuredStringsInTests(t *testing.T) {
	for name, src := range map[string]string{"length": lengthPrefixedSrc, "temp": macTemp, "signature": signedExample, "one line": signedOneLine} {
		if got := entropyFindings(t, "c_test.go", src); len(got) != 0 {
			t.Errorf("%s: %v", name, got)
		}
	}
}

// The same shape around a random value, or outside a test, stays reported.
func TestStructuredStringsKeepRealValues(t *testing.T) {
	const random = "q7Zk2mVx9LpR4tYwB8nHc3JdF6sGaQ1e"
	for name, src := range map[string]string{
		"a random value behind its length": "package c\n\nvar apiKey = \"key=32:" + random + "\"\n",
		"a wrong length":                   "package c\n\nvar apiKey = \"key=12:" + random + "\"\n",
		"a random part of a temp name":     "package c\n\nvar token = \"-private-var-folders-ab-cdefgh12ijk34lmn5opqrs6789tuv0000gn-T-" + random + "\"\n",
		"a secret after the example":       strings.Replace(signedExample, "_ = want", "apiKey := \""+random+"\"", 1),
		"a scope of an unpublished id":     strings.Replace(signedExample, "AKIDEXAMPLE", "ZkQ7mVx9LpR4tYwB8nHc", 1),
		"a value behind the example id":    "package c\n\nvar apiKey = \"Credential=AKIDEXAMPLE/" + random + "\"\n",
	} {
		got := entropyFindings(t, "c_test.go", src)
		if len(got) == 0 {
			t.Errorf("%s: not reported", name)
		}
	}
	if got := entropyFindings(t, "c.go", strings.Replace(macTemp, "func TestDirs(t *testing.T)", "func dirs()", 1)); len(got) == 0 {
		t.Error("outside a test the rules are as they were")
	}
}

// Only the exact published or made-up form is quiet: a random value in the
// same shape, or beside the example, stays reported.
func TestStructuredStringsAreExact(t *testing.T) {
	const hex32 = "9f3a7c1e5b2d8046a1c9e7f3b5d20864"
	line := func(v string) string { return "package c\n\nvar apiKey = \"" + v + "\"\n" }
	for name, src := range map[string]string{
		"hex behind its length":           line("key=32:" + hex32),
		"short random behind its length":  line("key=20:Xk9mQ2vR7tLp4WzN8aBc"),
		"prefixed random behind length":   line("key=35:pk-" + hex32),
		"a count that breaks off":         line("key=27:pk-0123456789abXk9mQ2vR7tLp"),
		"random behind the example scope": line("Credential=AKIDEXAMPLE/20150830/xk9mq2vr7tlp4wzn8abcxk9mq2vr7tlp"),
		"an id that only ends in EXAMPLE": line("Credential=AKIAQ7ZK2MVX9EXAMPLE/20150830/us"),
		"a temp folder that is none":      line("-private-var-folders-ab-xk9mq2vr7tlp4wzn8abcxk9mq2v-T-run"),
		"random letters after a temp":     line("-private-var-folders-ab-cdefgh12ijk34lmn5opqrs6789tuv0000gn-T-xkqmzvrwtlpjwznhabcdqsy"),
	} {
		// What is reported on the random value's own line outside a test must
		// be reported in one.
		last := strings.Count(strings.TrimRight(src, "\n"), "\n")
		if strings.HasSuffix(src, "}\n") {
			last--
		}
		on := func(file string) (n int) {
			for _, f := range scanOne(t, file, src) {
				if entropyOnlyRules[f.RuleID] && f.Location.StartLine == last+1 {
					n++
				}
			}
			return n
		}
		if before, got := on("c.go"), on("c_test.go"); before == 0 || got < before {
			t.Errorf("%s: %d reported outside a test, %d in one", name, before, got)
		}
	}
}

// Beside the example credential, only a value itself written as its signature
// is one.
func TestSignatureNeedsItsPrefix(t *testing.T) {
	const hex64 = "3b9c1f7a2e8d4065b1a7c3f9e5d28046a9c1e7f3b5d2086413f7a9c2e4b6d801"
	for prefix, want := range map[string]bool{"Signature=": true, "signature:": false, "": false, "Key=": false} {
		line := "want := \"Credential=AKIDEXAMPLE/20150830/us-east-1/service/aws4_request, " + prefix + hex64 + "\"\n"
		at := strings.Index(line, hex64) + 1
		f := findings.Finding{RuleID: "SEC-161", Location: findings.Location{StartLine: 1, StartColumn: at, EndLine: 1, EndColumn: at + len(hex64)}}
		if got := isStructuredTestString([]byte(line), &f); got != want {
			t.Errorf("after %q: exempt %v, want %v", prefix, got, want)
		}
	}
}
