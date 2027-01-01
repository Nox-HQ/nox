package secrets

import (
	"strings"
	"testing"
)

// SEC-855 read any 32 characters near "groq_key" as a Groq key, so the public
// token another vendor's sign-in page carries was one (#1660). A Groq key
// begins with gsk_.
func TestGroqRuleReadsAGroqKey(t *testing.T) {
	scan := func(src string) (ids []string) {
		found, err := NewAnalyzer().ScanFile("groq.go", []byte(src))
		if err != nil {
			t.Fatal(err)
		}
		for i := range found {
			ids = append(ids, found[i].RuleID)
		}
		return ids
	}
	public := "package groq\n\n// groqStytchPublicToken is public: the vendor's sign-in page carries it.\nconst groqStytchPublicToken = \"public-token-live-00000000-1111-2222-3333-444455556666\"\n"
	if got := scan(public); len(got) != 0 {
		t.Errorf("a public token of another vendor: %v", got)
	}
	// Put together here so that no key stands in this file.
	key := "gsk_" + strings.Repeat("a1B2c3D4e5F6g", 4)
	for name, src := range map[string]string{
		"a constant":         "package groq\n\nconst apiKey = \"" + key + "\"\n",
		"beside a groq name": "package groq\n\nconst groq_key = \"" + key[:40] + "\"\n",
	} {
		if got := scan(src); len(got) == 0 {
			t.Errorf("%s: the Groq key is not reported", name)
		}
	}
}
