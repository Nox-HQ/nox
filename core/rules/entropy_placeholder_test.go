package rules

import (
	"slices"
	"strings"
	"testing"

	"github.com/nox-hq/nox/internal/testenv"
)

// A key beside a placeholder is a key; the placeholder and words beside it are not (#1527).
func TestEntropyBesidePlaceholder(t *testing.T) {
	const key = "NIwBqU6xVaS1ZT59QTzW" +
		"G0xg4L4nJqUQanKsYX3y"
	rule := &Rule{ID: "T", Metadata: map[string]string{"entropy_threshold": "5.0", "candidate_kinds": "assignment,quoted"}}
	for name, c := range map[string]struct {
		line string
		want string
	}{
		"shell, quoted":       {`echo "API_KEY=${prefix}` + key + `"`, key},
		"shell, assignment":   {`API_KEY=${prefix}` + key, key},
		"shell, two before":   {`API_KEY=${a}${b}` + key, key},
		"in quotes, once":     {`run("API_KEY=${prefix}` + key + `")`, key},
		"path, no quotes":     {`API_KEY=${key_dir}/keys/Prod-2026/signing-v2.key`, ""},
		"key first":           {`API_KEY="` + key + `${suffix}"`, key},
		"between two":         {`API_KEY="${a}` + key + `${b}"`, key},
		"python":              {`api_key = f"{prefix}` + key + `"`, key},
		"double braces":       {`api_key: "{{ prefix }}` + key + `"`, ""}, // holds a space, like any text
		"double, close":       {`api_key: "{{prefix}}` + key + `"`, key},
		"default in the name": {`API_KEY="${prefix:-x}` + key + `"`, key},
		"one in another":      {`API_KEY="${a:-${b}}` + key + `"`, key},

		"alphabet":         {`KEY="${THE_PREFIX_OF_THIS_VALUE}abcdefghijklmnopqrstuvwxyz0123456789"`, ""},
		"integrity":        {`key="${name}sha512-` + key + `"`, ""},
		"no token":         {`key="${a}(Q,w,E,r)=>T1+y2*U3|i4&o5^p6%s7"`, ""},
		"words, no digits": {`KEY="${a}QuickBrownFoxJumpsOverLazyDogWithVexedZebraHQNPKIMC"`, ""},
		"in the default":   {`KEY="${` + key + `${b}}"`, ""},
		"words":            {`secret_name = f"{name}-service-account-token-reader-v2"`, ""},
		"words, two":       {`SECRET="${app}-${env}-database-credentials-rotation-2"`, ""},
		"only placeholder": {`API_KEY="${THE_LONG_NAME_OF_THE_VARIABLE_1a2B3c4D}"`, ""},
		"key in the name":  {`API_KEY="${` + key + `}"`, ""},
		"object":           {`token = '{"id":"` + key[:12] + `","n":1}'`, ""},
		"path":             {`key = "${root}/usr/local/share/Application/Support/v2/Files"`, ""},
		"address":          {`key = "https://${host}/` + key + `"`, ""},
		"code":             {`key="a{b}function(Q,w,E,r){return(T1+y2)*U3|i4}{Z}"`, ""},
		"turned round":     {`API_KEY="}` + key + `{"`, ""},
	} {
		var got []string
		for _, m := range (&EntropyMatcher{}).Match([]byte("first\n"+c.line+"\n"), rule) {
			if m.Line != 2 || c.line[m.Column-1:m.Column-1+len(m.MatchText)] != m.MatchText {
				t.Errorf("%s: %q is not at line %d, column %d", name, m.MatchText, m.Line, m.Column)
			}
			got = append(got, m.MatchText)
		}
		if c.want == "" && len(got) > 0 || c.want != "" && !slices.Equal(got, []string{c.want}) {
			t.Errorf("%s: got %q, want %q", name, got, c.want)
		}
	}
}

func TestEntropyBesidePlaceholderIsLinear(t *testing.T) {
	rule := &Rule{ID: "T", Metadata: map[string]string{"entropy_threshold": "5.0", "candidate_kinds": "assignment,quoted"}}
	match := func(text string) func() {
		return func() { (&EntropyMatcher{}).Match([]byte(text), rule) }
	}
	testenv.Linear(t, 50_000, func(n int) func() { return match(strings.Repeat("=${", n)) }) // one long line
	for name, unit := range map[string]string{"open": "${", "pairs": "{a}", "nested": "{{a}}", "closed": "}", "set": "=${", "set, closed": "=${a}"} {
		t.Run(name, func(t *testing.T) {
			testenv.Linear(t, 500, func(n int) func() { // the length of a value
				return match(strings.Repeat(`key="`+strings.Repeat(unit, n/len(unit))+`" `, 40))
			})
		})
	}
}
