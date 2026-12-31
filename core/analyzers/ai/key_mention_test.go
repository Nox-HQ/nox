package ai

import (
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"testing"

	"github.com/nox-hq/nox/core/discovery"
	"github.com/nox-hq/nox/core/findings"
)

func TestAI007KeyMentionInConcatenation(t *testing.T) {
	for _, c := range []struct {
		path, log string
		want      bool
	}{
		{"a.py", `logger.warning("an OPENAI_API_KEY is required to call " + provider_name)`, false},
		{"a.py", `logger.warning("OPENAI_API_KEY for " + settings.provider)`, false},
		{"a.py", `logger.warning(provider_name + " requires OPENAI_API_KEY")`, false},
		{"a.py", `logger.warning("OPENAI_API_KEY: " + OPENAI_API_KEY)`, true},
		{"a.py", `logger.warning("OPENAI_API_KEY: " + settings["api_key"])`, true},
		{"a.py", `logger.warning("OPENAI_API_KEY: " + access_token)`, true},
		{"a.py", "logger.warning(\n    \"OPENAI_API_KEY for \" + provider_name\n)", false},
		{"a.py", "logger.warning(\n    \"OPENAI_API_KEY: \" + access_token\n)", false},
		{"a.py", "logger.warning(\n    \"OPENAI_API_KEY: \" + OPENAI_API_KEY\n)", true},
		{"a.py", `logger.warning("OPENAI_API_KEY: " + credentials.value)`, true},
		{"a.py", `logger.warning("OPENAI_API_KEY: " + get_value())`, true},
		{"a.py", `logger.warning("OPENAI_API_KEY: " + password)`, true},
		{"a.py", `logger.warning("OPENAI_API_KEY: " + openaikey)`, true},
		{"a.py", `logger.warning("OPENAI_API_KEY: " + key2)`, true},
		{"a.py", `logger.warning("OPENAI_API_KEY: " + value)`, true},
		{"a.py", `logger.warning("OPENAI_API_KEY for " + provider_name + ": " + v)`, true},
		{"a.js", `console.log("OPENAI_API_KEY: " + apikeyValue)`, true},
		{"a.js", `console.log("OPENAI_API_KEY is required to call " + providerName)`, false},
		{"a.ts", `console.log("OPENAI_API_KEY: " + settings.clientSecret)`, true},
		{"a.go", `fmt.Println("OPENAI_API_KEY is required to call " + providerName)`, false},
		{"a.go", `fmt.Println("OPENAI_API_KEY: " + key)`, true},
		{"a.java", `logger.warn("OPENAI_API_KEY is required to call " + providerName);`, false},
		{"a.kt", `logger.warn("OPENAI_API_KEY: " + clientCredential)`, true},
		{"a.cs", `logger.Warning("OPENAI_API_KEY: " + providerName);`, false},
		{"a.cs", `logger.Warning("OPENAI_API_KEY: " + keyValue);`, true},
		{"a.php", `<?php error_log("OPENAI_API_KEY for " . $provider_name);`, false},
		{"a.php", `<?php error_log("OPENAI_API_KEY: " . $access_token);`, true},
		{"a.php", `<?php error_log("OPENAI_API_KEY: ".$value.$provider_name);`, true},
		{"a.rb", `logger.warn("OPENAI_API_KEY is required to call " + provider_name)`, false},
		{"a.rb", "logger.warn(\"OPENAI_API_KEY: \" + provider_name + `read_current_setting`)", true},
		{"a.rb", `logger.warn("OPENAI_API_KEY: " + provider_name + %x(read_current_setting))`, true},
		{"a.rb", `logger.warn("OPENAI_API_KEY: #@credential" + provider_name)`, true},
		{"a.rb", `logger.warn(" + 'OPENAI_API_KEY #{secret}' + " + provider_name)`, true},
	} {
		path := filepath.Join(t.TempDir(), c.path)
		if err := os.WriteFile(path, []byte(c.log), 0o600); err != nil {
			t.Fatal(err)
		}
		artifact := discovery.Artifact{Path: c.path, AbsPath: path}
		analyzer := NewAnalyzer()
		before, err := analyzer.scanArtifactWithKeyMentionCheck(artifact, false)
		if err != nil {
			t.Fatal(err)
		}
		after, err := analyzer.scanArtifact(artifact)
		if err != nil {
			t.Fatal(err)
		}
		for _, got := range after.findings {
			i := slices.IndexFunc(before.findings, func(f findings.Finding) bool { return reflect.DeepEqual(f, got) })
			if i < 0 {
				t.Fatalf("%s: enabling the check added or changed %s for %s", c.path, got.RuleID, c.log)
			}
			before.findings = before.findings[i+1:]
		}
		hasKeyFinding := func(f findings.Finding) bool { return f.RuleID == "AI-007" }
		if got := slices.ContainsFunc(after.findings, hasKeyFinding); got != c.want {
			t.Errorf("%s: reported %v, want %v for %s", c.path, got, c.want, c.log)
		}
		if c.log == `logger.warning("an OPENAI_API_KEY is required to call " + provider_name)` &&
			!slices.ContainsFunc(before.findings, hasKeyFinding) {
			t.Error("the original Python finding must be present with the check off")
		}
	}
}
