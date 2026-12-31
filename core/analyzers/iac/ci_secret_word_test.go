package iac

import (
	"testing"

	"github.com/nox-hq/nox/core/findings"
)

// A token variable that holds a plain word is reported low; what is shaped like a
// token or a password stays critical (#1654).
func TestCIVariableWithAPlainWord(t *testing.T) {
	const low, critical = findings.SeverityLow, findings.SeverityCritical
	for _, c := range []struct {
		line string
		want findings.Severity
	}{
		{"PACKAGES_TOKEN: snapshot", low},
		{"PACKAGES_TOKEN: \"snapshot\"  # only a value", low},
		{"RELEASE_TOKEN: 'dry-run'", low},
		{"TOKEN: unused_here", low},
		{"PACKAGES_TOKEN: ghp_a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8", critical},
		{"DEPLOY_TOKEN: hardcoded123secret", critical},
		{"DEPLOY_TOKEN: Snapshot", critical},
		{"DEPLOY_TOKEN: kQvTzRmWpLxN", critical},
		{"DEPLOY_TOKEN: abcdefghijklmnopqrstuvwxyz", critical},
		{"DEPLOY_TOKEN: snap shot", critical},
		{"DEPLOY_TOKEN: snapshot.v2", critical},
		{"DEPLOY_TOKEN: \"snapshot#1\"", critical},
		{"DEPLOY_TOKEN: password", critical},
		{"DEPLOY_TOKEN: letmein", critical},
		{"DEPLOY_TOKEN: qwerty", critical},
		{"DEPLOY_TOKEN: admin", critical},
		{"DEPLOY_TOKEN: changeme", critical},
		{"DEPLOY_TOKEN: sunshine", critical},
		{"DEPLOY_TOKEN: supersecret", critical},
		{"DEPLOY_TOKEN: iloveyou", critical},
		{"PASSWORD: snapshot", critical},
		{"SECRET_KEY: snapshot", critical},
	} {
		content := []byte("variables:\n  " + c.line + "\n")
		results, err := NewAnalyzer().ScanFile(".gitlab-ci.yml", content)
		if err != nil {
			t.Fatal(err)
		}
		var got []findings.Severity
		for i := range results {
			if results[i].RuleID == "IAC-351" {
				got = append(got, results[i].Severity)
			}
		}
		if len(got) != 1 || got[0] != c.want {
			t.Errorf("%s: severities = %v, want [%v]", c.line, got, c.want)
		}
	}
}
