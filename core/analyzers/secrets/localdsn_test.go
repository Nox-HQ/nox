package secrets

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/nox-hq/nox/core/discovery"
	"github.com/nox-hq/nox/core/findings"
)

// #1550: a database address that opens nothing for a reader is info; a real
// host, or a password that is no placeholder, keeps the rule's rating.
func TestLocalPlaceholderDSN(t *testing.T) {
	const pg = "postgres" + "://"
	for _, c := range []struct {
		name, line string
		want       findings.Severity
	}{
		{"localhost", `tool init --db '` + pg + `user:pw@localhost:5432/app'`, findings.SeverityInfo},
		{"a name without a dot", `[]string{"` + pg + `u:p@h/db"}`, findings.SeverityInfo},
		{"127.0.0.1", `[]string{"` + pg + `user:pw@127.0.0.1:5432/app"}`, findings.SeverityInfo},
		{"another loopback address", pg + "user:pw@127.0.1.1/app", findings.SeverityInfo},
		{"IPv6 loopback", pg + "user:pw@[::1]:5432/app", findings.SeverityInfo},
		{"a harmless parameter", pg + "user:pw@localhost/app?application_name=service", findings.SeverityInfo},
		{"password is the user", pg + "nox:nox@localhost/nox?sslmode=disable", findings.SeverityInfo},
		{"container name", "DATABASE_URL=" + pg + "app:app@db:5432/app", findings.SeverityInfo},
		{"in backticks", "Use `" + pg + "user:pw@localhost` here", findings.SeverityInfo},

		{"host with a domain", pg + "user:pw@db.internal.io:5432/app", findings.SeverityCritical},
		{"private address", pg + "user:pw@10.0.0.5/app", findings.SeverityCritical},
		{"IPv6 address", pg + "user:pw@[2001:db8::1]/app", findings.SeverityCritical},
		{"an address written as a number", pg + "user:pw@134744072:5432/app", findings.SeverityCritical},
		{"an address written as a hex number", pg + "user:pw@0x08080808:5432/app", findings.SeverityCritical},
		{"long random password", pg + "user:Xq7vT2mKp9Lw4RzB@localhost:5432/app", findings.SeverityCritical},
		{"short password of its own", pg + "admin:s3cr3t-Pa55@localhost:5432/app", findings.SeverityCritical},
		{"several hosts", pg + "user:pw@db1,db2.internal.io/app", findings.SeverityCritical},
		{"several hosts, the first in brackets", pg + "user:pw@[::1]:5432,db.internal.io:5432/app", findings.SeverityCritical},
		{"another user in the query", pg + "app:app@localhost/db?user=admin", findings.SeverityCritical},
		{"another host in the query, escaped", pg + "user:pw@localhost/app?%68ost=db.internal.io", findings.SeverityCritical},
		{"another host before a path that names this machine", pg + "user:pw@db.internal.io/app@localhost", findings.SeverityCritical},
		{"a real password in the query", pg + "user:pw@localhost/app?password=Xq7vT2mKp9Lw4RzB", findings.SeverityCritical},
		{"another host in the query", pg + "user:pw@localhost/app?host=db.internal.io", findings.SeverityCritical},
		{"a host that is filled in", pg + "user:pw@${DB_HOST}/app", findings.SeverityCritical},
		{"looks like loopback", pg + "user:pw@127.0.0.1.internal.io/app", findings.SeverityCritical},
	} {
		t.Run(c.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "setup.txt")
			if err := os.WriteFile(path, []byte(c.line+"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			got, err := NewAnalyzer().ScanArtifacts(t.Context(), []discovery.Artifact{{Path: "docs/setup.txt", AbsPath: path}})
			if err != nil {
				t.Fatal(err)
			}
			for _, f := range got.Findings() {
				if f.RuleID != "SEC-073" {
					continue
				}
				if f.Severity != c.want {
					t.Errorf("SEC-073 is %s, want %s", f.Severity, c.want)
				}
				if got := f.Metadata[findings.MetaRuleSeverity]; c.want == findings.SeverityInfo && got != "critical" {
					t.Errorf("the rule's own rating is not kept: %q", got)
				}
				return
			}
			t.Error("SEC-073 is gone; it should stay visible")
		})
	}
}
