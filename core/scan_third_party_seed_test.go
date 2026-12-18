package core

import (
	"os"
	"path/filepath"
	"testing"
)

func TestIsSeedDataPath(t *testing.T) {
	for _, c := range []struct {
		path string
		want bool
	}{
		{"prisma/seed.ts", true},
		{"backend/app/seed.py", true},
		{"src/seeds/users.js", true},
		{"crm/core/management/commands/seed_data.py", true},
		{"src/main/java/com/acme/seed/DemoDataSeeder.java", true},
		{"src/main/java/com/acme/service/SeedService.java", true},
		{"src/main/resources/db/migration/V2__seed.sql", true},
		{"db/migrations/0003_add_users.py", true},
		{"scripts/db_seed.py", true},
		// Flyway names a migration by version, wherever its location is.
		{"jeecg-boot/src/main/resources/flyway/sql/mysql/V3.9.2_2__add_jimuchatbi.sql", true},
		{"src/main/resources/db/changes/V12__add_tenants.sql", true},
		{"sql/R__refresh_views.sql", true},
		{"sql/U3__undo_tenants.sql", true},
		// A database dump is not reported as seed data: it may be a real export.
		{"db/jeecgboot-mysql-5.7.sql", false},
		{"src/main/resources/database/moduleSchemas.sql", false},
		{"docs/V2__notes.md", false},
		{"src/Vendor__users.sql", false},
		{"src/routes/users.ts", false},
		{"src/lib/seedling.ts", false},
		{"src/crypto/seedRandom.ts", false},
		{"app/models/proceed.py", false},
	} {
		if got := IsSeedDataPath(c.path); got != c.want {
			t.Errorf("IsSeedDataPath(%q) = %v, want %v", c.path, got, c.want)
		}
	}
}

// A committed dependency tree is the dependency's code: the code-pattern
// rules are dropped there and a secret is kept. Seed data's e-mail addresses
// are made-up demo users: DATA-001 is dropped there and a secret is kept.
// The same lines in the project's own source are reported.
func TestScan_ThirdPartyTreesAndSeedData(t *testing.T) {
	dir := t.TempDir()
	write := func(rel, body string) {
		p := filepath.Join(dir, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	jwtDecode := "const jwt = require('jsonwebtoken');\nmodule.exports = (t) => jwt.decode(t);\n"
	awsKey := "const k = \"AKIAIOSFODNN7EXAMPL2\";\n"
	write("node_modules/lib/index.js", jwtDecode+awsKey)
	write("src/auth.js", jwtDecode)
	write("prisma/seed.ts", "const users = [{ email: 'dana.whitfield@northwind-clinic.com' }];\n"+awsKey)
	write("src/contact.ts", "export const owner = 'dana.whitfield@northwind-clinic.com';\n")
	// A generic high-entropy assignment: graded by entropy and a name, not by a
	// format, so inside a dependency it is the dependency's constant.
	entropy := "const signingMaterial = \"Qm9fR3ZxW2tLp8sN4eVb7cYd1hJz6uTa\";\n"
	write("node_modules/sdk/feed.js", entropy)
	write("src/feed.js", entropy)
	blob := "const feedToken = \"x9Kq2Lw7Vb4Nr8Tz3Mp6Hs1Df5Gj0Ya2Ce\";\n"
	write("node_modules/sdk/token.js", blob)
	write("src/token.js", blob)

	res, err := RunScanWithOptions(dir, ScanOptions{Offline: true})
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]map[string]bool{}
	for _, f := range res.Findings.Findings() {
		if got[f.Location.FilePath] == nil {
			got[f.Location.FilePath] = map[string]bool{}
		}
		got[f.Location.FilePath][f.RuleID] = true
	}
	hasSecret := func(path string) bool {
		for id := range got[path] {
			if len(id) > 4 && id[:4] == "SEC-" {
				return true
			}
		}
		return false
	}
	if got["node_modules/lib/index.js"]["APPCFG-003"] {
		t.Error("APPCFG-003 reported inside node_modules: a dependency's code")
	}
	if !got["src/auth.js"]["APPCFG-003"] {
		t.Error("APPCFG-003 not reported in src/auth.js: the drop must be scoped to third-party trees")
	}
	if !hasSecret("node_modules/lib/index.js") {
		t.Errorf("no SEC-* finding inside node_modules: a secret is kept wherever it sits (got %v)", got["node_modules/lib/index.js"])
	}
	if got["node_modules/sdk/feed.js"]["SEC-161"] {
		t.Error("SEC-161 reported inside node_modules: a generic entropy match there is the dependency's constant")
	}
	if !got["src/feed.js"]["SEC-161"] {
		t.Errorf("SEC-161 not reported in src/feed.js: the drop must be scoped to third-party trees (got %v)", got["src/feed.js"])
	}
	if got["node_modules/sdk/token.js"]["SEC-162"] {
		t.Error("SEC-162 reported inside node_modules: a generic entropy match there is the dependency's constant")
	}
	if !got["src/token.js"]["SEC-162"] {
		t.Errorf("SEC-162 not reported in src/token.js (got %v)", got["src/token.js"])
	}
	if got["prisma/seed.ts"]["DATA-001"] {
		t.Error("DATA-001 reported in prisma/seed.ts: a seed file's addresses are demo users")
	}
	if !got["src/contact.ts"]["DATA-001"] {
		t.Error("DATA-001 not reported in src/contact.ts: the drop must be scoped to seed data")
	}
	if !hasSecret("prisma/seed.ts") {
		t.Errorf("no SEC-* finding in prisma/seed.ts: a secret in seed data is kept (got %v)", got["prisma/seed.ts"])
	}
}
