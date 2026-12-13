package threatmodel

import (
	"strings"
	"testing"
)

// #1251. kiln listed SQLite because the build stage's Debian image holds
// sqlite3; rollops listed MySQL and PostgreSQL that no source imports, and
// missed modernc.org/sqlite, which it uses.
func TestStoresComeFromPackagesThatShipAndAreUsed(t *testing.T) {
	sbom := []byte(`{"bomFormat":"CycloneDX","specVersion":"1.5","components":[
	 {"name":"sqlite3","version":"3.40.1","scope":"excluded","properties":[{"name":"nox:dockerfile_stage","value":"build"}]},
	 {"name":"github.com/jackc/pgx/v5","version":"v5.10.0","properties":[{"name":"nox:imported","value":"false"}]},
	 {"name":"github.com/go-sql-driver/mysql","version":"v1.10.0","properties":[{"name":"nox:imported","value":"false"}]},
	 {"name":"modernc.org/sqlite","version":"v1.40.0","properties":[{"name":"nox:imported","value":"true"}]},
	 {"name":"github.com/redis/go-redis/v9","version":"v9.7.0"},
	 {"name":"golang.org/x/net","version":"v0.64.0"}
	]}`)
	sb, _, err := ParseSBOM("sbom.cdx.json", sbom)
	if err != nil {
		t.Fatal(err)
	}
	in := fixture()
	in.SBOM = sb
	m := Build(in)

	has := func(id string) bool { return hasElement(m, id) }
	if !has("store:sqlite") {
		t.Error("modernc.org/sqlite is imported; SQLite must be modelled")
	}
	if has("store:postgresql") || has("store:mysql") {
		t.Error("pgx and go-sql-driver/mysql are not imported; they are not evidence of a store")
	}
	if !has("store:redis") {
		t.Error("go-redis carries no import fact; unknown is not a refutation, the store stays")
	}
	sq := elementByID(t, m, "store:sqlite")
	for _, ev := range sq.Evidence {
		if strings.Contains(ev.Ref, "sqlite3@") {
			t.Errorf("the build stage's sqlite3 is cited for the SQLite store: %+v", ev)
		}
	}
	deps := elementByID(t, m, "dependencies")
	if !strings.Contains(deps.Name, "(5 packages)") {
		t.Errorf("dependencies element %q: the build-time package is counted as shipping", deps.Name)
	}
	if deps.Attributes["build_time_packages"] != "1" {
		t.Errorf("build_time_packages = %q, want 1", deps.Attributes["build_time_packages"])
	}
	var notImported string
	for _, ev := range deps.Evidence {
		if strings.Contains(ev.Statement, "not imported") {
			notImported = ev.Statement
		}
	}
	if !strings.Contains(notImported, "github.com/jackc/pgx/v5") || !strings.Contains(notImported, "github.com/go-sql-driver/mysql") {
		t.Errorf("the not-imported store packages are not named: %q", notImported)
	}
	for _, q := range m.Questions {
		if strings.Contains(q.Question, "PostgreSQL") || strings.Contains(q.Question, "MySQL") {
			t.Errorf("a question is raised about a store no source imports: %q", q.Question)
		}
	}
}

func TestPureGoSQLiteDriversAreStores(t *testing.T) {
	for _, name := range []string{"modernc.org/sqlite", "github.com/glebarez/sqlite", "zombiezen.com/go/sqlite", "github.com/ncruces/go-sqlite3"} {
		if r, ok := matchDependency(name); !ok || r.id != "sqlite" {
			t.Errorf("%s: %+v %v, want the SQLite store", name, r, ok)
		}
	}
}

// gorm's driver modules name the database they open (#1277 review): an
// application that imports gorm.io/driver/postgres reaches PostgreSQL whether
// or not the scan can see pgx linked.
func TestGormDriversAreStores(t *testing.T) {
	for name, id := range map[string]string{
		"gorm.io/driver/postgres": "postgresql",
		"gorm.io/driver/mysql":    "mysql",
		"gorm.io/driver/sqlite":   "sqlite",
	} {
		if r, ok := matchDependency(name); !ok || r.id != id {
			t.Errorf("%s: %+v %v, want the %s store", name, r, ok, id)
		}
	}
}
