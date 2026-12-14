package deps

import (
	"strings"

	"github.com/nox-hq/nox/core/depimports"
)

// A package the application's source never imports can still be what it runs
// on. #1277 review: a Django project's psycopg2-binary and a gorm project's
// jackc/pgx were recorded as not imported, and the model dropped PostgreSQL.
// Three ways a package is used without an import naming it:
//
//   - A library loads it by configuration: an ORM opens the driver its URL or
//     settings name (Django's ENGINE, SQLAlchemy's dialect, Sequelize's
//     dialect, a Rails database.yml adapter).
//   - Another dependency imports it: a lockfile lists transitive packages, and
//     the project's imports say nothing about them.
//   - Go links it through another module: gorm.io/driver/postgres imports pgx.
//
// So "not imported" is asserted only where it is evidence: for a package the
// project declares itself, that no library known to load it is imported for,
// and, for Go, that the build is not known to link.

// useEvidence is what decides PackageFacts.Imported beyond the source's own
// imports.
type useEvidence struct {
	// declared holds the packages a manifest names directly (nameKey under the
	// ecosystem), as opposed to those only a lockfile lists.
	declared map[string]bool
	// goIndirect holds the modules a go.mod requires as // indirect: linked,
	// if at all, through another module. A direct requirement no non-test
	// source imports is a test or tool dependency (go mod tidy keeps it for
	// that), and a module only go.sum names is not required by the build.
	goIndirect map[string]bool
	// goLinked is the package set `go list -deps` reported for the scanned
	// module, when the scan enumerated it and there is one module to apply it to.
	goLinked      map[string]struct{}
	goLinkedKnown bool
}

func (e *useEvidence) declare(eco, name string) {
	if e.declared == nil {
		e.declared = map[string]bool{}
	}
	e.declared[eco+"\x00"+nameKey(eco, name)] = true
}

func (e *useEvidence) isDeclared(eco, name string) bool {
	return e.declared[eco+"\x00"+nameKey(eco, name)]
}

// sqlDrivers* are the database drivers an ORM opens by configuration.
var (
	sqlDriversPyPI = []string{
		"psycopg2", "psycopg2-binary", "psycopg", "psycopg-binary", "asyncpg", "pg8000",
		"mysqlclient", "pymysql", "mysql-connector-python", "aiomysql", "asyncmy",
		"cx-oracle", "oracledb", "pyodbc", "pymssql", "aiosqlite",
	}
	sqlDriversNPM = []string{
		"pg", "pg-native", "pg-query-stream", "mysql", "mysql2", "mariadb",
		"sqlite3", "better-sqlite3", "tedious", "mssql", "oracledb",
	}
	sqlDriversGems = []string{"pg", "mysql2", "sqlite3", "trilogy", "activerecord-sqlserver-adapter", "ruby-oci8"}
)

// loaders maps, per ecosystem, a package to the libraries that load it without
// the application importing it. A loader is named the way source imports it.
var loaders = map[string]map[string][]string{
	"pypi": merge(
		each(sqlDriversPyPI, "django", "sqlalchemy", "flask_sqlalchemy", "sqlmodel", "tortoise",
			"databases", "peewee", "pony", "ormar", "piccolo", "dataset", "records", "alembic"),
		each([]string{"redis", "hiredis"}, "django", "django_redis", "celery", "kombu", "rq",
			"flask_caching", "flask_limiter", "limits", "dramatiq", "huey", "arq", "channels_redis", "flask_session"),
		each([]string{"pymongo"}, "mongoengine", "motor", "beanie", "djongo", "flask_pymongo", "odmantic"),
	),
	"npm": merge(
		each(sqlDriversNPM, "sequelize", "knex", "typeorm", "objection", "bookshelf", "@adonisjs/lucid",
			"sails", "waterline", "@mikro-orm/core"),
		each([]string{"mongodb"}, "typeorm", "mongoose"),
		each([]string{"redis", "ioredis"}, "typeorm", "keyv", "cache-manager", "bull", "bullmq"),
	),
	"rubygems": merge(
		each(sqlDriversGems, "active_record", "activerecord", "sequel", "hanami"),
	),
}

// loadsEverything names, per ecosystem, frameworks that require every package
// the project declares: Rails runs Bundler.require over the Gemfile.
var loadsEverything = map[string][]string{
	"rubygems": {"rails", "railties"},
}

func each(pkgs []string, by ...string) map[string][]string {
	m := make(map[string][]string, len(pkgs))
	for _, p := range pkgs {
		m[p] = by
	}
	return m
}

func merge(ms ...map[string][]string) map[string][]string {
	out := map[string][]string{}
	for _, m := range ms {
		for k, v := range m {
			out[k] = append(out[k], v...)
		}
	}
	return out
}

// loadedBy reports whether an imported library loads p without an import.
func loadedBy(ix *depimports.Index, eco, name string) bool {
	for _, l := range loadsEverything[eco] {
		if ix.Imports(eco, l) {
			return true
		}
	}
	for _, l := range loaders[eco][strings.ToLower(nameKey(eco, name))] {
		if ix.Imports(eco, l) {
			return true
		}
	}
	return false
}

// goModuleLinked reports whether the build links any package of module.
func goModuleLinked(linked map[string]struct{}, module string) bool {
	for p := range linked {
		if p == module || strings.HasPrefix(p, module+"/") {
			return true
		}
	}
	return false
}
