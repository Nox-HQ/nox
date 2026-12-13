package deps

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/nox-hq/nox/core/depimports"
	"github.com/nox-hq/nox/core/discovery"
	"github.com/nox-hq/nox/core/image"
)

// #1251, kiln: sqlite3 is a Debian package of the build stage's base image,
// and the final stage is distroless. A package that only a build stage holds
// does not ship, and the inventory says so.
func TestBuildStagePackagesAreMarked(t *testing.T) {
	const builder = "golang:1.27-bookworm@" + goImageDigest
	imgs := &fakeImages{contents: map[string]image.Contents{
		builder: {Distro: "debian:12", Packages: []image.Package{
			{Name: "sqlite3", Version: "3.40.1-2+deb12u2", Ecosystem: "debian:12", Path: "var/lib/dpkg/status"},
		}},
	}}
	dir := t.TempDir()
	df := filepath.Join(dir, "Dockerfile")
	body := "FROM " + builder + " AS build\nRUN go build -o /out/app .\n\nFROM gcr.io/distroless/static:nonroot\nCOPY --from=build /out/app /app\n"
	if err := os.WriteFile(df, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	inv, _, err := NewAnalyzer(WithOSVDisabled(), WithImages(imgs)).ScanArtifacts(context.Background(),
		[]discovery.Artifact{{Path: "Dockerfile", AbsPath: df, Type: discovery.Container}})
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for i, p := range inv.Packages() {
		if p.Name == "sqlite3" {
			found = true
			if f := inv.Facts(i); f.BuildStage != "build" {
				t.Errorf("sqlite3 facts %+v, want build stage \"build\"", f)
			}
		}
	}
	if !found {
		t.Fatal("sqlite3 not inventoried from the pinned build image")
	}
}

// #1251, rollops: pgx and go-sql-driver/mysql are in the module graph but no
// non-test source imports them; modernc.org/sqlite is imported. A test-only
// import is not a use.
func TestImportedFactFollowsNonTestSource(t *testing.T) {
	dir := t.TempDir()
	write := func(rel, body string) {
		t.Helper()
		p := filepath.Join(dir, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("go.mod", "module example.com/svc\n\ngo 1.27.5\n\nrequire (\n\tgithub.com/jackc/pgx/v5 v5.10.0\n\tgithub.com/go-sql-driver/mysql v1.10.0\n\tmodernc.org/sqlite v1.40.0\n)\n")
	write("internal/store/sqlite/store.go", "package sqlite\n\nimport _ \"modernc.org/sqlite\"\n")
	write("internal/store/pg_test.go", "package store\n\nimport _ \"github.com/jackc/pgx/v5/stdlib\"\n")
	art := func(rel string, typ discovery.ArtifactType) discovery.Artifact {
		return discovery.Artifact{Path: rel, AbsPath: filepath.Join(dir, filepath.FromSlash(rel)), Type: typ}
	}
	arts := []discovery.Artifact{
		art("go.mod", discovery.Lockfile),
		art("internal/store/sqlite/store.go", discovery.Source),
		art("internal/store/pg_test.go", discovery.Source),
	}
	inv, _, err := NewAnalyzer(WithOSVDisabled()).ScanArtifacts(context.Background(), arts)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		"modernc.org/sqlite":             ImportedYes,
		"github.com/jackc/pgx/v5":        ImportedNo,
		"github.com/go-sql-driver/mysql": ImportedNo,
	}
	for i, p := range inv.Packages() {
		if w, ok := want[p.Name]; ok {
			if got := inv.Facts(i).Imported; got != w {
				t.Errorf("%s imported = %q, want %q", p.Name, got, w)
			}
			delete(want, p.Name)
		}
	}
	for name := range want {
		t.Errorf("%s not inventoried", name)
	}
}

// scanTree writes files into a temporary tree and scans them offline. Files
// ending in a lockfile or manifest name are artifacts of that kind; the rest
// are source.
func scanTree(t *testing.T, files map[string]string) map[string]string {
	t.Helper()
	dir := t.TempDir()
	var arts []discovery.Artifact
	for rel, body := range files {
		p := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
		typ := discovery.Source
		switch filepath.Base(rel) {
		case "go.mod", "go.sum", "requirements.txt", "package-lock.json", "Gemfile.lock":
			typ = discovery.Lockfile
		case "package.json", "Gemfile", "pyproject.toml":
			typ = discovery.Config
		}
		arts = append(arts, discovery.Artifact{Path: rel, AbsPath: p, Type: typ})
	}
	inv, _, err := NewAnalyzer(WithOSVDisabled()).ScanArtifacts(context.Background(), arts)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for i, p := range inv.Packages() {
		got[p.Ecosystem+":"+p.Name] = inv.Facts(i).Imported
	}
	return got
}

// #1277 review: a driver the application reaches through an ORM, or through
// another dependency, is used although no import names it. Only a package the
// project declares itself, that nothing known to load it is imported for, is
// "not imported".
func TestImportedFactCountsDriversLoadedForTheApplication(t *testing.T) {
	tests := []struct {
		name  string
		files map[string]string
		want  map[string]string
	}{
		{
			name: "gorm opens pgx through its postgres driver",
			files: map[string]string{
				"go.mod":     "module example.com/svc\n\ngo 1.27.5\n\nrequire (\n\tgorm.io/driver/postgres v1.6.0\n\tgorm.io/gorm v1.31.0\n\tgithub.com/stretchr/testify v1.11.0\n)\n\nrequire github.com/jackc/pgx/v5 v5.10.0 // indirect\n",
				"go.sum":     "github.com/go-sql-driver/mysql v1.10.0 h1:Q+1LV8DkHJvSYAdR83XzuhDaTykuDx0l6fkXxoWCWfw=\ngithub.com/go-sql-driver/mysql v1.10.0/go.mod h1:M+cqaI7+xxXGG9swrdeUIoPG3Y3KCkF0pZej+SK+nWk=\n",
				"db.go":      "package main\n\nimport (\n\t\"gorm.io/driver/postgres\"\n\t\"gorm.io/gorm\"\n)\n\nfunc open() { gorm.Open(postgres.Open(\"\"), nil) }\n",
				"db_test.go": "package main\n\nimport _ \"github.com/stretchr/testify/require\"\n",
			},
			want: map[string]string{
				"go:gorm.io/driver/postgres":        ImportedYes,
				"go:github.com/jackc/pgx/v5":        "", // // indirect: linked through the gorm driver
				"go:github.com/stretchr/testify":    ImportedNo,
				"go:github.com/go-sql-driver/mysql": ImportedNo, // only go.sum names it
			},
		},
		{
			name: "Django opens the driver its ENGINE names",
			files: map[string]string{
				"requirements.txt": "Django==5.2.1\npsycopg2-binary==2.9.10\nstripe==12.0.0\n",
				"app/settings.py":  "DATABASES = {\"default\": {\"ENGINE\": \"django.db.backends.postgresql\"}}\n",
				"app/views.py":     "from django.http import HttpResponse\n",
			},
			want: map[string]string{
				"pypi:psycopg2-binary": "",
				"pypi:stripe":          ImportedNo,
			},
		},
		{
			name: "Sequelize opens pg; a lockfile-only package is another dependency's",
			files: map[string]string{
				"package.json":      `{"name":"svc","version":"1.0.0","dependencies":{"sequelize":"6.37.0","pg":"8.13.0","mongodb":"6.10.0"}}`,
				"package-lock.json": `{"name":"svc","lockfileVersion":3,"packages":{"":{"name":"svc","dependencies":{"sequelize":"6.37.0","pg":"8.13.0","mongodb":"6.10.0"}},"node_modules/sequelize":{"version":"6.37.0"},"node_modules/pg":{"version":"8.13.0"},"node_modules/mongodb":{"version":"6.10.0"},"node_modules/ioredis":{"version":"5.4.1"}}}`,
				"src/db.js":         "const { Sequelize } = require('sequelize');\nmodule.exports = new Sequelize(process.env.DATABASE_URL);\n",
			},
			want: map[string]string{
				"npm:pg":      "",
				"npm:ioredis": "",
				"npm:mongodb": ImportedNo,
			},
		},
		{
			name: "Rails requires every gem the Gemfile declares",
			files: map[string]string{
				"Gemfile":               "source \"https://rubygems.org\"\ngem \"rails\", \"8.0.2\"\ngem \"pg\", \"1.5.9\"\n",
				"Gemfile.lock":          "GEM\n  remote: https://rubygems.org/\n  specs:\n    pg (1.5.9)\n    rails (8.0.2)\n\nDEPENDENCIES\n  pg\n  rails\n",
				"config/application.rb": "require_relative \"boot\"\nrequire \"rails/all\"\n",
				"app/models/user.rb":    "class User < ApplicationRecord\nend\n",
			},
			want: map[string]string{"rubygems:pg": ""},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := scanTree(t, tt.files)
			for name, w := range tt.want {
				g, ok := got[name]
				if !ok {
					t.Errorf("%s not inventoried (have %v)", name, got)
					continue
				}
				if g != w {
					t.Errorf("%s imported = %q, want %q", name, g, w)
				}
			}
		})
	}
}

// When the scan enumerated what the build links, that decides.
func TestImportedFactFollowsTheGoLinkSet(t *testing.T) {
	ix := depimports.New()
	ix.Add("main.go", []byte("package main\n\nimport _ \"gorm.io/driver/postgres\"\n"))
	ev := &useEvidence{goLinked: map[string]struct{}{"github.com/jackc/pgx/v5/stdlib": {}}, goLinkedKnown: true}
	for name, want := range map[string]string{
		"github.com/jackc/pgx/v5":        ImportedYes,
		"github.com/go-sql-driver/mysql": ImportedNo,
	} {
		if got := importedFact(ix, ev, Package{Name: name, Ecosystem: "go"}); got != want {
			t.Errorf("%s = %q, want %q", name, got, want)
		}
	}
}
