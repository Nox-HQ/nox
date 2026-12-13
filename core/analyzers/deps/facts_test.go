package deps

import (
	"context"
	"os"
	"path/filepath"
	"testing"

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
