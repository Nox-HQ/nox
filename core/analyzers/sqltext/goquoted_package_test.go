package sqltext

import (
	"context"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/nox-hq/nox/core/discovery"
	"github.com/nox-hq/nox/core/internal/workcount"
)

// scanPackage scans files of one folder and returns the findings in page.go.
func scanPackage(t *testing.T, files map[string]string) int {
	t.Helper()
	dir := t.TempDir()
	var artifacts []discovery.Artifact
	for _, name := range slices.Sorted(maps.Keys(files)) {
		src := files[name]
		abs := filepath.Join(dir, name)
		if err := os.WriteFile(abs, []byte(src), 0o600); err != nil {
			t.Fatal(err)
		}
		artifacts = append(artifacts, discovery.Artifact{Path: "shop/" + name, AbsPath: abs, Type: discovery.Source})
	}
	fs, err := NewAnalyzer().ScanArtifacts(context.Background(), artifacts)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, f := range fs.Findings() {
		if f.Location.FilePath == "shop/page.go" {
			n++
		}
	}
	return n
}

const (
	pageHead  = "package shop\n\nimport (\n\t\"context\"\n\t\"database/sql\"\n\t\"fmt\"\n)\n\n"
	pageQuery = pageHead + "func remove(ctx context.Context, db *sql.DB, schema, id string) {\n\tdb.ExecContext(ctx, fmt.Sprintf(\"DELETE FROM %s WHERE id = $1\", qualify(schema, \"orders\")), id)\n}\n"
	pgxFile   = "package shop\n\nimport \"github.com/jackc/pgx/v5\"\n\n"
	qualifier = "func qualify(ns, table string) string { return pgx.Identifier{ns, table}.Sanitize() }\n"
)

// A package often keeps the function that quotes its tables in a file of its own (#1561).
func TestAQuotingHelperInAnotherFile(t *testing.T) {
	for name, files := range map[string]map[string]string{
		"pgx":              {"names.go": pgxFile + qualifier},
		"pq":               {"names.go": "package shop\n\nimport \"github.com/lib/pq\"\n\nfunc qualify(ns, table string) string { return pq.QuoteIdentifier(ns) + \".\" + pq.QuoteIdentifier(table) }\n"},
		"among others":     {"names.go": pgxFile + "var tables = 3\n\ntype store struct{}\n\n// qualify quotes.\n" + qualifier + "\nfunc (store) other() {}\n"},
		"a test beside it": {"names.go": pgxFile + qualifier, "names_test.go": "package shop\n\nfunc qualify(ns, table string) string { return ns + table }\n"},
		"another package":  {"names.go": pgxFile + qualifier, "gen.go": "//go:build ignore\n\npackage main\n\nfunc qualify(ns, table string) string { return ns + table }\n"},
	} {
		files["page.go"] = pageQuery
		if got := scanPackage(t, files); got != 0 {
			t.Errorf("%s: %d findings", name, got)
		}
	}
}

func TestAHelperInAnotherFileThatStaysReported(t *testing.T) {
	for name, files := range map[string]map[string]string{
		"no such helper":          {},
		"it joins by hand":        {"names.go": "package shop\n\nfunc qualify(ns, table string) string { return ns + \".\" + table }\n"},
		"it quotes one of two":    {"names.go": pgxFile + "func qualify(ns, table string) string { return ns + \".\" + pgx.Identifier{table}.Sanitize() }\n"},
		"it does more":            {"names.go": pgxFile + "func qualify(ns, table string) string {\n\tns = pick(ns)\n\treturn pgx.Identifier{ns, table}.Sanitize()\n}\n"},
		"it has a way round":      {"names.go": pgxFile + "func qualify(ns, table string) string {\n\tif ns == \"\" {\n\t\treturn table\n\t}\n\treturn pgx.Identifier{ns, table}.Sanitize()\n}\n"},
		"it calls another helper": {"names.go": pgxFile + "func qualify(ns, table string) string { return quote(ns, table) }\n\nfunc quote(ns, table string) string { return pgx.Identifier{ns, table}.Sanitize() }\n"},
		"a method":                {"names.go": pgxFile + "type s struct{}\n\nfunc (s) qualify(ns, table string) string { return pgx.Identifier{ns, table}.Sanitize() }\n"},
		"a variable":              {"names.go": pgxFile + "var qualify = func(ns, table string) string { return pgx.Identifier{ns, table}.Sanitize() }\n"},
		"no body":                 {"names.go": pgxFile + "func qualify(ns, table string) string\n"},
		"declared twice":          {"names.go": pgxFile + qualifier, "more.go": "package shop\n\nfunc qualify(ns, table string) string { return ns + table }\n"},
		"declared twice, first":   {"a.go": "package shop\n\nfunc qualify(ns, table string) string { return ns + table }\n", "names.go": pgxFile + qualifier},
		"and a variable":          {"names.go": pgxFile + qualifier, "more.go": "package shop\n\nvar qualify = pick\n"},
		"under a build tag":       {"names.go": "//go:build linux\n\n" + pgxFile + qualifier},
		"for one system":          {"names_linux.go": pgxFile + qualifier},
		"one for each system":     {"names_linux.go": pgxFile + qualifier, "names_windows.go": "package shop\n\nfunc qualify(ns, table string) string { return ns + table }\n"},
		"in a file left out":      {"_names.go": pgxFile + qualifier},
		"only in a test":          {"names_test.go": pgxFile + qualifier},
		"of another package":      {"names.go": strings.Replace(pgxFile, "package shop", "package other", 1) + qualifier},
		"of another pgx":          {"names.go": "package shop\n\nimport \"example.com/jackc/pgx/v5\"\n\n" + qualifier},
		"a file that is broken":   {"names.go": pgxFile + qualifier + "\nfunc b( {\n"},
		"linked to another":       {"names.go": "package shop\n\nimport (\n\t_ \"unsafe\"\n\n\t\"github.com/jackc/pgx/v5\"\n)\n\n//go:linkname qualify example.com/b.qualify\n" + qualifier},
	} {
		files["page.go"] = pageQuery
		if got := scanPackage(t, files); got == 0 {
			t.Errorf("%s: not reported", name)
		}
	}
	shadowed := strings.Replace(pageQuery, "schema, id string) {\n", "schema, id string, qualify func(a, b string) string) {\n", 1)
	if got := scanPackage(t, map[string]string{"page.go": shadowed, "names.go": pgxFile + qualifier}); got == 0 {
		t.Error("a parameter of that name: not reported")
	}
}

// Each file of a folder is read once for its helpers, however many queries and files ask.
func TestHelpersOfAPackageAreReadOnce(t *testing.T) {
	work := func(n int) int64 {
		files := map[string]string{"names.go": pgxFile + qualifier}
		for i := range n {
			files[fmt.Sprintf("page%d.go", i)] = strings.Replace(pageQuery, "func remove", fmt.Sprintf("func remove%d", i), 1)
		}
		stop := workcount.Start()
		scanPackage(t, files)
		return stop()[workcount.UseScan]
	}
	if small, large := work(20), work(80); small == 0 || large > 5*small {
		t.Errorf("20 files cost %d, 80 files cost %d", small, large)
	}
}
