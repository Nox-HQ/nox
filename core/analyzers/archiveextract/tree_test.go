package archiveextract

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nox-hq/nox/core/discovery"
)

func scanTree(t *testing.T, files map[string]string) int {
	t.Helper()
	root := t.TempDir()
	var artifacts []discovery.Artifact
	for name, content := range files {
		abs := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(abs), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(abs, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		artifacts = append(artifacts, discovery.Artifact{Path: filepath.FromSlash(name), AbsPath: abs})
	}
	fs, err := NewAnalyzer().ScanArtifacts(t.Context(), artifacts)
	if err != nil {
		t.Fatal(err)
	}
	return len(fs.Findings())
}

// A check of the entry's path that stands in another package of the module
// counts when the code there makes it and the extraction obeys it (#1505).
func TestPathCheckInAnotherPackage(t *testing.T) {
	const (
		mod    = "module example.test/a // the module\n\ngo 1.24\n"
		inside = "package box\n\nimport (\n\t\"path/filepath\"\n\t\"strings\"\n)\n\nfunc Inside(base, path string) bool {\n\trel, err := filepath.Rel(base, path)\n\treturn err == nil && rel != \"..\" && !strings.HasPrefix(rel, \"../\")\n}\n"
		join   = "package box\n\nimport (\n\t\"errors\"\n\t\"path/filepath\"\n\t\"strings\"\n)\n\nfunc Join(base, name string) (string, error) {\n\tp := filepath.Join(base, name)\n\tif !strings.HasPrefix(p, base+\"/\") {\n\t\treturn \"\", errors.New(\"outside\")\n\t}\n\treturn p, nil\n}\n"
		refuse = "\t\tif !box.Inside(dir, p) {\n\t\t\treturn errors.New(\"outside\")\n\t\t}\n"
	)
	unzip := func(pkg, path, check string) string {
		return "package main\n\nimport (\n\t\"archive/zip\"\n\t\"errors\"\n\t\"io\"\n\t\"os\"\n\t\"path/filepath\"\n\n\t\"" + pkg + "\"\n)\n\n" +
			"func unzip(r *zip.ReadCloser, dir string) error {\n\tfor _, f := range r.File {\n" + path + check +
			"\t\tin, err := f.Open()\n\t\tif err != nil {\n\t\t\treturn err\n\t\t}\n\t\tout, err := os.Create(p)\n\t\tif err != nil {\n\t\t\treturn err\n\t\t}\n" +
			"\t\tif _, err := io.Copy(out, in); err != nil {\n\t\t\treturn err\n\t\t}\n\t}\n\treturn nil\n}\n"
	}
	const joined = "\t\tp := filepath.Join(dir, f.Name)\n"
	own := "example.test/a/box"
	for name, c := range map[string]struct {
		files map[string]string
		safe  bool
	}{
		"checked and refused":            {map[string]string{"go.mod": mod, "box/box.go": inside, "unzip.go": unzip(own, joined, refuse)}, true},
		"entry skipped":                  {map[string]string{"go.mod": mod, "box/box.go": inside, "unzip.go": unzip(own, joined, "\t\tif !box.Inside(dir, p) {\n\t\t\tcontinue\n\t\t}\n")}, true},
		"answer kept first":              {map[string]string{"go.mod": mod, "box/box.go": inside, "unzip.go": unzip(own, joined, "\t\tok := box.Inside(dir, p)\n\t\tif !ok {\n\t\t\tcontinue\n\t\t}\n")}, true},
		"joined there":                   {map[string]string{"go.mod": mod, "box/box.go": join, "unzip.go": unzip(own, "\t\tp, err := box.Join(dir, f.Name)\n\t\tif err != nil {\n\t\t\treturn err\n\t\t}\n", "")}, true},
		"module in a folder":             {map[string]string{"svc/go.mod": mod, "svc/box/box.go": inside, "svc/unzip.go": unzip(own, joined, refuse)}, true},
		"answer thrown away":             {map[string]string{"go.mod": mod, "box/box.go": inside, "unzip.go": unzip(own, joined, "\t\tbox.Inside(dir, p)\n")}, false},
		"answer in the blank":            {map[string]string{"go.mod": mod, "box/box.go": inside, "unzip.go": unzip(own, joined, "\t\t_ = box.Inside(dir, p)\n")}, false},
		"only logged":                    {map[string]string{"go.mod": mod, "box/box.go": inside, "unzip.go": unzip(own, joined, "\t\tif !box.Inside(dir, p) {\n\t\t\tprintln(p)\n\t\t}\n")}, false},
		"checks something else":          {map[string]string{"go.mod": mod, "box/box.go": strings.ReplaceAll(inside, "filepath.Rel(base, path)", "filepath.Rel(base, base)"), "unzip.go": unzip(own, joined, refuse)}, false},
		"checks nothing":                 {map[string]string{"go.mod": mod, "box/box.go": "package box\n\nfunc Inside(base, path string) bool { return path != \"\" }\n", "unzip.go": unzip(own, joined, refuse)}, false},
		"only some names skipped":        {map[string]string{"go.mod": mod, "box/box.go": "package box\n\nimport \"strings\"\n\nfunc Skip(name string) bool { return strings.HasPrefix(name, \"__MACOSX\") }\n", "unzip.go": unzip(own, joined, "\t\tif box.Skip(f.Name) {\n\t\t\tcontinue\n\t\t}\n")}, false},
		"check is only logged there":     {map[string]string{"go.mod": mod, "box/box.go": "package box\n\nimport (\n\t\"log\"\n\t\"os\"\n\t\"path/filepath\"\n)\n\nfunc Prepare(base, p string) error {\n\trel, _ := filepath.Rel(base, p)\n\tlog.Print(rel)\n\treturn os.MkdirAll(base, 0o755)\n}\n", "unzip.go": unzip(own, joined, "\t\tif err := box.Prepare(dir, p); err != nil {\n\t\t\treturn err\n\t\t}\n")}, false},
		"local only":                     {map[string]string{"go.mod": mod, "box/box.go": "package box\n\nimport (\n\t\"errors\"\n\t\"path/filepath\"\n)\n\nfunc Check(name string) error {\n\tif !filepath.IsLocal(name) {\n\t\treturn errors.New(\"outside\")\n\t}\n\treturn nil\n}\n", "unzip.go": unzip(own, joined, "\t\tif err := box.Check(f.Name); err != nil {\n\t\t\treturn err\n\t\t}\n")}, true},
		"checked in the condition":       {map[string]string{"go.mod": mod, "box/box.go": strings.ReplaceAll(join, "if !strings.HasPrefix(p, base+\"/\") {", "if ok := strings.HasPrefix(p, base+\"/\"); !ok {"), "unzip.go": unzip(own, "\t\tp, err := box.Join(dir, f.Name)\n\t\tif err != nil {\n\t\t\treturn err\n\t\t}\n", "")}, true},
		"only when strict":               {map[string]string{"go.mod": mod, "box/box.go": inside, "unzip.go": unzip(own, joined, "\t\tif strict && !box.Inside(dir, p) {\n\t\t\tcontinue\n\t\t}\n")}, false},
		"kept, only when strict":         {map[string]string{"go.mod": mod, "box/box.go": inside, "unzip.go": unzip(own, joined, "\t\tok := box.Inside(dir, p)\n\t\tif strict && !ok {\n\t\t\tcontinue\n\t\t}\n")}, false},
		"another error is tested":        {map[string]string{"go.mod": mod, "box/box.go": join, "unzip.go": unzip(own, joined, "\t\tvar err error\n\t\t_, err = box.Join(dir, f.Name)\n\t\tif err := other(); err != nil {\n\t\t\treturn err\n\t\t}\n")}, false},
		"only made relative":             {map[string]string{"go.mod": mod, "box/box.go": "package box\n\nimport \"path/filepath\"\n\nfunc Rel(base, p string) (string, error) {\n\trel, err := filepath.Rel(base, p)\n\treturn rel, err\n}\n", "unzip.go": unzip(own, joined, "\t\tif _, err := box.Rel(dir, p); err != nil {\n\t\t\treturn err\n\t\t}\n")}, false},
		"the wrong way round":            {map[string]string{"go.mod": mod, "box/box.go": inside, "unzip.go": unzip(own, joined, "\t\tif box.Inside(dir, p) {\n\t\t\tcontinue\n\t\t}\n")}, false},
		"inside a branch":                {map[string]string{"go.mod": mod, "box/box.go": inside, "unzip.go": unzip(own, joined, "\t\tif strict {\n\t\t\tif !box.Inside(dir, p) {\n\t\t\t\tcontinue\n\t\t\t}\n\t\t}\n")}, false},
		"says outside, taken for inside": {map[string]string{"go.mod": mod, "box/box.go": "package box\n\nimport (\n\t\"errors\"\n\t\"path/filepath\"\n\t\"strings\"\n)\n\nfunc Inside(base, p string) bool {\n\treturn strings.HasPrefix(p, \"../\")\n}\n", "unzip.go": unzip(own, joined, refuse)}, false},
		"says yes before it looks":       {map[string]string{"go.mod": mod, "box/box.go": "package box\n\nimport (\n\t\"errors\"\n\t\"path/filepath\"\n\t\"strings\"\n)\n\nfunc Inside(base, p string) bool {\n\tif lax {\n\t\treturn true\n\t}\n\treturn filepath.IsLocal(p)\n}\n", "unzip.go": unzip(own, joined, refuse)}, false},
		"steps with an error each":       {map[string]string{"go.mod": mod, "box/box.go": "package box\n\nimport (\n\t\"errors\"\n\t\"path/filepath\"\n\t\"strings\"\n)\n\nfunc Check(base, p string) error {\n\trel, err := filepath.Rel(base, p)\n\tif err != nil {\n\t\treturn err\n\t}\n\tif rel == \"..\" || strings.HasPrefix(rel, \"..\"+string(filepath.Separator)) {\n\t\treturn errors.New(\"outside\")\n\t}\n\treturn nil\n}\n", "unzip.go": unzip(own, joined, "\t\tif err := box.Check(dir, p); err != nil {\n\t\t\treturn err\n\t\t}\n")}, true},
		"goes on after an error":         {map[string]string{"go.mod": mod, "box/box.go": "package box\n\nimport (\n\t\"errors\"\n\t\"path/filepath\"\n\t\"strings\"\n)\n\nfunc Check(base, p string) error {\n\trel, err := filepath.Rel(base, p)\n\tif err != nil {\n\t\treturn err\n\t}\n\tif rel == \"..\" || strings.HasPrefix(rel, \"..\"+string(filepath.Separator)) {\n\t\treturn errors.New(\"outside\")\n\t}\n\treturn nil\n}\n", "unzip.go": unzip(own, joined, "\t\tif err := box.Check(dir, p); err == nil {\n\t\t\tcontinue\n\t\t}\n")}, false},
		"yes first, no at the end":       {map[string]string{"go.mod": mod, "box/box.go": "package box\n\nimport (\n\t\"errors\"\n\t\"path/filepath\"\n\t\"strings\"\n)\n\nfunc Inside(base, p string) bool {\n\tif strings.HasPrefix(filepath.Clean(p), base+\"/\") {\n\t\treturn true\n\t}\n\treturn false\n}\n", "unzip.go": unzip(own, joined, refuse)}, true},
		"only the parent itself":         {map[string]string{"go.mod": mod, "box/box.go": "package box\n\nimport \"path/filepath\"\n\nfunc Inside(base, p string) bool {\n\trel, _ := filepath.Rel(base, p)\n\treturn rel != \"..\"\n}\n", "unzip.go": unzip(own, joined, refuse)}, false},
		"the answer is overwritten":      {map[string]string{"go.mod": mod, "box/box.go": "package box\n\nimport \"path/filepath\"\n\nfunc Inside(base, p string) bool {\n\tok := filepath.IsLocal(p)\n\tif lax {\n\t\tok = true\n\t}\n\treturn ok\n}\n", "unzip.go": unzip(own, joined, refuse)}, false},
		"an error that may be none":      {map[string]string{"go.mod": mod, "box/box.go": "package box\n\nimport (\n\t\"errors\"\n\t\"path/filepath\"\n)\n\nfunc Check(base, p string) error {\n\t_, err := filepath.Rel(base, p)\n\tif lax {\n\t\treturn err\n\t}\n\tif !filepath.IsLocal(p) {\n\t\treturn errors.New(\"outside\")\n\t}\n\treturn nil\n}\n", "unzip.go": unzip(own, joined, "\t\tif err := box.Check(dir, p); err != nil {\n\t\t\treturn err\n\t\t}\n")}, false},
		"another error, maybe none":      {map[string]string{"go.mod": mod, "box/box.go": "package box\n\nimport \"path/filepath\"\n\nfunc Check(base, p string) error {\n\t_, errRel := filepath.Rel(base, p)\n\tif !filepath.IsLocal(p) {\n\t\treturn errRel\n\t}\n\treturn nil\n}\n", "unzip.go": unzip(own, joined, "\t\tif err := box.Check(dir, p); err != nil {\n\t\t\treturn err\n\t\t}\n")}, false},
		"an answer replaced":             {map[string]string{"go.mod": mod, "box/box.go": "package box\n\nimport \"path/filepath\"\n\nfunc Inside(base, p string) bool {\n\tok := filepath.IsLocal(p)\n\t_, ok = allowed[p]\n\treturn ok\n}\n", "unzip.go": unzip(own, joined, refuse)}, false},
		"another path is checked":        {map[string]string{"go.mod": mod, "box/box.go": inside, "unzip.go": unzip(own, joined, "\t\tif !box.Inside(dir, dir) {\n\t\t\tcontinue\n\t\t}\n")}, false},
		"package not in the tree":        {map[string]string{"go.mod": mod, "unzip.go": unzip(own, joined, refuse)}, false},
		"foreign, same folder name":      {map[string]string{"go.mod": mod, "box/box.go": inside, "unzip.go": unzip("other.test/b/box", joined, refuse)}, false},
		"no go.mod":                      {map[string]string{"box/box.go": inside, "unzip.go": unzip(own, joined, refuse)}, false},
		"two modules claim the path":     {map[string]string{"go.mod": mod, "old/go.mod": mod, "box/box.go": inside, "unzip.go": unzip(own, joined, refuse)}, false},
		"a build tag picks a file":       {map[string]string{"go.mod": mod, "box/box.go": "//go:build !windows\n\n" + inside, "box/w.go": "//go:build windows\n\npackage box\n\nfunc Inside(base, path string) bool { return true }\n", "unzip.go": unzip(own, joined, refuse)}, false},
		"only in a test file":            {map[string]string{"go.mod": mod, "box/box_test.go": inside, "unzip.go": unzip(own, joined, refuse)}, false},
	} {
		t.Run(name, func(t *testing.T) {
			if n := scanTree(t, c.files); (n == 0) != c.safe {
				t.Errorf("%d findings, safe %v", n, c.safe)
			}
		})
	}
}
