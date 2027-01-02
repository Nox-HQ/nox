package filectl

import (
	"testing"

	"github.com/nox-hq/nox/core/lexctx"
)

// A name that is only turned into another type is still the name; one that a call computes is not.
func TestAWrappedNameIsTheName(t *testing.T) {
	java := func(write string) string {
		return "class Notes {\n  private final Path base = Paths.get(\"/srv/notes\");\n\n  void save(String name, byte[] text) throws Exception {\n    " + write + "\n  }\n}\n"
	}
	py := func(write string) string {
		return "def save(name, text):\n    " + write + "\n"
	}
	for _, c := range []struct {
		file, src string
		want      int
	}{
		{"Notes.java", java("Files.write(base.resolve(Paths.get(name)), text);"), 1},
		{"Notes.java", java("Files.write(base.resolve(Path.of(name)), text);"), 1},
		{"Notes.java", java("Files.write(base.resolve(Path.of(name).normalize()), text);"), 1},
		{"Notes.java", java("Files.write(base.resolve(new File(name).toPath()), text);"), 1},
		{"Notes.java", java("Files.write(base.resolve(Paths.get(Path.of(name).toString())), text);"), 1},
		{"Notes.java", java("Path p = Paths.get(name);\n    Files.write(base.resolve(p), text);"), 1},
		{"a.py", py("open(os.path.join(BASE, str(name)), 'w').write(text)"), 1},

		{"Notes.java", java("Files.write(base.resolve(Paths.get(name).getFileName()), text);"), 0},
		{"Notes.java", java("Files.write(base.resolve(Paths.get(clean(name))), text);"), 0},
		{"Notes.java", java("Files.write(base.resolve(Paths.get(\"a.txt\")), text);"), 0},
		{"Notes.java", java("Files.write(base.resolve(table.get(name)), text);"), 0},
		{"Notes.java", java("Files.write(base.resolve(Path.of(UUID.randomUUID().toString())), text);"), 0},
		{"Notes.java", java("Path full = base.resolve(Paths.get(name)).normalize();\n    if (!full.startsWith(base)) { throw new SecurityException(); }\n    Files.write(full, text);"), 0},
	} {
		if got := ScanFile("src/"+c.file, lexctx.LangFromPath(c.file), []byte(c.src)); len(got) != c.want {
			t.Errorf("%d findings, want %d\n%s", len(got), c.want, c.src)
		}
	}
}

// Cleaning a name takes no folder off it, also not from the root.
func TestACleanedNameIsStillTheName(t *testing.T) {
	type form struct{ file, head, tail string }
	goo := form{"a.go", "package a\n\nfunc save(name string, text []byte) {\n\t", "\n}\n"}
	js := form{"a.js", "function save(name, text) {\n  ", "\n}\n"}
	py := form{"a.py", "def save(name, text):\n    ", "\n"}
	rb := form{"a.rb", "def save(name, text)\n  ", "\nend\n"}
	for _, c := range []struct {
		in    form
		write string
		want  int
	}{
		{goo, `os.WriteFile(filepath.Join(root, filepath.Clean(name)), text, 0o600)`, 1},
		{goo, `os.WriteFile(filepath.Join(root, filepath.Clean("/"+name)), text, 0o600)`, 1},
		{goo, `os.WriteFile(filepath.Join(root, path.Clean("/"+name)), text, 0o600)`, 1},
		{goo, "clean := filepath.Clean(\"/\" + name)\n\tos.WriteFile(filepath.Join(root, clean), text, 0o600)", 1},
		{js, `fs.writeFileSync(path.join(root, path.normalize(name)), text);`, 1},
		{js, `fs.writeFileSync(path.join(root, path.normalize("/" + name)), text);`, 1},
		{js, `fs.writeFileSync(path.resolve(root, path.normalize("/" + name)), text);`, 1},
		{py, `open(os.path.join(ROOT, os.path.normpath(name)), "w").write(text)`, 1},
		{py, `open(os.path.join(ROOT, os.path.normpath("/" + name)), "w").write(text)`, 1},
		{py, `open(join(ROOT, os.path.normpath("/" + name)), "w").write(text)`, 1},
		{rb, `File.write(File.join(ROOT, File.expand_path("/" + name)), text)`, 1},

		{goo, `os.WriteFile(filepath.Join(root, filepath.Base(filepath.Clean(name))), text, 0o600)`, 0},
		{goo, "if !filepath.IsLocal(name) {\n\t\treturn\n\t}\n\tos.WriteFile(filepath.Join(root, filepath.Clean(name)), text, 0o600)", 0},
		{js, `fs.writeFileSync(path.join(root, path.basename(path.normalize(name))), text);`, 0},
		{py, `open(os.path.join(ROOT, os.path.basename(os.path.normpath(name))), "w").write(text)`, 0},
		{rb, `File.write(File.join(ROOT, File.basename(name)), text)`, 0},
	} {
		if got := ScanFile("src/"+c.in.file, lexctx.LangFromPath(c.in.file), []byte(c.in.head+c.write+c.in.tail)); len(got) != c.want {
			t.Errorf("%d findings, want %d: %s", len(got), c.want, c.write)
		}
	}
}
