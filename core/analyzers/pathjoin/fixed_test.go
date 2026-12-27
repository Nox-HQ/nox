package pathjoin

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nox-hq/nox/core/discovery"
)

// goNeighbors is what the Go cases are declared beside, in a file of their own.
const goNeighbors = `package x

const RegistryFile = "registry.yaml"
const up = ".." + "/secret"
const dot = "."
const win = "..\\\\secret"
const built = "a"
const built = "../b"

var current = "a"

func set(q string) { current = q }

var names = []string{".app", RegistryFile}
var exts = []string{"yaml", "yml"}
var climbing = []string{"a", "../b"}
var grown = []string{"a"}
var Shared = []string{"a"}
var Listed = []string{"a"}
var mixed = []string{"a", os.Args[1]}
var many = []string{"0", "1", "2", "3", "4", "5", "6", "7", "8", "9", "a", "b", "c", "d", "e", "f", "g"}
var parts = [...]string{".", "./b"}

func init() { grown = append(grown, os.Args[1]) }

type Repo struct {
	store  string
	Upload string ` + "`json:\"upload\"`" + `
	taken  string
	made   string
}

func build(q *http.Request) *Repo { return &Repo{made: q.FormValue("d")} }
func (r *Repo) take(q *http.Request) { r.taken = q.FormValue("d") }

type reader interface{ get(name string) }
`

// Only what is joined behind the program's own directory can leave it (#1450).
func TestGoFixedPartsBehindTheBase(t *testing.T) {
	const read = "\tos.ReadFile("
	for name, c := range map[string]struct {
		src  string
		want bool
	}{
		"field and constant":         {"func (r *Repo) a() {\n" + read + "filepath.Join(r.store, RegistryFile))\n}", false},
		"field and literal":          {"func (r *Repo) a() {\n" + read + "filepath.Join(r.store, \"a\", \"b.yaml\"))\n}", false},
		"through a variable":         {"func (r *Repo) a() {\n\tp := filepath.Join(r.store, \"a.yaml\")\n" + read + "p)\n}", false},
		"joined with +":              {"func (r *Repo) a() {\n" + read + "r.store + \"/\" + RegistryFile)\n}", false},
		"nested join":                {"func (r *Repo) a() {\n" + read + "filepath.Join(filepath.Join(r.store, \"a\"), RegistryFile))\n}", false},
		"home":                       {"func a() {\n\thome, _ := os.UserHomeDir()\n" + read + "filepath.Join(home, \".x\", RegistryFile))\n}", false},
		"temporary directory":        {"func a() {\n\twhere := os.TempDir()\n" + read + "filepath.Join(where, RegistryFile))\n}", false},
		"local constant":             {"func (r *Repo) a() {\n\tconst n = \"a\"\n" + read + "filepath.Join(r.store, n+\".yaml\"))\n}", false},
		"lists of the package":       {"func a(dir string) {\n\tfor _, n := range names {\n\t\tfor _, e := range exts {\n\t" + read + "filepath.Join(dir, n+\".\"+e))\n\t\t}\n\t}\n}", false},
		"list on the spot":           {"func a(dir string) {\n\tfor _, n := range []string{\"a\", \"b\"} {\n\t" + read + "filepath.Join(dir, n))\n\t}\n}", false},
		"local list":                 {"func a(dir string) {\n\tl := []string{\"a\", \"b\"}\n\tfor _, n := range l {\n\t" + read + "filepath.Join(dir, n))\n\t}\n}", false},
		"callers name it":            {"func (r *Repo) has(f string) {\n" + read + "filepath.Join(r.store, f))\n}\nfunc (r *Repo) all() { r.has(\"go.mod\"); r.has(RegistryFile) }", false},
		"callers of callers":         {"func one(dir, f string) {\n" + read + "filepath.Join(dir, f))\n}\nfunc two(f string) { one(\"d\", f) }\nfunc three() { two(\"a\") }", false},
		"parameter":                  {"func (r *Repo) Get(name string) {\n" + read + "filepath.Join(r.store, name))\n}", true},
		"other package may call":     {"func (r *Repo) Has(f string) {\n" + read + "filepath.Join(r.store, f))\n}\nfunc (r *Repo) all() { r.Has(\"go.mod\") }", true},
		"one caller passes on":       {"func (r *Repo) has(f string) {\n" + read + "filepath.Join(r.store, f))\n}\nfunc (r *Repo) All(q string) { r.has(\"go.mod\"); r.has(q) }", true},
		"no caller":                  {"func (r *Repo) has(f string) {\n" + read + "filepath.Join(r.store, f))\n}", true},
		"taken as a value":           {"func has(f string) {\n" + read + "filepath.Join(\"d\", f))\n}\nfunc all() { has(\"a\"); walk(has) }", true},
		"method taken as a value":    {"func (r *Repo) has(f string) {\n" + read + "filepath.Join(r.store, f))\n}\nfunc (r *Repo) all() { r.has(\"a\"); walk(r.has) }", true},
		"behind an interface":        {"func (r *Repo) get(name string) {\n" + read + "filepath.Join(r.store, name))\n}\nfunc all(q string, x reader) { (&Repo{}).get(\"a\"); x.get(q) }", true},
		"arguments of a call":        {"func has(dir, f string) {\n" + read + "filepath.Join(dir, f))\n}\nfunc all() { has(\"a\", \"b\"); has(two()) }", true},
		"any number":                 {"func has(f ...string) {\n" + strings.Repeat("\tx()\n", 12) + "\tfor _, n := range f {\n\t" + read + "filepath.Join(\"d\", n))\n\t}\n}\nfunc all(q string) { has(\"a\", q) }", true},
		"calls itself":               {"func has(f string) {\n" + read + "filepath.Join(\"d\", f))\n\thas(f + \"/..\")\n}\nfunc all() { has(\"a\") }", true},
		"parameter set again":        {"func (r *Repo) has(f string) {\n\tf = os.Args[1]\n" + read + "filepath.Join(r.store, f))\n}\nfunc (r *Repo) all() { r.has(\"go.mod\") }", true},
		"its address is taken":       {"func (r *Repo) has(f string) {\n\tfill(&f)\n" + read + "filepath.Join(r.store, f))\n}\nfunc (r *Repo) all() { r.has(\"go.mod\") }", true},
		"climbs in a literal":        {"func (r *Repo) a() {\n" + read + "filepath.Join(r.store, \"../a.yaml\"))\n}", true},
		"caller climbs":              {"func (r *Repo) has(f string) {\n" + read + "filepath.Join(r.store, f))\n}\nfunc (r *Repo) all() { r.has(\"a\"); r.has(up) }", true},
		"field by another name":      {"func (r *Repo) a() {\n\twhere := r.store\n" + read + "filepath.Join(where, \"a.yaml\"))\n}", false},
		"climbs with a backslash":    {"func (r *Repo) a() {\n" + read + "filepath.Join(r.store, win))\n}", true},
		"constant by platform":       {"func (r *Repo) a() {\n" + read + "filepath.Join(r.store, built))\n}", true},
		"field built from a request": {"func (r *Repo) a() {\n" + read + "filepath.Join(r.made, \"a.yaml\"))\n}", true},
		"variable of the package":    {"func (r *Repo) a() {\n\tcurrent = \"b\"\n" + read + "filepath.Join(r.store, current))\n}", true},
		"key hides a constant":       {"func (r *Repo) a(m map[string]int) {\n\tfor RegistryFile := range m {\n\t" + read + "filepath.Join(r.store, RegistryFile))\n\t}\n}", true},
		"base from a list":           {"func a() {\n\tfor _, w := range exts {\n\t" + read + "filepath.Join(w, \"a.yaml\"))\n\t}\n}", false},
		"base from another's list":   {"func a(dirs []string) {\n\tfor _, w := range dirs {\n\t" + read + "filepath.Join(w, \"a.yaml\"))\n\t}\n}", true},
		"all parts from a list":      {"func a(dirs []string) {\n\tp := filepath.Join(dirs...)\n" + strings.Repeat("\tx()\n", 12) + read + "filepath.Join(p, RegistryFile))\n}", true},
		"parameter's field":          {"func (r *Repo) a(o *Repo) {\n" + read + "filepath.Join(o.store, \"a.yaml\"))\n}", true},
		"too many to follow":         {"func a(dir string) {\n\tfor _, n := range many {\n\t\tfor _, m := range many {\n\t" + read + "filepath.Join(dir, n+m))\n\t\t}\n\t}\n}", true},
		"first of a call":            {"func has(f, dir string) {\n" + read + "filepath.Join(dir, f))\n}\nfunc all() { has(\"a\", \"b\"); has(two()) }", true},
		"list others change":         {"func a(dir string) {\n\tfor _, n := range Shared {\n\t" + read + "filepath.Join(dir, n))\n\t}\n}", true},
		"list others read":           {"func a(dir string) {\n\tfor _, n := range Listed {\n\t" + read + "filepath.Join(dir, n))\n\t}\n}", false},
		"two lists of one name":      {"func a(dir string) {\n\tif x {\n\t\tl := []string{\"a\"}\n\t\tfor range l {\n\t\t}\n\t}\n\tl := os.Args\n\tfor _, n := range l {\n\t" + read + "filepath.Join(dir, n))\n\t}\n}", true},
		"list with an open entry":    {"func a(dir string) {\n\tfor _, n := range mixed {\n\t" + read + "filepath.Join(dir, n))\n\t}\n}", true},
		"climbs in a constant":       {"func (r *Repo) a() {\n" + read + "filepath.Join(r.store, up))\n}", true},
		"climbs when put together":   {"func (r *Repo) a() {\n" + read + "filepath.Join(r.store, dot+dot))\n}", true},
		"climbs in a list":           {"func a(dir string) {\n\tfor _, n := range climbing {\n\t" + read + "filepath.Join(dir, n))\n\t}\n}", true},
		"climbs from two lists":      {"func a(dir string) {\n\tfor _, n := range parts {\n\t\tfor _, m := range parts {\n\t" + read + "filepath.Join(dir, n+m))\n\t\t}\n\t}\n}", true},
		"dots in a name":             {"func (r *Repo) a() {\n" + read + "filepath.Join(r.store, \"a..b\"))\n}", false},
		"list grows":                 {"func a(dir string) {\n\tfor _, n := range grown {\n\t" + read + "filepath.Join(dir, n))\n\t}\n}", true},
		"list element set":           {"func a(dir string) {\n\tl := []string{\"a\"}\n\tl[0] = os.Args[1]\n\tfor _, n := range l {\n\t" + read + "filepath.Join(dir, n))\n\t}\n}", true},
		"list handed on":             {"func a(dir string) {\n\tl := []string{\"a\"}\n\tfill(l)\n\tfor _, n := range l {\n\t" + read + "filepath.Join(dir, n))\n\t}\n}", true},
		"field a request fills":      {"func (r *Repo) a() {\n" + read + "filepath.Join(r.Upload, \"a.yaml\"))\n}", true},
		"field set from a request":   {"func (r *Repo) a() {\n" + read + "filepath.Join(r.taken, \"a.yaml\"))\n}", true},
		"field of a parameter":       {"func a(r *Repo) {\n" + read + "filepath.Join(r.store, \"a.yaml\"))\n}", true},
		"field of a field":           {"func (r *Repo) a() {\n" + read + "filepath.Join(r.req.store, \"a.yaml\"))\n}", true},
		"base from a parameter":      {"func a(where string) {\n" + read + "filepath.Join(where, \"a.yaml\"))\n}", true},
		"variable set twice":         {"func (r *Repo) a() {\n\tp := filepath.Join(r.store, \"a.yaml\")\n\tif x {\n\t\tp = filepath.Join(r.store, os.Args[1])\n\t}\n" + read + "p)\n}", true},
		"receiver replaced":          {"func (r *Repo) a(o *Repo) {\n\tr = o\n" + read + "filepath.Join(r.store, \"a.yaml\"))\n}", true},
		"constant hidden":            {"func (r *Repo) a(RegistryFile string) {\n" + read + "filepath.Join(r.store, RegistryFile))\n}", true},
	} {
		dir := t.TempDir()
		var arts []discovery.Artifact
		for file, src := range map[string]string{
			"go.mod": "module x\n\nrequire github.com/gin-gonic/gin v1.10.0\n", "x/package.go": goNeighbors, "x/case.go": "package x\n\n" + c.src + "\n",
			"y/other.go": "package y\n\nvar names = []string{os.Args[1]}\n\nfunc f() { x.Shared[0] = os.Args[1]; for range x.Listed {} }\n", "x/case_test.go": "package x\n\nfunc testing(q string) { one(q, q); two(q); (&Repo{}).has(q) }\n",
		} {
			abs := filepath.Join(dir, filepath.FromSlash(file))
			if err := os.MkdirAll(filepath.Dir(abs), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(abs, []byte(src), 0o600); err != nil {
				t.Fatal(err)
			}
			arts = append(arts, discovery.Artifact{Path: file, AbsPath: abs})
		}
		fs, err := NewAnalyzer().ScanArtifacts(context.Background(), arts)
		if err != nil {
			t.Fatal(err)
		}
		if got := len(fs.Findings()) > 0; got != c.want {
			t.Errorf("%s: reported %v, want %v", name, got, c.want)
		}
	}
}

// The same in the other languages, where the object's own directory is a field. Whether an
// absolute part leaves the base depends on what joins it.
func TestFixedPartsBehindTheBase(t *testing.T) {
	for name, c := range map[string]struct {
		file, src string
		want      int
	}{
		"js":                         {"src/a.ts", "const p = path.join(this.store, 'a', 'b.json');\nreturn fs.readFileSync(p);\n", 0},
		"js private":                 {"src/a.ts", "return fs.readFileSync(path.join(this.#store, 'b.json'));\n", 0},
		"js template":                {"src/a.ts", "return fs.readFileSync(`${this.store}/b.json`);\n", 0},
		"js join, absolute part":     {"src/a.ts", "return fs.readFileSync(path.join(this.store, '/b.json'));\n", 0},
		"js resolve, absolute part":  {"src/a.ts", "return fs.readFileSync(path.resolve(this.store, '/b.json'));\n", 1},
		"js climbs":                  {"src/a.ts", "return fs.readFileSync(path.join(this.store, '..', 'b.json'));\n", 1},
		"js name":                    {"src/a.ts", "return fs.readFileSync(path.join(this.store, name));\n", 1},
		"js name of a file":          {"src/a.ts", "return fs.readFileSync(path.join(this.store, file));\n", 1},
		"js call":                    {"src/a.ts", "return fs.readFileSync(path.join(this.store, file(x)));\n", 1},
		"js call in a template":      {"src/a.ts", "return fs.readFileSync(path.join(this.store, `${pick(x)}.json`));\n", 1},
		"js constant":                {"src/a.ts", "return fs.readFileSync(path.join(this.store, INDEX));\n", 0},
		"js field of a request":      {"src/a.ts", "return fs.readFileSync(path.join(this.req.store, 'b.json'));\n", 1},
		"js set from a request":      {"src/a.ts", "this.store = req.query.d;\nreturn fs.readFileSync(path.join(this.store, 'b.json'));\n", 1},
		"js field of another":        {"src/a.ts", "return fs.readFileSync(path.join(doc.store, 'b.json'));\n", 1},
		"js home":                    {"src/a.ts", "const where = os.homedir();\nreturn fs.readFileSync(path.join(where, '.x', 'b.json'));\n", 0},
		"js variable":                {"src/a.ts", "return fs.readFileSync(path.join(where, 'b.json'));\n", 1},
		"python":                     {"app/a.py", "p = os.path.join(self.store, 'b.json')\nopen(p)\n", 0},
		"python slash":               {"app/a.py", "p = self._store / 'a' / 'b.json'\np.read_text()\n", 0},
		"python absolute part":       {"app/a.py", "p = os.path.join(self.store, '/b.json')\nopen(p)\n", 1},
		"python slash, absolute":     {"app/a.py", "p = self.store / '/b.json'\np.read_text()\n", 1},
		"python f-string":            {"app/a.py", "open(f'{self.store}/b.json')\n", 0},
		"python climbs":              {"app/a.py", "open(f'{self.store}/../b.json')\n", 1},
		"python set from a request":  {"app/a.py", "self.store = request.args['d']\nopen(os.path.join(self.store, 'b.json'))\n", 1},
		"java resolve":               {"A.java", "Path p = this.store.resolve(\"b.json\");\nreturn Files.readString(p);\n", 0},
		"java resolve, absolute":     {"A.java", "Path p = this.store.resolve(\"/b.json\");\nreturn Files.readString(p);\n", 0},
		"java get":                   {"A.java", "return Files.readString(Paths.get(this.store, \"b.json\"));\n", 0},
		"java file":                  {"A.java", "return new FileInputStream(new File(this.store, \"b.json\"));\n", 0},
		"java climbs":                {"A.java", "return Files.readString(Paths.get(this.store, \"../b.json\"));\n", 1},
		"kotlin":                     {"A.kt", "return Files.readString(Paths.get(this.store, \"b.json\"))\n", 0},
		"kotlin name":                {"A.kt", "return Files.readString(Paths.get(this.store, name))\n", 1},
		"csharp":                     {"A.cs", "return File.ReadAllText(Path.Combine(this.store, \"b.json\"));\n", 0},
		"csharp private field":       {"A.cs", "return File.ReadAllText(Path.Combine(_store, \"b.json\"));\n", 0},
		"csharp combine, absolute":   {"A.cs", "return File.ReadAllText(Path.Combine(_store, \"/b.json\"));\n", 1},
		"csharp combine, drive":      {"A.cs", "return File.ReadAllText(Path.Combine(_store, \"C:b.json\"));\n", 1},
		"csharp join, absolute":      {"A.cs", "return File.ReadAllText(Path.Join(_store, \"/b.json\"));\n", 0},
		"csharp controller argument": {"A.cs", "public IActionResult X([FromQuery] string d) {\n  var p = Path.Combine(d, \"b.json\");\n  return Ok(File.ReadAllText(p));\n}\n", 1},
		"csharp PhysicalFile":        {"A.cs", "var d = Request.Query[\"d\"];\nvar p = Path.Combine(d, \"b.json\");\nreturn PhysicalFile(p, \"t\");\n", 1},
		"php":                        {"a.php", "<?php\nreturn file_get_contents($this->store . '/b.json');\n", 0},
		"php climbs":                 {"a.php", "<?php\nreturn file_get_contents($this->store . '/../b.json');\n", 0}, // as before: a field before a dot is no path to the PHP reader
		"php name":                   {"a.php", "<?php\nreturn file_get_contents($this->store . '/' . $name);\n", 1},
		"ruby":                       {"app/a.rb", "File.read(File.join(@store, 'b.json'))\n", 0},
		"ruby text":                  {"app/a.rb", "File.read(\"#{@store}/b.json\")\n", 0},
		"ruby climbs":                {"app/a.rb", "File.read(\"#{@store}/../b.json\")\n", 0},
		"ruby set from a request":    {"app/a.rb", "@store = params[:d]\nFile.read(\"#{@store}/b.json\")\n", 0},
		"ruby name":                  {"app/a.rb", "File.read(File.join(@store, name))\n", 1},
	} {
		if got := count(c.file, c.src); got != c.want {
			t.Errorf("%s: %d findings, want %d", name, got, c.want)
		}
	}
}
