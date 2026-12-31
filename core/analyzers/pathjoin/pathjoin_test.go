package pathjoin

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nox-hq/nox/core/discovery"

	"github.com/nox-hq/nox/core/lexctx"
)

func count(path, src string) int {
	return len(ScanFile(path, lexctx.LangFromPath(path), []byte(src)))
}

// The positives are the dev split's missed CWE-22 shapes: a name a service
// method receives, joined onto a directory and read. The negatives are the
// same reads with the path confined, generated, stored, or configured.
func TestReadOfJoinedPath(t *testing.T) {
	pos := []struct{ name, path, src string }{
		{"js join then read", "src/reports/reports.service.ts",
			"const templatePath = path.join(TEMPLATE_DIR, `${templateName}.md`);\nreturn fs.readFileSync(templatePath, 'utf8');\n"},
		{"js inline join", "src/kb/kb.service.ts", "content = readFileSync(path.join(KB_DIR, fileName), 'utf8');\n"},
		{"js resolve two pieces", "src/files.service.ts",
			"const filePath = path.resolve(this.uploadDir, ticket.id, fileName);\nconst content = await readFile(filePath);\n"},
		{"js sendFile", "server/routes/docs.js", "const p = path.join(DOCS, req.params.doc);\nres.sendFile(p);\n"},
		{"python pathlib read_text", "app/operations.py",
			"parcel_path = EXPORT_DIR / f\"{packet_ref}\"\ndata = parcel_path.read_text()\n"},
		{"python open join", "app/views.py", "p = os.path.join(BASE_DIR, name)\nwith open(p) as fh:\n    pass\n"},
		{"java resolve", "DocumentService.java",
			"Path target = root.resolve(docRef);\nBasicFileAttributes a = Files.readAttributes(target, BasicFileAttributes.class);\n"},
		{"java join beside an @Value field", "D.java",
			"@Value(\"${docs.root}\")\nprivate String root;\nString read(String ref) {\n  return Files.readString(Paths.get(root, ref));\n}\n"},
		{"java Path.of", "CsvExportService.java",
			"Path report = Path.of(EXPORT_DIR, reportName + \".csv\");\nreturn new InputStreamResource(Files.newInputStream(report));\n"},
		{"go join", "internal/files/files.go", "p := filepath.Join(baseDir, name)\ndata, err := os.ReadFile(p)\n"},
		{"csharp combine", "Files.cs", "var p = Path.Combine(Root, name);\nvar t = File.ReadAllText(p);\n"},
		{"php concat", "files.php", "<?php\n$p = UPLOADS . '/' . $name;\n$t = file_get_contents($p);\n"},
		{"listing of another variable above", "app/api/files/route.ts",
			"const entries = await readdir(targetDir);\nconst items = entries.map((entry) => stat(join(targetDir, entry.name)));\nconst file = q.get('file');\nconst filePath = join(baseDir, file);\nconst content = await readFile(filePath);\n"},
		{"ruby join", "app/files.rb", "p = File.join(BASE, name)\nFile.read(p)\n"},
		{"next.js server lib", "src/lib/certificates.ts", "const themePath = path.join(THEMES, `${theme}.css`);\nreturn readFileSync(themePath, 'utf8');\n"},
		{"api route component dir", "app/api/files/route.tsx", "const p = path.join(DIR, name);\nreturn readFileSync(p);\n"},
	}
	pos = append(pos, []struct{ name, path, src string }{
		{"value behind the program's directory", "src/a.ts", "const dist = path.resolve(__dirname, '../dist');\nreturn fs.readFileSync(path.join(dist, name));\n"},
		{"directory with a value in it", "src/a.ts", "const dist = path.resolve(__dirname, '../dist', name);\nreturn fs.readFileSync(path.join(dist, 'index.html'));\n"},
		{"directory from a template", "src/a.ts", "const dist = path.resolve(__dirname, `../${name}`);\nreturn fs.readFileSync(path.join(dist, 'index.html'));\n"},
		{"python directory from a format", "app/v.py", "dist = os.path.join(os.path.dirname(__file__), f\"../{name}\")\nopen(os.path.join(dist, \"index.html\"))\n"},
		{"python value behind it", "app/v.py", "dist = os.path.join(os.path.dirname(__file__), \"../dist\")\nopen(os.path.join(dist, name))\n"},
		{"two dots in the path", "src/a.ts", "const p = path.join(DIR, '..', name);\nreturn fs.readFileSync(p);\n"},
		{"two dots in a part", "src/a.ts", "const p = path.join(DIR, '../data', name);\nreturn fs.readFileSync(p);\n"},
		{"two dots in a template", "src/a.ts", "return fs.readFileSync(`${DIR}/../${name}`);\n"},
		{"two dots in another path", "src/a.ts", "const o = path.join(DIR, '..', 'x');\nconst p = path.join(DIR, name);\nreturn fs.readFileSync(p);\n"},
		{"import from above", "src/a.ts", "const x = require('../x');\nconst p = path.join(DIR, name);\nreturn fs.readFileSync(p);\n"},
		{"spread", "src/a.ts", "const o = {...defaults};\nconst p = path.join(DIR, name);\nreturn fs.readFileSync(p);\n"},
		{"python two dots", "app/v.py", "p = os.path.join(BASE, '..', name)\nopen(p)\n"},
		{"go two dots", "internal/a.go", "p := filepath.Join(baseDir, \"..\", name)\nos.ReadFile(p)\n"},
		{"go any number", "internal/a.go", "func f(names ...string) {\n\tos.ReadFile(filepath.Join(baseDir, name))\n}\n"},
		{"java two dots", "D.java", "Path p = Path.of(BASE, \"..\", name);\nreturn Files.readString(p);\n"},
		{"ruby range", "app/a.rb", "x = (1..n).to_a\nFile.read(File.join(BASE, name))\n"},
	}...)
	for _, c := range pos {
		if got := count(c.path, c.src); got != 1 {
			t.Errorf("%s: %d findings, want 1", c.name, got)
		}
	}
	neg := []struct{ name, path, src string }{
		{"startsWith check", "src/a.ts",
			"const p = path.resolve(DIR, name);\nif (!p.startsWith(DIR + path.sep)) throw new Error();\nreturn fs.readFileSync(p);\n"},
		{"basename", "src/a.ts", "const p = path.join(DIR, path.basename(name));\nreturn fs.readFileSync(p);\n"},
		{"allowlist", "src/a.ts", "if (!ALLOWED.includes(name)) throw e;\nconst p = path.join(DIR, name);\nreturn fs.readFileSync(p);\n"},
		{"generated name", "src/a.ts", "const p = path.join(DIR, `${randomUUID()}.pdf`);\nreturn fs.readFileSync(p);\n"},
		{"stored path", "src/a.ts", "const p = path.join(UPLOAD_DIR, doc.filePath);\nreturn fs.createReadStream(p);\n"},
		{"config only", "src/a.ts", "const p = path.join(__dirname, 'templates', 'base.html');\nreturn fs.readFileSync(p);\n"},
		{"env", "src/a.ts", "const p = path.join(process.env.DATA_DIR, 'x.json');\nreturn fs.readFileSync(p);\n"},
		{"write is not read", "src/a.ts", "const p = path.join(DIR, name);\nfs.writeFileSync(p, data);\n"},
		{"literal read", "src/a.ts", "return fs.readFileSync('./config.json');\n"},
		{"plain variable", "src/a.ts", "return fs.readFileSync(filePath);\n"},
		{"plain alias, no join", "src/a.ts", "const p = req.query.file;\nreturn fs.readFileSync(p);\n"},
		{"single-argument Paths.get", "C.java", "String p = loc;\nreturn Files.readString(Paths.get(tokenFileLocation));\n"},
		{"spring @Value field", "C.java",
			"@Value(\"${mount.path}\")\nprivate String dockerMountPath;\nString read() {\n  return Files.readString(Paths.get(dockerMountPath, \"key.txt\"));\n}\n"},
		{"go regexp checked", "internal/http/store.go",
			"if !validHash.MatchString(hash) {\n\treturn\n}\ncontent, err := os.ReadFile(path.Join(s.config.DataPath, hash))\n"},
		{"js regex tested", "src/a.ts", "if (!/^\\w+$/.test(name)) throw e;\nconst p = path.join(DIR, name);\nreturn fs.readFileSync(p);\n"},
		{"qualified single-argument Path", "src/sdk/_files.py", "path = anyio.Path(file)\nreturn (path.name, path.read_bytes())\n"},
		{"python open for writing", "app/out.py", "p = BASE / name\nwith p.open(mode=\"wb\") as f:\n    f.write(b)\n"},
		{"name from a listing of the same directory", "src/a.ts",
			"const files = fs.readdirSync(inputDir);\nfor (const file of files) {\n  const filePath = path.join(inputDir, file);\n  const b = fs.readFileSync(filePath);\n}\n"},
		{"python loop over listdir", "app/a.py", "for name in os.listdir(BASE):\n    p = os.path.join(BASE, name)\n    open(p)\n"},
		{"listing far above the read", "src/a.ts",
			"const files = fs.readdirSync(inputDir);\n" + strings.Repeat("connect();\n", 25) + "for (const file of files) {\n  const filePath = path.join(inputDir, file);\n  const b = fs.readFileSync(filePath);\n}\n"},
		{"module constant", "src/a.ts", "const DATA_FILE = path.join(DATA_DIR, fileName);\nreturn fs.readFileSync(DATA_FILE);\n"},
		{"no variable piece", "src/a.ts", "const p = path.join(DATA_DIR, 'index.json');\nreturn fs.readFileSync(p);\n"},
		{"python realpath check", "app/v.py",
			"p = os.path.realpath(os.path.join(BASE, name))\nif os.path.commonpath([p, BASE]) != BASE:\n    raise ValueError()\nopen(p)\n"},
		{"java normalize check", "D.java",
			"Path t = root.resolve(ref).normalize();\nif (!t.startsWith(root)) throw new SecurityException();\nFiles.readString(t);\n"},
		{"test code", "src/a.test.ts", "const p = path.join(DIR, name);\nreturn fs.readFileSync(p);\n"},
		{"vendored", "lib/site-packages/pip/x.py", "p = os.path.join(BASE, name)\nopen(p)\n"},
		{"front end", "frontend/src/load.ts", "const p = path.join(DIR, name);\nreturn fs.readFileSync(p);\n"},
		{"component", "src/components/Viewer.tsx", "const p = path.join(DIR, name);\nreturn fs.readFileSync(p);\n"},
		{"static bundle", "public/js/app.js", "const p = path.join(DIR, name);\nreturn fs.readFileSync(p);\n"},
	}
	neg = append(neg, []struct{ name, path, src string }{
		{"file beside the program", "src/a.ts", "const dist = path.resolve(__dirname, '../client/dist');\nreturn fs.readFileSync(path.join(dist, 'index.html'));\n"},
		{"python file beside the program", "app/v.py", "dist = os.path.join(os.path.dirname(__file__), \"../../dist\")\nopen(os.path.join(dist, \"index.html\"))\n"},
		{"python absolute", "app/v.py", "dist = os.path.join(os.path.dirname(os.path.abspath(__file__)), \"dist\")\nopen(os.path.join(dist, \"index.html\"))\n"},
		{"js includes", "src/a.ts", "if (name.includes('..')) throw e;\nconst p = path.join(DIR, name);\nreturn fs.readFileSync(p);\n"},
		{"js indexOf", "src/a.ts", "if (name.indexOf('../') >= 0) throw e;\nconst p = path.join(DIR, name);\nreturn fs.readFileSync(p);\n"},
		{"js replaced", "src/a.ts", "const p = path.join(DIR, name.replace('../', ''));\nreturn fs.readFileSync(p);\n"},
		{"js equals", "src/a.ts", "if (name === '..') throw e;\nconst p = path.join(DIR, name);\nreturn fs.readFileSync(p);\n"},
		{"js equals, turned", "src/a.ts", "if ('..' == name) throw e;\nconst p = path.join(DIR, name);\nreturn fs.readFileSync(p);\n"},
		{"js parts", "src/a.ts", "if (parts.some((s) => ['.', '..'].includes(s) || s in ['.', '..'])) throw e;\nconst p = path.join(DIR, name);\nreturn fs.readFileSync(p);\n"},
		{"python in", "app/v.py", "if '..' in name:\n    raise ValueError()\nopen(os.path.join(BASE, name))\n"},
		{"python in a list", "app/v.py", "if name in ('.', '..'):\n    raise ValueError()\nopen(os.path.join(BASE, name))\n"},
		{"go contains", "internal/a.go", "if strings.Contains(name, \"..\") {\n\treturn\n}\nos.ReadFile(filepath.Join(baseDir, name))\n"},
		{"go prefix", "internal/a.go", "if strings.HasPrefix(name, \"..\") {\n\treturn\n}\nos.ReadFile(filepath.Join(baseDir, name))\n"},
		{"csharp contains", "A.cs", "if (name.Contains(\"..\")) return null;\nreturn File.ReadAllText(Path.Combine(Root, name));\n"},
		{"php strpos", "a.php", "<?php\nif (strpos($name, '..') !== false) die();\nreturn file_get_contents(BASE . '/' . $name);\n"},
		{"php replaced", "a.php", "<?php\n$name = str_replace('../', '', $name);\nreturn file_get_contents(BASE . '/' . $name);\n"},
		{"ruby include", "app/a.rb", "raise if name.include?('..')\nFile.read(File.join(BASE, name))\n"},
		{"ruby gsub", "app/a.rb", "name = name.gsub('..', '')\nFile.read(File.join(BASE, name))\n"},
		{"java contains", "D.java", "if (name.contains(\"..\")) throw e;\nreturn Files.readString(Path.of(BASE, name));\n"},
		{"only fixed parts above", "src/a.ts", "const p = path.join(__dirname, '..', 'views', 'a.html');\nreturn fs.readFileSync(p);\n"},
	}...)
	for _, c := range neg {
		if got := count(c.path, c.src); got != 0 {
			t.Errorf("%s: %d findings, want 0", c.name, got)
		}
	}
}

func TestMessageNamesThePieces(t *testing.T) {
	fs := ScanFile("src/a.ts", lexctx.LangJavaScript, []byte("const p = path.join(DIR, articleName);\nreturn readFileSync(p);\n"))
	if len(fs) != 1 || fs[0].Location.StartLine != 2 {
		t.Fatalf("findings %+v, want one on line 2", fs)
	}
	if want := "articleName"; !contains(fs[0].Message, want) {
		t.Errorf("message %q does not name %q", fs[0].Message, want)
	}
}

func contains(s, sub string) bool { return len(s) >= len(sub) && (s == sub || indexOf(s, sub) >= 0) }

func indexOf(s, sub string) int {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}

func TestOnlyProjectsThatServeRequests(t *testing.T) {
	cases := []struct {
		name  string
		files map[string]string
		want  bool
	}{
		{"express app", map[string]string{"package.json": `{"dependencies": {"express": "^4"}}`}, true},
		{"flask requirements", map[string]string{"requirements.txt": "Flask==3.0\nrequests\n"}, true},
		{"spring pom", map[string]string{"pom.xml": "<artifactId>spring-boot-starter-web</artifactId>"}, true},
		{"python http.server", map[string]string{"server.py": "class H(BaseHTTPRequestHandler):\n    pass\n"}, true},
		{"go cli", map[string]string{"go.mod": "module x\nrequire github.com/spf13/cobra v1.8.0\n"}, false},
		{"python cli", map[string]string{"pyproject.toml": "[project]\ndependencies = [\"click\", \"requests\"]\n"}, false},
		{"framework only in an example", map[string]string{"go.mod": "module x\n", "examples/app/requirements.txt": "flask\n"}, false},
		{"server source beside a manifest", map[string]string{"pyproject.toml": "[project]\ndependencies = [\"josepy\"]\n", "acme/standalone.py": "class H(BaseHTTPRequestHandler): pass\n"}, false},
		{"framework only in node_modules", map[string]string{"node_modules/x/package.json": `{"dependencies": {"express": "^4"}}`}, false},
	}
	for _, c := range cases {
		dir := t.TempDir()
		var arts []discovery.Artifact
		for rel, body := range c.files {
			abs := filepath.Join(dir, rel)
			if err := os.MkdirAll(filepath.Dir(abs), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(abs, []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
			arts = append(arts, discovery.Artifact{Path: rel, AbsPath: abs})
		}
		if got := ServesRequests(arts); got != c.want {
			t.Errorf("%s: ServesRequests=%v, want %v", c.name, got, c.want)
		}
	}
}

// ScanArtifacts reads a project only if it serves requests: the same read is
// reported in an Express app and not in a command-line tool.
func TestScanArtifactsNeedsAServer(t *testing.T) {
	read := "const p = path.join(DOCS, name);\nreturn fs.readFileSync(p);\n"
	for _, c := range []struct {
		manifest string
		want     int
	}{
		{`{"dependencies": {"express": "^4"}}`, 1},
		{`{"dependencies": {"commander": "^12"}}`, 0},
	} {
		dir := t.TempDir()
		var arts []discovery.Artifact
		for rel, body := range map[string]string{"package.json": c.manifest, "src/docs.service.ts": read} {
			abs := filepath.Join(dir, rel)
			if err := os.MkdirAll(filepath.Dir(abs), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(abs, []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
			arts = append(arts, discovery.Artifact{Path: rel, AbsPath: abs})
		}
		fs, err := NewAnalyzer().ScanArtifacts(context.Background(), arts)
		if err != nil {
			t.Fatal(err)
		}
		if got := len(fs.Findings()); got != c.want {
			t.Errorf("manifest %s: %d findings, want %d", c.manifest, got, c.want)
		}
	}
}
