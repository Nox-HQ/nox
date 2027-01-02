package engine

import "testing"

// A check that refuses what is inside the folder lets everything else through: it covers its own
// branch and nothing after it.
func TestACheckThatIsTurnedRound(t *testing.T) {
	type form struct{ file, head, tail string }
	js := form{"a.js", "const path = require('node:path');\nconst fs = require('node:fs');\nconst root = path.resolve('/srv/notes');\napp.get('/a', (req, res) => {\n  const full = path.resolve(root, req.query.name);\n", "\n});\n"}
	goo := form{"a.go", "package shop\n\nimport (\n\t\"net/http\"\n\t\"os\"\n\t\"path/filepath\"\n\t\"strings\"\n)\n\nfunc show(r *http.Request, root string) []byte {\n\tfull := filepath.Clean(filepath.Join(root, r.URL.Query().Get(\"name\")))\n", "\n}\n"}
	java := form{"a.java", "import java.nio.file.*;\n@RestController\nclass A {\n  @GetMapping(\"/a\")\n  String show(@RequestParam String name) throws Exception {\n    Path root = Paths.get(\"/srv/notes\");\n    Path full = root.resolve(name).normalize();\n", "\n  }\n}\n"}
	py := form{"a.py", "import os\nfrom flask import request\n\n\ndef show():\n    name = request.args['name']\n    full = os.path.realpath(name)\n", "\n"}
	for name, c := range map[string]struct {
		in   form
		body string
		want bool
	}{
		"js, turned round":            {js, "  if (full.startsWith(root + path.sep)) { return res.end(); }\n  res.send(fs.readFileSync(full));", true},
		"js, turned round, throws":    {js, "  if (full.startsWith(root)) throw new Error('no');\n  res.send(fs.readFileSync(full));", true},
		"js, turned round, and right": {js, "  if (full.startsWith(other)) { return res.end(); }\n  if (!full.startsWith(root + path.sep)) { return res.end(); }\n  res.send(fs.readFileSync(full));", false},
		"js, right":                   {js, "  if (!full.startsWith(root + path.sep)) { return res.end(); }\n  res.send(fs.readFileSync(full));", false},
		"js, opens inside":            {js, "  if (full.startsWith(root + path.sep)) { return res.send(fs.readFileSync(full)); }\n  res.end();", false},
		"js, opens inside, in a row":  {js, "  if (full.startsWith(root + path.sep)) {\n    const text = fs.readFileSync(full);\n    return res.send(text);\n  }\n  res.end();", false},
		"js, else":                    {js, "  if (full.startsWith(root + path.sep)) {\n    return res.end();\n  } else {\n    res.send(fs.readFileSync(full));\n  }", true},
		"js, equal to false":          {js, "  if (full.startsWith(root + path.sep) === false) { return res.end(); }\n  res.send(fs.readFileSync(full));", false},
		"js, a prefix in a text":      {js, "  if (full.startsWith('/etc')) { return res.end(); }\n  res.send(fs.readFileSync(full));", false},
		"js, and something else":      {js, "  if (full.startsWith(root + path.sep) && done) { return res.end(); }\n  res.send(fs.readFileSync(full));", false},
		"js, no folder":               {js, "  if (full.startsWith()) { return res.end(); }\n  res.send(fs.readFileSync(full));", false},
		"go, one argument":            {goo, "\tif strings.HasPrefix(full, ) {\n\t\treturn nil\n\t}\n\tb, _ := os.ReadFile(full)\n\treturn b", false},
		"js, leaves on one way":       {js, "  if (full.startsWith(root)) {\n    if (strict) { return res.end(); }\n  }\n  res.send(fs.readFileSync(full));", false},
		"js, does not leave":          {js, "  if (full.startsWith(root + path.sep)) { seen(full); }\n  res.send(fs.readFileSync(full));", false},
		"go, turned round":            {goo, "\tif strings.HasPrefix(full, root+\"/\") {\n\t\treturn nil\n\t}\n\tb, _ := os.ReadFile(full)\n\treturn b", true},
		"go, right":                   {goo, "\tif !strings.HasPrefix(full, root+\"/\") {\n\t\treturn nil\n\t}\n\tb, _ := os.ReadFile(full)\n\treturn b", false},
		"go, opens inside":            {goo, "\tif strings.HasPrefix(full, root+\"/\") {\n\t\tb, _ := os.ReadFile(full)\n\t\treturn b\n\t}\n\treturn nil", false},
		"go, above the folder":        {goo, "\tif strings.HasPrefix(full, \"..\") {\n\t\treturn nil\n\t}\n\tb, _ := os.ReadFile(full)\n\treturn b", false},
		"java, turned round":          {java, "    if (full.startsWith(root)) { throw new SecurityException(); }\n    return Files.readString(full);", true},
		"java, right":                 {java, "    if (!full.startsWith(root)) { throw new SecurityException(); }\n    return Files.readString(full);", false},
		"java, opens inside":          {java, "    if (full.startsWith(root)) { return Files.readString(full); }\n    return \"\";", false},
		"python, turned round":        {py, "    if full.startswith(ROOT + os.sep):\n        return None\n    return open(full).read()", true},
		"python, right":               {py, "    if not full.startswith(ROOT + os.sep):\n        return None\n    return open(full).read()", false},
		"python, opens inside":        {py, "    if full.startswith(ROOT + os.sep):\n        return open(full).read()\n    return None", false},
		"python, from a list":         {py, "    for folder in FOLDERS:\n        if full.startswith(folder + os.sep):\n            break\n    else:\n        return None\n    return open(full).read()", false},
		"python, next of a list":      {py, "    for folder in FOLDERS:\n        if full.startswith(folder + os.sep):\n            continue\n        return None\n    return open(full).read()", false},
	} {
		if got := taintRule(t, c.in.file, c.in.head+c.body+c.in.tail, "TAINT-004"); got != c.want {
			t.Errorf("%s: reported %v, want %v", name, got, c.want)
		}
	}
}
