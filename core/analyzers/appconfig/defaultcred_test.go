package appconfig

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/nox-hq/nox/core/discovery"
	"github.com/nox-hq/nox/core/lexctx"
)

func credLines(path, src string) []int {
	var got []int
	for _, f := range scanDefaultCredFile(path, []byte(src)) {
		if f.RuleID == RuleDefaultCredential {
			got = append(got, f.Location.StartLine)
		}
	}
	return got
}

func TestDefaultCredentialReported(t *testing.T) {
	for _, c := range []struct {
		name, path, src string
		want            []int
	}{
		// Python.
		{"py assign", "app.py", "password = \"admin\"\n", []int{1}},
		{"py default constant", "cfg.py", "DEFAULT_PASSWORD = \"123456\"\n", []int{1}},
		{"py parameter default", "users.py", "def add_admin(username, password='admin'):\n    pass\n", []int{1}},
		{"py kwarg", "db.py", "conn = psycopg2.connect(user='app', password='postgres')\n", []int{1}},
		{"py annotated", "cfg.py", "db_password: str = \"changeme\"\n", []int{1}},
		{"py getenv fallback", "cfg.py", "PW = os.getenv(\"DB_PASSWORD\", \"postgres\")\n", nil}, // name PW is not credential-named
		{"py getenv fallback named", "cfg.py", "db_password = os.getenv(\"DB_PASSWORD\", \"postgres\")\n", []int{1}},
		{"py environ.get fallback", "cfg.py", "password = os.environ.get('PASS', 'secret')\n", []int{1}},
		{"comment after code is not a header", "cfg.py", "import os\n# placeholder for the real pool\npassword = 'admin'\n", []int{3}},
		{"py compare", "login.py", "if username == 'dsvpwa' and password == 'dsvpwa':\n    ok()\n", []int{1}},
		{"py compare any literal", "login.py", "if password == 'Zr7!x2':\n    ok()\n", []int{1}},
		{"py same as username", "cfg.py", "user = \"bob_admin\"\npassword = \"bob_admin\"\n", []int{2}},
		// Java / Kotlin.
		{"java def pwd", "U.java", "private String defPwd = \"123456\";\n", []int{1}},
		{"java static final", "U.java", "private static final String DEFAULT_PASSWORD = \"123456\";\n", []int{1}},
		{"java multi assign", "U.java", "String password = \"123456\", salt = \"x\";\n", []int{1}},
		{"java equals literal first", "L.java", "if (\"admin\".equals(password)) {\n}\n", []int{1}},
		{"java equals name first", "L.java", "if (user.getPassword().equals(\"s3cretpw\")) {\n}\n", []int{1}},
		{"java toCharArray", "L.java", "char[] password = \"admin\".toCharArray();\n", []int{1}},
		{"java orElse", "L.java", "String dbPassword = Optional.ofNullable(System.getenv(\"X\")).orElse(\"root\");\n", []int{1}},
		{"kotlin val", "L.kt", "val dbPass = \"toor\"\n", []int{1}},
		// JavaScript / TypeScript.
		{"js object", "db.js", "const cfg = { user: 'sa', password: 'sa' }\n", []int{1}},
		{"js quoted key", "db.js", "const cfg = {\"password\": \"admin123\"}\n", []int{1}},
		{"js env fallback", "db.js", "const pass = process.env.DB_PASS || 'admin'\n", []int{1}},
		{"js nullish fallback", "db.ts", "const password = process.env.DB_PASSWORD ?? 'letmein';\n", []int{1}},
		{"js strict compare", "auth.js", "if (password === 'admin') {}\n", []int{1}},
		{"ts class field", "s.ts", "private password: string = 'welcome';\n", []int{1}},
		// Go.
		{"go short decl", "main.go", "password := \"admin\"\n", []int{1}},
		{"go const", "main.go", "const DefaultPassword = \"changeme\"\n", []int{1}},
		{"go typed var", "main.go", "var dbPassword string = \"password\"\n", []int{1}},
		{"go struct field", "main.go", "cfg := Config{Password: \"root\"}\n", []int{1}},
		{"go compare", "main.go", "if password == \"hunter22\" {\n}\n", []int{1}},
		// Other languages.
		{"ruby", "a.rb", "password = 'qwerty'\n", []int{1}},
		{"php", "a.php", "$password = 'admin';\n", []int{1}},
		{"php array", "a.php", "$cfg = ['password' => 'secret'];\n", []int{1}},
		{"csharp", "A.cs", "private string password = \"P@ssw0rd\";\n", []int{1}},
		// YAML.
		{"yaml bare", "docker-compose.yml", "services:\n  db:\n    environment:\n      POSTGRES_PASSWORD: password\n", []int{4}},
		{"yaml quoted", "values.yaml", "db:\n  password: \"admin\"\n", []int{2}},
		{"yaml list env", "compose.yaml", "    environment:\n      - POSTGRES_PASSWORD=postgres\n", []int{2}},
		{"yaml trailing comment", "config.yml", "password: admin # dev only\n", []int{1}},
		// .properties.
		{"properties datasource", "application.properties", "spring.datasource.password=root\n", []int{1}},
		{"properties spaced", "db.properties", "db.password = 123456\n", []int{1}},
		// .env and shell.
		{"env quoted", ".env", "POSTGRES_PASSWORD=\"password\"\n", []int{1}},
		{"env production", ".env.production", "DB_PASS=secret\n", []int{1}},
		{"shell export", "run.sh", "export DB_PASS=secret\n", []int{1}},
		{"shell default", "run.sh", "DB_PASSWORD=${DB_PASSWORD:-postgres}\n", []int{1}},
		{"dockerfile env", "Dockerfile", "FROM postgres\nENV POSTGRES_PASSWORD=postgres\n", []int{2}},
		// Terraform.
		{"tf assign", "main.tf", "resource \"x\" \"y\" {\n  user_password = \"admin\"\n}\n", []int{2}},
		{"tf variable default", "vars.tf", "variable \"db_password\" {\n  type    = string\n  default = \"changeme\"\n}\n", []int{3}},
		{"tfvars", "prod.tfvars", "admin_password = \"Passw0rd\"\n", []int{1}},
		// TOML / INI.
		{"toml", "config.toml", "[db]\npassword = \"root\"\n", []int{2}},
		{"ini", "my.ini", "[client]\npassword=mysql\n", []int{2}},
	} {
		got := credLines(c.path, c.src)
		if !slices.Equal(got, c.want) {
			t.Errorf("%s: lines = %v, want %v", c.name, got, c.want)
		}
	}
}

func TestDefaultCredentialNotReported(t *testing.T) {
	for _, c := range []struct{ name, path, src string }{
		// References, not literals.
		{"shell reference", "run.sh", "DB_PASSWORD=${DB_PASSWORD}\n"},
		{"helm template", "values.yaml", "password: {{ .Values.pw }}\n"},
		{"python format reference", "cfg.ini", "password = %(pw)s\n"},
		{"os.getenv no fallback", "cfg.py", "password = os.getenv('DB_PASSWORD')\n"},
		{"os.environ index", "cfg.py", "password = os.environ['DB_PASSWORD']\n"},
		{"process.env", "db.js", "const password = process.env.DB_PASSWORD\n"},
		{"spring @Value", "C.java", "@Value(\"${db.password}\")\nprivate String password;\n"},
		{"placeholder", "app.yml", "password: <password>\n"},
		{"empty string", "a.py", "password = \"\"\n"},
		{"empty yaml", "a.yml", "password:\n"},
		{"concatenated", "A.java", "String password = \"admin\" + suffix;\n"},
		{"formatted", "a.py", "password = \"admin%d\" % n\n"},
		// Messages and labels.
		{"messages bundle", "messages.properties", "password=admin\n"},
		{"messages locale bundle", "src/main/resources/messages_de.properties", "login.password=123456\n"},
		{"i18n dir", "src/i18n/en.properties", "password=secret\n"},
		{"label value", "app.properties", "password=Password\n"},
		{"label key", "app.properties", "password.label=Password\n"},
		{"label in object", "form.js", "const t = { password: 'Password' }\n"},
		// Names about a password.
		{"field name", "a.py", "password_field = 'password'\n"},
		{"hint", "a.py", "password_hint = 'secret'\n"},
		{"placeholder name", "a.js", "const passwordPlaceholder = 'password'\n"},
		{"policy", "a.yml", "password_policy: default\n"},
		{"min length", "a.yml", "password_min_length: 123456\n"},
		{"hash", "a.py", "password_hash = 'admin'\n"},
		{"url", "a.py", "forgot_password_url = 'admin'\n"},
		{"i18n key", "a.java", "private static final String PASSWORD_KEY = \"password\";\n"},
		{"encoder", "a.yml", "password_encoder: default\n"},
		{"attempts", "a.py", "max_password_attempts = 1234\n"},
		{"reset", "a.py", "reset_password_token = 'secret'\n"},
		{"bypass is not pass", "a.py", "bypass = 'admin'\n"},
		// Skipped locations.
		{"test dir", "src/test/java/Db.java", "String password = \"admin\";\n"},
		{"tests dir", "tests/conf.py", "password = 'admin'\n"},
		{"test file", "db_test.go", "password := \"admin\"\n"},
		{"spec file", "db.spec.ts", "const password = 'admin'\n"},
		{"fixtures dir", "fixtures/db.yml", "password: admin\n"},
		{"mock file", "mock_db.py", "password = 'admin'\n"},
		{"example env", ".env.example", "DB_PASSWORD=password\n"},
		{"sample config", "config.sample.yml", "password: admin\n"},
		{"template", "settings.template.py", "password = 'admin'\n"},
		{"example-named go const", "config.go", "const examplePassword = \"changeme\"\n"},
		{"sample-named", "a.py", "sample_password = 'admin'\n"},
		{"dummy-named", "a.js", "const dummyPass = 'admin'\n"},
		{"test-named", "a.py", "test_password = 'test'\n"},
		{"file documented as placeholder", "settings.py", "# Placeholder / example configuration -- not real credentials.\nPASSWORD = \"changeme\"\n"},
		{"file documented as example config", "app.yml", "# Example config: copy and edit.\npassword: admin\n"},
		{"examples dir", "examples/app/main.go", "password := \"admin\"\n"},
		{"docs", "docs/setup.yml", "password: admin\n"},
		{"readme", "README.md", "password = \"admin\"\n"},
		{"markdown", "guide.md", "password: admin\n"},
		{"minified", "bundle.js", "var a=1;" + strings.Repeat("x", 6000) + "\npassword = 'admin'\n"},
		{"generated", "gen.go", "// Code generated by x. DO NOT EDIT.\npassword := \"admin\"\n"},
		{"lockfile", "poetry.lock", "password = \"admin\"\n"},
		{"dependency tree", "node_modules/x/index.js", "const password = 'admin'\n"},
		{"unscanned extension", "notes.txt", "password = admin\n"},
		// Comments.
		{"py comment", "a.py", "# password = 'admin'\n"},
		{"js comment", "a.js", "// const password = 'admin'\n"},
		{"yaml comment", "a.yml", "# password: admin\n"},
		{"props comment", "a.properties", "! password=admin\n"},
		{"in a string", "a.js", "log(\"set password = 'admin' first\")\n"},
		// Comparisons.
		{"compare empty", "a.py", "if password == '':\n    pass\n"},
		{"compare None", "a.py", "if password == None:\n    pass\n"},
		{"compare null", "a.js", "if (password === 'null') {}\n"},
		{"compare short", "a.js", "if (password === 'x') {}\n"},
		{"compare identifier", "a.py", "if password == confirm_password:\n    pass\n"},
		{"compare other name", "a.js", "if (type === 'password') {}\n"},
		{"not equal", "a.js", "if (password !== 'admin') {}\n"},
		{"java equals identifier", "A.java", "if (password.equals(confirmPassword)) {}\n"},
		{"java equals empty", "A.java", "if (password.equals(\"\")) {}\n"},
		// Not in the dictionary: the secrets analyzer's claim.
		{"strong literal", "a.py", "password = 'x8#KqLw2pZ9vTn4'\n"},
		{"strong yaml", "a.yml", "password: Zr7!x2Qm9wLk\n"},
		{"strong env", ".env", "DB_PASS=Zr7!x2Qm9wLk\n"},
		{"different from user", "a.py", "user = 'bob'\npassword = 'carol'\n"},
		{"user far away", "a.py", "user = 'bobby'\nx = 1\ny = 2\npassword = 'bobby'\n"},
		// Dictionary values under a non-credential name.
		{"api key", "a.py", "api_key = 'admin'\n"},
		{"username", "a.py", "username = 'admin'\n"},
		{"role", "a.py", "role = 'admin'\n"},
		{"description of password", "a.py", "password_description = 'admin'\n"},
	} {
		if got := credLines(c.path, c.src); len(got) != 0 {
			t.Errorf("%s: reported lines %v", c.name, got)
		}
	}
}

// The finding names the setting, never the value.
func TestDefaultCredentialMessageOmitsTheValue(t *testing.T) {
	fs := scanDefaultCredFile("a.py", []byte("db_password = 'qwerty'\n"))
	if len(fs) != 1 {
		t.Fatalf("findings = %d, want 1", len(fs))
	}
	if strings.Contains(fs[0].Message, "qwerty") || fs[0].Metadata["cwe"] != "CWE-798" {
		t.Errorf("message %q, metadata %v", fs[0].Message, fs[0].Metadata)
	}
}

func TestDefaultCredentialOneFindingPerLine(t *testing.T) {
	got := credLines("a.py", "connect(password='admin', passwd='root')\n")
	if !slices.Equal(got, []int{1}) {
		t.Errorf("lines = %v, want [1]", got)
	}
}

// ScanFile (code files) and ScanArtifacts (config files too) both carry the rule.
func TestDefaultCredentialWiring(t *testing.T) {
	if !rulesIn("U.java", lexctx.LangJava, "private String defPwd = \"123456\";\n")[RuleDefaultCredential] {
		t.Error("ScanFile does not report APPCFG-011")
	}
	dir := t.TempDir()
	files := map[string]string{
		".env":                   "DB_PASS=secret\n",
		"deploy/run.sh":          "export DB_PASS=secret\n",
		"app.py":                 "password = 'admin'\n",
		"values.yaml":            "password: x8#KqLw2pZ\n",
		"tests/conf.py":          "password = 'admin'\n",
		"Dockerfile":             "ENV POSTGRES_PASSWORD=postgres\n",
		"src/application.yml":    "spring:\n  datasource:\n    password: root\n",
		"config/settings.tfvars": "db_password = \"admin\"\n",
	}
	var arts []discovery.Artifact
	for rel, body := range files {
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
	got := map[string]bool{}
	for _, f := range fs.Findings() {
		if f.RuleID == RuleDefaultCredential {
			got[f.Location.FilePath] = true
		}
	}
	for _, want := range []string{".env", "deploy/run.sh", "app.py", "Dockerfile", "src/application.yml", "config/settings.tfvars"} {
		if !got[want] {
			t.Errorf("%s: not reported", want)
		}
	}
	for _, not := range []string{"values.yaml", "tests/conf.py"} {
		if got[not] {
			t.Errorf("%s: reported", not)
		}
	}
}
