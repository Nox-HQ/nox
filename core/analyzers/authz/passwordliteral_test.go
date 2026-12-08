package authz

import (
	"strings"
	"testing"

	"github.com/nox-hq/nox/core/lexctx"
)

func TestPasswordLiteralReportsAHasherOfALiteral(t *testing.T) {
	cases := []struct {
		name, path string
		lang       lexctx.Lang
		src        string
		line       int
	}{
		{"bcrypt.hash", "backend/src/seed.ts", lexctx.LangJavaScript,
			"async function main() {\n  const passwordHash = await bcrypt.hash('password123', 10);\n}\n", 2},
		{"bcrypt.hashSync", "src/seeds/seed.ts", lexctx.LangJavaScript,
			"const HASH = bcrypt.hashSync(\"password123\", 10);\n", 1},
		{"bare hashSync", "backend/src/seed.ts", lexctx.LangJavaScript,
			"import { hashSync } from 'bcryptjs';\nconst h = hashSync('password123', 12);\n", 2},
		{"app helper", "src/db/seed.ts", lexctx.LangJavaScript,
			"const pw = await hashPassword(\"Password123!\");\n", 1},
		{"argon2", "server/bootstrap.ts", lexctx.LangJavaScript,
			"const h = await argon2.hash(`Admin!2026`);\n", 1},
		{"csv import default", "backend/src/routes/imports.ts", lexctx.LangJavaScript,
			"router.post('/import', async (req, res) => {\n  const passwordHash = await bcrypt.hash(\"Welcome123!\", 12);\n});\n", 2},
		{"python hashpw bytes", "db_seed.py", lexctx.LangPython,
			"user = User('user@evfa.com', hashpw(b'user', gensalt()).decode())\n", 1},
		{"python multi-line", "db_seed.py", lexctx.LangPython,
			"admin = User('admin@evfa.com',\n             hashpw(b'admin', gensalt()).decode(), True)\n", 2},
		{"passlib", "bad/db.py", lexctx.LangPython,
			"users = [\n    ('admin', pbkdf2_sha256.encrypt('123456')),\n]\n", 2},
		{"django set_password", "operations/views.py", lexctx.LangPython,
			"def invite(request):\n    user.set_password(\"DemoPass123!\")\n    user.save()\n", 2},
		{"django make_password", "app/management/commands/seed.py", lexctx.LangPython,
			"u = User(username='admin', password=make_password('admin'))\n", 1},
		{"fastapi helper", "backend/seed.py", lexctx.LangPython,
			"admin = User(email='a@b.c', password_hash=get_password_hash(\"Admin123!\"))\n", 1},
		{"spring encoder", "src/main/java/com/x/DataInitializer.java", lexctx.LangJava,
			"class D {\n  void run() {\n    u.setPasswordHash(passwordEncoder.encode(\"Records#2024\"));\n  }\n}\n", 3},
		{"plain encoder", "src/main/java/com/x/SeedData.java", lexctx.LangJava,
			"String hash = encoder.encode(\"Lexbridge!2026\");\n", 1},
		{"named credential encoder", "src/main/java/com/x/Startup.java", lexctx.LangJava,
			"account.setPasswordHash(credentialEncoder.encode(\"Meridian!1\"));\n", 1},
		{"new encoder", "src/main/kotlin/x/Boot.kt", lexctx.LangKotlin,
			"val h = BCryptPasswordEncoder().encode(\"x\")\nval g = new BCryptPasswordEncoder(12).encode(\"admin\")\n", 2},
		{"jbcrypt", "src/main/java/x/Ops.java", lexctx.LangJava,
			"UserAccount op = new UserAccount(\"d@x\", BCrypt.hashpw(\"Harbour!1\", BCrypt.gensalt()));\n", 1},
		{"php password_hash", "database/seeders/AdminSeeder.php", lexctx.LangPHP,
			"<?php\n$hash = password_hash('secret', PASSWORD_DEFAULT);\n", 2},
		{"laravel Hash::make", "database/seeders/UserSeeder.php", lexctx.LangPHP,
			"<?php\nUser::create(['password' => Hash::make('password')]);\n", 2},
		{"laravel bcrypt()", "app/Console/Commands/MakeAdmin.php", lexctx.LangPHP,
			"<?php\n$u->password = bcrypt('admin123');\n", 2},
		{"ruby bcrypt", "db/seeds.rb", lexctx.LangRuby,
			"admin = User.new(password_digest: BCrypt::Password.create('admin123'))\n", 1},
		{"csharp identity", "Data/SeedData.cs", lexctx.LangCSharp,
			"admin.PasswordHash = hasher.HashPassword(admin, \"Admin123!\");\n", 1},
		{"csharp bcrypt.net", "Data/Seed.cs", lexctx.LangCSharp,
			"var h = BCrypt.Net.BCrypt.HashPassword(\"Admin123!\");\n", 1},
		{"go bcrypt", "cmd/seed/main.go", lexctx.LangGo,
			"package main\n\nfunc seed() {\n\th, _ := bcrypt.GenerateFromPassword([]byte(\"admin123\"), bcrypt.DefaultCost)\n\t_ = h\n}\n", 4},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := scanPasswordLiteral(c.path, c.lang, []byte(c.src))
			if len(got) != 1 {
				t.Fatalf("got %d findings, want 1: %+v", len(got), got)
			}
			f := got[0]
			if f.RuleID != HasherLiteralRuleID || f.Location.StartLine != c.line || f.Metadata["cwe"] != "CWE-798" {
				t.Fatalf("got %s line %d %v, want line %d", f.RuleID, f.Location.StartLine, f.Metadata, c.line)
			}
		})
	}
}

// The literal is a password: it never appears in the message or metadata.
func TestPasswordLiteralNeverRepeatsThePassword(t *testing.T) {
	got := scanPasswordLiteral("seed.ts", lexctx.LangJavaScript, []byte("const h = await bcrypt.hash('Sup3rS3cret!', 10);\n"))
	if len(got) != 1 {
		t.Fatalf("got %d findings", len(got))
	}
	if strings.Contains(got[0].Message, "Sup3rS3cret") {
		t.Fatalf("message repeats the password: %s", got[0].Message)
	}
	for k, v := range got[0].Metadata {
		if strings.Contains(v, "Sup3rS3cret") {
			t.Fatalf("metadata %s repeats the password", k)
		}
	}
	if got[0].Metadata["hasher"] != "bcrypt.hash" {
		t.Fatalf("hasher = %q", got[0].Metadata["hasher"])
	}
}

func TestPasswordLiteralCounterexamples(t *testing.T) {
	cases := []struct {
		name, path string
		lang       lexctx.Lang
		src        string
	}{
		{"hash of user input", "src/auth.ts", lexctx.LangJavaScript,
			"const h = await bcrypt.hash(req.body.password, 10);\n"},
		{"literal joined to a variable", "src/reset.java", lexctx.LangJava,
			"return passwordEncoder.encode(\"unusable:\" + seed);\n"},
		{"template with interpolation", "src/a.ts", lexctx.LangJavaScript,
			"const h = await bcrypt.hash(`${prefix}x`, 10);\n"},
		{"empty literal", "src/a.ts", lexctx.LangJavaScript,
			"const h = await bcrypt.hash('', 10);\n"},
		{"timing decoy", "src/auth/login.ts", lexctx.LangJavaScript,
			"const DUMMY_HASH = bcrypt.hashSync('not-a-real-password', 10);\n"},
		{"timing decoy python", "app/auth.py", lexctx.LangPython,
			"_fake_hash = make_password('unused')  # compare when the user does not exist\n"},
		{"url encoder", "src/main/java/x/Url.java", lexctx.LangJava,
			"String q = URLEncoder.encode(\"a b\", \"UTF-8\");\n"},
		{"base64 encoder", "src/main/java/x/B.java", lexctx.LangJava,
			"byte[] b = Base64.getEncoder().encode(\"abc\".getBytes());\nString s = encoder.encodeToString(\"x\");\n"},
		{"comment", "src/seed.ts", lexctx.LangJavaScript,
			"// const h = await bcrypt.hash('password123', 10);\nconst h = await bcrypt.hash(process.env.SEED_PASSWORD, 10);\n"},
		{"docstring", "app/util.py", lexctx.LangPython,
			"def hash_it(pw):\n    \"\"\"Usage: make_password('secret')\"\"\"\n    return make_password(pw)\n"},
		{"string message", "src/help.ts", lexctx.LangJavaScript,
			"console.log(\"call bcrypt.hash('x', 10) to hash\");\n"},
		{"compare is not a hash", "src/auth.ts", lexctx.LangJavaScript,
			"const ok = await bcrypt.compare('password123', user.hash);\n"},
		{"method that merely ends in bcrypt", "src/a.php", lexctx.LangPHP,
			"<?php\n$x = $this->bcrypt('x');\n$y = Foo::bcrypt('y');\n"},
		{"test file", "src/auth/login.test.ts", lexctx.LangJavaScript,
			"const h = await bcrypt.hash('password123', 10);\n"},
		{"test helper dir", "src/sentry/testutils/factories.py", lexctx.LangPython,
			"user.set_password(\"admin\")\n"},
		{"laravel factory", "database/factories/UserFactory.php", lexctx.LangPHP,
			"<?php\nreturn ['password' => Hash::make('password')];\n"},
		{"factory_boy", "app/factories.py", lexctx.LangPython,
			"password = factory.LazyFunction(lambda: make_password('pw'))\n"},
		{"fixtures", "fixtures/users.ts", lexctx.LangJavaScript,
			"export const h = bcrypt.hashSync('pw', 10);\n"},
		{"docs", "docs/quickstart.ts", lexctx.LangJavaScript,
			"const h = bcrypt.hashSync('pw', 10);\n"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := scanPasswordLiteral(c.path, c.lang, []byte(c.src)); len(got) != 0 {
				t.Fatalf("got %d findings, want none: %+v", len(got), got)
			}
		})
	}
}

// Two hashers on one line are one finding; two lines are two.
func TestPasswordLiteralOnePerLine(t *testing.T) {
	src := "const a = [bcrypt.hashSync('a1', 10), bcrypt.hashSync('b2', 10)];\nconst c = bcrypt.hashSync('c3', 10);\n"
	if got := scanPasswordLiteral("seed.ts", lexctx.LangJavaScript, []byte(src)); len(got) != 2 {
		t.Fatalf("got %d findings, want 2", len(got))
	}
}

func TestPasswordLiteralRuleIsRegistered(t *testing.T) {
	r, ok := NewAnalyzer().Rules().ByID(HasherLiteralRuleID)
	if !ok || r.Metadata["cwe"] != "CWE-798" {
		t.Fatalf("AUTHN-007 not registered with CWE-798: %+v", r)
	}
}
