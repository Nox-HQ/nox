package appconfig

import (
	"slices"
	"strings"
	"testing"

	"github.com/nox-hq/nox/core/lexctx"
)

// An environment lookup for a credential with a literal default runs with that
// literal wherever the variable is unset. Values below are fixed fixtures, not
// credentials.
func TestSecretFallbackCode(t *testing.T) {
	jsL, pyL, javaL, ktL := lexctx.LangJavaScript, lexctx.LangPython, lexctx.LangJava, lexctx.LangKotlin
	goL, rbL, phpL, csL := lexctx.LangGo, lexctx.LangRuby, lexctx.LangPHP, lexctx.LangCSharp
	for _, c := range []struct {
		name, path string
		lang       lexctx.Lang
		src        string
		want       []int
	}{
		{"JS ||", "server/routes/integration.ts", jsL, "const KEY = process.env.INTEGRATION_API_KEY || 'fixture-key';\n", []int{1}},
		{"JS ??", "src/lib/integrations.ts", jsL, "export const k = process.env.DISTRICT_SYNC_API_KEY ?? \"fixture-key\";\n", []int{1}},
		{"JS bracket", "src/db.js", jsL, "password: process.env['DB_PASSWORD'] || 'fixture-pw',\n", []int{1}},
		{"JS name ending in KEY", "src/pricing.ts", jsL, "const K = process.env.PRICING_FEED_KEY || `fixture`;\n", []int{1}},
		{"JS import.meta", "src/api.ts", jsL, "const t = import.meta.env.VITE_API_TOKEN ?? 'fixture-token'\n", []int{1}},
		{"Python getenv", "app/db.py", pyL, "PASSWORD = os.getenv(\"DB_PASSWORD\", \"fixture-pw\")\n", []int{1}},
		{"Python environ.get", "app/db.py", pyL, "token = os.environ.get('PARTNER_TOKEN', 'fixture')\n", []int{1}},
		{"Python django-environ", "app/settings.py", pyL, "API_KEY = env.str('VENDOR_API_KEY', default='fixture')\n", []int{1}},
		{"Java getOrDefault", "src/main/java/a/Tokens.java", javaL, "String s = System.getenv().getOrDefault(\"CLINIC_TOKEN_SECRET\", \"fixture-secret\");\n", []int{1}},
		{"Java Optional", "src/main/java/a/Db.java", javaL, "String p = Optional.ofNullable(System.getenv(\"DB_PASSWORD\")).orElse(\"fixture\");\n", []int{1}},
		{"Java helper", "src/main/java/a/Migrate.java", javaL, "String pw = env(\"DB_PASSWORD\", \"fixture\");\n", []int{1}},
		{"Kotlin elvis", "src/main/kotlin/a/Db.kt", ktL, "val pw = System.getenv(\"DB_PASSWORD\") ?: \"fixture\"\n", []int{1}},
		{"Go cmp.Or", "internal/cfg/cfg.go", goL, "tok := cmp.Or(os.Getenv(\"API_TOKEN\"), \"fixture-token\")\n", []int{1}},
		{"Go helper", "internal/cfg/cfg.go", goL, "pw := getEnv(\"DB_PASSWORD\", \"fixture\")\n", []int{1}},
		{"Ruby fetch", "config/initializers/vendor.rb", rbL, "KEY = ENV.fetch(\"VENDOR_API_KEY\", \"fixture\")\n", []int{1}},
		{"Ruby ||", "config/initializers/vendor.rb", rbL, "KEY = ENV['VENDOR_API_KEY'] || 'fixture'\n", []int{1}},
		{"PHP getenv", "config/db.php", phpL, "<?php\n$pw = getenv('DB_PASSWORD') ?: 'fixture';\n", []int{2}},
		{"PHP Laravel env", "config/services.php", phpL, "<?php\n'key' => env('STRIPE_SECRET', 'fixture'),\n", []int{2}},
		{"PHP $_ENV", "config/db.php", phpL, "<?php\n$pw = $_ENV['DB_PASSWORD'] ?? 'fixture';\n", []int{2}},
		{"C#", "Startup.cs", csL, "var key = Environment.GetEnvironmentVariable(\"API_KEY\") ?? \"fixture\";\n", []int{1}},
		{"one finding per line", "src/a.ts", jsL, "const a = process.env.A_TOKEN || 'x', b = process.env.B_TOKEN || 'y';\n", []int{1}},

		// Not reported.
		{"no default", "src/a.ts", jsL, "const k = process.env.API_KEY;\n", nil},
		{"empty default", "src/a.ts", jsL, "const k = process.env.API_KEY || '';\n", nil},
		{"default is another variable's name", "app/a.py", pyL, "k = os.getenv('API_KEY', 'LEGACY_API_KEY')\n", nil},
		{"default is a placeholder", "src/a.ts", jsL, "const k = process.env.API_KEY || '<your-api-key>';\n", nil},
		{"default is a reference", "src/a.ts", jsL, "const k = process.env.API_KEY || `${base}-key`;\n", nil},
		{"default interpolates", "src/main/kotlin/a/Db.kt", ktL, "val pw = System.getenv(\"DB_PASSWORD\") ?: \"${defaults.pw}\"\n", nil},
		{"default is a template", "app/a.py", pyL, "k = os.getenv('API_KEY', '{{ api_key }}')\n", nil},
		{"default is an expression", "src/a.ts", jsL, "const k = process.env.API_KEY || readKey();\n", nil},
		{"a setting about a credential", "src/a.ts", jsL,
			"const f = process.env.DB_PASSWORD_FILE || '/run/secrets/db';\nconst h = process.env.API_KEY_HEADER || 'x-api-key';\nconst t = process.env.TOKEN_TTL || '3600';\nconst p = process.env.PUBLIC_KEY || 'fixture';\nconst c = process.env.CACHE_KEY || 'v1';\nconst x = process.env.CSRF_TOKEN_NAME || 'csrf';\n", nil},
		{"not a credential", "src/a.ts", jsL, "const r = process.env.AWS_REGION || 'eu-central-1';\nconst m = process.env.MODE || 'dev';\n", nil},
		{"commented out", "src/a.ts", jsL, "// const k = process.env.API_KEY || 'fixture';\n", nil},
		{"in a string", "src/a.ts", jsL, "const doc = \"process.env.API_KEY || 'fixture'\";\n", nil},
		{"example file", "src/config.example.ts", jsL, "const k = process.env.API_KEY || 'fixture';\n", nil},
		{"JS secret name is APPCFG-006's", "src/a.ts", jsL, "const s = process.env.JWT_SECRET || 'fixture';\n", nil},
		{"Python secret name is APPCFG-006's", "app/settings.py", pyL, "SECRET_KEY = os.getenv('DJANGO_SECRET_KEY', 'fixture')\n", nil},
		{"method named like the helper", "src/a.ts", jsL, "const k = config.env('API_KEY', 'fixture');\n", nil},
	} {
		var got []int
		for _, f := range scanSecretFallbackCode(c.path, c.lang, []byte(c.src)) {
			if f.RuleID != RuleSecretFallback || f.Metadata["cwe"] != "CWE-798" {
				t.Errorf("%s: got %s %s", c.name, f.RuleID, f.Metadata["cwe"])
			}
			got = append(got, f.Location.StartLine)
		}
		if !slices.Equal(got, c.want) {
			t.Errorf("%s: lines %v, want %v", c.name, got, c.want)
		}
	}
}

// The finding names the variable, never the literal it falls back to.
func TestSecretFallbackCodeNeverRepeatsTheValue(t *testing.T) {
	src := "const k = process.env.PARTNER_API_KEY || 'fixture-value-7731';\n"
	fs := scanSecretFallbackCode("src/a.ts", lexctx.LangJavaScript, []byte(src))
	if len(fs) != 1 {
		t.Fatalf("got %d findings", len(fs))
	}
	for k, v := range fs[0].Metadata {
		if strings.Contains(v, "fixture-value-7731") {
			t.Errorf("metadata %s repeats the value", k)
		}
	}
	if strings.Contains(fs[0].Message, "fixture-value-7731") || !strings.Contains(fs[0].Message, "PARTNER_API_KEY") {
		t.Errorf("message %q", fs[0].Message)
	}
}

// Every language the rule covers reaches it through ScanArtifacts' dispatch:
// the source languages through ScanFile, C#, PHP and Ruby through the
// extensions only APPCFG rules for those languages read.
func TestSecretFallbackCodeIsDispatched(t *testing.T) {
	got := ScanFile("src/a.go", lexctx.LangGo, []byte("package a\nvar tok = cmp.Or(os.Getenv(\"API_TOKEN\"), \"fixture\")\n"))
	n := 0
	for _, f := range got {
		if f.RuleID == RuleSecretFallback {
			n++
		}
	}
	if n != 1 {
		t.Errorf("ScanFile: %d APPCFG-007 findings, want 1", n)
	}
	for _, ext := range []string{".cs", ".php", ".rb"} {
		if _, ok := plainHTTPExtraExt[ext]; !ok {
			t.Errorf("%s is not read by the appconfig analyzer", ext)
		}
	}
}
