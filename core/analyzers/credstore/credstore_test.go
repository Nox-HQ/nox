package credstore

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"sort"
	"strconv"
	"testing"

	"github.com/nox-hq/nox/core/discovery"
	"github.com/nox-hq/nox/core/srcfile"
)

// scan runs the rule over an in-memory repository and returns "path:line:name"
// for each finding.
func scan(t *testing.T, repo map[string]string) []string {
	t.Helper()
	var files []*file
	for p, c := range repo {
		if f := readable(p, []byte(c)); f != nil {
			files = append(files, f)
		}
	}
	sort.Slice(files, func(i, j int) bool { return files[i].path < files[j].path })
	var out []string
	for _, f := range Scan(files) {
		out = append(out, f.Location.FilePath+":"+strconv.Itoa(f.Location.StartLine)+":"+f.Metadata["name"])
	}
	return out
}

func TestCredentialColumns(t *testing.T) {
	for _, c := range []struct {
		name string
		repo map[string]string
		want []string
	}{
		// --- a password column in a repository that hashes no password ---
		{"sqlalchemy password", map[string]string{"app/models.py": `from app import db

class User(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    password = db.Column(db.String(128))
`}, []string{"app/models.py:5:password"}},
		{"django model password", map[string]string{"shop/models.py": `from django.db import models

class Member(models.Model):
    username = models.CharField(max_length=40)
    passwd = models.CharField(max_length=200)
`}, []string{"shop/models.py:5:passwd"}},
		{"jpa entity password", map[string]string{"src/main/java/a/User.java": `package a;

@Entity
public class User {
    @Id
    @GeneratedValue
    private Long id;

    @Column(nullable = false)
    private String password;
}
`}, []string{"src/main/java/a/User.java:10:password"}},
		{"kotlin entity constructor property", map[string]string{"src/main/kotlin/a/User.kt": `package a

@Entity
class User(@Id val id: Long, val password: String)
`}, []string{"src/main/kotlin/a/User.kt:4:password"}},
		{"typeorm column", map[string]string{"src/entities/user.entity.ts": `@Entity()
export class User {
  @Column()
  email: string;

  @Column({ nullable: false })
  password!: string;
}
`}, []string{"src/entities/user.entity.ts:7:password"}},
		{"mongoose schema", map[string]string{"models/user.js": `const mongoose = require('mongoose');
const UserSchema = new mongoose.Schema({
  username: String,
  password: { type: String, required: true },
});
`}, []string{"models/user.js:4:password"}},
		{"sequelize attribute", map[string]string{"models/user.js": `module.exports = (sequelize, DataTypes) => sequelize.define('User', {
  password: { type: DataTypes.STRING, allowNull: false },
});
`}, []string{"models/user.js:2:password"}},
		{"prisma model", map[string]string{"prisma/schema.prisma": `model User {
  id       Int    @id @default(autoincrement())
  password String
}
`}, []string{"prisma/schema.prisma:3:password"}},
		{"gorm struct", map[string]string{"internal/store/user.go": "package store\n\ntype User struct {\n\tID       uint   `gorm:\"primaryKey\"`\n\tPassword string `gorm:\"not null\"`\n}\n"},
			[]string{"internal/store/user.go:5:Password"}},
		{"ef core entity in a DbSet", map[string]string{
			"Data/AppDb.cs":     "public class AppDb : DbContext {\n    public DbSet<Account> Accounts { get; set; }\n}\n",
			"Models/Account.cs": "public class Account {\n    public int Id { get; set; }\n    public string Password { get; set; }\n}\n",
		}, []string{"Models/Account.cs:3:Password"}},
		{"doctrine column", map[string]string{"src/Entity/User.php": `<?php
class User {
    #[ORM\Column(length: 255)]
    private ?string $password = null;
}
`}, []string{"src/Entity/User.php:4:password"}},
		{"laravel migration", map[string]string{"database/migrations/2024_create_users.php": `<?php
Schema::create('users', function (Blueprint $table) {
    $table->string('password');
});
`}, []string{"database/migrations/2024_create_users.php:3:password"}},
		{"rails migration", map[string]string{"db/migrate/001_create_users.rb": `class CreateUsers < ActiveRecord::Migration[7.0]
  def change
    create_table :users do |t|
      t.string :password
    end
  end
end
`}, []string{"db/migrate/001_create_users.rb:4:password"}},
		{"create table in a python string", map[string]string{"server.py": `import sqlite3
c = sqlite3.connect("app.db")
c.execute("""CREATE TABLE users (
    id INTEGER PRIMARY KEY,
    password TEXT
)""")
`}, []string{"server.py:5:password"}},
		{"sql file", map[string]string{"db/schema.sql": "CREATE TABLE users (\n  id serial PRIMARY KEY,\n  password varchar(64) NOT NULL\n);\n"},
			[]string{"db/schema.sql:3:password"}},

		// --- other credentials, neither hashed nor encrypted ---
		{"reset token entity", map[string]string{"src/main/java/a/PasswordResetToken.java": `package a;

@Entity
public class PasswordResetToken {
    @Column(nullable = false, unique = true)
    private String token;
}
`}, []string{"src/main/java/a/PasswordResetToken.java:6:token"}},
		{"webhook secret", map[string]string{"hooks/models.py": `from django.db import models

class WebhookEndpoint(models.Model):
    url = models.URLField()
    secret = models.CharField(max_length=64)
`}, []string{"hooks/models.py:5:secret"}},
		{"api key column", map[string]string{"db/migrations/001.sql": "CREATE TABLE integrations (\n  id uuid PRIMARY KEY,\n  api_key text NOT NULL\n);\n"},
			[]string{"db/migrations/001.sql:3:api_key"}},
		{"invite code by table", map[string]string{"db/001.sql": "CREATE TABLE invitations (\n  email text,\n  code varchar(32) NOT NULL UNIQUE\n);\n"},
			[]string{"db/001.sql:3:code"}},
		{"alter table adds a totp secret", map[string]string{"db/002.sql": "ALTER TABLE users ADD COLUMN totp_secret text;\n"},
			[]string{"db/002.sql:1:totp_secret"}},
		{"smtp password is a stored secret even where user passwords are hashed", map[string]string{
			"app/auth.py":   "from werkzeug.security import generate_password_hash\n",
			"app/models.py": "class MailSettings(db.Model):\n    smtp_password = db.Column(db.String(200))\n",
		}, []string{"app/models.py:2:smtp_password"}},
		{"two credentials on one line are one finding", map[string]string{"src/main/java/a/Webhook.java": `@Entity
public class Webhook {
    @Column public String apiKey; @Column public String secret;
}
`}, []string{"src/main/java/a/Webhook.java:3:apiKey"}},
		{"hash in another class does not clear this one", map[string]string{"portal/models.py": `import hashlib
from django.db import models

class ApiKey(models.Model):
    token_hash = models.CharField(max_length=128)

    @staticmethod
    def hash_token(token):
        return hashlib.sha256(token.encode()).hexdigest()


class WebhookEndpoint(models.Model):
    secret = models.CharField(max_length=64)
`}, []string{"portal/models.py:13:secret"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			if got := scan(t, c.repo); !reflect.DeepEqual(got, c.want) {
				t.Errorf("got %v, want %v", got, c.want)
			}
		})
	}
}

// Each case removes the finding a positive case above makes; together they
// cover every condition the rule checks.
func TestEachGuardClearsTheColumn(t *testing.T) {
	plainUser := "from app import db\n\nclass User(db.Model):\n    password = db.Column(db.String(128))\n"
	for _, c := range []struct {
		name string
		repo map[string]string
	}{
		{"a password hasher elsewhere in the repository", map[string]string{"app/models.py": plainUser,
			"app/auth.py": "from werkzeug.security import generate_password_hash\n"}},
		{"bcrypt", map[string]string{"app/models.py": plainUser, "app/auth.py": "import bcrypt\nh = bcrypt.hashpw(pw, bcrypt.gensalt())\n"}},
		{"a digest of a password-named value", map[string]string{"app/models.py": plainUser,
			"app/auth.py": "import hashlib\nh = hashlib.md5(password.encode()).hexdigest()\n"}},
		{"spring password encoder", map[string]string{"app/models.py": plainUser,
			"src/main/java/a/Cfg.java": "class Cfg { PasswordEncoder enc() { return new BCryptPasswordEncoder(); } }\n"}},
		{"django user model", map[string]string{"app/models.py": plainUser,
			"accounts/models.py": "from django.contrib.auth.models import AbstractUser\nclass User(AbstractUser):\n    pass\n"}},
		{"name says hash", map[string]string{"app/models.py": "class User(db.Model):\n    password_hash = db.Column(db.String(128))\n"}},
		{"name says digest", map[string]string{"app/models.py": "class ResetToken(db.Model):\n    token_digest = db.Column(db.String(64))\n"}},
		{"name is a property of the credential", map[string]string{"app/models.py": "class User(db.Model):\n    password_changed_at = db.Column(db.String(30))\n    reset_token_expires = db.Column(db.String(30))\n"}},
		{"name is a prefix of the key", map[string]string{"db/1.sql": "CREATE TABLE api_keys (\n  api_key_prefix text\n);\n"}},
		{"not a column type", map[string]string{"app/models.py": "class User(db.Model):\n    password = db.Column(db.Boolean)\n"}},
		{"a forms field", map[string]string{"app/forms.py": "from django import forms\nclass Login(forms.Form):\n    password = forms.CharField()\n"}},
		{"a wtforms field", map[string]string{"app/forms.py": "from wtforms import StringField\nclass Reg(Form):\n    registration_code = StringField('Code')\n"}},
		{"a request dto", map[string]string{"src/main/java/a/LoginRequest.java": "package a;\npublic class LoginRequest {\n    private String password;\n}\n"}},
		{"a transient field", map[string]string{"src/main/java/a/User.java": "@Entity\npublic class User {\n    @Transient\n    private String password;\n}\n"}},
		{"a local variable in an entity method", map[string]string{"src/main/java/a/ApiKey.java": `@Entity
public class ApiKey {
    @Column private String label;
    public static ApiKey issue() {
        String key = random();
        return new ApiKey();
    }
}
`}},
		{"a json-tagged go struct", map[string]string{"api/dto.go": "package api\n\ntype Login struct {\n\tPassword string `json:\"password\"`\n}\n"}},
		{"a c# class in no DbSet", map[string]string{"Models/LoginModel.cs": "public class LoginModel {\n    public string Password { get; set; }\n}\n"}},
		{"an encrypting converter on the entity", map[string]string{"src/main/java/a/Webhook.java": `@Entity
public class Webhook {
    @Convert(converter = SecretConverter.class)
    private String secret;
}
`}},
		{"a hashing helper in the class", map[string]string{"src/main/java/a/PasswordResetToken.java": `@Entity
public class PasswordResetToken {
    private String token;
    public void setRaw(String raw) { this.token = DigestUtils.sha256Hex(raw); }
}
`}},
		{"the value is digested elsewhere", map[string]string{
			"src/main/java/a/PasswordResetToken.java": "@Entity\npublic class PasswordResetToken {\n    private String token;\n}\n",
			"src/main/java/a/ResetService.java":       "class ResetService { void issue(PasswordResetToken t, String raw) { t.setToken(sha256(raw)); } }\n",
		}},
		{"the column comment says encrypted", map[string]string{"db/1.sql": "CREATE TABLE oauth (\n  client_secret text NOT NULL -- encrypted by the app\n);\n"}},
		{"the comment above the table says sealed", map[string]string{"db/1.sql": "-- the TOTP secret is sealed by the application before it is stored\nALTER TABLE users ADD COLUMN totp_secret text;\n"}},
		{"devise digests its tokens", map[string]string{
			"app/models/user.rb":       "class User < ApplicationRecord\n  devise :database_authenticatable, :recoverable\nend\n",
			"db/migrate/001_devise.rb": "create_table :users do |t|\n  t.string :reset_password_token\nend\n",
		}},
		{"laravel hashes reset tokens", map[string]string{
			"app/Models/User.php":                 "<?php\nuse Illuminate\\Foundation\\Auth\\User as Authenticatable;\n",
			"database/migrations/0001_resets.php": "<?php\nSchema::create('password_resets', function (Blueprint $table) {\n    $table->string('token');\n});\n",
		}},
		{"a bare token outside a token model", map[string]string{"app/models.py": "class Device(db.Model):\n    token = db.Column(db.String(64))\n"}},
		{"a bare key in a settings table", map[string]string{"db/1.sql": "CREATE TABLE settings (\n  key varchar(64),\n  value text\n);\n"}},
		{"a signing key is the public half", map[string]string{"db/1.sql": "CREATE TABLE members (\n  public_key text,\n  signing_key text\n);\n"}},
		{"a sql dump", map[string]string{"devdata/keycloak.sql": "--\n-- PostgreSQL database dump\n--\nCREATE TABLE client (\n  secret varchar(255)\n);\n"}},
		{"a test file", map[string]string{"tests/test_models.py": plainUser}},
		{"a test-named file outside a test directory", map[string]string{"app/test_models.py": plainUser}},
		{"a typeorm column that is not text", map[string]string{"src/hook.entity.ts": "@Entity()\nexport class Hook {\n  @Column({ type: 'boolean' })\n  secret: boolean;\n}\n"}},
		{"vue props are not a schema", map[string]string{"src/components/Login.js": "export default {\n  props: { password: String },\n};\n"}},
		{"a class that hashes another value", map[string]string{"src/main/java/a/PasswordResetToken.java": `@Entity
public class PasswordResetToken {
    private String token;
    private String ipFingerprint;
    public void remember(String ip) { this.ipFingerprint = DigestUtils.sha256Hex(ip); }
}
`}},
		{"the comment above the table says encrypted", map[string]string{"db/1.sql": "-- secrets in this table are encrypted by the application\nCREATE TABLE oauth (\n  id uuid,\n  client_secret text\n);\n"}},
		{"an example", map[string]string{"examples/app/models.py": plainUser}},
		{"documentation", map[string]string{"01-docs/sql/schema.sql": "CREATE TABLE users (\n  password varchar(64)\n);\n"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			if got := scan(t, c.repo); len(got) != 0 {
				t.Errorf("want no finding, got %v", got)
			}
		})
	}
}

func TestClassify(t *testing.T) {
	for _, c := range []struct{ name, owner, want string }{
		{"password", "", "password"},
		{"userPassword", "", "password"},
		{"PASSWORD", "", "password"},
		{"smtp_password", "", "stored password"},
		{"passwordResetToken", "", "token"},
		{"invite_code", "", "token"},
		{"emailVerificationCode", "", "token"},
		{"token", "ApiToken", "token"},
		{"token", "Session", ""},
		{"apiKey", "", "API key"},
		{"APIKey", "", "API key"},
		{"key", "ApiKey", "API key"},
		{"client_secret", "", "secret"},
		{"totp_seed", "", "secret"},
		{"secret_question", "", ""},
		{"is_secret", "", ""},
		{"password_confirmation", "", ""},
		{"pass", "", "password"},
		{"bypass", "", ""},
		{"compass", "", ""},
		{"boarding_pass", "", ""},
	} {
		if got := classify(c.name, c.owner); got != c.want {
			t.Errorf("classify(%q, %q) = %q, want %q", c.name, c.owner, got, c.want)
		}
	}
}

func TestScanArtifactsReadsTheRepository(t *testing.T) {
	dir := t.TempDir()
	write := func(rel, body string) discovery.Artifact {
		p := filepath.Join(dir, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return discovery.Artifact{Path: rel, AbsPath: p}
	}
	model := write("app/models.py", "class User(db.Model):\n    password = db.Column(db.String(128))\n")
	gen := write("app/gen_models.py", "# Code generated by sqlacodegen. DO NOT EDIT.\nclass Admin(db.Model):\n    password = db.Column(db.String(128))\n")
	fs, err := NewAnalyzer().ScanArtifacts(context.Background(), []discovery.Artifact{model, gen})
	if err != nil {
		t.Fatal(err)
	}
	got := fs.Findings()
	if len(got) != 1 || got[0].Location.FilePath != "app/models.py" || got[0].Metadata["cwe"] != "CWE-256" || got[0].RuleID != RuleID {
		t.Fatalf("want one CWE-256 finding in app/models.py, got %+v", got)
	}

	hasher := write("app/auth.py", "from werkzeug.security import generate_password_hash\n")
	fs, err = NewAnalyzer().ScanArtifacts(context.Background(), []discovery.Artifact{model, hasher})
	if err != nil {
		t.Fatal(err)
	}
	if n := len(fs.Findings()); n != 0 {
		t.Fatalf("a hasher in another file of the repository clears the column; got %d findings", n)
	}
}

// A file the rule turns down must not stay in memory while the others are
// read: 40 dumps of 2 MB each would otherwise all be there at once.
func TestCollectLetsRejectedFilesGo(t *testing.T) {
	const size = 2 << 20
	dir := t.TempDir()
	dump := append([]byte("-- MySQL dump 10.13\n-- mysqldump\n"), bytes.Repeat([]byte("select 1;\n"), size/10)...)
	arts := []discovery.Artifact{{Path: "app/schema.sql", AbsPath: filepath.Join(dir, "schema.sql")}}
	if err := os.WriteFile(arts[0].AbsPath, []byte("create table users (id int, password text);\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	abs := filepath.Join(dir, "dump.sql")
	if err := os.WriteFile(abs, dump, 0o600); err != nil {
		t.Fatal(err)
	}
	for i := range 40 {
		arts = append(arts, discovery.Artifact{Path: "db/" + strconv.Itoa(i) + ".sql", AbsPath: abs})
	}
	inUse := func() int64 {
		var m runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&m)
		return int64(m.HeapAlloc)
	}
	var reader srcfile.Reader
	defer reader.Close()
	before := inUse()
	files, err := collect(context.Background(), arts, &reader)
	if err != nil || len(files) != 1 {
		t.Fatalf("files = %d, %v; want the schema alone", len(files), err)
	}
	if grown := inUse() - before; grown > 5*size {
		t.Errorf("%d MB still in use after 40 rejected files of 2 MB", grown>>20)
	}
	runtime.KeepAlive(files)
}
