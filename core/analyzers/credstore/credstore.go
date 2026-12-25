// Package credstore reports a credential kept in a database column as it came
// (CWE-256, plaintext storage of a password).
//
// THE PROPOSITION. CRYPTO-004 claims that a persisted field -- a column of an
// ORM model or entity, or of a table the code creates -- holds
//
//   - a password, in a repository that hashes no password anywhere: no
//     bcrypt, scrypt, Argon2 or PBKDF2, no framework password hasher
//     (make_password, PasswordEncoder, generate_password_hash,
//     password_hash, has_secure_password, Identity's PasswordHasher), no
//     digest applied to a password-named value, and no Django user model,
//     which hashes for you; or
//   - another credential that authenticates whoever holds it -- a password
//     reset, invite, activation or verification token, an API key, a client,
//     signing or webhook secret, a TOTP seed -- in a model whose file neither
//     hashes nor encrypts anything, and that no line in the repository hashes
//     on its way in.
//
// A database dump, a backup, a replica or a read-only SQL injection then hands
// over the credential itself: the password works on this site and, reused, on
// others; the token resets an account; the key calls the API.
//
// WHERE IT IS READ. Declarations, not writes: a SQLAlchemy or Django field, a
// JPA/Hibernate entity field (Java, Kotlin), a TypeORM column, a Mongoose or
// Sequelize schema key, a Prisma model field, a GORM/sqlx/bson-tagged Go struct
// field, an EF Core entity property (a class in a DbSet, or one marked [Table],
// [Key] or [Column]), a Doctrine column or Laravel migration column, an
// ActiveRecord migration column, and a CREATE TABLE column in a .sql file or in
// a string in code. The column is where the value lives; the write that fills
// it is usually one file away.
//
// WHAT IS NOT REPORTED. A field whose name says it holds something else: a
// hash, digest, salt, ciphertext, prefix, last four, hint, expiry, a policy, a
// length, an id (password_hash, tokenDigest, api_key_prefix, reset_token_expires,
// client_secret_encrypted). A password column in a repository that hashes
// passwords somewhere -- the column then holds the hash. A credential column
// in a file that hashes or encrypts (an AttributeConverter, @Convert,
// @ColumnTransformer, EncryptedType, an encrypted cast, encrypts :field), or
// whose value some line in the repository digests (setToken(sha256(raw))).
// Request and response objects, forms and DTOs (no persistence marker). Test,
// fixture, example and documentation files.
package credstore

import (
	"context"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/nox-hq/nox/core/discovery"
	"github.com/nox-hq/nox/core/findings"
	"github.com/nox-hq/nox/core/lexctx"
	"github.com/nox-hq/nox/core/rules"
	"github.com/nox-hq/nox/core/source"
	"github.com/nox-hq/nox/core/srcfile"
)

// RuleID is CRYPTO-004.
const RuleID = "CRYPTO-004"

// Analyzer reports credentials persisted as they came.
type Analyzer struct{}

// NewAnalyzer constructs the analyzer.
func NewAnalyzer() *Analyzer { return &Analyzer{} }

// Rules returns the rule this analyzer can emit, for the rule catalogue.
func (a *Analyzer) Rules() *rules.RuleSet {
	rs := rules.NewRuleSet()
	rs.Add(&rules.Rule{
		ID:      RuleID,
		Version: "1.0",
		Description: "Credential stored in plaintext: a database column holds a password in a repository that hashes no password, or a reset, " +
			"invite or verification token, API key or signing secret that is neither hashed nor encrypted, so a dump, backup or read-only " +
			"injection yields the credential itself (CWE-256)",
		Severity: findings.SeverityHigh,
		// Medium: the column and the absence of hashing are read; that every
		// write path skips hashing is not proven.
		Confidence: findings.ConfidenceMedium,
		Tags:       []string{"credential-storage", "plaintext", "cwe-256", "owasp-a02"},
		Remediation: "Store passwords only as the output of a password hash (Argon2id, scrypt, bcrypt, or PBKDF2 with a high iteration count) " +
			"through the framework's hasher, and compare with its verify function. Store reset, invite and verification tokens and API keys " +
			"as a SHA-256 of the random value and look them up by that digest. A secret the application must read back, such as a webhook " +
			"signing secret, is encrypted at the application layer with a key from a KMS or secret store.",
		References: []string{
			"https://cwe.mitre.org/data/definitions/256.html",
			"https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html",
		},
		Metadata: map[string]string{"cwe": "CWE-256"},
	})
	return rs
}

// kind of source a file is read as.
type kind int

const (
	kNone kind = iota
	kPython
	kJVM // Java, Kotlin
	kJS
	kGo
	kCSharp
	kPHP
	kRuby
	kSQL
	kPrisma
)

func kindOf(path string) (kind, lexctx.Lang) {
	switch strings.ToLower(filepath.Ext(path)) {
	case ".py":
		return kPython, lexctx.LangPython
	case ".java":
		return kJVM, lexctx.LangJava
	case ".kt":
		return kJVM, lexctx.LangKotlin
	case ".js", ".mjs", ".cjs", ".ts", ".mts", ".cts":
		return kJS, lexctx.LangJavaScript
	case ".go":
		return kGo, lexctx.LangGo
	case ".cs":
		return kCSharp, lexctx.LangCSharp
	case ".php":
		return kPHP, lexctx.LangPHP
	case ".rb":
		return kRuby, lexctx.LangRuby
	case ".sql":
		return kSQL, lexctx.LangUnknown
	case ".prisma":
		return kPrisma, lexctx.LangUnknown
	}
	return kNone, lexctx.LangUnknown
}

// skipDirs hold code that is not the application's storage: examples, docs,
// tests and their data.
var skipDirs = map[string]bool{
	"test": true, "tests": true, "testing": true, "testdata": true, "__tests__": true, "spec": true, "e2e": true,
	"fixtures": true, "fixture": true, "devenv": true, "examples": true, "example": true, "docs": true, "doc": true, "mocks": true, "mock": true,
}

func skipPath(path string) bool {
	if source.IsTestPath(path) {
		return true
	}
	segs := strings.Split(strings.ToLower(strings.ReplaceAll(path, "\\", "/")), "/")
	for _, s := range segs[:len(segs)-1] {
		if skipDirs[s] || strings.HasSuffix(s, "-docs") || strings.HasSuffix(s, "_docs") {
			return true
		}
	}
	base := segs[len(segs)-1]
	return strings.HasSuffix(base, ".d.ts") || strings.Contains(base, ".min.")
}

// file is one source file as the rule reads it.
type file struct {
	path string
	kind kind
	raw  []byte
	text string // comments blanked, strings kept
	code string // comments and strings blanked
}

// ScanArtifacts reports credential columns across the repository. Whether
// passwords are hashed is a fact about the whole repository, so every file is
// read before any is judged.
func (a *Analyzer) ScanArtifacts(ctx context.Context, artifacts []discovery.Artifact) (*findings.FindingSet, error) {
	fs := findings.NewFindingSet()
	var reader srcfile.Reader
	defer reader.Close()
	files, err := collect(ctx, artifacts, &reader)
	if err != nil {
		return fs, err
	}
	for _, f := range Scan(files) {
		fs.Add(f)
	}
	return fs, nil
}

// collect reads every file the rule judges. A file it turns down is let go
// when the next one is read, so a repository's bundles and dumps are never in
// memory together.
func collect(ctx context.Context, artifacts []discovery.Artifact, reader *srcfile.Reader) ([]*file, error) {
	var files []*file
	for _, art := range artifacts {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if k, _ := kindOf(art.Path); k == kNone || skipPath(art.Path) {
			continue
		}
		content, err := reader.Next(art.AbsPath)
		if err != nil {
			continue
		}
		if f := readable(art.Path, content); f != nil {
			reader.Keep()
			files = append(files, f)
		}
	}
	return files, nil
}

// sqlDumpRe marks a database dump: another product's schema exported for a
// fixture or a dev environment, not the application's own tables.
var sqlDumpRe = regexp.MustCompile(`(?i)database dump|mysqldump|dumped from database|pg_dump|navicat|sqlyog|phpmyadmin sql dump|-- dump completed`)

func sqlDump(content []byte) bool {
	return sqlDumpRe.Match(content[:min(len(content), 4096)])
}

// readable returns the rule's view of a file, or nil for one it does not
// read: an unknown kind, a test or example path, a generated or oversized
// file, a database dump.
func readable(path string, content []byte) *file {
	k, lang := kindOf(path)
	if k == kNone || skipPath(path) || len(content) > 2<<20 || source.IsGenerated(content) || (k == kSQL && sqlDump(content)) {
		return nil
	}
	return load(path, k, lang, content)
}

func load(path string, k kind, lang lexctx.Lang, content []byte) *file {
	f := &file{path: path, kind: k, raw: content}
	switch k {
	case kSQL:
		f.text = sqlCommentRe.ReplaceAllStringFunc(string(content), spaces)
		f.code = f.text
	case kPrisma:
		f.text = slashCommentRe.ReplaceAllStringFunc(string(content), spaces)
		f.code = f.text
	default:
		f.text = commentsBlanked(lang, content)
		f.code = string(lexctx.MaskNonCode(lang, content))
	}
	return f
}

var (
	sqlCommentRe   = regexp.MustCompile(`--[^\n]*|/\*(?s:.*?)\*/`)
	slashCommentRe = regexp.MustCompile(`//[^\n]*`)
)

func spaces(s string) string {
	b := []byte(s)
	for i := range b {
		if b[i] != '\n' {
			b[i] = ' '
		}
	}
	return string(b)
}

func commentsBlanked(lang lexctx.Lang, content []byte) string {
	out := []byte(string(content))
	for _, r := range lexctx.Classify(lang, content) {
		if r.Kind != lexctx.KindComment {
			continue
		}
		for i := r.Start; i < r.End && i < len(out); i++ {
			if out[i] != '\n' {
				out[i] = ' '
			}
		}
	}
	return string(out)
}

// Scan returns the findings over a repository's files.
func Scan(files []*file) []findings.Finding {
	repo := newRepoFacts(files)
	var out []findings.Finding
	for _, f := range files {
		seen := map[int]bool{}
		for _, d := range declarations(f, repo) {
			c := classify(d.name, d.owner)
			if c == "" || seen[d.line] {
				continue
			}
			switch c {
			case "password":
				if repo.pwHashed {
					continue
				}
			default:
				if protected(f, d) || repo.digested(d.name) || repo.frameworkManaged(d.name, d.owner) {
					continue
				}
			}
			seen[d.line] = true
			out = append(out, finding(f, d, c))
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Location.FilePath != out[j].Location.FilePath {
			return out[i].Location.FilePath < out[j].Location.FilePath
		}
		return out[i].Location.StartLine < out[j].Location.StartLine
	})
	return out
}

func finding(f *file, d decl, c string) findings.Finding {
	sev, what := findings.SeverityHigh, "a password"
	if c != "password" {
		sev, what = findings.SeverityMedium, article(c)+" "+c
	}
	msg := "Credential stored in plaintext: column " + d.name + " holds " + what
	if c == "password" {
		msg += " and nothing in the repository hashes a password, so the stored value is the password itself (CWE-256)"
	} else {
		msg += " that is neither hashed nor encrypted, so a database dump or backup yields a working credential (CWE-256)"
	}
	return findings.Finding{
		RuleID:     RuleID,
		Severity:   sev,
		Confidence: findings.ConfidenceMedium,
		Message:    msg,
		Location:   findings.Location{FilePath: f.path, StartLine: d.line, EndLine: d.line},
		Metadata:   map[string]string{"cwe": "CWE-256", "name": d.name, "credential": c},
	}
}

func article(s string) string {
	if strings.HasPrefix(s, "API") {
		return "an"
	}
	return "a"
}
