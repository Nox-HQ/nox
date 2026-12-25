package authz

import (
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/nox-hq/nox/core/analyzers/upload"
	"github.com/nox-hq/nox/core/findings"
	"github.com/nox-hq/nox/core/lexctx"
	nsource "github.com/nox-hq/nox/core/source"
	"github.com/nox-hq/nox/core/srcfile"
)

// AUTHN-006 for Go, C#, PHP, Ruby, Kotlin and Java: the proposition and the
// counterexamples are the ones in passwordchange.go; this file holds what
// differs per language.
//
// THE WRITE, inside one function (a Go func or literal, a brace-delimited
// method or closure, a Ruby def or Sinatra route block):
//   - Go: `user.PasswordHash = hash`, `PasswordHash: hash` in a struct or map
//     handed to an update, GORM `Update("password_hash", h)` / `Updates(`,
//     `Exec("UPDATE users SET password_hash = $1 ...")`, sqlx;
//   - C#: `user.PasswordHash = _hasher.HashPassword(...)`, EF `SetProperty`,
//     SQL, persisted by `SaveChanges` / `UpdateAsync`;
//   - PHP: `$user->password = Hash::make(...)`, `bcrypt(...)`,
//     `->update(['password' => ...])`, `forceFill([...])`, `setPassword(...)`;
//   - Ruby: `user.password = ...`, `update(password: ...)`,
//     `update_attribute(:password, ...)`, `encrypted_password` and
//     `password_digest` columns (the model hashes: no hash call is needed);
//   - Kotlin and Java: see below.
//
// A column or attribute named `password` is a write only when its value is
// produced in the same function by a hash call, directly or through a local
// (`bcrypt.GenerateFromPassword`, `Hash::make`, `password_hash`,
// `HashPassword`, `encoder.encode`): `user.Password = req.Password` is a
// binder, not a change. Ruby is the exception, because ActiveRecord hashes on
// assignment. A hash-named attribute (`PasswordHash`, `hashed_password`,
// `encrypted_password`, `password_digest`) is a write whatever the value.
//
// JAVA AND KOTLIN are narrower, and on purpose: bare `setPassword` setters
// measured about 90% noise (entity mappers, form binders). A write there needs
// ALL of: (a) the value is produced in the same method by a hash call
// (`passwordEncoder.encode(`, `BCrypt.hashpw(`, `encoder.encode(`, Argon2
// `hash(`), directly or through a local, hash-named or not; (b) a persist call
// in the same method (`save`, `saveAndFlush`, `merge`, `persist`, `update`,
// JdbcTemplate `UPDATE ... SET`); (c) the method is not account creation (a
// name with `create`, `register`, `signup`; `new User(`; `builder()` with no
// lookup before it). A mapper, a DTO converter or a binder has no hash call,
// no save, or both.
//
// PERSISTENCE: Go `Save`, `Update*`, `Exec*`; C# `SaveChanges*`, `Update*`,
// `Execute*`; PHP `->save(`, `->update(`, `->push(`, `->flush(`; Ruby `save`,
// `update*`; Java and Kotlin as above; `UPDATE ... SET` anywhere.
//
// COUNTEREXAMPLES, not reported, in addition to the shared ones:
//   - invalidation: Go `Delete(&Session{})`, `TokenVersion++`; C#
//     `UpdateSecurityStampAsync`, `SecurityStamp`, `HttpContext.Session.Clear`;
//     PHP `Auth::logoutOtherDevices(`, `session()->invalidate()` or
//     `regenerate()`, Sanctum `->tokens()->delete()`, `DB::table('sessions')
//     ->...->delete()`, `remember_token` rotation (Laravel's own reset flow
//     sets it); Ruby `sign_out_all_scopes`, `reset_session`,
//     `user.sessions.destroy_all`, `regenerate_auth_token`,
//     `invalidate_all_sessions!`, `update_column(:session_token, ...)`
//     (`bypass_sign_in` is NOT: it keeps the current session and ends no
//     other); Java and Kotlin `SessionRegistry`, `expireNow()`,
//     `FindByIndexNameSessionRepository`, `tokenRepository.deleteAllByUser`,
//     `tokenVersion++`, `passwordChangedAt`;
//   - a framework API that rotates by itself: ASP.NET Identity
//     `ChangePasswordAsync` / `ResetPasswordAsync` / `AddPasswordAsync` update
//     the security stamp; Devise `update_with_password` / `reset_password`
//     rotate the salt every session is checked against, and a file declaring
//     `devise :database_authenticatable` is not read;
//   - account creation (Go `Register`, `.Create(`; C# `CreateAsync`, `.Add(`;
//     PHP `::create(`; Ruby `User.new`, `.create`, an action named `create`).
//
// Setter-form revocation counts as invalidation: a setter or field write that
// revokes a record whose receiver name, declared type or loop collection says
// session, token or API key (`session.setRevokedAt(now)`, `t.setRevoked(true)`,
// `s.RevokedAt = time.Now()`, `$session->revoked_at = now()`,
// `session.update(revoked_at: ...)`); a reset or verification token does not
// count. Invite acceptance, registration completion and account activation
// (`acceptInvite`, `completeSignup`, `activateAccount`) set a first password,
// like register; a bare `complete` or `reset` does not. The finish+onboarding
// word match is redundant with the `onboard` creation name.
//
// ALSO NOT REPORTED, as known false negatives:
//   - a function handed the hash that only persists it (a repository
//     `UpdatePasswordHash(ctx, id, hash)`): the caller decides on
//     invalidation. In every language but Ruby the value must be produced in the
//     same function by a hash call, directly or through a local;
//   - creation through a constructed record: a persist call
//     (`Save`/`Store`/`Add`/`Upsert`, `save`/`persist`/`merge`) whose argument is
//     a literal of the user type (`repo.Save(ctx, user.User{...})`,
//     `new User(...)`, `User(email, hash)`), and any function, class or file
//     named for bootstrap, seed, provision, import, sync or backfill
//     (`DirectorySyncService`, `CsvService.importRow`, `BureauAccessBootstrap`);
//   - invalidation written as a quoted key (`'passwordChangedAt' => now()`,
//     `"tokenVersion": 2`), in every language, JavaScript and Python included.
//
// Clearing only a password-reset token still reports, as in JavaScript.

var (
	anyPwName = `(?:password_?hash|hashed_?password|password_?digest|encrypted_?password|password)`

	// A write of an attribute (`user.PasswordHash = x`, `$u->password = x`).
	otherAttrRe = regexp.MustCompile(`(?i)(?:\.|->)\s*(` + anyPwName + `)\s*=([^=>~]|$)`)
	// A setter (`setPassword(x)`): value is the call's arguments.
	otherSetterRe = regexp.MustCompile(`(?i)(?:\.|->)\s*set(` + anyPwName + `)\s*\(`)
	// A key, keyword argument or named argument.
	otherKeyRe = regexp.MustCompile(`(?i)(["'\x60]?)\b(` + anyPwName + `)(["'\x60]?)\s*(=>|:|=)`)
	// `Update("password_hash", v)`, `update_column(:encrypted_password, v)`,
	// `SetProperty(u => u.PasswordHash, v)`.
	otherPositionalRe = regexp.MustCompile(`(?i)\b(?:Update|UpdateColumn|update_attribute|update_column|write_attribute)\s*\(\s*(?:["'\x60]|:)(` + anyPwName + `)["'\x60]?\s*,` +
		`|\bSetProperty\s*\(\s*\w+\s*=>\s*\w+\.(` + anyPwName + `)\s*,`)
	// The table follows UPDATE directly, so a method named Update is not one.
	otherSQLHashRe  = regexp.MustCompile(`(?is)\bUPDATE\s+[\w."\x60\[\]]+(?:\s+(?:AS\s+)?\w+)?\s+SET\b[^;]{0,300}?\b` + hashNames + `\b`)
	otherSQLPlainRe = regexp.MustCompile(`(?is)\bUPDATE\s+[\w."\x60\[\]]+(?:\s+(?:AS\s+)?\w+)?\s+SET\b[^;]{0,300}?\bpassword\s*=`)

	rubyUpdateCallRe = regexp.MustCompile(`\.\s*(?:update!?|update_attributes!?|assign_attributes|update_columns?|update_all|update_attribute|update_with_password)\b!?`)
	// BCrypt::Password.create is a hash call, not account creation.
	rubyHashCreateRe = regexp.MustCompile(`(?i)\b(?:BCrypt|Argon2|SCrypt)\w*(?:::\w+)*\.create\b`)

	// Hash calls: the value is produced here, not received.
	goHashRe  = regexp.MustCompile(`(?i)\bbcrypt\.GenerateFromPassword\s*\(|\bargon2\w*\.\w*(?:IDKey|Key|CreateHash)\s*\(|\bscrypt\.Key\s*\(|\bpbkdf2\.Key\s*\(|\b[\w.]*hash_?password\w*\s*\(|\bgenerate_?password_?hash\w*\s*\(|\b\w*hasher\w*\.\w+\s*\(`)
	csHashRe  = regexp.MustCompile(`(?i)\bhash_?password\w*\s*\(|\bBCrypt\w*(?:\.\w+)*\.(?:EnhancedHashPassword|HashString)\s*\(|\bRfc2898DeriveBytes\b|\bArgon2\w*\s*\(|\b\w*hasher\w*\s*\.\s*\w*hash\w*\s*\(`)
	phpHashRe = regexp.MustCompile(`(?i)\bpassword_hash\s*\(|\bHash::make\s*\(|(?:^|[^\w>$:])bcrypt\s*\(|\bwp_hash_password\s*\(|\bsodium_crypto_pwhash_str\s*\(|\b(?:\$?[\w>-]*hash\w*|\$?[\w>-]*hasher\w*)\s*(?:\([^()]*\))?\s*->\s*(?:make|hashPassword|hash)\s*\(`)
	jvmHashRe = regexp.MustCompile(`(?i)\b[\w.]*(?:encoder|hasher)\w*(?:\s*\(\s*\))?\s*\.\s*(?:encode|hash\w*)\s*\(|\bBCrypt\w*\s*\.\s*hashpw\s*\(|\bargon2\w*(?:\s*\(\s*\))?\s*\.\s*hash\w*\s*\(|\b(?:Argon2|SCrypt|Pbkdf2)\w*\s*\.\s*\w*(?:hash|encode)\w*\s*\(|\bhash_?password\w*\s*\(`)
	// Encoders that are not password hashers.
	jvmNotHashRe = regexp.MustCompile(`(?i)base64|url|html|uri|json|xml|charset|mime`)

	goPersistRe   = regexp.MustCompile(`\.\s*(?:Save|Update\w*|Exec\w*|NamedExec\w*|MustExec|Replace)\s*\(`)
	csPersistRe   = regexp.MustCompile(`(?i)\.\s*(?:SaveChanges\w*|Update\w*|ExecuteUpdate\w*|Execute\w*|Save\w*|Replace\w*|Commit\w*)\s*\(`)
	phpPersistRe  = regexp.MustCompile(`(?:->|::)\s*(?:save|saveOrFail|update|updateOrCreate|updateOrInsert|push|flush|persist|execute)\s*\(`)
	rubyPersistRe = regexp.MustCompile(`\.\s*(?:save!?|update!?|update_all|update_attribute|update_attributes!?|update_columns?|touch|upsert|execute|exec_update)\b|(?:^|[^\w.@$:])(?:save!?|update_columns?|update_attribute|update_all)\b`)
	jvmPersistRe  = regexp.MustCompile(`\.\s*(?:save\w*|merge|persist|update\w*|executeUpdate|batchUpdate)\s*\(`)

	// A persist call handed a literal of the user type is a new record.
	goLiteralSaveRe  = regexp.MustCompile(`\.\s*(?:Save|Store|Put|Add|Persist|Upsert)\s*\([^;]{0,200}?\b\w*(?:User|Account|Member|Customer|Admin)\w*\s*\{`)
	jvmLiteralSaveRe = regexp.MustCompile(`\.\s*(?:save\w*|persist|merge)\s*\(\s*(?:new\s+)?\w*(?:User|Account|Member|Customer|Admin)\w*\s*\(`)
	// Provisioning contexts, by word of the method or class name.
	provisionWordRe = regexp.MustCompile(`^(?:bootstrap|seed|provision|import|sync|backfill)\w*$`)
	classDeclRe     = regexp.MustCompile(`\b(?:class|object|struct|interface|trait|module)\s+(\w+)`)
	nameWordRe      = regexp.MustCompile(`[A-Z]+[a-z0-9]*|[a-z0-9]+`)
	goCreateRe      = regexp.MustCompile(`(?i)\.\s*(?:create|createuser|createaccount|createmany|createinbatches|insert\w*|register\w*)\s*\(|\binsert\s+into\b`)
	csCreateRe      = regexp.MustCompile(`(?i)\.\s*(?:create|createasync|createuser\w*|createaccount\w*|add|addasync|insert\w*|register\w*)\s*\(|\bnew\s+\w*(?:User|Account|Member|Customer|Admin)\w*\s*[({]`)
	phpCreateRe     = regexp.MustCompile(`(?i)(?:->|::)\s*(?:create|createuser\w*|createmany|insert\w*|firstOrCreate|register\w*)\s*\(|\bnew\s+\w*(?:User|Account|Member|Customer|Admin)\w*\s*\(`)
	rubyCreateRe    = regexp.MustCompile(`(?i)\.\s*(?:create!?|create_user|build|find_or_create_by!?|first_or_create!?|find_or_initialize_by|insert_all!?|upsert)\b|\b(?:User|Account|Member|Customer|Admin)\w*\s*\.\s*new\b|\bsign_up\b`)
	jvmCreateRe     = regexp.MustCompile(`(?i)\.\s*(?:create|createuser\w*|createaccount\w*|insert\w*|register\w*)\s*\(|\bnew\s+\w*(?:User|Account|Member|Customer|Admin)\w*\s*[({]|\b(?:User|Account|Member|Customer|Admin)\w*\s*\(\s*[a-z]\w*\s*=`)
	builderRe       = regexp.MustCompile(`\.\s*builder\s*\(\s*\)`)
	lookupRe        = regexp.MustCompile(`(?i)\.\s*(?:find\w*|get(?:ById|ReferenceById|One|User\w*)|load\w*|read\w*|select\w*|fetch\w*|lookup\w*)\s*\(`)
	createSQLRe2    = createSQLRe

	otherCreationName = regexp.MustCompile(`(?i)register|signup|sign_up|createuser|create_user|createaccount|create_account|onboard|seed|^(?:create|store|new|add|insert)(?:async)?$`)
	jvmCreationName   = regexp.MustCompile(`(?i)register|signup|sign_up|create|onboard|seed|enrol`)

	// A framework API that rotates sessions by itself.
	csSafeRe           = regexp.MustCompile(`\b(?:ChangePasswordAsync|ResetPasswordAsync|AddPasswordAsync|UpdateSecurityStampAsync)\s*\(`)
	rubySafeRe         = regexp.MustCompile(`\b(?:update_with_password|reset_password!?|reset_password_by_token)\b`)
	rubyResetSessionRe = regexp.MustCompile(`\breset_session\b`)
	deviseRe           = regexp.MustCompile(`\bdevise\s*:[^\n]*\bdatabase_authenticatable\b|\bdevise\s*\(?[^\n]*:database_authenticatable`)

	// Invalidation idioms beyond the shared ones.
	goInvalViewRe = regexp.MustCompile(`(?i)\.\s*(?:Del|HDel|Unlink|SRem)\w*\s*\([^)\n]*(?:session|token)`)
	csInvalRe     = regexp.MustCompile(`(?i)\bSession\s*\.\s*(?:Clear|Abandon|Remove)\s*\(`)
	phpInvalRe    = regexp.MustCompile(`(?i)session\s*\(\s*\)\s*->\s*(?:invalidate|regenerate|flush)\s*\(|\bSession::(?:flush|invalidate|regenerate|migrate)\s*\(|` +
		`[\w$]*(?:sessions?|tokens?|devices?)\w*[^;\n]{0,80}?->\s*(?:delete|revoke\w*|invalidate\w*|destroy|each)\b|` +
		`remember_?token|\blogoutOtherDevices\b`)
	phpInvalViewRe = regexp.MustCompile(`(?i)\btable\s*\(\s*['"]\w*(?:session|token)\w*['"]\s*\)|['"]remember_?token['"]`)
	rubyInvalRe    = regexp.MustCompile(`(?i)\breset_\w*(?:session|token)\w*|(?:session|auth(?:entication)?|remember|api|access)_?token\s*(?:=[^=~]|:[^:])|` +
		`\bupdate_columns?\s*\(?\s*:(?:session|auth\w*|remember|api|access)_?token|\bforget_me\b|\bremember_?token`)
	jvmInvalRe = regexp.MustCompile(`(?i)\bexpireNow\s*\(|\bSessionRegistry\b|\bFindByIndexNameSessionRepository\b|\bSessionInformation\b|` +
		`(?:session|token)\w*(?:\.\w+)*\s*::\s*(?:delete|remove|invalidate|expire|revoke)`)

	otherSkipDirs = map[string]bool{"tests": true, "test": true, "spec": true, "specs": true, "features": true, "e2e": true,
		"factories": true, "factory": true, "testing": true, "testutil": true, "testutils": true, "fakes": true, "stubs": true,
		"examples": true, "example": true, "samples": true, "docs": true, "doc": true, "sandbox": true}
	otherBlockWords = map[string]bool{"try": true, "using": true, "lock": true, "elseif": true, "unless": true, "fixed": true,
		"checked": true, "unchecked": true, "declare": true, "use": true, "elif": true, "do": true}
	pwGoFuncRe   = regexp.MustCompile(`\bfunc\b`)
	rubyDefRe    = regexp.MustCompile(`(?m)^([ \t]*)(?:def[ \t]+(?:self\.)?([\w?!=]+)|(?:get|post|put|patch|delete)[ \t]+[^\n]*\bdo\b[^\n]*$)`)
	assignLineRe = regexp.MustCompile(`^\s*(?:(?:var|val|let|const|final|String|string|auto|char\[\]|byte\[\])\s+)?([$]?[A-Za-z_]\w*)\s*(?:,\s*[$]?\w+\s*)?(?::=|=)([^=>~].*)?$`)
)

// pwOtherLang reports the languages this file handles.
func pwOtherLang(lang lexctx.Lang) bool {
	switch lang {
	case lexctx.LangGo, lexctx.LangCSharp, lexctx.LangPHP, lexctx.LangRuby, lexctx.LangKotlin, lexctx.LangJava:
		return true
	}
	return false
}

func isJVM(lang lexctx.Lang) bool { return lang == lexctx.LangJava || lang == lexctx.LangKotlin }

func skipOtherPasswordPath(path string, lang lexctx.Lang) bool {
	p := strings.ToLower(strings.ReplaceAll(path, "\\", "/"))
	segs := strings.Split(p, "/")
	for _, s := range segs[:len(segs)-1] {
		if otherSkipDirs[s] || pwSkipDirs[s] || strings.HasSuffix(s, ".tests") || strings.HasSuffix(s, ".test") || strings.HasSuffix(s, ".specs") {
			return true
		}
	}
	base := strings.TrimSuffix(segs[len(segs)-1], filepath.Ext(segs[len(segs)-1]))
	for _, w := range []string{"seed", "fixture", "mock", "migration", "fake", "stub"} {
		if strings.Contains(base, w) {
			return true
		}
	}
	return strings.Contains(p, ".min.") || nsource.IsTestPath(path) || upload.ClientSide(path, lang)
}

type pwCand struct {
	at        int
	hashNamed bool
	sqlPlain  bool
	value     string
}

// scanPasswordChangeOther reports AUTHN-006 in one Go, C#, PHP, Ruby, Kotlin
// or Java file.
func scanPasswordChangeOther(path string, lang lexctx.Lang, raw []byte) []findings.Finding {
	if !strings.Contains(strings.ToLower(string(raw)), "password") || skipOtherPasswordPath(path, lang) {
		return nil
	}
	if lang == lexctx.LangRuby && deviseRe.Match(raw) {
		return nil
	}
	codeB := lexctx.MaskNonCode(lang, raw)
	code := string(codeB)
	view := withoutComments(lang, raw)
	var spans []pwSpan
	switch lang {
	case lexctx.LangGo:
		spans = goFunctionSpans(code)
	case lexctx.LangRuby:
		spans = rubyFunctionSpans(code)
	}
	type group struct {
		span  pwSpan
		sites []pwCand
	}
	groups := map[int]*group{}
	var order []int
	for _, c := range pwOtherCandidates(lang, code, view) {
		var sp pwSpan
		var ok bool
		if spans != nil {
			sp, ok = pyInnermost(spans, code, c.at)
		} else {
			sp, ok = braceFunctionAt(codeB, c.at)
		}
		if !ok {
			continue
		}
		g := groups[sp.start]
		if g == nil {
			g = &group{span: sp}
			groups[sp.start] = g
			order = append(order, sp.start)
		}
		g.sites = append(g.sites, c)
	}
	sort.Ints(order)
	var out []findings.Finding
	for _, s := range order {
		g := groups[s]
		at := firstOtherWrite(lang, g.span, code, view, g.sites)
		if at < 0 {
			continue
		}
		line := lexctx.LineForOffset(raw, at)
		out = append(out, findings.Finding{
			RuleID:     StaleSessionRuleID,
			Severity:   findings.SeverityMedium,
			Confidence: findings.ConfidenceMedium,
			Message:    "Password changed without invalidating the user's other sessions or tokens",
			Location:   findings.Location{FilePath: path, StartLine: line, EndLine: line},
			Metadata:   map[string]string{"cwe": "CWE-613", "language": lang.String()},
		})
	}
	return out
}

func hashRe(lang lexctx.Lang) *regexp.Regexp {
	switch lang {
	case lexctx.LangGo:
		return goHashRe
	case lexctx.LangCSharp:
		return csHashRe
	case lexctx.LangPHP:
		return phpHashRe
	case lexctx.LangJava, lexctx.LangKotlin:
		return jvmHashRe
	}
	return nil // Ruby: the model hashes on assignment
}

// hasHashCall reports whether s calls a password hasher.
func hasHashCall(lang lexctx.Lang, s string) bool {
	re := hashRe(lang)
	if re == nil {
		return false
	}
	for _, m := range re.FindAllString(s, -1) {
		if isJVM(lang) && jvmNotHashRe.MatchString(m) {
			continue
		}
		return true
	}
	return false
}

// firstOtherWrite returns the offset of the first write in the function if it
// persists it, does not create an account, and invalidates nothing; -1
// otherwise.
func firstOtherWrite(lang lexctx.Lang, sp pwSpan, code, view string, sites []pwCand) int {
	body, bodyView := code[sp.start:sp.end], view[sp.start:sp.end]
	if provisioningName(sp.name) || provisioningName(enclosingType(code, sp.start)) || otherIsCreation(lang, sp.name, body, bodyView) || otherInvalidates(lang, body, bodyView) {
		return -1
	}
	if !otherPersists(lang, body, bodyView) {
		return -1
	}
	locals := hashLocals(lang, body)
	sort.Slice(sites, func(i, j int) bool { return sites[i].at < sites[j].at })
	// The value must be produced here: a function handed a hash and only
	// persisting it is the repository layer, and its caller decides on
	// invalidation. Ruby is the exception: the model hashes on assignment.
	strict := lang != lexctx.LangRuby
	for _, c := range sites {
		if c.at < sp.start || c.at >= sp.end {
			continue
		}
		hashed := valueHashed(lang, c.value, locals)
		switch {
		case lang == lexctx.LangRuby:
			if c.sqlPlain && !c.hashNamed {
				continue
			}
		case c.hashNamed && !strict:
			// A hash-named attribute is a write whatever the value.
		default:
			if !hashed {
				continue
			}
		}
		if notAWriteValue(c.value) {
			continue
		}
		return c.at
	}
	return -1
}

// notAWriteValue reports a value that is a projection, a type or a nil:
// `true`, `string` (not `string(hash)`), `nil`, `_`.
func notAWriteValue(value string) bool {
	s := strings.ToLower(strings.TrimLeft(value, " \t\r\n"))
	word := s
	for i := 0; i < len(s); i++ {
		if !isIdentByte(s[i]) {
			word = s[:i]
			if s[i] == '(' {
				return false
			}
			break
		}
	}
	return pwNotAValue[word] || word == "nil" || word == "null" || word == "none" || word == "_"
}

// provisioningName reports a name with a word of bootstrap, seed, provision,
// import or sync in it (`DirectorySyncService`, `csv_import`, `seedAdmin`), or
// one that sets a first password: accept+invite, complete+registration or
// signup, activate, finish+onboarding. A bare `complete` or `reset` does not.
func provisioningName(name string) bool {
	has := func(words []string, prefix string) bool {
		for _, w := range words {
			if strings.HasPrefix(w, prefix) {
				return true
			}
		}
		return false
	}
	var words []string
	for _, w := range nameWordRe.FindAllString(name, -1) {
		w = strings.ToLower(w)
		if provisionWordRe.MatchString(w) {
			return true
		}
		words = append(words, w)
	}
	return has(words, "activate") ||
		(has(words, "accept") && has(words, "invit")) ||
		(has(words, "complete") && (has(words, "registration") || has(words, "signup") || has(words, "register") || has(words, "sign"))) ||
		(has(words, "finish") && has(words, "onboard"))
}

// sessionSetterRe: a write on a session or token record that revokes it.
var (
	sessionRecvNameRe = regexp.MustCompile(`(?i)session|token|apikey|api_key`)
	// A declaration whose type names a session or token: `AuthSession s`,
	// `s: RefreshToken`, `for (ApiKey k : ...)`.
	sessionDeclRe = regexp.MustCompile(`(?i)\b(\w*(?:session|token|apikey)\w*)(?:<[^<>]*>)?\s+(\$?\w+)\s*[:=;,)]|(\$?\w+)\s*:\s*(\w*(?:session|token|apikey)\w*)\b`)
	// A loop variable over a collection of sessions or tokens: `for _, s :=
	// range sessions`, `for (var s : sessions)`, `foreach ($sessions as $s)`,
	// `sessions.forEach { s -> }`.
	sessionLoopRes = []*regexp.Regexp{
		regexp.MustCompile(`(?i)\b(\$?\w+)\s*:?=\s*range\s+[\w.]*(?:session|token|apikey)`),
		regexp.MustCompile(`(?i)\b(?:for|foreach)\s*\(\s*(?:(?:var|val|final)\s+|[\w<>?]+\s+)?(\$?\w+)\s*(?::|\bin\b)\s*[\w.$>()-]*(?:session|token|apikey)`),
		regexp.MustCompile(`(?i)\bforeach\s*\(\s*\$[\w>-]*(?:session|token|apikey)\w*\s+as\s+(?:\$\w+\s*=>\s*)?(\$\w+)`),
		regexp.MustCompile(`(?i)(?:session|token|apikey)\w*(?:\(\))?\s*(?:\.|->)\s*(?:forEach|each|map|filter)\w*\s*(?:\(\s*)?\{?\s*\|?\(?\s*(\$?\w+)\s*\)?\s*(?:->|\|)`),
	}
	revokeWriteRe  = regexp.MustCompile(`(?i)(\$?\w+)\s*(?:\.|->)\s*(?:set_?)?(revoked\w*|expired\w*|expires_?at|expiry|expiration\w*|invalidated\w*|active|is_?active|logged_?out\w*)\s*(\(|=[^=>~])`)
	revokeUpdateRe = regexp.MustCompile(`(?i)(\$?\w+)\s*(?:\.|->)\s*update\w*\s*\(`)
	revokeKeyRe    = regexp.MustCompile(`(?i)\b(?:revoked|expired|invalidated)\w*\s*(?::|=>)`)
)

// revokesSessionRecord reports a setter or field write that revokes a
// session, token or API-key record: `session.setRevokedAt(now)`,
// `s.RevokedAt = time.Now()`, `$session->revoked_at = now()`,
// `session.update(revoked_at: Time.current)`. The receiver is a session or
// token by its name or its declared type; a reset, verification or one-time
// token does not count.
func revokesSessionRecord(body string) bool {
	sessionish := func(name string) bool {
		return sessionRecvNameRe.MatchString(name) && !notALoginTokenRe.MatchString(name)
	}
	recv := map[string]bool{}
	for _, m := range sessionDeclRe.FindAllStringSubmatch(body, -1) {
		typ, name := m[1], m[2]
		if typ == "" {
			typ, name = m[4], m[3]
		}
		if sessionish(typ) {
			recv[name] = true
		}
	}
	for _, re := range sessionLoopRes {
		for _, m := range re.FindAllStringSubmatch(body, -1) {
			recv[m[1]] = true
		}
	}
	isRecv := func(name string) bool { return recv[name] || sessionish(name) }
	for _, m := range revokeWriteRe.FindAllStringSubmatchIndex(body, -1) {
		if !isRecv(body[m[2]:m[3]]) {
			continue
		}
		prop := strings.ToLower(strings.ReplaceAll(body[m[4]:m[5]], "_", ""))
		var value string
		if body[m[6]:m[7]] == "(" {
			value = balanced(body, m[7]-1)
		} else {
			value = body[m[7]-1 : stmtEnd(body, m[7])]
			value = strings.TrimPrefix(value, "=")
		}
		v := strings.ToLower(strings.TrimSpace(value))
		switch {
		case strings.HasPrefix(prop, "active") || strings.HasPrefix(prop, "isactive"):
			if v == "false" {
				return true
			}
		case v == "false" || v == "nil" || v == "null" || v == "none" || v == "0":
		default:
			return true
		}
	}
	for _, m := range revokeUpdateRe.FindAllStringSubmatchIndex(body, -1) {
		if isRecv(body[m[2]:m[3]]) && revokeKeyRe.MatchString(balanced(body, m[1]-1)) {
			return true
		}
	}
	return false
}

// enclosingType returns the name of the last class, object or struct declared
// before at, or "".
func enclosingType(code string, at int) string {
	ms := classDeclRe.FindAllStringSubmatch(code[:at], -1)
	if len(ms) == 0 {
		return ""
	}
	return ms[len(ms)-1][1]
}

func otherIsCreation(lang lexctx.Lang, name, body, bodyView string) bool {
	if createSQLRe2.MatchString(bodyView) {
		return true
	}
	switch lang {
	case lexctx.LangGo:
		return otherCreationName.MatchString(name) || goCreateRe.MatchString(body) || goLiteralSaveRe.MatchString(body)
	case lexctx.LangCSharp:
		return otherCreationName.MatchString(name) || csCreateRe.MatchString(body)
	case lexctx.LangPHP:
		return otherCreationName.MatchString(name) || phpCreateRe.MatchString(body)
	case lexctx.LangRuby:
		return otherCreationName.MatchString(name) || rubyCreateRe.MatchString(rubyHashCreateRe.ReplaceAllString(body, "Hasher.make"))
	}
	return jvmCreationName.MatchString(name) || jvmCreateRe.MatchString(body) || jvmLiteralSaveRe.MatchString(body) ||
		(builderRe.MatchString(body) && !lookupRe.MatchString(body))
}

func otherPersists(lang lexctx.Lang, body, bodyView string) bool {
	if updateSQLRe.MatchString(bodyView) {
		return true
	}
	switch lang {
	case lexctx.LangGo:
		return goPersistRe.MatchString(body)
	case lexctx.LangCSharp:
		return csPersistRe.MatchString(body)
	case lexctx.LangPHP:
		return phpPersistRe.MatchString(body)
	case lexctx.LangRuby:
		return rubyPersistRe.MatchString(body)
	}
	return jvmPersistRe.MatchString(body)
}

// otherInvalidates is invalidatesSessions plus the per-language idioms and
// the framework APIs that rotate on their own.
func otherInvalidates(lang lexctx.Lang, body, bodyView string) bool {
	if invalidatesSessionsIn(body, bodyView, true) {
		return true
	}
	if revokesSessionRecord(body) {
		return true
	}
	var extra, extraView *regexp.Regexp
	switch lang {
	case lexctx.LangGo:
		extraView = goInvalViewRe
	case lexctx.LangCSharp:
		if csSafeRe.MatchString(body) {
			return true
		}
		extra = csInvalRe
	case lexctx.LangPHP:
		extra, extraView = phpInvalRe, phpInvalViewRe
	case lexctx.LangRuby:
		// `reset_session` ends every session; the "reset" in its name is not a
		// password-reset token.
		if rubySafeRe.MatchString(body) || rubyResetSessionRe.MatchString(body) {
			return true
		}
		extra = rubyInvalRe
	default:
		extra = jvmInvalRe
	}
	for _, t := range []struct {
		text string
		re   *regexp.Regexp
	}{{body, extra}, {bodyView, extraView}} {
		if t.re == nil {
			continue
		}
		for _, m := range t.re.FindAllString(t.text, -1) {
			if !notALoginTokenRe.MatchString(m) {
				return true
			}
		}
	}
	return false
}

// hashLocals names the locals of the function that hold a hash: assigned from
// a hash call, or from another such local.
func hashLocals(lang lexctx.Lang, body string) map[string]bool {
	locals := map[string]bool{}
	lines := strings.Split(body, "\n")
	for pass := 0; pass < 2; pass++ {
		for i, ln := range lines {
			m := assignLineRe.FindStringSubmatch(ln)
			if m == nil {
				continue
			}
			rhs := m[2]
			if rhs == "" && i+1 < len(lines) {
				rhs = lines[i+1]
			}
			if hasHashCall(lang, rhs) || mentionsLocal(rhs, locals) {
				locals[m[1]] = true
			}
		}
	}
	return locals
}

func mentionsLocal(s string, locals map[string]bool) bool {
	for n := range locals {
		if regexp.MustCompile(`(?:^|[^\w$])` + srcfile.Quote(n) + `\b`).MatchString(s) {
			return true
		}
	}
	return false
}

func valueHashed(lang lexctx.Lang, value string, locals map[string]bool) bool {
	return hasHashCall(lang, value) || mentionsLocal(value, locals)
}

// stmtEnd returns the end of the statement or value starting at from: a
// newline, `;` or `,` at bracket depth zero, or the bracket that closes the
// enclosing call.
func stmtEnd(code string, from int) int {
	depth := 0
	for i := from; i < len(code); i++ {
		switch code[i] {
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			if depth == 0 {
				return i
			}
			depth--
		case ';', '\n', ',':
			if depth == 0 {
				return i
			}
		}
	}
	return len(code)
}

// callWindow returns the text up to the bracket that closes the call around
// from, a `;`, or 500 bytes: a SQL string, with the arguments that follow it.
func callWindow(code string, from int) string {
	depth := 0
	end := min(len(code), from+500)
	for i := from; i < end; i++ {
		switch code[i] {
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			if depth == 0 {
				return code[from:i]
			}
			depth--
		case ';':
			if depth == 0 {
				return code[from:i]
			}
		}
	}
	return code[from:end]
}

func isHashNamed(name string) bool {
	return strings.ToLower(strings.ReplaceAll(name, "_", "")) != "password"
}

// pwOtherCandidates returns every place that may write a password.
func pwOtherCandidates(lang lexctx.Lang, code, view string) []pwCand {
	var out []pwCand
	for _, m := range otherAttrRe.FindAllStringSubmatchIndex(code, -1) {
		valStart := m[1] - len(code[m[4]:m[5]])
		out = append(out, pwCand{at: m[0], hashNamed: isHashNamed(code[m[2]:m[3]]), value: code[valStart:stmtEnd(code, valStart)]})
	}
	if lang == lexctx.LangJava || lang == lexctx.LangKotlin || lang == lexctx.LangPHP {
		for _, m := range otherSetterRe.FindAllStringSubmatchIndex(code, -1) {
			open := m[1] - 1
			out = append(out, pwCand{at: m[0], hashNamed: isHashNamed(code[m[2]:m[3]]), value: balanced(code, open)})
		}
	}
	for _, m := range otherKeyRe.FindAllStringSubmatchIndex(view, -1) {
		sepEnd := m[1]
		sep := view[m[8]:m[9]]
		next := byte(' ')
		if sepEnd < len(view) {
			next = view[sepEnd]
		}
		if (sep == ":" && (next == '=' || next == ':')) || (sep == "=" && (next == '=' || next == '~' || next == '>')) {
			continue
		}
		before := strings.TrimRight(view[:m[0]], " \t\r\n")
		okBefore := strings.HasSuffix(before, "{") || strings.HasSuffix(before, ",") || strings.HasSuffix(before, "(") || strings.HasSuffix(before, "[")
		if !okBefore || (m[2] == m[3] && code[m[4]] != view[m[4]]) {
			continue
		}
		if lang == lexctx.LangRuby && !inRubyUpdateArgs(code, m[0]) {
			continue
		}
		out = append(out, pwCand{at: m[0], hashNamed: isHashNamed(view[m[4]:m[5]]), value: code[sepEnd:stmtEnd(code, sepEnd)]})
	}
	for _, m := range otherPositionalRe.FindAllStringSubmatchIndex(view, -1) {
		g := 2
		if m[2] < 0 {
			g = 4
		}
		out = append(out, pwCand{at: m[0], hashNamed: isHashNamed(view[m[g]:m[g+1]]), value: code[m[1]:stmtEnd(code, m[1])]})
	}
	for _, m := range otherSQLHashRe.FindAllStringIndex(view, -1) {
		out = append(out, pwCand{at: m[0], hashNamed: true, value: callWindow(code, m[0])})
	}
	for _, m := range otherSQLPlainRe.FindAllStringIndex(view, -1) {
		out = append(out, pwCand{at: m[0], sqlPlain: true, value: callWindow(code, m[0])})
	}
	return out
}

// inRubyUpdateArgs reports whether at lies inside the arguments of an
// update-shaped call: `user.update(password: x)`, `update_column :password`.
func inRubyUpdateArgs(code string, at int) bool {
	from := max(0, at-400)
	for _, m := range rubyUpdateCallRe.FindAllStringIndex(code[from:at], -1) {
		start := from + m[1]
		if start < len(code) && isIdentByte(code[start]) {
			continue // `.update_foo`, `.updated_at`
		}
		rest := strings.TrimLeft(code[start:], " \t")
		if strings.HasPrefix(rest, "(") {
			open := start + strings.IndexByte(code[start:], '(')
			if at < open+len(balanced(code, open))+1 {
				return true
			}
			continue
		}
		if at < stmtEndNoComma(code, start) {
			return true
		}
	}
	return false
}

func stmtEndNoComma(code string, from int) int {
	for i := from; i < len(code); i++ {
		if code[i] == '\n' || code[i] == ';' {
			return i
		}
	}
	return len(code)
}

// ---- function bounds ----

// goFunctionSpans lists every func declaration and literal with a body.
func goFunctionSpans(code string) []pwSpan {
	var out []pwSpan
	skip := func(i int) int { return i + len(code[i:]) - len(strings.TrimLeft(code[i:], " \t")) }
	for _, m := range pwGoFuncRe.FindAllStringIndex(code, -1) {
		i, name := skip(m[1]), ""
		if i < len(code) && code[i] == '(' {
			// A receiver, `func (r *R) Name(`, or the parameters of a literal.
			rc := matchParen(code, i)
			if rc < 0 {
				continue
			}
			j := skip(rc + 1)
			if n := leadIdent(code[j:]); n != "" && skip(j+len(n)) < len(code) && code[skip(j+len(n))] == '(' {
				name, i = n, skip(j+len(n))
			}
		} else if n := leadIdent(code[i:]); n != "" {
			name, i = n, skip(i+len(n))
		}
		if i >= len(code) || code[i] != '(' {
			continue
		}
		paramsEnd := matchParen(code, i)
		if paramsEnd < 0 {
			continue
		}
		// The result type, on the same line, then the body.
		j := paramsEnd + 1
		for j < len(code) && code[j] != '{' {
			c := code[j]
			if c == '\n' || c == ';' || c == '=' || c == '}' {
				j = -1
				break
			}
			if c == '(' {
				k := matchParen(code, j)
				if k < 0 {
					j = -1
					break
				}
				j = k
			}
			j++
		}
		if j < 0 || j >= len(code) {
			continue
		}
		end := matchingBrace([]byte(code), j)
		if end < 0 {
			continue
		}
		out = append(out, pwSpan{start: m[0], end: end + 1, name: name})
	}
	return out
}

func leadIdent(s string) string {
	i := 0
	for i < len(s) && isIdentByte(s[i]) && s[i] != '$' {
		i++
	}
	return s[:i]
}

// matchParen returns the offset of the ')' closing the '(' at open, or -1.
func matchParen(code string, open int) int {
	depth := 0
	for i := open; i < len(code); i++ {
		switch code[i] {
		case '(':
			depth++
		case ')':
			depth--
			if depth == 0 {
				return i
			}
		}
	}
	return -1
}

// rubyFunctionSpans lists every def and Sinatra route block, closed by the
// `end` at the same indentation.
func rubyFunctionSpans(code string) []pwSpan {
	var out []pwSpan
	for _, d := range rubyDefRe.FindAllStringSubmatchIndex(code, -1) {
		indent := d[3] - d[2]
		name := ""
		if d[4] >= 0 {
			name = code[d[4]:d[5]]
		}
		end := len(code)
		pos := strings.IndexByte(code[d[1]:], '\n')
		for pos >= 0 {
			pos += d[1] + 1
			nl := strings.IndexByte(code[pos:], '\n')
			lineEnd := len(code)
			if nl >= 0 {
				lineEnd = pos + nl
			}
			line := code[pos:lineEnd]
			if t := strings.TrimSpace(line); t != "" && leadingSpace(line) <= indent {
				if leadingSpace(line) == indent && (t == "end" || strings.HasPrefix(t, "end ") || strings.HasPrefix(t, "end.") || strings.HasPrefix(t, "end)")) {
					end = lineEnd
				} else {
					end = pos
				}
				break
			}
			if nl < 0 {
				break
			}
			pos = lineEnd - d[1]
		}
		out = append(out, pwSpan{start: d[0], end: end, name: name})
	}
	return out
}

// braceFunctionAt is jsFunctionAt for C#, PHP, Java and Kotlin: the control
// blocks those languages add (`try`, `using`, `lock`, `elseif`) are walked
// through, not taken for a method.
func braceFunctionAt(code []byte, at int) (pwSpan, bool) {
	pos := at
	for pos > 0 {
		open := openingBrace(code, pos)
		if open < 0 {
			return pwSpan{}, false
		}
		before := strings.TrimRight(string(code[max(0, open-400):open]), " \t\r\n")
		name, isFn, climb := classifyJSBlock(before)
		if isFn && !climb && !otherBlockWords[strings.ToLower(name)] {
			end := matchingBrace(code, open)
			if end < 0 {
				return pwSpan{}, false
			}
			return pwSpan{start: open, end: end + 1, name: name}, true
		}
		pos = open
	}
	return pwSpan{}, false
}
