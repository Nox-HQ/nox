package audittrail

import (
	"regexp"

	"github.com/nox-hq/nox/core/lexctx"
)

// langSpec is how one language starts a function, deletes a record, sets an
// access field and updates a record.
type langSpec struct {
	fn     *regexp.Regexp // a function start; group 1, when present, is a name to check against notAFunction
	del    *regexp.Regexp // a delete call
	setter *regexp.Regexp // .setRole( / .setEnabled( ...
	update *regexp.Regexp // an update call whose arguments may name an access field
	// entityDelete: the language deletes through the entity itself
	// (user.destroy, $user->delete(), db.Delete(&user)), so an account-like
	// receiver is enough.
	entityDelete bool
}

const setterNames = `set(?:Role|Roles|Status|Enabled|Active|Disabled|Locked|Suspended|Owner|OwnerId|StaffRole|Permissions?|Admin|Tier|CreditHold|Waived\w*)`

var (
	jsSpec = &langSpec{
		fn: regexp.MustCompile(`(?m)^[ \t]*(?:export\s+)?(?:default\s+)?(?:async\s+)?function\s*\*?\s*\w*\s*\(|^[ \t]*(?:public\s+|private\s+|protected\s+)?(?:static\s+)?async\s+\w+\s*\(|` +
			`\.\s*(?:get|post|put|patch|delete)\s*\(\s*['"` + "`" + `]|^[ \t]*export\s+const\s+\w+\s*=\s*(?:async\s*)?(?:\(|\w+\s*=>)|^[ \t]+(?:public\s+|private\s+|protected\s+)?(\w+)\s*\([^()\n]*\)\s*(?::[^{\n]+)?\{`),
		del:    regexp.MustCompile(`\.\s*(?:delete|remove|destroy|deleteMany|deleteOne|deleteById|softDelete|softRemove|hardDelete|purge)\s*\(`),
		setter: regexp.MustCompile(`\.\s*` + setterNames + `\s*\(`),
		update: regexp.MustCompile(`\.\s*(?:update|updateOne|updateMany|save|patch|findByIdAndUpdate|findOneAndUpdate|upsert|merge)\s*\(`),
	}
	pySpec = &langSpec{
		fn:           regexp.MustCompile(`(?m)^[ \t]*(?:async[ \t]+)?def[ \t]+\w+`),
		del:          regexp.MustCompile(`\.\s*(?:delete|remove|destroy|hard_delete|purge)\s*\(`),
		setter:       regexp.MustCompile(`\.\s*set_(?:role|status|active|enabled|disabled|locked|suspended|owner|permissions?)\s*\(`),
		update:       regexp.MustCompile(`\.\s*(?:update|update_one|update_many|save|patch|upsert)\s*\(`),
		entityDelete: true,
	}
	jvmSpec = &langSpec{
		fn:     regexp.MustCompile(`(?m)^[ \t]*(?:public|private|protected)[ \t]+(?:static[ \t]+|final[ \t]+|synchronized[ \t]+|abstract[ \t]+)*[\w<>\[\],.? ]{1,80}?[ \t]\w+[ \t]*\(|^[ \t]*(?:override[ \t]+|private[ \t]+|internal[ \t]+|suspend[ \t]+)*fun[ \t]+\w+`),
		del:    regexp.MustCompile(`\.\s*(?:delete|deleteById|deleteAll\w*|remove|softDelete|hardDelete|purge)\s*\(`),
		setter: regexp.MustCompile(`\.\s*` + setterNames + `\s*\(`),
		update: regexp.MustCompile(`\.\s*(?:update|updateOne|save|merge|patch)\s*\(`),
	}
	goSpec = &langSpec{
		fn:           regexp.MustCompile(`(?m)^func[ \t]`),
		del:          regexp.MustCompile(`\.\s*(?:Delete|Remove|Destroy|Unscoped\s*\(\s*\)\s*\.\s*Delete)\s*\(`),
		setter:       regexp.MustCompile(`\.\s*` + "S" + setterNames[1:] + `\s*\(`),
		update:       regexp.MustCompile(`\.\s*(?:Update|Updates|UpdateColumn|UpdateColumns|Save)\s*\(`),
		entityDelete: true,
	}
	csSpec = &langSpec{
		fn:     regexp.MustCompile(`(?m)^[ \t]*(?:public|private|protected|internal)[ \t]+(?:static[ \t]+|async[ \t]+|virtual[ \t]+|override[ \t]+|sealed[ \t]+)*[\w<>\[\],.? ]{1,80}?[ \t]\w+[ \t]*\(`),
		del:    regexp.MustCompile(`\.\s*(?:Remove|RemoveRange|Delete|DeleteAsync|ExecuteDelete|ExecuteDeleteAsync)\s*\(`),
		setter: regexp.MustCompile(`\.\s*` + "S" + setterNames[1:] + `\s*\(`),
		update: regexp.MustCompile(`\.\s*(?:Update|UpdateAsync|ExecuteUpdate|ExecuteUpdateAsync)\s*\(`),
	}
	phpSpec = &langSpec{
		fn:           regexp.MustCompile(`(?m)\bfunction[ \t]+\w+[ \t]*\(`),
		del:          regexp.MustCompile(`(?:->|::)\s*(?:delete|forceDelete|destroy|remove)\s*\(`),
		setter:       regexp.MustCompile(`->\s*` + setterNames + `\s*\(`),
		update:       regexp.MustCompile(`(?:->|::)\s*(?:update|updateOrFail|save|fill|forceFill)\s*\(`),
		entityDelete: true,
	}
	rbSpec = &langSpec{
		fn:           regexp.MustCompile(`(?m)^[ \t]*def[ \t]+\w+`),
		del:          regexp.MustCompile(`\.\s*(?:destroy_all|delete_all|really_destroy|destroy|delete)!?(?:[^\w!?]|$)`),
		setter:       regexp.MustCompile(`\.\s*(?:update_attribute|update_column)\s*\(\s*:(?:role|status|active|enabled|disabled|locked|suspended|admin)`),
		update:       regexp.MustCompile(`\.\s*(?:update_attributes|update_columns|update_all|assign_attributes|update)!?`),
		entityDelete: true,
	}
)

func specFor(lang lexctx.Lang) *langSpec {
	switch lang {
	case lexctx.LangJavaScript:
		return jsSpec
	case lexctx.LangPython:
		return pySpec
	case lexctx.LangJava, lexctx.LangKotlin:
		return jvmSpec
	case lexctx.LangGo:
		return goSpec
	case lexctx.LangCSharp:
		return csSpec
	case lexctx.LangPHP:
		return phpSpec
	case lexctx.LangRuby:
		return rbSpec
	}
	return nil
}
