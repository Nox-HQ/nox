package data

import (
	"regexp"
	"strings"

	"github.com/nox-hq/nox/core/lexctx"
	"github.com/nox-hq/nox/core/srcfile"
)

// Go, C#, PHP and Ruby. The proposition, the identifier words, the protections
// and the report location are the ones of cleartextstore.go; this file only
// says how a write is spelled in those four languages:
//
//   - Go: GORM (`db.Create(&User{SSN: s})`, `Update("ssn", v)`, `Updates(map)`,
//     `u.SSN = v` then `db.Save(&u)`), Mongo (`InsertOne`, the update document
//     of `UpdateOne`), `os.WriteFile`, `json.NewEncoder(f).Encode`;
//   - C#: EF Core (`context.Users.Add(new User { Ssn = v })`, `e.TaxId = v` then
//     `SaveChanges`), `File.WriteAllText`;
//   - PHP: Eloquent (`User::create([...'ssn' => ...])`, `->update([...])`,
//     `DB::table()->insert([...])`, `$u->ssn = $x; $u->save()`), Doctrine
//     (`$e->setSsn($v); $em->persist($e)`), `file_put_contents`;
//   - Ruby: ActiveRecord (`User.create(ssn: v)`, `update(tax_id: v)`,
//     `insert_all`, `u.ssn = v; u.save`), `File.write`.
//
// SQL strings (`INSERT INTO ... (ssn)`, `UPDATE ... SET ssn =`) are read by
// scanSQL for every language, so database/sql, sqlx, PDO and Dapper need no
// call-name list.
func newStoreLang(l lexctx.Lang) bool {
	switch l {
	case lexctx.LangGo, lexctx.LangCSharp, lexctx.LangPHP, lexctx.LangRuby:
		return true
	}
	return false
}

var storeSinkReX = regexp.MustCompile(`(?:^|[^\w$])(?:\.\s*)?([A-Za-z_]\w*!?)\s*\(`)

// xSinks maps a call name, lower-cased and stripped of `_`, `!` and an `Async`
// suffix, to what the call does.
var xSinks = map[string]string{
	"save": "db", "create": "db", "createinbatches": "db", "insert": "db", "insertone": "db", "insertmany": "db",
	"insertall": "db", "insertgetid": "db", "upsert": "db", "upsertall": "db", "persist": "db", "add": "add", "addrange": "add",
	"update": "db", "updates": "db", "updatecolumn": "db", "updatecolumns": "db", "updateattribute": "db",
	"updateattributes": "db", "updateall": "db", "set": "set",
	// The first argument selects the rows; Go's Mongo calls take the update document last.
	"updateorcreate": "crit", "firstorcreate": "crit", "updateorinsert": "crit",
	"updateone": "last", "updatemany": "last", "replaceone": "last", "findoneandupdate": "last",
	"writefile": "file", "writealltext": "file", "writeallbytes": "file", "appendalltext": "file", "writealllines": "file",
	"appendalllines": "file", "fileputcontents": "file", "fputcsv": "file", "binwrite": "file",
	"write": "rubyfile", "encode": "goenc",
}

// xSinkName canonicalises a call name, or returns "" for a call that is not a
// write.
func xSinkName(name string) string {
	n := strings.ToLower(strings.NewReplacer("_", "", "!", "").Replace(name))
	if _, ok := xSinks[n]; ok {
		return n
	}
	if s := strings.TrimSuffix(n, "async"); s != n {
		if _, ok := xSinks[s]; ok {
			return s
		}
	}
	return ""
}

var (
	dotTailRe     = regexp.MustCompile(`(?:\.|->|::)\s*$`)
	dbRecvRe      = regexp.MustCompile(`(?i)\b(?:_?context|_?ctx|_?db\w*|\w*repo\w*|\w*repository|uow|unitofwork|session|\w*dbset)\b`)
	rubyFileRecv  = regexp.MustCompile(`\b(?:File|IO)\s*\.\s*$`)
	goEncoderRecv = regexp.MustCompile(`NewEncoder\(\s*(?i:f|fh|fp|fd|file\w*|\w*file|dst)\s*\)\s*\.\s*$`)
	columnLitRe   = regexp.MustCompile("^\\s*(?:[\"'`]([\\w.\\-]+)[\"'`]|:([A-Za-z_]\\w*))\\s*$")
)

// xSinkStore says whether the call at nameStart is a write worth reading and
// what it writes to.
func (t *storeText) xSinkStore(name, prefix string, _ bool) (string, bool) {
	dotted := dotTailRe.MatchString(strings.TrimRight(prefix, " \t\n"))
	switch xSinks[name] {
	case "add":
		return "database", t.lang == lexctx.LangCSharp && dotted && dbRecvRe.MatchString(prefix)
	case "set":
		return "database", strings.Contains(strings.ToLower(prefix), "update")
	case "file":
		return "file", true
	case "rubyfile":
		return "file", t.lang == lexctx.LangRuby && rubyFileRecv.MatchString(prefix)
	case "goenc":
		return "file", t.lang == lexctx.LangGo && goEncoderRecv.MatchString(prefix)
	}
	return "database", true
}

// scanSpanX reads the arguments of a write call.
func (t *storeText) scanSpanX(from, to int, name, store string) {
	args := topLevelArgs(t.masked, from, to)
	switch xSinks[name] {
	case "crit":
		for _, a := range args[min(1, len(args)):] {
			t.scanKeys(a[0], a[1], store)
		}
		return
	case "last":
		a := args[len(args)-1]
		t.scanKeys(a[0], a[1], store)
		return
	}
	// `Update("ssn", v)`, `update_column(:ssn, v)`: a column and its value.
	if k := xSinks[name]; len(args) >= 2 && (k == "db" || k == "set") {
		if m := columnLitRe.FindSubmatch(t.code[args[0][0]:args[0][1]]); m != nil {
			col := string(m[1]) + string(m[2])
			off := args[0][0] + strings.Index(string(t.code[args[0][0]:args[0][1]]), col)
			t.consider(off, col, string(t.code[args[1][0]:args[1][1]]), args[1][0], store)
			return
		}
	}
	t.scanKeys(from, to, store)
}

// keywordSepOK says whether `name<sep>` at bracket in is a key with a value.
func (t *storeText) keywordSepOK(sep, in byte, nameEnd int) bool {
	colonKwarg := nameEnd < len(t.content) && t.content[nameEnd] == ':'
	switch sep {
	case ':':
		if in == '{' {
			return true
		}
		return (t.lang == lexctx.LangRuby || t.lang == lexctx.LangCSharp) && (in == '(' || in == 0) && colonKwarg
	case '=':
		switch t.lang {
		case lexctx.LangPython, lexctx.LangKotlin:
			return in == '(' || in == 0
		case lexctx.LangCSharp:
			return in == '{'
		}
	}
	return false
}

var rocketRe = regexp.MustCompile(`(?:^|[^:\w])(?:["']([A-Za-z][A-Za-z0-9_\-]*)["']|:([A-Za-z_]\w*))\s*=>`)

// scanRockets reads `'ssn' => v` (PHP, Ruby) and `:ssn => v` (Ruby).
func (t *storeText) scanRockets(span []byte, from int, open []byte, skipped func(int) bool, store string) {
	if t.lang != lexctx.LangPHP && t.lang != lexctx.LangRuby {
		return
	}
	for _, m := range rocketRe.FindAllSubmatchIndex(span, -1) {
		var nameStart, nameEnd int
		if m[2] >= 0 {
			nameStart, nameEnd = from+m[2], from+m[3]
			if t.masked[nameStart-1] != t.content[nameStart-1] {
				continue
			}
		} else {
			nameStart, nameEnd = from+m[4], from+m[5]
			if t.masked[nameStart] != t.content[nameStart] {
				continue
			}
		}
		if skipped(nameStart) {
			continue
		}
		vs := from + m[1]
		for vs < len(t.content) && (t.content[vs] == ' ' || t.content[vs] == '\t' || t.content[vs] == '\n') {
			vs++
		}
		_ = open
		t.consider(nameStart, string(t.content[nameStart:nameEnd]), string(t.code[vs:valueEnd(t.masked, vs)]), vs, store)
	}
}

var (
	rubyEncryptsRe = regexp.MustCompile(`(?m)^\s*(?:encrypts|attr_encrypted|attr_encryptor|has_encrypted|lockbox_encrypts|vault_attribute)\b([^\n]*)`)
	rubyAttrNameRe = regexp.MustCompile(`:(\w+)|["'](\w+)["']`)
	phpCastRe      = regexp.MustCompile(`["'](\w+)["']\s*=>\s*["'](?:encrypted|hashed)[^"']*["']`)
)

func normName(s string) string {
	return strings.ToLower(strings.ReplaceAll(s, "_", ""))
}

// protectedNames are the attributes this file declares encrypted at the model
// (Rails `encrypts :ssn`, `attr_encrypted`, `lockbox`; Laravel's `encrypted`
// and `hashed` casts). Only the file itself is read: a controller that writes
// the attribute of a model declared elsewhere is a known false positive.
func (t *storeText) protectedNames() map[string]bool {
	if t.prot != nil {
		return t.prot
	}
	t.prot = map[string]bool{}
	switch t.lang {
	case lexctx.LangRuby:
		for _, m := range rubyEncryptsRe.FindAllSubmatch(t.code, -1) {
			for _, a := range rubyAttrNameRe.FindAllSubmatch(m[1], -1) {
				t.prot[normName(string(a[1])+string(a[2]))] = true
			}
		}
	case lexctx.LangPHP:
		for _, m := range phpCastRe.FindAllSubmatch(t.code, -1) {
			t.prot[normName(string(m[1]))] = true
		}
	}
	return t.prot
}

func (t *storeText) nameProtected(name string) bool {
	p := t.protectedNames()
	return len(p) > 0 && p[normName(name)]
}

// ---------------------------------------------------------------------------
// Entities saved later in the same function

var phpAssignRe = regexp.MustCompile(`(\$[A-Za-z_]\w*)((?:\s*->\s*[A-Za-z_]\w*)*)\s*->\s*([A-Za-z_]\w*)\s*=[^=>~]`)
var phpSetterRe = regexp.MustCompile(`(\$[A-Za-z_]\w*)\s*->\s*set([A-Z]\w*)\s*\(`)
var saveChangesRe = regexp.MustCompile(`SaveChanges`)

// persistsRecvX reports a save of recv in b[from:to]: `repo.Save(&recv)`,
// `em->persist($recv)`, `ctx.Add(recv)`, or `recv.save` with no parentheses.
func (t *storeText) persistsRecvX(from, to int, recv string) bool {
	if from >= to {
		return false
	}
	seg := t.masked[from:to]
	if t.lang == lexctx.LangCSharp && saveChangesRe.Match(seg) {
		return true
	}
	if recv == "self" {
		return regexp.MustCompile(`(?:^|[^\w$.])(?:self\s*\.\s*)?(?:save|persist|update)!?\b`).Match(seg)
	}
	q := srcfile.Quote(recv)
	re := regexp.MustCompile(`(?i)(?:(?:\.|->|::)\s*(?:save|persist|merge|add|addrange|store|insert|update|updates|put|create|upsert|saveall)\w*!?\s*\(\s*(?:[^;\n]{0,200}?[^\w$.])?` + q + `\b)|(?:(?:^|[^\w$.])` + q + `\s*(?:\.|->)\s*(?:save|persist|merge|store|update|insert|create|upsert)\w*!?)`)
	return re.Match(seg)
}

func (t *storeText) scanAssignmentsX() {
	re := assignRe
	if t.lang == lexctx.LangPHP {
		re = phpAssignRe
	}
	for _, m := range re.FindAllSubmatchIndex(t.masked, -1) {
		recv := string(t.masked[m[2]:m[3]])
		nameStart, nameEnd := m[6], m[7]
		kind := identifierKind(string(t.content[nameStart:nameEnd]))
		if kind == "" || t.masked[nameStart] != t.content[nameStart] || t.nameProtected(string(t.content[nameStart:nameEnd])) {
			continue
		}
		t.recordAssigned(m[1]-1, nameStart, recv, kind)
	}
	if t.lang != lexctx.LangPHP {
		return
	}
	for _, m := range phpSetterRe.FindAllSubmatchIndex(t.masked, -1) {
		recv := string(t.masked[m[2]:m[3]])
		kind := identifierKind(string(t.content[m[4]:m[5]]))
		open := m[1] - 1
		c := closeOf(t.masked, open)
		if kind == "" || c < 0 || t.masked[m[4]] != t.content[m[4]] || t.nameProtected(string(t.content[m[4]:m[5]])) {
			continue
		}
		value := string(t.code[open+1 : c])
		if literalValueRe.MatchString(value) || protectRe.MatchString(value) || !t.persistsRecvX(c, t.windowEnd(c), recv) {
			continue
		}
		if v := strings.TrimSpace(value); simpleChainRe.MatchString(v) && t.assignedProtected(open, rootIdent(v)) {
			continue
		}
		t.record(m[4], kind, "database")
	}
}

// recordAssigned records `recv.name = value` when recv is saved afterwards.
func (t *storeText) recordAssigned(valueStart, nameStart int, recv, kind string) {
	ve := valueEnd(t.masked, valueStart)
	if nl := indexByte(t.masked[valueStart:ve], '\n'); nl >= 0 && !strings.ContainsAny(string(t.masked[valueStart:valueStart+nl]), "([{") {
		ve = valueStart + nl
	}
	value := string(t.code[valueStart:ve])
	if literalValueRe.MatchString(value) || protectRe.MatchString(value) || !t.persistsRecvX(ve, t.windowEnd(ve), recv) {
		return
	}
	if v := strings.TrimSpace(value); simpleChainRe.MatchString(v) && t.assignedProtected(valueStart, rootIdent(v)) {
		return
	}
	t.record(nameStart, kind, "database")
}

func indexByte(b []byte, c byte) int {
	for i, x := range b {
		if x == c {
			return i
		}
	}
	return -1
}

// ---------------------------------------------------------------------------
// A literal bound to a variable that is saved later

var (
	goLitRe     = regexp.MustCompile(`&?([A-Z]\w*(?:\.[A-Z]\w*)?)\s*\{`)
	csLitRe     = regexp.MustCompile(`new\s+([A-Z]\w*)\s*(?:\(\s*\))?\s*\{`)
	phpNewRe    = regexp.MustCompile(`new\s+([A-Z]\w*)\s*\(`)
	rubyNewRe   = regexp.MustCompile(`([A-Z]\w*(?:::[A-Z]\w*)*)\s*\.\s*new\s*\(`)
	boundVarRe  = regexp.MustCompile(`(\$?@?[A-Za-z_]\w*)\s*(?::=|=)\s*&?(?:new\s+)?$`)
	storeLitRes = map[lexctx.Lang]*regexp.Regexp{lexctx.LangGo: goLitRe, lexctx.LangCSharp: csLitRe, lexctx.LangPHP: phpNewRe, lexctx.LangRuby: rubyNewRe}
)

func (t *storeText) scanBuildersX() {
	re := storeLitRes[t.lang]
	for _, m := range re.FindAllSubmatchIndex(t.masked, -1) {
		if t.masked[m[0]] != t.content[m[0]] {
			continue
		}
		bound := boundVarRe.FindStringSubmatch(t.stmtPrefix(m[0]))
		if bound == nil {
			continue // an inline literal is read as the argument of the write call
		}
		recv := strings.TrimPrefix(bound[1], "@")
		open := m[1] - 1
		end := closeOf(t.masked, open)
		if end < 0 {
			continue
		}
		sub := &storeText{lang: t.lang, path: t.path, content: t.content, code: t.code, masked: t.masked, lineStart: t.lineStart, hits: map[int]*storeHit{}, prot: t.protectedNames()}
		sub.scanKeys(open, end+1, "database")
		if len(sub.hits) == 0 || !t.persistsRecvX(end+1, t.windowEnd(end+1), recv) {
			continue
		}
		for ln, h := range sub.hits {
			cur := t.hits[ln]
			if cur == nil {
				t.hits[ln] = h
				continue
			}
			for k := range h.kinds {
				cur.kinds[k] = true
			}
			for k := range h.stores {
				cur.stores[k] = true
			}
		}
	}
}
