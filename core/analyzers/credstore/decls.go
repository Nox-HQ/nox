package credstore

import (
	"regexp"
	"sort"
	"strings"

	"github.com/nox-hq/nox/core/lexctx"
)

// decl is one persisted column: its name, the model or table it belongs to,
// and the line it is declared on.
type decl struct {
	name, owner string
	off, line   int
	// from, to bound the owner's declaration: the class, struct, model or
	// table the column belongs to, or the whole file when there is none.
	from, to int
}

// owners are the model, entity, struct or table declarations of a file, in
// order, so a column is attributed to the last one before it.
type owner struct {
	off  int
	name string
}

var ownerRe = map[kind]*regexp.Regexp{
	kPython: regexp.MustCompile(`(?m)^[ \t]*class\s+(\w+)`),
	kJVM:    regexp.MustCompile(`\b(?:class|interface|record|object)\s+(\w+)`),
	kJS:     regexp.MustCompile(`\bclass\s+(\w+)|\b(?:model|define)\s*\(\s*['"](\w+)['"]|\b(\w+)\s*=\s*new\s+(?:mongoose\s*\.\s*)?Schema\b`),
	kGo:     regexp.MustCompile(`\btype\s+(\w+)\s+struct\b`),
	kCSharp: regexp.MustCompile(`\b(?:class|record)\s+(\w+)`),
	kPHP:    regexp.MustCompile(`\bclass\s+(\w+)|Schema\s*::\s*(?:create|table)\s*\(\s*['"](\w+)['"]`),
	kRuby:   regexp.MustCompile(`\bcreate_table\s*\(?\s*[:"'](\w+)|\bclass\s+(\w+)`),
	kPrisma: regexp.MustCompile(`(?m)^\s*model\s+(\w+)`),
}

func owners(k kind, text string) []owner {
	re := ownerRe[k]
	if re == nil {
		return nil
	}
	var out []owner
	for _, m := range re.FindAllStringSubmatchIndex(text, -1) {
		for g := 2; g+1 < len(m); g += 2 {
			if m[g] >= 0 {
				out = append(out, owner{off: m[0], name: text[m[g]:m[g+1]]})
				break
			}
		}
	}
	return out
}

// ownerAt returns the owner declared last before off and the span up to the
// next owner.
func ownerAt(ows []owner, off, size int) (name string, from, to int) {
	i := sort.Search(len(ows), func(i int) bool { return ows[i].off > off })
	if i == 0 {
		to = size
		if len(ows) > 0 {
			to = ows[0].off
		}
		return "", 0, to
	}
	to = size
	if i < len(ows) {
		to = ows[i].off
	}
	return ows[i-1].name, ows[i-1].off, to
}

// declarations returns the persisted string columns a file declares.
func declarations(f *file, repo *repoFacts) []decl {
	var ds []decl
	ows := owners(f.kind, f.text)
	add := func(name string, off int, own string) {
		_, from, to := ownerAt(ows, off, len(f.text))
		ds = append(ds, decl{name: name, owner: own, off: off, line: lexctx.LineForOffset(f.raw, off), from: from, to: to})
	}
	at := func(off int) string { n, _, _ := ownerAt(ows, off, len(f.text)); return n }
	switch f.kind {
	case kPython:
		pythonColumns(f, add, at)
	case kJVM:
		jvmFields(f, add, at)
	case kJS:
		jsColumns(f, add, at)
	case kGo:
		for _, m := range goFieldRe.FindAllStringSubmatchIndex(f.text, -1) {
			add(f.text[m[2]:m[3]], m[2], at(m[2]))
		}
	case kCSharp:
		csProperties(f, repo, add, at)
	case kPHP:
		phpColumns(f, add, at)
	case kRuby:
		for _, re := range []*regexp.Regexp{rubyColumnRe, rubyAddColumnRe} {
			for _, m := range re.FindAllStringSubmatchIndex(f.text, -1) {
				own := at(m[0])
				if len(m) > 5 && m[4] >= 0 {
					own = f.text[m[2]:m[3]]
					add(f.text[m[4]:m[5]], m[4], own)
					continue
				}
				add(f.text[m[2]:m[3]], m[2], own)
			}
		}
	case kPrisma:
		for _, m := range prismaFieldRe.FindAllStringSubmatchIndex(f.text, -1) {
			add(f.text[m[2]:m[3]], m[2], at(m[2]))
		}
	}
	// CREATE TABLE: a .sql file, or a statement in a string in code. The
	// statement is the owner's span.
	var sf, st int
	sqlColumns(f.text, func(name string, off int, table string) {
		ds = append(ds, decl{name: name, owner: table, off: off, line: lexctx.LineForOffset(f.raw, off), from: sf, to: st})
	}, func(from, to int) { sf, st = from, to })
	return ds
}

// Python: a SQLAlchemy Column / mapped_column, a Django or mongoengine text
// field, whose type is text.
var (
	pyFieldRe = regexp.MustCompile(`(?m)^[ \t]+(\w+)\s*(?::\s*Mapped\[[^\]\n]*\]\s*)?=\s*((?:\w+\s*\.\s*)*)` +
		`(Column|mapped_column|CharField|TextField|BinaryField|StringField|SlugField)\s*\(`)
	// mongoengineRe: StringField is a document field only under mongoengine;
	// WTForms has one too.
	mongoengineRe = regexp.MustCompile(`\bmongoengine\b`)
	pyNotText     = regexp.MustCompile(`\b(?:Integer|BigInteger|SmallInteger|Boolean|Date|DateTime|Time|Float|Numeric|Decimal|ForeignKey|` +
		`JSON|JSONB|Enum|Uuid|UUID|LargeBinary|Interval|ARRAY|relationship)\b`)
)

func pythonColumns(f *file, add func(string, int, string), at func(int) string) {
	mongo := mongoengineRe.MatchString(f.code)
	for _, m := range pyFieldRe.FindAllStringSubmatchIndex(f.code, -1) {
		prefix, kind := strings.ReplaceAll(f.code[m[4]:m[5]], " ", ""), f.code[m[6]:m[7]]
		switch kind {
		case "CharField", "TextField", "BinaryField", "SlugField":
			// A Django model field, not a forms or serializer field.
			if prefix != "models." {
				continue
			}
		case "StringField":
			if !mongo {
				continue
			}
		}
		if kind == "Column" || kind == "mapped_column" {
			end := closeOf(f.code, m[1]-1)
			if pyNotText.MatchString(f.code[m[1]:end]) && !strings.Contains(f.code[m[1]:end], "String") && !strings.Contains(f.code[m[1]:end], "Text") {
				continue
			}
		}
		add(f.code[m[2]:m[3]], m[2], at(m[2]))
	}
}

// Java and Kotlin: a String field of a class in a file that maps entities.
var (
	jvmEntity     = regexp.MustCompile(`@(?:Entity|Table|Document|MappedSuperclass|Embeddable|Column)\b`)
	javaFieldRe   = regexp.MustCompile(`\bString\s+(\w+)\s*[;=]`)
	kotlinFieldRe = regexp.MustCompile(`\b(?:val|var)\s+(\w+)\s*:\s*String\??`)
	// transientRe: a field the mapper does not persist.
	transientRe = regexp.MustCompile(`@Transient\b|\btransient\s`)
)

// lineStartBefore returns the start of the line n lines above the one holding
// off (n = 0 is that line itself), so a check can read a field's annotations.
func lineStartBefore(s string, off, n int) int {
	i := off
	for ; n >= 0; n-- {
		j := strings.LastIndexByte(s[:i], '\n')
		if j < 0 {
			return 0
		}
		i = j
	}
	return i + 1
}

func jvmFields(f *file, add func(string, int, string), at func(int) string) {
	if !jvmEntity.MatchString(f.code) {
		return
	}
	blocks := braceBlocks(f.code)
	for _, re := range []*regexp.Regexp{javaFieldRe, kotlinFieldRe} {
		for _, m := range re.FindAllStringSubmatchIndex(f.code, -1) {
			if !blocks.inTypeBody(m[0]) || transientRe.MatchString(f.code[lineStartBefore(f.code, m[0], 2):m[0]]) {
				continue
			}
			add(f.code[m[2]:m[3]], m[2], at(m[2]))
		}
	}
}

// JavaScript/TypeScript: a TypeORM column, a Mongoose schema key, a
// Sequelize attribute, all typed as text.
var (
	typeormColRe  = regexp.MustCompile(`@(?:Column|PrimaryColumn)\b`)
	typeormPropRe = regexp.MustCompile(`^\s*(?:@\w+(?:\s*\([^)]*\))?\s*)*(?:(?:public|private|protected|readonly|declare)\s+)*(\w+)\s*[!?]?\s*:\s*([\w| ]+?)\s*[;=\n]`)
	mongooseKeyRe = regexp.MustCompile(`\b(\w+)\s*:\s*(?:\{\s*type\s*:\s*)?(?:String|Schema\.Types\.String)\b`)
	sequelizeRe   = regexp.MustCompile(`\b(\w+)\s*:\s*(?:\{\s*type\s*:\s*)?(?:DataTypes|Sequelize)\s*\.\s*(?:STRING|TEXT|CHAR|CITEXT)\b`)
	mongooseFile  = regexp.MustCompile(`\bSchema\s*\(|mongoose`)
)

func jsColumns(f *file, add func(string, int, string), at func(int) string) {
	for _, m := range typeormColRe.FindAllStringIndex(f.code, -1) {
		from := m[1]
		if from < len(f.code) && f.code[from] == '(' {
			from = min(closeOf(f.code, from)+1, len(f.code))
		}
		rest := f.code[from:min(len(f.code), from+300)]
		pm := typeormPropRe.FindStringSubmatchIndex(rest)
		if len(pm) < 6 || !strings.Contains(rest[pm[4]:pm[5]], "string") {
			continue
		}
		add(rest[pm[2]:pm[3]], from+pm[2], at(from))
	}
	if mongooseFile.MatchString(f.code) {
		for _, m := range mongooseKeyRe.FindAllStringSubmatchIndex(f.code, -1) {
			add(f.code[m[2]:m[3]], m[2], at(m[2]))
		}
	}
	for _, m := range sequelizeRe.FindAllStringSubmatchIndex(f.code, -1) {
		add(f.code[m[2]:m[3]], m[2], at(m[2]))
	}
}

// Go: a string field with a GORM, sqlx or BSON tag (a json tag alone is a
// wire type, not a row).
var goFieldRe = regexp.MustCompile("(?m)^[ \\t]*(\\w+)[ \\t]+(?:\\*?string|sql\\.NullString)[ \\t]+`[^`\\n]*\\b(?:gorm|db|bson):")

// C#: a string property of an EF Core entity.
var (
	csPropRe   = regexp.MustCompile(`(?m)^[ \t]*public\s+(?:virtual\s+|required\s+)*string\??\s+(\w+)\s*\{\s*get\s*;`)
	csEntityRe = regexp.MustCompile(`\[(?:Table|Key|Column)\b`)
)

func csProperties(f *file, repo *repoFacts, add func(string, int, string), at func(int) string) {
	marked := csEntityRe.MatchString(f.code)
	for _, m := range csPropRe.FindAllStringSubmatchIndex(f.code, -1) {
		own := at(m[2])
		if !marked && !repo.dbSets[own] {
			continue
		}
		add(f.code[m[2]:m[3]], m[2], own)
	}
}

// PHP: a Doctrine column (attribute or docblock annotation), a Laravel
// migration column.
var (
	doctrineRe    = regexp.MustCompile(`(?:#\[\s*(?:ORM\\)?Column\b|@ORM\\Column\b)`)
	phpPropRe     = regexp.MustCompile(`\$(\w+)`)
	laravelColRe  = regexp.MustCompile(`\$table\s*->\s*(?:string|text|char|tinyText|mediumText|longText)\s*\(\s*['"](\w+)['"]`)
	phpNotTextCol = regexp.MustCompile(`type\s*[:=]\s*['"]?(?:integer|int|boolean|bool|datetime\w*|date\w*|float|decimal|json|uuid|guid|bigint|smallint)\b|Types::(?:INTEGER|BOOLEAN|DATE\w*|FLOAT|DECIMAL|JSON|GUID|BIGINT|SMALLINT)`)
)

func phpColumns(f *file, add func(string, int, string), at func(int) string) {
	raw := string(f.raw)
	for _, m := range doctrineRe.FindAllStringIndex(raw, -1) {
		end := min(len(raw), m[1]+400)
		attr := raw[m[1]:end]
		pm := phpPropRe.FindStringSubmatchIndex(attr)
		if len(pm) < 4 || phpNotTextCol.MatchString(attr[:pm[0]]) {
			continue
		}
		add(attr[pm[2]:pm[3]], m[1]+pm[2], at(m[0]))
	}
	for _, m := range laravelColRe.FindAllStringSubmatchIndex(f.text, -1) {
		add(f.text[m[2]:m[3]], m[2], at(m[0]))
	}
}

// Ruby: an ActiveRecord migration or schema column of a text type.
var (
	rubyColumnRe    = regexp.MustCompile(`\bt\s*\.\s*(?:string|text|citext)\s*\(?\s*[:"'](\w+)`)
	rubyAddColumnRe = regexp.MustCompile(`\badd_column\s*\(?\s*[:"'](\w+)["']?\s*,\s*[:"'](\w+)["']?\s*,\s*:(?:string|text|citext)\b`)
)

// Prisma: a String field of a model.
var prismaFieldRe = regexp.MustCompile(`(?m)^[ \t]*(\w+)[ \t]+String\??(?:[ \t]|$)`)

// SQL: the text columns of a CREATE TABLE, and of ALTER TABLE ... ADD.
var (
	createTableRe = regexp.MustCompile(`(?i)\bcreate\s+(?:temporary\s+|temp\s+)?table\s+(?:if\s+not\s+exists\s+)?([\w."` + "`" + `\[\]]+)\s*\(`)
	alterAddRe    = regexp.MustCompile(`(?i)\balter\s+table\s+(?:if\s+exists\s+)?([\w."` + "`" + `\[\]]+)\s+add\s+(?:column\s+)?(?:if\s+not\s+exists\s+)?["` + "`" + `\[]?(\w+)["` + "`" + `\]]?\s+(?:varchar|nvarchar|char|nchar|text|ntext|tinytext|mediumtext|longtext|clob|citext|character\s+varying|string)\b`)
	sqlColRe      = regexp.MustCompile(`(?i)^\s*["` + "`" + `\[]?(\w+)["` + "`" + `\]]?\s+(?:varchar|nvarchar|varchar2|nvarchar2|char|nchar|text|ntext|tinytext|mediumtext|longtext|clob|citext|character\s+varying|string)\b`)
)

func sqlColumns(text string, add func(string, int, string), span func(from, to int)) {
	lower := strings.ToLower(text)
	if !strings.Contains(lower, "table") || (!strings.Contains(lower, "create") && !strings.Contains(lower, "alter")) {
		return
	}
	for _, m := range createTableRe.FindAllStringSubmatchIndex(text, -1) {
		table := tableName(text[m[2]:m[3]])
		open := m[1] - 1
		end := closeOf(text, open)
		span(m[0], end)
		for _, part := range splitTop(text, open+1, end) {
			cm := sqlColRe.FindStringSubmatchIndex(text[part[0]:part[1]])
			if cm == nil {
				continue
			}
			add(text[part[0]+cm[2]:part[0]+cm[3]], part[0]+cm[2], table)
		}
	}
	for _, m := range alterAddRe.FindAllStringSubmatchIndex(text, -1) {
		span(m[0], m[1])
		add(text[m[4]:m[5]], m[4], tableName(text[m[2]:m[3]]))
	}
}

func tableName(s string) string {
	s = strings.Trim(s, "\"`[]")
	if i := strings.LastIndexByte(s, '.'); i >= 0 {
		s = s[i+1:]
	}
	return strings.Trim(s, "\"`[]")
}

// closeOf returns the offset of the bracket closing the one at open, or the
// end of s when it is never closed.
func closeOf(s string, open int) int {
	if open < 0 || open >= len(s) {
		return len(s)
	}
	o := s[open]
	var c byte
	switch o {
	case '(':
		c = ')'
	case '{':
		c = '}'
	case '[':
		c = ']'
	default:
		return len(s)
	}
	depth := 0
	for i := open; i < len(s); i++ {
		switch s[i] {
		case o:
			depth++
		case c:
			depth--
			if depth == 0 {
				return i
			}
		}
	}
	return len(s)
}

// splitTop splits s[from:to] at commas outside brackets.
func splitTop(s string, from, to int) [][2]int {
	var out [][2]int
	depth, start := 0, from
	for i := from; i < to && i < len(s); i++ {
		switch s[i] {
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			depth--
		case ',':
			if depth == 0 {
				out = append(out, [2]int{start, i})
				start = i + 1
			}
		}
	}
	if start < to {
		out = append(out, [2]int{start, min(to, len(s))})
	}
	return out
}

// blocks records each brace block of a file and whether it is the body of a
// type (class, interface, enum, record, object) rather than of a function or
// statement.
type blocks struct {
	open, close []int
	typeBody    []bool
}

var typeHeadRe = regexp.MustCompile(`\b(?:class|interface|enum|record|object)\s+\w+[^;{}()]*(?:\([^)]*\)[^;{}()]*)?$`)

func braceBlocks(code string) *blocks {
	b := &blocks{}
	var stack []int
	last := 0 // end of the previous statement or block boundary
	for i := 0; i < len(code); i++ {
		switch code[i] {
		case '{':
			head := code[last:i]
			b.open = append(b.open, i)
			b.close = append(b.close, len(code))
			b.typeBody = append(b.typeBody, typeHeadRe.MatchString(strings.TrimRight(head, " \t\r\n")))
			stack = append(stack, len(b.open)-1)
			last = i + 1
		case '}':
			if n := len(stack); n > 0 {
				b.close[stack[n-1]] = i
				stack = stack[:n-1]
			}
			last = i + 1
		case ';':
			last = i + 1
		}
	}
	return b
}

// inTypeBody reports whether off sits directly in a type's body (a field), or
// outside every block (a Kotlin primary-constructor property).
func (b *blocks) inTypeBody(off int) bool {
	inner := -1
	for i, o := range b.open {
		if o < off && off < b.close[i] {
			inner = i
		}
	}
	return inner < 0 || b.typeBody[inner]
}
