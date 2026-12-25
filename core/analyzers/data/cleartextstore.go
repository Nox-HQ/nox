package data

import (
	"bytes"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"unicode"

	"github.com/nox-hq/nox/core/findings"
	"github.com/nox-hq/nox/core/lexctx"
	"github.com/nox-hq/nox/core/rules"
	"github.com/nox-hq/nox/core/source"
	"github.com/nox-hq/nox/core/srcfile"
)

// RuleCleartextStore (DATA-013) reports a highly sensitive personal or
// financial identifier written to storage as it came (CWE-312, Cleartext
// Storage of Sensitive Information).
//
// THE PROPOSITION. Application code persists a social security number, a card
// number or CVV, a bank account number or IBAN, or a tax,
// passport or national identifier -- to a database (an ORM insert, create,
// update or save, a `.values({...})` or `data: {...}` object, an
// INSERT INTO or UPDATE ... SET statement), to a file (`write_text`,
// `json.dump`, `writeFile`), or to browser storage (`localStorage.setItem`) --
// and nothing in sight encrypts, hashes, tokenizes or masks it first. A
// database dump, a backup, a log export or a cross-site script then exposes
// the identifier itself.
//
// A bank routing number (ABA) or sort code is deliberately NOT one: it names the
// bank, is printed on every cheque and is public, so it identifies no account.
//
// The identifiers are WORDS of a field, key or variable name in any case style
// (`ssn`, `social_security_number`, `cardNumber`, `cvv`, `bankAccountNumber`,
// `iban`, `taxId`, `passport_number`, `national_id`; `pan`
// and `tin` only as the whole name). A plain `account_number` (a customer
// reference), a date of birth, an e-mail address, a phone number, an address
// and a name are too ordinary to claim and are not read.
//
// What binds the name to a write, one of:
//
//   - the name is a key, keyword argument, shorthand property or builder call
//     inside the arguments of a write call (the call's name is the sink);
//   - the name is a field assigned on an entity (`account.ssn = x`,
//     `entity.setSsn(x)`) that is passed to a save call in the same function;
//   - the name is a constructor keyword (`Payout(bank_account_number=n)`,
//     `new Patient({ ssn })`) and a save call follows in the same function;
//   - the name is a column of an INSERT INTO list or an UPDATE ... SET
//     assignment in a string;
//   - the name is the key of `localStorage` or `sessionStorage`.
//
// COUNTEREXAMPLES, each with a test:
//
//   - the value passes through encrypt, cipher, fernet, kms, vault, seal,
//     hash, hmac, tokenize, mask, redact or last4, or the variable was assigned
//     from such a call earlier in the file;
//   - the name says it is protected (`ssnEncrypted`, `encrypted_ssn`,
//     `ssn_hash`, `ssnLast4`, `card_masked`, `cardToken`) or is not the value
//     (`hasSsn`, `ssnType`, `cardNumberLabel`);
//   - a read or filter (`where: { taxId }`, `findOne({ ssn })`,
//     `filter(ssn=...)`): only writes count, and the criteria of an update are
//     not the written data;
//   - a model or schema declaration alone (a Django or TypeORM field, a
//     SQLAlchemy Column): the rule reports the write, not the declaration;
//   - a literal value (`null`, `""`, a constant), a request to a payment
//     processor or HTTP client (the recommended way to hand over a card);
//   - comments and strings that are not keys;
//   - test, spec, fixture, seed, migration, example, documentation, mock and
//     story files; minified, bundled, vendored, generated and static files.
//
// WHERE IT IS REPORTED: the line holding the sensitive name in the write, one
// finding per (file, line). Metadata carries `cwe`, the kind of identifier
// (`ssn`, `card`, `bank`, `government`) and the store (database, file,
// browser). The value is never read into the finding.
//
// LANGUAGES: Python, JavaScript/TypeScript, Java, Kotlin, and Go, C#, PHP and
// Ruby. The last four spell the same writes differently (GORM, EF Core,
// Eloquent and Doctrine, ActiveRecord, `File.write`, `os.WriteFile`); see
// cleartextstore_langs.go. Ruby `encrypts`/`attr_encrypted`/`lockbox` and PHP
// `encrypted` casts protect that attribute only within the file that declares
// them; a controller writing an attribute whose model is declared in another
// file is a known false positive.
//
// KNOWN FALSE NEGATIVES: Ruby calls without parentheses (`User.create ssn: x`);
// a PHP array built in a variable and passed to `create($data)`; a Go `map` or
// struct built in one statement and written in another (except a literal bound
// to a variable that is saved in the same function); a record built in one function
// and written in another; a dict or object assembled in a variable and passed
// to the write call (`json.dump(record, f)`); `get_or_create` and
// `update_or_create` lookup keywords; an ORM call this list does not name; a
// name outside the word list (`payoutAccount` holding an account number, unless
// its value is a member named for one); `f.write(...)` and a stream's `write`,
// which cannot be told from an HTTP response; an entity assigned in a helper
// that never saves it.
const RuleCleartextStore = "DATA-013"

// newCleartextStoreRule returns a fresh copy of the rule for a RuleSet. Add
// writes derived fields onto the *Rule it receives, so the package-level value
// is never handed to one.
func newCleartextStoreRule() *rules.Rule {
	r := *cleartextStoreRule
	return &r
}

var cleartextStoreRule = &rules.Rule{
	ID:          RuleCleartextStore,
	Version:     "1.0",
	Description: "A highly sensitive personal or financial identifier (social security, card number or CVV, bank account number, IBAN, tax, passport or national ID) is written to a database, file or browser storage without application-level encryption, hashing, tokenization or masking",
	Severity:    findings.SeverityMedium,
	Confidence:  findings.ConfidenceMedium,
	Tags:        []string{"data-sensitivity", "pii", "cleartext", "storage"},
	Metadata:    map[string]string{"cwe": "CWE-312"},
	Remediation: "Encrypt the identifier at the application layer (envelope encryption with a key from a KMS) before it is stored. Tokenize card data with the payment processor (PCI DSS) rather than storing it, keep only the last four digits for display, and restrict who can read the column.",
	References:  []string{"https://cwe.mitre.org/data/definitions/312.html"},
}

const (
	maxStoreFile = 2 << 20
	maxStoreLine = 1000
	maxStoreAvg  = 300
)

func storeLang(l lexctx.Lang) bool {
	switch l {
	case lexctx.LangJavaScript, lexctx.LangPython, lexctx.LangJava, lexctx.LangKotlin, lexctx.LangGo, lexctx.LangCSharp, lexctx.LangPHP, lexctx.LangRuby:
		return true
	}
	return false
}

// langOf reads Kotlin as well, which lexctx.LangFromPath does not map by
// extension.
func storeLangOf(path string) lexctx.Lang {
	if strings.EqualFold(filepath.Ext(path), ".kt") {
		return lexctx.LangKotlin
	}
	return lexctx.LangFromPath(path)
}

var storeSkipDirs = map[string]bool{
	"test": true, "tests": true, "__tests__": true, "e2e": true, "spec": true, "specs": true, "testing": true, "testdata": true,
	"fixture": true, "fixtures": true, "mock": true, "mocks": true, "__mocks__": true,
	"example": true, "examples": true, "sample": true, "samples": true,
	"doc": true, "docs": true, "seed": true, "seeds": true, "seeders": true, "migrations": true, "migration": true,
	"stories": true, "storybook": true, "static": true, "public": true, "plugins": true, "vendor": true,
	"dist": true, "build": true, "out": true, "target": true, "generated": true, "node_modules": true,
	"bower_components": true, "third_party": true, "site-packages": true, "assets": true,
	"migrate": true, "factories": true, "factory": true,
}

// storeSkipPath is a file whose writes are not the application's own: tests,
// fixtures, seeds, migrations, examples, documentation, mocks, stories and
// vendored or built output.
func storeSkipPath(path string) bool {
	if source.IsTestPath(path) {
		return true
	}
	p := strings.ReplaceAll(strings.ToLower(path), "\\", "/")
	segs := strings.Split(p, "/")
	for _, d := range segs[:len(segs)-1] {
		if storeSkipDirs[d] {
			return true
		}
	}
	base := segs[len(segs)-1]
	for _, w := range []string{".min.", "bundle", "mock", "fixture", "seed", "migration", "example", "sample", "template", ".stories.", ".story.", ".spec.", ".test.", "_spec.", "-spec."} {
		if strings.Contains(base, w) {
			return true
		}
	}
	return false
}

func storeMinified(content []byte) bool {
	lines := bytes.Count(content, []byte{'\n'}) + 1
	if len(content)/lines > maxStoreAvg {
		return true
	}
	for rest := content; len(rest) > 0; {
		i := bytes.IndexByte(rest, '\n')
		if i < 0 {
			i = len(rest)
		}
		if i > maxStoreLine {
			return true
		}
		if i == len(rest) {
			break
		}
		rest = rest[i+1:]
	}
	return false
}

// ---------------------------------------------------------------------------
// Names

// splitWords lowercases an identifier into its words at `_`, `-`, `.`, `$` and
// camel-case boundaries. A digit stays with the letters before it (`last4`).
func splitWords(name string) []string {
	var words []string
	var cur []rune
	flush := func() {
		if len(cur) > 0 {
			words = append(words, strings.ToLower(string(cur)))
			cur = cur[:0]
		}
	}
	rs := []rune(name)
	for i, r := range rs {
		switch {
		case r == '_' || r == '-' || r == '.' || r == '$' || r == ' ':
			flush()
		case unicode.IsUpper(r):
			if len(cur) > 0 {
				prev := rs[i-1]
				nextLower := i+1 < len(rs) && unicode.IsLower(rs[i+1])
				if unicode.IsLower(prev) || unicode.IsDigit(prev) || (unicode.IsUpper(prev) && nextLower) {
					flush()
				}
			}
			cur = append(cur, r)
		default:
			cur = append(cur, r)
		}
	}
	flush()
	return words
}

type idPattern struct {
	words []string
	kind  string
	whole bool // the whole name, with nothing before or after
}

var idPatterns = []idPattern{
	{[]string{"ssn"}, "ssn", false},
	{[]string{"social", "security"}, "ssn", false},
	{[]string{"card", "number"}, "card", false},
	{[]string{"card", "cvv"}, "card", false},
	{[]string{"card", "cvc"}, "card", false},
	{[]string{"cvv"}, "card", false},
	{[]string{"cvc"}, "card", false},
	{[]string{"pan"}, "card", true},
	{[]string{"bank", "account"}, "bank", false},
	{[]string{"iban"}, "bank", false},
	{[]string{"tax", "id"}, "government", false},
	{[]string{"tin"}, "government", true},
	{[]string{"passport"}, "government", false},
	{[]string{"national", "id"}, "government", false},
}

// trailingOK are the words that may follow an identifier without changing what
// it names: `ssnValue`, `cardNumberRaw`. Anything else (`ssnType`, `taxIdLabel`,
// `bankAccountId`) names something other than the identifier.
var trailingOK = map[string]bool{
	"number": true, "no": true, "num": true, "value": true, "raw": true, "plain": true,
	"plaintext": true, "text": true, "str": true, "string": true, "input": true,
}

// protectedWords in a name say the value is already protected, or that the
// name is not the value (a flag, a label).
var protectedWords = map[string]bool{
	"encrypted": true, "encrypt": true, "encryption": true, "enc": true, "cipher": true, "ciphertext": true,
	"hash": true, "hashed": true, "hmac": true, "digest": true, "last4": true, "last": true, "masked": true,
	"mask": true, "redacted": true, "token": true, "tokenized": true, "vault": true, "kms": true, "sealed": true,
	"fingerprint": true, "truncated": true, "has": true, "is": true, "show": true, "valid": true, "validate": true,
	"validated": true, "required": true, "enabled": true, "error": true, "errors": true, "label": true,
	"placeholder": true, "regex": true, "pattern": true, "length": true, "count": true, "format": true, "hint": true,
}

// identifierKind returns the kind of identifier a name stands for, or "".
func identifierKind(name string) string {
	words := splitWords(name)
	if len(words) == 0 {
		return ""
	}
	for _, w := range words {
		if protectedWords[w] {
			return ""
		}
	}
	for _, p := range idPatterns {
		if p.whole {
			if len(words) == len(p.words) && words[0] == p.words[0] {
				return p.kind
			}
			continue
		}
	scan:
		for i := 0; i+len(p.words) <= len(words); i++ {
			for j, w := range p.words {
				if words[i+j] != w {
					continue scan
				}
			}
			for _, t := range words[i+len(p.words):] {
				if !trailingOK[t] {
					continue scan
				}
			}
			return p.kind
		}
	}
	return ""
}

// protectRe finds a value that has been through a protecting transformation.
var protectRe = regexp.MustCompile(`(?i)encrypt|cipher|fernet|\bkms|vault|seal|hash|hmac|tokeni|token|mask|redact|last_?4|digest|crypt|argon|pbkdf|\baes|gpg|pgp|anonymi|pseudonym|obfusc|sodium|\btink\b|protect|scrub|sha\d|md5|blake|` + truncatedRe)

// truncatedRe is truncation to the last four characters, which is masking:
// `.slice(-4)`, `.substring(x.length - 4)`, `x[-4:]`, `takeLast(4)`, `right(x, 4)`.
const truncatedRe = `\.(?:slice|substring|substr)\([^)]*-\s*4\b|\[\s*-\s*4\s*:|take_?last\(\s*4\b|\bright\([^)]*,\s*4\s*\)|` +
	// Go `s[len(s)-4:]`, C# `s[^4..]`, Ruby `s[-4..]` and `.last(4)`, PHP `substr($s, -4)`.
	`\[\s*len\([^)]*\)\s*-\s*4\s*:|\[\s*\^\s*4\s*\.\.|\[\s*-\s*4\s*\.\.|\.last\(\s*4\b|\bsubstr\([^)]*,\s*-\s*4\b`

var literalValueRe = regexp.MustCompile(`^\s*(?:null|None|nil|undefined|true|false|True|False|NULL|-?\d[\d_.]*|"[^"]*"|'[^']*'|` + "`[^`$]*`" + `)\s*[,)}]?\s*$`)

var simpleChainRe = regexp.MustCompile(`^\s*(?:await\s+)?[A-Za-z_$&@][\w$]*(?:\s*(?:[.?]+|->|::)\s*[A-Za-z_$][\w$]*)*(?:\(\s*\))?\s*$`)

var lastSegRe = regexp.MustCompile(`([A-Za-z_$][\w$]*)(?:\(\s*\))?\s*$`)

// valueKind is the identifier a value names when it is a plain member access
// or getter whose last segment is one (`req.body.bankAccountNumber`,
// `dto.getSsn()`).
func valueKind(value string) string {
	if !simpleChainRe.MatchString(value) {
		return ""
	}
	m := lastSegRe.FindStringSubmatch(strings.TrimSpace(value))
	if m == nil {
		return ""
	}
	seg := m[1]
	if len(seg) > 3 && strings.HasPrefix(seg, "get") && unicode.IsUpper(rune(seg[3])) {
		seg = seg[3:]
	}
	return identifierKind(seg)
}

// ---------------------------------------------------------------------------
// File

type storeText struct {
	lang      lexctx.Lang
	path      string
	content   []byte
	code      []byte // comments blanked, strings intact
	masked    []byte // comments and string bodies blanked
	lineStart []int
	depth     []int32 // brace depth before each byte, built on first use
	hits      map[int]*storeHit
	prot      map[string]bool // attributes the file declares encrypted
}

type storeHit struct {
	kinds  map[string]bool
	stores map[string]bool
}

func newStoreText(path string, lang lexctx.Lang, content []byte) *storeText {
	t := &storeText{lang: lang, path: path, content: content, hits: map[int]*storeHit{}}
	t.masked = lexctx.MaskNonCode(lang, content)
	t.code = make([]byte, len(content))
	copy(t.code, content)
	for _, r := range lexctx.Classify(lang, content) {
		if r.Kind == lexctx.KindComment {
			for k := r.Start; k < r.End; k++ {
				if t.code[k] != '\n' {
					t.code[k] = ' '
				}
			}
		}
	}
	t.lineStart = []int{0}
	for i, c := range content {
		if c == '\n' {
			t.lineStart = append(t.lineStart, i+1)
		}
	}
	return t
}

func (t *storeText) lineOf(off int) int {
	return sort.SearchInts(t.lineStart, off+1) // 1-based
}

func (t *storeText) record(off int, kind, store string) {
	if kind == "" {
		return
	}
	ln := t.lineOf(off)
	h := t.hits[ln]
	if h == nil {
		h = &storeHit{kinds: map[string]bool{}, stores: map[string]bool{}}
		t.hits[ln] = h
	}
	h.kinds[kind] = true
	h.stores[store] = true
}

func (t *storeText) findings() []findings.Finding {
	lines := make([]int, 0, len(t.hits))
	for ln := range t.hits {
		lines = append(lines, ln)
	}
	sort.Ints(lines)
	out := make([]findings.Finding, 0, len(lines))
	for _, ln := range lines {
		h := t.hits[ln]
		kinds, stores := keys(h.kinds), keys(h.stores)
		r := cleartextStoreRule
		out = append(out, findings.Finding{
			RuleID: r.ID, Severity: r.Severity, Confidence: r.Confidence,
			Message:  "Sensitive identifier (" + strings.Join(kinds, ", ") + ") written to " + strings.Join(stores, ", ") + " storage without application-level encryption, hashing or tokenization",
			Location: findings.Location{FilePath: t.path, StartLine: ln, EndLine: ln},
			Metadata: map[string]string{"cwe": "CWE-312", "identifier": strings.Join(kinds, ","), "store": strings.Join(stores, ","), "language": t.lang.String()},
		})
	}
	return out
}

func keys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// scanCleartextStore reports the sensitive identifiers one file writes.
func scanCleartextStore(path string, content []byte) []findings.Finding {
	lang := storeLangOf(path)
	if !storeLang(lang) || len(content) > maxStoreFile || storeSkipPath(path) || storeMinified(content) || source.IsGenerated(content) {
		return nil
	}
	if !storePrefilter.Match(content) {
		return nil
	}
	t := newStoreText(path, lang, content)
	t.scanSinks()
	t.scanAssignments()
	t.scanBuilders()
	t.scanStorage()
	t.scanSQL()
	return t.findings()
}

// storePrefilter is a cheap test: a file naming none of the identifiers
// cannot match.
var storePrefilter = regexp.MustCompile(`(?i)ssn|social|card|cvv|cvc|\bpan\b|bank|iban|tax|\btin\b|passport|national`)

// ---------------------------------------------------------------------------
// Bracket helpers (on the masked text)

const maxSpan = 12000

// closeOf returns the index of the bracket that closes the one at open, or -1.
func closeOf(b []byte, open int) int {
	depth := 0
	for i := open; i < len(b) && i < open+maxSpan; i++ {
		switch b[i] {
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			depth--
			if depth == 0 {
				return i
			}
		}
	}
	return -1
}

// topLevelArgs splits b[from:to] at depth-zero commas.
func topLevelArgs(b []byte, from, to int) [][2]int {
	var out [][2]int
	depth, start := 0, from
	for i := from; i < to; i++ {
		switch b[i] {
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
	return append(out, [2]int{start, to})
}

// valueEnd is the end of the value starting at from: the next depth-zero
// comma or the bracket that closes the enclosing group.
func valueEnd(b []byte, from int) int {
	depth := 0
	for i := from; i < len(b) && i < from+600; i++ {
		switch b[i] {
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			depth--
			if depth < 0 {
				return i
			}
		case ',':
			if depth == 0 {
				return i
			}
		case ';':
			if depth == 0 {
				return i
			}
		}
	}
	return min(len(b), from+600)
}

// openers returns, for each byte of b[from:to], the innermost bracket that is
// open there (0 at the top level of the span).
func openers(b []byte, from, to int) []byte {
	out := make([]byte, to-from)
	var stack []byte
	for i := from; i < to; i++ {
		if len(stack) > 0 {
			out[i-from] = stack[len(stack)-1]
		}
		switch b[i] {
		case '(', '[', '{':
			stack = append(stack, b[i])
		case ')', ']', '}':
			if len(stack) > 0 {
				stack = stack[:len(stack)-1]
			}
		}
	}
	return out
}

// ---------------------------------------------------------------------------
// Sinks

var storeSinkRe = regexp.MustCompile(`(?:^|[^\w$])(?:\.\s*)?(save|saveAndFlush|saveAll|persist|insert|insertOne|insertMany|insert_one|insert_many|create|createMany|bulkCreate|bulk_create|upsert|update|updateOne|updateMany|update_one|update_many|findOneAndUpdate|findByIdAndUpdate|replaceOne|values|set|setItem|write_text|write_bytes|writeFile|writeFileSync|appendFile|appendFileSync|dump|writerow|bulk_save_objects|add|add_all|merge)\s*\(`)

var fileSinks = map[string]bool{"write_text": true, "write_bytes": true, "writeFile": true, "writeFileSync": true, "appendFile": true, "appendFileSync": true, "dump": true, "writerow": true}

// criteriaFirst are the update calls whose first argument selects rows.
var criteriaFirst = map[string]bool{"updateOne": true, "updateMany": true, "update_one": true, "update_many": true, "findOneAndUpdate": true, "replaceOne": true}

var processorRe = regexp.MustCompile(`(?i)stripe|paypal|braintree|plaid|adyen|square|razorpay|twilio|checkout\.|axios|fetch|requests\.|\bhttp|\.request|\bapi\.|client\.`)

var addRecvRe = regexp.MustCompile(`(?i)(?:session\w*|sess|db|em|entitymanager|\w*repo\w*|\w*dao|\w*store|conn\w*|tx|transaction|manager)\s*\.\s*$`)

var declPrefixRe = regexp.MustCompile(`(?:\b(?:def|function|fun|func)\s+)$`)

var skipKeyRe = regexp.MustCompile(`\b(?:where|filter|select|include|orderBy|order_by|query|having|criteria|conditions|lookup)["'` + "`" + `]?\s*:\s*\{`)

// stmtPrefix is the text of the statement before off, at most 300 bytes.
func (t *storeText) stmtPrefix(off int) string {
	from := max(0, off-300)
	s := string(t.masked[from:off])
	if i := strings.LastIndexAny(s, ";"); i >= 0 {
		s = s[i+1:]
	}
	if i := strings.Index(s, "\n\n"); i >= 0 {
		s = s[i+2:]
	}
	return s
}

func (t *storeText) scanSinks() {
	sinkRe, extra := storeSinkRe, newStoreLang(t.lang)
	if extra {
		sinkRe = storeSinkReX
	}
	for _, m := range sinkRe.FindAllSubmatchIndex(t.masked, -1) {
		name := string(t.masked[m[2]:m[3]])
		if extra {
			if name = xSinkName(name); name == "" {
				continue
			}
		}
		open := m[1] - 1
		for t.masked[open] != '(' {
			open--
		}
		nameStart := m[2]
		if t.masked[nameStart] != t.content[nameStart] {
			continue
		}
		prefix := t.stmtPrefix(nameStart)
		dotted := strings.HasSuffix(strings.TrimRight(prefix, " \t\n"), ".")
		if declPrefixRe.MatchString(prefix) || processorRe.MatchString(prefix) {
			continue
		}
		if extra {
			store, ok := t.xSinkStore(name, prefix, dotted)
			if !ok {
				continue
			}
			if end := closeOf(t.masked, open); end >= 0 {
				t.scanSpanX(open+1, end, name, store)
			}
			continue
		}
		switch name {
		case "set":
			if !strings.Contains(prefix, "update") {
				continue
			}
		case "update":
			if t.lang == lexctx.LangPython && !strings.Contains(prefix, "objects") && !strings.Contains(prefix, "filter(") &&
				!strings.Contains(prefix, "query") && !strings.Contains(prefix, "session") && !strings.Contains(prefix, "where(") {
				continue
			}
		case "add", "add_all", "merge":
			if !dotted || !addRecvRe.MatchString(strings.TrimRight(prefix, " \t\n")) {
				continue
			}
		}
		end := closeOf(t.masked, open)
		if end < 0 {
			continue
		}
		store := "database"
		switch {
		case fileSinks[name]:
			store = "file"
		case name == "setItem":
			store = "browser"
			if !storageRecv.MatchString(prefix) {
				continue
			}
			t.storageKey(open, end)
		}
		t.scanSpan(open+1, end, name, store)
	}
}

var storageRecv = regexp.MustCompile(`(?i)(?:local|session)Storage\s*\.\s*$`)

// scanSpan reads the keys written in the arguments of a call.
func (t *storeText) scanSpan(from, to int, sink, store string) {
	args := [][2]int{{from, to}}
	if sink == "update" || criteriaFirst[sink] {
		all := topLevelArgs(t.masked, from, to)
		if len(all) >= 2 {
			second := string(t.masked[all[1][0]:all[1][1]])
			switch {
			case criteriaFirst[sink]:
				args = all[1:]
			case regexp.MustCompile(`\bwhere\b`).MatchString(second):
				args = all[:1]
			default:
				args = all[1:]
			}
		}
	}
	for _, a := range args {
		t.scanKeys(a[0], a[1], store)
	}
}

var (
	keyColonRe = regexp.MustCompile(`(?:^|[{,(\s])(?:["'` + "`" + `]([A-Za-z][A-Za-z0-9_\-]*)["'` + "`" + `]|([A-Za-z_$][A-Za-z0-9_$]*))\s*(:|=)`)
	shortRe    = regexp.MustCompile(`([{,])\s*([A-Za-z_$][\w$]*)\s*`)
	callNameRe = regexp.MustCompile(`\.\s*([A-Za-z_$][\w$]*)\s*\(`)
)

// scanKeys reads b[from:to] for sensitive keys, keyword arguments, shorthand
// properties and builder calls whose value is not protected.
func (t *storeText) scanKeys(from, to int, store string) {
	if from >= to {
		return
	}
	open := openers(t.masked, from, to)
	var skips [][2]int
	for _, m := range skipKeyRe.FindAllIndex(t.code[from:to], -1) {
		o := from + m[1] - 1
		if c := closeOf(t.masked, o); c > 0 {
			skips = append(skips, [2]int{o, c})
		}
	}
	skipped := func(off int) bool {
		for _, s := range skips {
			if off >= s[0] && off <= s[1] {
				return true
			}
		}
		return false
	}
	span := t.code[from:to]
	// A key with a value, either `key: value` or `key=value`.
	for _, m := range keyColonRe.FindAllSubmatchIndex(span, -1) {
		var nameStart, nameEnd int
		quoted := m[2] >= 0
		if quoted {
			nameStart, nameEnd = from+m[2], from+m[3]
		} else {
			nameStart, nameEnd = from+m[4], from+m[5]
		}
		sepAt := from + m[6]
		sep := t.content[sepAt]
		if sepAt+1 < len(t.content) && (t.content[sepAt+1] == '=' || t.content[sepAt+1] == '>' || (sep == ':' && t.content[sepAt+1] == ':')) {
			continue
		}
		if t.masked[nameStart-boolInt(quoted)] != t.content[nameStart-boolInt(quoted)] || skipped(nameStart) {
			continue
		}
		in := open[nameStart-from]
		if !t.keywordSepOK(sep, in, nameEnd) {
			continue
		}
		name := string(t.content[nameStart:nameEnd])
		vs := sepAt + 1
		for vs < len(t.content) && (t.content[vs] == ' ' || t.content[vs] == '\t' || t.content[vs] == '\n') {
			vs++
		}
		ve := valueEnd(t.masked, vs)
		t.consider(nameStart, name, string(t.code[vs:ve]), vs, store)
	}
	t.scanRockets(span, from, open, skipped, store)
	// { key, other }
	if t.lang == lexctx.LangJavaScript {
		for _, m := range shortRe.FindAllSubmatchIndex(span, -1) {
			nameStart, nameEnd := from+m[4], from+m[5]
			after := from + m[1]
			if after >= to || (t.content[after] != ',' && t.content[after] != '}') || skipped(nameStart) ||
				t.masked[nameStart] != t.content[nameStart] || open[nameStart-from] != '{' {
				continue
			}
			name := string(t.content[nameStart:nameEnd])
			t.consider(nameStart, name, name, nameStart, store)
		}
	}
	// .ssn(value)
	if t.lang == lexctx.LangJava || t.lang == lexctx.LangKotlin {
		for _, m := range callNameRe.FindAllSubmatchIndex(span, -1) {
			nameStart := from + m[2]
			o := from + m[1] - 1
			c := closeOf(t.masked, o)
			if c < 0 || c > to {
				continue
			}
			if getterName(string(t.content[nameStart : from+m[3]])) {
				continue // a getter reads the identifier
			}
			t.consider(nameStart, string(t.content[nameStart:from+m[3]]), string(t.code[o+1:c]), o+1, store)
		}
	}
}

// getterName is a method that reads an identifier (`getSsn`, `isTaxId`).
func getterName(n string) bool {
	for _, p := range []string{"get", "is", "has"} {
		if len(n) > len(p) && strings.HasPrefix(n, p) && unicode.IsUpper(rune(n[len(p)])) {
			return true
		}
	}
	return false
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

// consider decides whether a name written with a value is a reportable write.
func (t *storeText) consider(nameOff int, name, value string, valueOff int, store string) {
	kind := identifierKind(name)
	if kind == "" {
		// A member named for the identifier carries it under another key:
		// `payoutAccount: req.body.bankAccountNumber`.
		if k := valueKind(value); k != "" && !hasProtectedWord(name) {
			kind = k
		}
	}
	if kind == "" || literalValueRe.MatchString(value) || protectRe.MatchString(value) {
		return
	}
	if v := strings.TrimSpace(value); simpleChainRe.MatchString(v) && t.assignedProtected(valueOff, rootIdent(v)) {
		return
	}
	if name == "passport" && passportLib.Match(t.content) {
		return
	}
	if t.nameProtected(name) {
		return
	}
	t.record(nameOff, kind, store)
}

var passportLib = regexp.MustCompile(`(?:require\(\s*|from\s+)["']passport["']`)

func hasProtectedWord(name string) bool {
	for _, w := range splitWords(name) {
		if protectedWords[w] {
			return true
		}
	}
	return false
}

// rootIdent is the leftmost identifier of an access chain.
func rootIdent(chain string) string {
	chain = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(chain), "await"))
	end := 0
	for end < len(chain) && (chain[end] == '_' || chain[end] == '$' || unicode.IsLetter(rune(chain[end])) || unicode.IsDigit(rune(chain[end]))) {
		end++
	}
	return chain[:end]
}

// assignedProtected reports whether ident was assigned from a protecting
// expression in the 6000 bytes before off.
func (t *storeText) assignedProtected(off int, ident string) bool {
	if ident == "" {
		return false
	}
	from := max(0, off-6000)
	re := regexp.MustCompile(`(?:^|[^\w$.])` + srcfile.Quote(ident) + `\s*(?:,\s*[\w$]+\s*)*(?::[^=\n]{0,40})?=[^=][^\n;]*`)
	for _, m := range re.FindAll(t.code[from:off], -1) {
		if protectRe.Match(m) {
			return true
		}
	}
	return false
}

// ---------------------------------------------------------------------------
// Function windows

func (t *storeText) braceDepths() []int32 {
	if t.depth != nil {
		return t.depth
	}
	t.depth = make([]int32, len(t.masked)+1)
	var d int32
	for i, c := range t.masked {
		t.depth[i] = d
		switch c {
		case '{':
			d++
		case '}':
			d--
		}
	}
	t.depth[len(t.masked)] = d
	return t.depth
}

// windowEnd is the end of the function around off: for Python the next line
// that is no deeper than the enclosing def, for brace languages the point
// where the enclosing function or method body closes.
func (t *storeText) windowEnd(off int) int {
	limit := min(len(t.masked), off+8000)
	if t.lang == lexctx.LangPython || t.lang == lexctx.LangRuby {
		return t.pythonWindowEnd(off, limit)
	}
	depth := t.braceDepths()
	d := depth[off]
	endDepth := min(d, 1)
	switch t.lang {
	case lexctx.LangJava, lexctx.LangKotlin, lexctx.LangPHP:
		endDepth = min(d, 2)
	case lexctx.LangCSharp:
		endDepth = min(d, 3)
	}
	for i := off; i < limit; i++ {
		if depth[i] < endDepth {
			return i
		}
	}
	return limit
}

var pyDefRe = regexp.MustCompile(`^(\s*)(?:async\s+)?def\s`)

func indentOf(line []byte) int {
	n := 0
	for _, c := range line {
		switch c {
		case ' ':
			n++
		case '\t':
			n += 4
		default:
			return n
		}
	}
	return n
}

func (t *storeText) pythonWindowEnd(off, limit int) int {
	ln := t.lineOf(off) - 1
	defIndent := -1
	for i := ln; i >= 0; i-- {
		line := t.masked[t.lineStart[i]:lineEnd(t, i)]
		if m := pyDefRe.FindSubmatch(line); m != nil {
			defIndent = indentOf(m[1])
			break
		}
	}
	if defIndent < 0 {
		return limit
	}
	for i := ln + 1; i < len(t.lineStart); i++ {
		line := t.masked[t.lineStart[i]:lineEnd(t, i)]
		if len(bytes.TrimSpace(line)) == 0 {
			continue
		}
		if t.lineStart[i] >= limit {
			return limit
		}
		if indentOf(line) <= defIndent {
			return t.lineStart[i]
		}
	}
	return limit
}

func lineEnd(t *storeText, i int) int {
	if i+1 < len(t.lineStart) {
		return t.lineStart[i+1] - 1
	}
	return len(t.masked)
}

var persistRe = regexp.MustCompile(`\.\s*(?:save|saveAndFlush|saveAll|persist|bulk_save_objects|bulk_create|insert|insertOne|insertMany)\s*\(`)

var persistRecvRe = regexp.MustCompile(`(?i)(?:session\w*|sess|db|em|entitymanager|\w*repo\w*|\w*dao|\w*store|conn\w*|tx|transaction|manager)\s*\.\s*(?:add|add_all|merge|flush|commit)\s*\(`)

// persistsIn reports a save call in b[from:to].
func (t *storeText) persistsIn(from, to int) bool {
	if from >= to {
		return false
	}
	seg := t.masked[from:to]
	return persistRe.Match(seg) || persistRecvRe.Match(seg)
}

// persistsRecv reports a save call in b[from:to] that takes or is called on
// recv.
func persistsRecv(masked []byte, from, to int, recv string) bool {
	if from >= to {
		return false
	}
	q := srcfile.Quote(recv)
	re := regexp.MustCompile(`(?:\.\s*(?:save|saveAndFlush|persist|merge|add|add_all|store|insert|update|put|create|saveAll)\w*\s*\(\s*(?:[^;\n]{0,200}?[^\w$.])?` + q + `\b)|(?:\b` + q + `\s*\.\s*(?:save|persist|merge|store|update|insert|commit|flush|delete)\w*\s*\()`)
	return re.Match(masked[from:to])
}

// ---------------------------------------------------------------------------
// Entity assignment, setters, constructors and builders

var (
	assignRe = regexp.MustCompile(`(?:^|[^\w$.])([A-Za-z_$][\w$]*)((?:\s*\.\s*[A-Za-z_$][\w$]*)*)\s*\.\s*([A-Za-z_$][\w$]*)\s*=[^=>]`)
	setterRe = regexp.MustCompile(`(?:^|[^\w$.])([A-Za-z_$][\w$]*)\s*\.\s*set([A-Z][\w$]*)\s*\(`)
)

func (t *storeText) scanAssignments() {
	if newStoreLang(t.lang) {
		t.scanAssignmentsX()
		return
	}
	for _, m := range assignRe.FindAllSubmatchIndex(t.masked, -1) {
		recv := string(t.masked[m[2]:m[3]])
		nameStart, nameEnd := m[6], m[7]
		kind := identifierKind(string(t.content[nameStart:nameEnd]))
		if kind == "" || t.masked[nameStart] != t.content[nameStart] {
			continue
		}
		valueStart := m[1] - 1
		ve := valueEnd(t.masked, valueStart)
		if nl := bytes.IndexByte(t.masked[valueStart:ve], '\n'); nl >= 0 && !strings.ContainsAny(string(t.masked[valueStart:valueStart+nl]), "([{") {
			ve = valueStart + nl
		}
		value := string(t.code[valueStart:ve])
		if literalValueRe.MatchString(value) || protectRe.MatchString(value) {
			continue
		}
		if strings.HasPrefix(strings.ToLower(recv), "local") || strings.HasPrefix(strings.ToLower(recv), "session") {
			continue // browser storage has its own reader
		}
		if !persistsRecv(t.masked, ve, t.windowEnd(ve), recv) {
			continue
		}
		if v := strings.TrimSpace(value); simpleChainRe.MatchString(v) && t.assignedProtected(valueStart, rootIdent(v)) {
			continue
		}
		t.record(nameStart, kind, "database")
	}
	if t.lang != lexctx.LangJava && t.lang != lexctx.LangKotlin {
		return
	}
	for _, m := range setterRe.FindAllSubmatchIndex(t.masked, -1) {
		recv := string(t.masked[m[2]:m[3]])
		kind := identifierKind(string(t.content[m[4]:m[5]]))
		open := m[1] - 1
		c := closeOf(t.masked, open)
		if kind == "" || c < 0 || t.masked[m[4]] != t.content[m[4]] {
			continue
		}
		value := string(t.code[open+1 : c])
		if literalValueRe.MatchString(value) || protectRe.MatchString(value) {
			continue
		}
		if !persistsRecv(t.masked, c, t.windowEnd(c), recv) {
			continue
		}
		if v := strings.TrimSpace(value); simpleChainRe.MatchString(v) && t.assignedProtected(open, rootIdent(v)) {
			continue
		}
		t.record(m[4], kind, "database")
	}
}

var ctorRe = regexp.MustCompile(`(?:^|[^\w$.])(?:new\s+)?([A-Z][A-Za-z0-9_]*)\s*\(`)

// scanBuilders reads a constructor's keywords, or a builder chain, whose
// object is saved later in the same function.
func (t *storeText) scanBuilders() {
	if newStoreLang(t.lang) {
		t.scanBuildersX()
		return
	}
	for _, m := range ctorRe.FindAllSubmatchIndex(t.masked, -1) {
		open := m[1] - 1
		if t.masked[m[2]] != t.content[m[2]] || ctorNotEntity[string(t.masked[m[2]:m[3]])] || declPrefixRe.MatchString(string(t.masked[max(0, m[2]-12):m[2]])) ||
			processorRe.MatchString(t.stmtPrefix(m[2])) {
			continue
		}
		end := closeOf(t.masked, open)
		if end < 0 {
			continue
		}
		sub := &storeText{lang: t.lang, path: t.path, content: t.content, code: t.code, masked: t.masked, lineStart: t.lineStart, hits: map[int]*storeHit{}}
		sub.scanKeys(open+1, end, "database")
		if len(sub.hits) == 0 {
			continue
		}
		stmt := m[2] - len(t.stmtPrefix(m[2]))
		if !t.persistsIn(stmt, t.windowEnd(end)) {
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
	if t.lang != lexctx.LangJava && t.lang != lexctx.LangKotlin {
		return
	}
	// Entity.builder().ssn(x).build() ... repository.save(e)
	for _, m := range callNameRe.FindAllSubmatchIndex(t.masked, -1) {
		nameStart := m[2]
		kind := identifierKind(string(t.content[nameStart:m[3]]))
		open := m[1] - 1
		c := closeOf(t.masked, open)
		if kind == "" || c < 0 || t.masked[nameStart] != t.content[nameStart] {
			continue
		}
		if n := string(t.content[nameStart:m[3]]); strings.HasPrefix(n, "set") || getterName(n) {
			continue
		}
		prefix := t.stmtPrefix(nameStart)
		if !strings.Contains(prefix, "builder()") && !strings.Contains(prefix, "Builder()") && !strings.Contains(prefix, "newBuilder") {
			continue
		}
		value := string(t.code[open+1 : c])
		if literalValueRe.MatchString(value) || protectRe.MatchString(value) {
			continue
		}
		if !t.persistsIn(nameStart-len(prefix), t.windowEnd(c)) {
			continue
		}
		t.record(nameStart, kind, "database")
	}
}

var ctorNotEntity = map[string]bool{"Date": true, "Error": true, "Promise": true, "Map": true, "Set": true, "Decimal": true, "String": true, "Object": true, "Array": true, "Optional": true}

// ---------------------------------------------------------------------------
// Browser storage

var (
	storageAssign = regexp.MustCompile(`\b(?:local|session)Storage\s*(?:\.\s*([A-Za-z_$][\w$]*)|\[\s*["']([^"']+)["']\s*\])\s*=[^=]`)
)

// storageKey checks the key literal of setItem(key, value). start is the open
// paren of the call.
func (t *storeText) storageKey(open, end int) {
	args := topLevelArgs(t.masked, open+1, end)
	if len(args) < 2 {
		return
	}
	keyArg := strings.Trim(strings.TrimSpace(string(t.code[args[0][0]:args[0][1]])), "\"'`")
	kind := identifierKind(keyArg)
	value := string(t.code[args[1][0]:args[1][1]])
	if kind == "" || literalValueRe.MatchString(value) || protectRe.MatchString(value) {
		return
	}
	t.record(args[0][0]+strings.Index(string(t.code[args[0][0]:args[0][1]]), keyArg), kind, "browser")
}

func (t *storeText) scanStorage() {
	for _, m := range storageAssign.FindAllSubmatchIndex(t.code, -1) {
		if t.masked[m[0]] != t.content[m[0]] {
			continue
		}
		var name string
		var off int
		if m[2] >= 0 {
			name, off = string(t.content[m[2]:m[3]]), m[2]
		} else {
			name, off = string(t.content[m[4]:m[5]]), m[4]
		}
		kind := identifierKind(name)
		ve := valueEnd(t.masked, m[1]-1)
		value := string(t.code[m[1]-1 : ve])
		if kind == "" || literalValueRe.MatchString(value) || protectRe.MatchString(value) {
			continue
		}
		t.record(off, kind, "browser")
	}
}

// ---------------------------------------------------------------------------
// SQL in strings

var (
	insertRe = regexp.MustCompile("(?is)INSERT\\s+(?:OR\\s+\\w+\\s+)?(?:IGNORE\\s+)?INTO\\s+[\\w.\"`\\[\\]]+\\s*\\(([^)]*)\\)([^;]{0,400})")
	updateRe = regexp.MustCompile("(?is)UPDATE\\s+[\\w.\"`\\[\\]]+\\s+SET\\s+([^;]{0,400})")
)

func (t *storeText) inString(off int) bool {
	return t.masked[off] != t.content[off] && t.code[off] == t.content[off]
}

func (t *storeText) scanSQL() {
	for _, m := range insertRe.FindAllSubmatchIndex(t.code, -1) {
		if !t.inString(m[0]) {
			continue
		}
		if protectRe.Match(t.code[m[4]:m[5]]) {
			continue
		}
		cols := t.code[m[2]:m[3]]
		off := m[2]
		for _, c := range bytes.Split(cols, []byte{','}) {
			name := strings.Trim(strings.TrimSpace(string(c)), "\"`[]")
			if i := strings.LastIndexByte(name, '.'); i >= 0 {
				name = name[i+1:]
			}
			lead := bytes.Index(cols[off-m[2]:], bytes.TrimSpace(c))
			if k := identifierKind(name); k != "" && lead >= 0 {
				t.record(off+lead, k, "database")
			}
			off += len(c) + 1
		}
	}
	for _, m := range updateRe.FindAllSubmatchIndex(t.code, -1) {
		if !t.inString(m[0]) {
			continue
		}
		setPart := t.code[m[2]:m[3]]
		if i := bytes.Index(bytes.ToUpper(setPart), []byte("WHERE")); i >= 0 {
			setPart = setPart[:i]
		}
		for _, r := range topLevelArgs(setPart, 0, len(setPart)) {
			a := setPart[r[0]:r[1]]
			eq := bytes.IndexByte(a, '=')
			if eq < 0 {
				continue
			}
			name := strings.Trim(strings.TrimSpace(string(a[:eq])), "\"`[]")
			if f := strings.Fields(name); len(f) > 0 {
				name = strings.Trim(f[len(f)-1], "\"`[]")
			}
			if i := strings.LastIndexByte(name, '.'); i >= 0 {
				name = name[i+1:]
			}
			if protectRe.Match(a[eq:]) {
				continue
			}
			if k := identifierKind(name); k != "" {
				pos := bytes.Index(setPart, a)
				t.record(m[2]+pos+bytes.Index(a, []byte(name)), k, "database")
			}
		}
	}
}
