package data

import (
	"slices"
	"strings"
	"testing"
)

func storeLines(path, src string) (lines []int, kinds []string) {
	for _, f := range scanCleartextStore(path, []byte(src)) {
		if f.RuleID == RuleCleartextStore {
			lines = append(lines, f.Location.StartLine)
			kinds = append(kinds, f.Metadata["identifier"])
		}
	}
	return lines, kinds
}

func TestCleartextStoreReported(t *testing.T) {
	for _, c := range []struct {
		name, path, src string
		want            []int
		kind            string
	}{
		{"py write_text json dumps", "intake.py", "def save(ref, request):\n    target.write_text(json.dumps({\n        \"ref\": ref,\n        \"ssn\": request.GET.get(\"ssn\", \"\"),\n        \"note\": 1,\n    }))\n", []int{4}, "ssn"},
		{"drizzle shorthand", "payout.ts", "export async function add(workerId: string, bankAccountNumber: string, bankRoutingNumber: string) {\n  await db.insert(workerPayoutMethods).values({\n    workerId,\n    bankAccountNumber,\n    bankRoutingNumber,\n  });\n}\n", []int{4}, "bank"},
		{"prisma update data", "vendor.ts", "export async function upd(req) {\n  return prisma.vendor.update({\n    where: { id: req.params.id },\n    data: { taxId: req.body.taxId, payoutRouting: req.body.bankRoutingNumber },\n  });\n}\n", []int{4}, "government"},
		{"value-named member", "v.ts", "await db.insert(t).values({ payout: req.body.bankAccountNumber });\n", []int{1}, "bank"},
		{"ts assignment then save", "acct.ts", "async function go(req) {\n  const account = new Account();\n  account.bankAccountNumber = req.body.n;\n  await repo.save(account);\n}\n", []int{3}, "bank"},
		{"django create kwarg", "views.py", "def intake(ssn, name):\n    Patient.objects.create(\n        name=name,\n        ssn=ssn,\n    )\n", []int{4}, "ssn"},
		{"sqlalchemy ctor then add", "pay.py", "def add_payout(db, n):\n    p = Payout(bank_account_number=n)\n    db.add(p)\n    db.commit()\n", []int{2}, "bank"},
		{"sqlalchemy add ctor inline", "pay.py", "def add_payout(db, n):\n    db.add(Payout(bank_account_number=n))\n", []int{2}, "bank"},
		{"java setter then save", "Svc.java", "class Svc {\n  void go(Dto dto) {\n    entity.setSsn(dto.getSsn());\n    repository.save(entity);\n  }\n}\n", []int{3}, "ssn"},
		{"kotlin property then save", "Svc.kt", "class Svc {\n  fun go(dto: Dto) {\n    entity.ssn = dto.ssn\n    repository.save(entity)\n  }\n}\n", []int{3}, "ssn"},
		{"java builder then save", "Svc.java", "class Svc {\n  void go(Dto dto) {\n    Patient p = Patient.builder().ssn(dto.getSsn()).build();\n    repository.save(p);\n  }\n}\n", []int{3}, "ssn"},
		{"localStorage setItem", "pay.js", "function remember(cardNumber) {\n  localStorage.setItem(\"cardNumber\", cardNumber);\n}\n", []int{2}, "card"},
		{"sessionStorage assign", "pay.js", "function remember(v) {\n  sessionStorage.cvv = v;\n}\n", []int{2}, "card"},
		{"setItem json object", "pay.ts", "sessionStorage.setItem('checkout', JSON.stringify({\n  cvv: form.cvv,\n}));\n", []int{2}, "card"},
		{"insert into", "repo.py", "def add(cur, n):\n    cur.execute(\"INSERT INTO people (name, ssn) VALUES (%s, %s)\", (n, s))\n", []int{2}, "ssn"},
		{"update set", "repo.js", "db.query('UPDATE vendors SET tax_id = ?, name = ? WHERE id = ?', [t, n, id]);\n", []int{1}, "government"},
		{"writeFileSync object", "dump.js", "fs.writeFileSync(out, JSON.stringify({ iban: req.body.iban }));\n", []int{1}, "bank"},
		{"json dump dict", "dump.py", "def go(f, p):\n    json.dump({\"passport_number\": p}, f)\n", []int{2}, "government"},
		{"mongoose create", "m.js", "await Patient.create({ ssn: body.ssn, name: body.name });\n", []int{1}, "ssn"},
		{"update with set chain", "u.ts", "await db.update(users).set({ nationalId: input.nationalId }).where(eq(users.id, id));\n", []int{1}, "government"},
		{"ctor new then save", "m.js", "async function go(b) {\n  const p = new Patient({ ssn: b.ssn });\n  await p.save();\n}\n", []int{2}, "ssn"},
		{"social security number key", "a.py", "Person.objects.create(social_security_number=sn)\n", []int{1}, "ssn"},
		{"django self save", "m.py", "class P(models.Model):\n    def intake(self, ssn):\n        self.ssn = ssn\n        self.save()\n", []int{3}, "ssn"},
		{"update set second assignment", "r.py", "cur.execute(\"UPDATE p SET name = %s, ssn = %s WHERE id = 1\", a)\n", []int{1}, "ssn"},
		{"update first arg is data when where follows", "s.js", "await User.update({ ssn: v }, { where: { id } });\n", []int{1}, "ssn"},
	} {
		t.Run(c.name, func(t *testing.T) {
			got, kinds := storeLines(c.path, c.src)
			if !slices.Equal(got, c.want) {
				t.Fatalf("lines = %v, want %v", got, c.want)
			}
			if c.kind != "" && !slices.Contains(kinds, c.kind) {
				t.Errorf("kinds = %v, want %q", kinds, c.kind)
			}
		})
	}
}

func TestCleartextStoreNotReported(t *testing.T) {
	for _, c := range []struct{ name, path, src string }{
		{"encrypt wrapper", "a.py", "Patient.objects.create(ssn=encrypt(ssn))\n"},
		{"fernet", "a.py", "Patient.objects.create(ssn=fernet.encrypt(ssn.encode()))\n"},
		{"kms", "a.ts", "await db.insert(t).values({ ssn: await kms.seal(ssn) });\n"},
		{"hash wrapper", "a.py", "Patient.objects.create(ssn=sha256(ssn))\n"},
		{"encrypted earlier", "a.ts", "async function go(raw) {\n  const ssn = await encryptField(raw);\n  await db.insert(t).values({ ssn });\n}\n"},
		{"encrypted suffix field", "a.ts", "await db.insert(t).values({ ssnEncrypted: x });\n"},
		{"encrypted prefix field", "a.py", "Patient.objects.create(encrypted_ssn=x)\n"},
		{"hash field", "a.py", "Patient.objects.create(ssn_hash=x)\n"},
		{"last4 field", "a.ts", "await db.insert(t).values({ ssnLast4: x.slice(-4) });\n"},
		{"masked field", "a.py", "Card.objects.create(card_masked=m)\n"},
		{"card token field", "a.ts", "await db.insert(t).values({ cardToken: tok });\n"},
		{"masked value", "a.ts", "await db.insert(t).values({ cardNumber: maskCard(n) });\n"},
		{"filter in where", "a.ts", "await prisma.vendor.update({ where: { taxId }, data: { name: n } });\n"},
		{"findOne is a read", "a.js", "const p = await Patient.findOne({ ssn });\n"},
		{"django filter is a read", "a.py", "Patient.objects.filter(ssn=ssn).first()\n"},
		{"mongo update filter is the first arg", "a.js", "await Patient.updateOne({ ssn }, { $set: { name: n } });\n"},
		{"django model declaration", "models.py", "class Patient(models.Model):\n    ssn = models.CharField(max_length=11)\n    card_number = models.CharField(max_length=19)\n"},
		{"typeorm column declaration", "e.ts", "@Entity()\nclass Patient {\n  @Column() ssn: string;\n}\n"},
		{"sqlalchemy column declaration", "m.py", "class Payout(Base):\n    bank_account_number = Column(String)\n"},
		{"plain account number", "a.ts", "await db.insert(t).values({ accountNumber: n });\n"},
		{"date of birth", "a.py", "Patient.objects.create(date_of_birth=d, dob=d)\n"},
		{"email phone address", "a.py", "Patient.objects.create(email=e, phone=p, address=a)\n"},
		{"flag name", "a.py", "Patient.objects.create(has_ssn=True, ssn_type=t, ssn_verified=v)\n"},
		{"literal null", "a.py", "Patient.objects.create(ssn=None)\n"},
		{"literal empty string", "a.ts", "await db.update(users).set({ ssn: '' });\n"},
		{"test path", "tests/test_intake.py", "Patient.objects.create(ssn=ssn)\n"},
		{"spec file", "intake.spec.ts", "await db.insert(t).values({ ssn });\n"},
		{"fixtures dir", "fixtures/load.py", "Patient.objects.create(ssn=ssn)\n"},
		{"seed dir", "db/seeds/load.py", "Patient.objects.create(ssn=ssn)\n"},
		{"migrations dir", "app/migrations/0002.py", "Patient.objects.create(ssn=ssn)\n"},
		{"example dir", "examples/app.py", "Patient.objects.create(ssn=ssn)\n"},
		{"docs dir", "docs/app.py", "Patient.objects.create(ssn=ssn)\n"},
		{"mock file", "mock_db.py", "Patient.objects.create(ssn=ssn)\n"},
		{"stories file", "Form.stories.tsx", "localStorage.setItem('cardNumber', n);\n"},
		{"static dir", "static/app.js", "localStorage.setItem('cardNumber', n);\n"},
		{"public dir", "public/app.js", "localStorage.setItem('cardNumber', n);\n"},
		{"plugins dir", "plugins/app.js", "localStorage.setItem('cardNumber', n);\n"},
		{"vendor dir", "vendor/app.js", "localStorage.setItem('cardNumber', n);\n"},
		{"min file", "app.min.js", "localStorage.setItem('cardNumber', n);\n"},
		{"minified content", "app.js", "var a=1;" + strings.Repeat("x=1;", 400) + "localStorage.setItem('cardNumber', n);\n"},
		{"comment", "a.py", "# Patient.objects.create(ssn=ssn)\n"},
		{"comment block js", "a.js", "/* db.insert(t).values({ ssn }); */\nconst a = 1;\n"},
		{"string that is not a key", "a.py", "Patient.objects.create(note=\"ssn: 1\", label=\"cardNumber\")\n"},
		{"log line", "a.py", "logger.info(\"saving ssn\")\n"},
		{"processor request", "a.js", "await stripe.tokens.create({ bank_account: { routing_number: r } });\n"},
		{"assignment without save", "a.ts", "function go(req) {\n  const account = {};\n  account.routingNumber = req.body.routingNumber;\n  return account;\n}\n"},
		{"this assignment in constructor", "a.ts", "class A {\n  constructor(ssn) {\n    this.ssn = ssn;\n    repo.save(other);\n  }\n}\n"},
		{"setter without save", "S.java", "class S {\n  void go(Dto d) {\n    entity.setSsn(d.getSsn());\n  }\n}\n"},
		{"setter on another entity", "S.java", "class S {\n  void go(Dto d) {\n    entity.setSsn(d.getSsn());\n    repository.save(other);\n  }\n}\n"},
		{"ctor without save", "a.py", "def go(n):\n    return Payout(bank_account_number=n)\n"},
		{"insert with encrypt in values", "a.py", "cur.execute(\"INSERT INTO p (name, ssn) VALUES (%s, pgp_sym_encrypt(%s, %s))\", a)\n"},
		{"select is a read", "a.py", "cur.execute(\"SELECT * FROM p WHERE ssn = %s\", (s,))\n"},
		{"update where only", "a.py", "cur.execute(\"UPDATE p SET name = %s WHERE ssn = %s\", (n, s))\n"},
		{"passport library", "a.js", "const passport = require('passport');\nawait db.insert(t).values({ passport });\n"},
		{"ternary not a key", "a.ts", "await db.insert(t).values({ a: cond ? ssn : null });\n"},
		{"tin is whole name only", "a.py", "Thing.objects.create(tin_can=x, routing=y)\n"},
		{"python def with kwargs", "a.py", "def save(self, ssn=None, cvv=None):\n    pass\n"},
		{"assignment literal", "a.ts", "function go() {\n  account.ssn = null;\n  repo.save(account);\n}\n"},
		{"assignment encrypted", "a.ts", "async function go(req) {\n  account.routingNumber = encrypt(req.body.routingNumber);\n  await repo.save(account);\n}\n"},
		{"builder without save", "S.java", "class S {\n  Patient go(Dto d) {\n    return Patient.builder().ssn(d.getSsn()).build();\n  }\n}\n"},
		{"builder encrypted", "S.java", "class S {\n  void go(Dto d) {\n    Patient p = Patient.builder().ssn(crypto.encrypt(d.getSsn())).build();\n    repository.save(p);\n  }\n}\n"},
		{"ternary is not a key", "S.java", "class S {\n  void go(boolean f) {\n    repository.save(f ? ssn : other);\n  }\n}\n"},
		{"key inside a comment in the call", "a.ts", "await db.insert(t).values({\n  // ssn: x,\n  name: n,\n});\n"},
		{"key inside a python comment in the call", "a.py", "Patient.objects.create(\n    name=n,  # ssn=ssn\n)\n"},
		{"key text inside a string", "a.py", "Patient.objects.create(note=\"x (ssn=abc)\")\n"},
		{"key text inside a js string", "a.ts", "await db.insert(t).values({ note: \"a, ssn: b\" });\n"},
		{"python def defaults", "a.py", "def create(ssn=default_ssn):\n    pass\n"},
		{"generated file", "a.js", "// Code generated by protoc. DO NOT EDIT.\nawait Patient.create({ ssn: body.ssn });\n"},
		{"dict update is not a write", "a.py", "def go(record, ssn):\n    record.update(ssn=ssn)\n"},
		{"python ctor saved in another function", "a.py", "def a(n):\n    return Payout(bank_account_number=n)\n\ndef b(db, p):\n    db.add(p)\n"},
		{"cache set is not a write", "a.js", "cache.set('k', { ssn: v });\n"},
		{"shorthand outside an object", "a.ts", "await repo.save(a, ssn, b);\n"},
		{"sql update protected value", "a.py", "cur.execute(\"UPDATE p SET ssn = pgp_sym_encrypt(%s, %s) WHERE id = %s\", a)\n"},
		{"sql update ssn only in where", "a.py", "cur.execute(\"UPDATE p SET name = %s WHERE id IN (%s, %s) OR ssn = %s\", a)\n"},
		{"setItem on another store", "a.js", "store.setItem('cardNumber', n);\n"},
		{"top-level test_ file", "test_intake.py", "Patient.objects.create(ssn=ssn)\n"},
		{"top-level _test file", "intake_test.py", "Patient.objects.create(ssn=ssn)\n"},
		{"typeorm criteria is not data", "a.ts", "await repo.update({ ssn: old }, { name: n });\n"},
		{"protected key with sensitive value", "a.ts", "await db.insert(t).values({ ssnHash: req.body.ssn });\n"},
		{"go syntax under a go path", "a.go", "db.insert(map[string]any{\"ssn\": ssn})\n"},
		{"getter is a read", "S.java", "class S {\n  void go(Dto d) {\n    repository.save(build(d.getSsn()));\n  }\n}\n"},
		{"non-builder call named for the identifier", "S.java", "class S {\n  void go(Dto d) {\n    check.ssn(d.input());\n    repository.save(p);\n  }\n}\n"},
		{"routing number is public", "a.ts", "await db.insert(t).values({ routingNumber: r, bank_routing_number: r2 });\n"},
		{"routing number assignment", "a.ts", "async function go(req) {\n  account.routingNumber = req.body.routingNumber;\n  await repo.save(account);\n}\n"},
		{"sql routing column", "a.py", "cur.execute(\"INSERT INTO b (name, routing_number) VALUES (%s, %s)\", a)\n"},
		{"js slice -4", "a.ts", "await db.insert(t).values({ ssn: String(ownerSsn).slice(-4) });\n"},
		{"js substring length-4", "a.ts", "await db.insert(t).values({ ssn: ownerSsn.substring(ownerSsn.length - 4) });\n"},
		{"py negative slice", "a.py", "Patient.objects.create(ssn=ssn[-4:])\n"},
		{"kotlin takeLast", "S.kt", "class S {\n  fun go(d: Dto) {\n    entity.ssn = d.ssn.takeLast(4)\n    repository.save(entity)\n  }\n}\n"},
		{"kotlin takeLast keyword", "S.kt", "fun go(d: Dto) {\n  repository.save(Patient(ssn = d.ssn.takeLast(4)))\n}\n"},
		{"sql right", "a.py", "cur.execute(\"UPDATE p SET ssn = RIGHT(%s, 4) WHERE id = 1\", a)\n"},
		{"slice in storage", "a.js", "localStorage.setItem('cardNumber', n.slice(-4));\n"},
		{"go file", "a.go", "db.Create(&P{SSN: ssn})\n"},
	} {
		t.Run(c.name, func(t *testing.T) {
			if got, _ := storeLines(c.path, c.src); len(got) != 0 {
				t.Fatalf("reported lines %v, want none", got)
			}
		})
	}
}

func TestIdentifierKindWords(t *testing.T) {
	for name, want := range map[string]string{
		"ssn": "ssn", "SSN": "ssn", "userSsn": "ssn", "social_security_number": "ssn", "socialSecurityNo": "ssn",
		"card_number": "card", "cardNumber": "card", "CARD-NUMBER": "card", "cvv": "card", "cardCVV": "card", "card_cvc": "card", "pan": "card",
		"bank_account": "bank", "bankAccountNumber": "bank", "routing_number": "", "bankRoutingNumber": "", "autopayRoutingNumber": "", "iban": "bank",
		"tax_id": "government", "taxId": "government", "taxID": "government", "tin": "government", "passport": "government", "passportNumber": "government", "national_id": "government",
		"account_number": "", "accountNumber": "", "dob": "", "date_of_birth": "", "email": "", "ssnLast4": "", "ssn_hash": "", "encryptedSsn": "", "cardToken": "",
		"company": "", "tin_number": "", "tin_value": "", "user_pan": "", "pan_card_label": "", "tin_can": "", "taxIdType": "", "bankAccountId": "", "hasSsn": "", "card": "",
	} {
		if got := identifierKind(name); got != want {
			t.Errorf("identifierKind(%q) = %q, want %q", name, got, want)
		}
	}
}

func TestCleartextStoreOneFindingPerLine(t *testing.T) {
	src := "await db.insert(t).values({ ssn, cardNumber, iban });\n"
	fs := scanCleartextStore("a.ts", []byte(src))
	if len(fs) != 1 {
		t.Fatalf("got %d findings, want 1", len(fs))
	}
	if got := fs[0].Metadata["identifier"]; got != "bank,card,ssn" {
		t.Errorf("identifier = %q", got)
	}
}

func TestCleartextStoreMetadataAndNoValue(t *testing.T) {
	src := "Patient.objects.create(ssn=\"123-45-6789\" + suffix)\n"
	fs := scanCleartextStore("a.py", []byte(src))
	if len(fs) != 1 {
		t.Fatalf("got %d findings", len(fs))
	}
	f := fs[0]
	if f.Metadata["cwe"] != "CWE-312" || f.Metadata["identifier"] != "ssn" || f.Metadata["store"] != "database" {
		t.Errorf("metadata = %v", f.Metadata)
	}
	if f.Severity != "medium" || f.Confidence != "medium" {
		t.Errorf("severity/confidence = %v/%v", f.Severity, f.Confidence)
	}
	if strings.Contains(f.Message+f.Metadata["identifier"], "123-45") {
		t.Errorf("finding carries the value: %q", f.Message)
	}
}

func TestCleartextStoreThroughScanFileAndCatalog(t *testing.T) {
	a := NewAnalyzer()
	got, err := a.ScanFile("views.py", []byte("Patient.objects.create(ssn=ssn)\n"))
	if err != nil {
		t.Fatal(err)
	}
	var ids []string
	for _, f := range got {
		ids = append(ids, f.RuleID)
	}
	if !slices.Contains(ids, RuleCleartextStore) {
		t.Fatalf("ScanFile ids = %v, want %s", ids, RuleCleartextStore)
	}
	if !a.Rules().HasID(RuleCleartextStore) {
		t.Errorf("%s is not in the analyzer's rule set", RuleCleartextStore)
	}
}
