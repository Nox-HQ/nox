package data

import (
	"slices"
	"testing"
)

func TestCleartextStoreMoreLangsReported(t *testing.T) {
	for _, c := range []struct {
		name, path, src string
		want            []int
		kind            string
	}{
		// Go
		{"go gorm create literal", "u.go", "func add(db *gorm.DB, ssn string) {\n\tdb.Create(&User{Name: \"a\", SSN: ssn})\n}\n", []int{2}, "ssn"},
		{"go gorm update column", "u.go", "func up(db *gorm.DB, u User, v string) {\n\tdb.Model(&u).Update(\"ssn\", v)\n}\n", []int{2}, "ssn"},
		{"go gorm updates map", "u.go", "func up(db *gorm.DB, u User, v string) {\n\tdb.Model(&u).Updates(map[string]any{\"tax_id\": v})\n}\n", []int{2}, "government"},
		{"go gorm updates struct", "u.go", "func up(db *gorm.DB, u User, v string) {\n\tdb.Model(&u).Updates(User{TaxID: v})\n}\n", []int{2}, "government"},
		{"go assign then save", "u.go", "func up(db *gorm.DB, u *User, v string) {\n\tu.SSN = v\n\tdb.Save(u)\n}\n", []int{2}, "ssn"},
		{"go literal var then create", "u.go", "func up(db *gorm.DB, v string) {\n\tu := &User{\n\t\tSSN: v,\n\t}\n\tdb.Create(u)\n}\n", []int{3}, "ssn"},
		{"go sql exec insert", "u.go", "func up(db *sql.DB, v string) {\n\tdb.Exec(\"INSERT INTO users (name, ssn) VALUES (?, ?)\", n, v)\n}\n", []int{2}, "ssn"},
		{"go sql update raw string", "u.go", "func up(db *sqlx.DB, v string) {\n\tdb.NamedExec(`UPDATE users SET ssn = :ssn WHERE id = :id`, m)\n}\n", []int{2}, "ssn"},
		{"go mongo update document", "u.go", "func up(c *mongo.Collection, v string) {\n\tc.UpdateOne(ctx, bson.M{\"id\": 1}, bson.M{\"$set\": bson.M{\"ssn\": v}})\n}\n", []int{2}, "ssn"},
		{"go encode to file", "u.go", "func dump(f *os.File, v string) {\n\tjson.NewEncoder(f).Encode(map[string]string{\"ssn\": v})\n}\n", []int{2}, "ssn"},
		{"go writefile", "u.go", "func dump(v string) {\n\tos.WriteFile(\"x.json\", mustJSON(map[string]string{\"iban\": v}), 0o600)\n}\n", []int{2}, "bank"},
		// C#
		{"cs ef add new", "Svc.cs", "class Svc {\n  void Go(Dto dto) {\n    context.Users.Add(new User { Ssn = dto.Ssn });\n    context.SaveChanges();\n  }\n}\n", []int{3}, "ssn"},
		{"cs assign then savechanges", "Svc.cs", "class Svc {\n  void Go(Dto dto) {\n    entity.TaxId = dto.TaxId;\n    context.SaveChanges();\n  }\n}\n", []int{3}, "government"},
		{"cs literal var then add", "Svc.cs", "class Svc {\n  void Go(Dto dto) {\n    var u = new User {\n      CardNumber = dto.Card,\n    };\n    _db.Add(u);\n  }\n}\n", []int{4}, "card"},
		{"cs dapper insert", "Svc.cs", "class Svc {\n  void Go(IDbConnection c, string v) {\n    c.Execute(\"INSERT INTO users (name, ssn) VALUES (@n, @ssn)\", new { Ssn = v });\n  }\n}\n", []int{3}, "ssn"},
		{"cs file write json", "Svc.cs", "class Svc {\n  void Go(string v) {\n    File.WriteAllText(path, JsonSerializer.Serialize(new { Ssn = v }));\n  }\n}\n", []int{3}, "ssn"},
		// PHP
		{"php eloquent create", "u.php", "<?php\nfunction add($request) {\n    User::create(['name' => 'a', 'ssn' => $request->ssn]);\n}\n", []int{3}, "ssn"},
		{"php assign then save", "u.php", "<?php\nfunction add($user, $x) {\n    $user->ssn = $x;\n    $user->save();\n}\n", []int{3}, "ssn"},
		{"php update array", "u.php", "<?php\nfunction add($user, $r) {\n    $user->update(['tax_id' => $r->tax_id]);\n}\n", []int{3}, "government"},
		{"php db table insert", "u.php", "<?php\nfunction add($r) {\n    DB::table('x')->insert(['card_number' => $r->card_number]);\n}\n", []int{3}, "card"},
		{"php pdo insert", "u.php", "<?php\nfunction add($pdo) {\n    $pdo->prepare(\"INSERT INTO people (name, ssn) VALUES (?, ?)\")->execute([$n, $s]);\n}\n", []int{3}, "ssn"},
		{"php pdo update", "u.php", "<?php\nfunction add($pdo) {\n    $pdo->exec(\"UPDATE people SET ssn = ? WHERE id = 1\");\n}\n", []int{3}, "ssn"},
		{"php file put contents", "u.php", "<?php\nfunction add($p, $s) {\n    file_put_contents($p, json_encode(['ssn' => $s]));\n}\n", []int{3}, "ssn"},
		{"php doctrine setter persist", "u.php", "<?php\nclass S {\n  function add($v) {\n    $e->setSsn($v);\n    $em->persist($e);\n  }\n}\n", []int{4}, "ssn"},
		{"php update or create second array", "u.php", "<?php\nfunction add($r) {\n    User::updateOrCreate(['id' => 1], ['ssn' => $r->ssn]);\n}\n", []int{3}, "ssn"},
		// Ruby
		{"rb create kwarg", "u.rb", "def add(params)\n  User.create(name: 'a', ssn: params[:ssn])\nend\n", []int{2}, "ssn"},
		{"rb update kwarg", "u.rb", "def up(user, v)\n  user.update(tax_id: v)\nend\n", []int{2}, "government"},
		{"rb assign then save", "u.rb", "def up(user, v)\n  user.ssn = v\n  user.save\nend\n", []int{2}, "ssn"},
		{"rb insert_all", "u.rb", "def up(v)\n  User.insert_all([{ ssn: v }])\nend\n", []int{2}, "ssn"},
		{"rb file write to_json", "u.rb", "def up(p, v)\n  File.write(p, { ssn: v }.to_json)\nend\n", []int{2}, "ssn"},
		{"rb hash rocket", "u.rb", "def up(v)\n  User.create(:ssn => v)\nend\n", []int{2}, "ssn"},
		{"rb new then save", "u.rb", "def up(v)\n  u = User.new(card_number: v)\n  u.save!\nend\n", []int{2}, "card"},
		{"php value-named member", "u.php", "<?php\nfunction add($r) {\n    User::create(['payout' => $r->bank_account_number]);\n}\n", []int{3}, "bank"},
		{"rb self assign then bare save", "u.rb", "def up(v)\n  self.ssn = v\n  save\nend\n", []int{2}, "ssn"},
		{"rb update_column symbol", "u.rb", "def up(u, v)\n  u.update_column(:ssn, v)\nend\n", []int{2}, "ssn"},
	} {
		t.Run(c.name, func(t *testing.T) {
			got, kinds := storeLines(c.path, c.src)
			if !slices.Equal(got, c.want) {
				t.Fatalf("lines = %v, want %v", got, c.want)
			}
			if !slices.Contains(kinds, c.kind) {
				t.Errorf("kinds = %v, want %q", kinds, c.kind)
			}
		})
	}
}

func TestCleartextStoreMoreLangsNotReported(t *testing.T) {
	for _, c := range []struct{ name, path, src string }{
		// protected values
		{"go encrypt", "u.go", "func add(db *gorm.DB, ssn string) {\n\tdb.Create(&User{SSN: encrypt(ssn)})\n}\n"},
		{"go encrypted earlier", "u.go", "func add(db *gorm.DB, raw string) {\n\tssn, _ := kms.Encrypt(raw)\n\tdb.Create(&User{SSN: ssn})\n}\n"},
		{"go last4", "u.go", "func add(db *gorm.DB, ssn string) {\n\tdb.Create(&User{SSN: ssn[len(ssn)-4:]})\n}\n"},
		{"go assign encrypted", "u.go", "func up(db *gorm.DB, u *User, v string) {\n\tu.SSN = encrypt(v)\n\tdb.Save(u)\n}\n"},
		{"cs protect", "Svc.cs", "class Svc {\n  void Go(Dto dto) {\n    context.Users.Add(new User { Ssn = protector.Protect(dto.Ssn) });\n  }\n}\n"},
		{"cs substring", "Svc.cs", "class Svc {\n  void Go(Dto dto) {\n    context.Users.Add(new User { Ssn = dto.Ssn.Substring(dto.Ssn.Length - 4) });\n  }\n}\n"},
		{"cs assign protected then save", "Svc.cs", "class Svc {\n  void Go(Dto dto) {\n    entity.TaxId = _protector.Protect(dto.TaxId);\n    context.SaveChanges();\n  }\n}\n"},
		{"php crypt", "u.php", "<?php\nfunction add($r) {\n    User::create(['ssn' => Crypt::encryptString($r->ssn)]);\n}\n"},
		{"php bcrypt hash", "u.php", "<?php\nfunction add($r) {\n    User::create(['ssn' => bcrypt($r->ssn), 'cvv' => Hash::make($r->cvv)]);\n}\n"},
		{"php encrypt fn", "u.php", "<?php\nfunction add($r) {\n    $user->update(['tax_id' => encrypt($r->tax_id)]);\n}\n"},
		{"php substr", "u.php", "<?php\nfunction add($r) {\n    User::create(['ssn' => substr($r->ssn, -4)]);\n}\n"},
		{"php encrypted cast model", "u.php", "<?php\nclass P extends Model {\n  protected $casts = ['ssn' => 'encrypted'];\n  function add($r) {\n    self::create(['ssn' => $r->ssn]);\n  }\n}\n"},
		{"rb encrypt", "u.rb", "def add(params)\n  User.create(ssn: encrypt(params[:ssn]))\nend\n"},
		{"rb last4 slice", "u.rb", "def add(params)\n  User.create(ssn: params[:ssn][-4..])\nend\n"},
		{"rb last(4)", "u.rb", "def add(params)\n  User.create(ssn: params[:ssn].last(4))\nend\n"},
		{"rb encrypts macro", "u.rb", "class User < ApplicationRecord\n  encrypts :ssn\n  def self.add(params)\n    create(ssn: params[:ssn])\n  end\nend\n"},
		{"rb attr_encrypted assign", "u.rb", "class User\n  attr_encrypted :ssn, key: K\n  def up(v)\n    self.ssn = v\n    save\n  end\nend\n"},
		// reads and filters
		{"go where read", "u.go", "func find(db *gorm.DB, v string) {\n\tdb.Where(\"ssn = ?\", v).First(&u)\n\tdb.Where(&User{SSN: v}).Find(&us)\n}\n"},
		{"go literal in where then update", "u.go", "func up(db *gorm.DB, v string) {\n\tq := &User{SSN: v}\n\tdb.Where(q).Find(&x)\n}\n"},
		{"go mongo filter", "u.go", "func up(c *mongo.Collection, v string) {\n\tc.UpdateOne(ctx, bson.M{\"ssn\": v}, bson.M{\"$set\": bson.M{\"name\": n}})\n}\n"},
		{"go sql select", "u.go", "func up(db *sql.DB, v string) {\n\tdb.Query(\"SELECT name FROM users WHERE ssn = ?\", v)\n}\n"},
		{"go sql update where", "u.go", "func up(db *sql.DB, v string) {\n\tdb.Exec(\"UPDATE users SET name = ? WHERE ssn = ?\", n, v)\n}\n"},
		{"cs where read", "Svc.cs", "class Svc {\n  void Go(string v) {\n    var u = context.Users.Where(x => x.Ssn == v).First();\n    context.SaveChanges();\n  }\n}\n"},
		{"php where read", "u.php", "<?php\nfunction f($x) {\n    User::where('ssn', $x)->first();\n    DB::table('u')->where(['ssn' => $x])->get();\n}\n"},
		{"php update or create lookup", "u.php", "<?php\nfunction f($r) {\n    User::updateOrCreate(['ssn' => $r->ssn], ['name' => $r->name]);\n}\n"},
		{"rb find_by", "u.rb", "def f(v)\n  User.find_by(ssn: v)\n  User.where(ssn: v).update_all(name: 'x')\nend\n"},
		{"go cache set", "u.go", "func up(v string) {\n\tcache.Set(\"ssn\", v)\n}\n"},
		{"rb has_encrypted macro", "u.rb", "class User\n  has_encrypted :ssn\n  def self.add(p)\n    create(ssn: p[:ssn])\n  end\nend\n"},
		{"rb lockbox macro", "u.rb", "class User\n  lockbox_encrypts :ssn\n  def self.add(p)\n    create(ssn: p[:ssn])\n  end\nend\n"},
		{"php factory dir", "database/factories/UserFactory.php", "<?php\nfunction f($r) {\n    User::create(['ssn' => $r->ssn]);\n}\n"},
		{"cs saved in another method", "Svc.cs", "class Svc {\n  void A(Dto d) {\n    entity.TaxId = d.TaxId;\n  }\n  void B() {\n    other();\n  }\n  void C() {\n    context.SaveChanges();\n  }\n}\n"},
		{"php saved in another function", "u.php", "<?php\nclass S {\n  function a($u, $x) {\n    $u->ssn = $x;\n  }\n  function b($u) {\n    $u->save();\n  }\n}\n"},
		{"rb saved in another method", "u.rb", "class S\n  def a(u, v)\n    u.ssn = v\n  end\n  def b(u)\n    u.save\n  end\nend\n"},
		{"php rocket inside a string", "u.php", "<?php\nfunction f($x) {\n    User::create(['note' => \"see 'ssn' => $x\"]);\n}\n"},
		// declarations
		{"go struct decl", "u.go", "type User struct {\n\tSSN string `gorm:\"column:ssn\"`\n\tTaxID string\n}\n"},
		{"cs property decl", "User.cs", "public class User {\n  public string Ssn { get; set; }\n  public string TaxId { get; set; }\n}\n"},
		{"php model decl", "u.php", "<?php\nclass User extends Model {\n  protected $fillable = ['ssn', 'tax_id'];\n  protected $casts = ['ssn' => 'encrypted'];\n}\n"},
		{"rb schema decl", "u.rb", "class User < ApplicationRecord\n  validates :ssn, presence: true\n  def ssn_digits; ssn; end\nend\n"},
		{"rb migration dir", "db/migrate/001_add.rb", "def change\n  User.create(ssn: v)\nend\n"},
		{"php migration decl", "database/migrations/x.php", "<?php\nSchema::create('u', function ($t) {\n  $t->string('ssn');\n});\nDB::table('u')->insert(['ssn' => $x]);\n"},
		// not an identifier
		{"routing number", "u.go", "func add(db *gorm.DB, r string) {\n\tdb.Create(&Bank{RoutingNumber: r, AccountNumber: a})\n}\n"},
		{"php routing", "u.php", "<?php\nfunction add($r) {\n    Bank::create(['routing_number' => $r->routing]);\n}\n"},
		{"rb dob", "u.rb", "def add(p)\n  User.create(dob: p[:dob], account_number: p[:n])\nend\n"},
		{"cs routing", "Svc.cs", "class Svc {\n  void Go(Dto d) {\n    context.Banks.Add(new Bank { RoutingNumber = d.R });\n  }\n}\n"},
		// not a store
		{"go http response encode", "u.go", "func h(w io.Writer, v string) {\n\tjson.NewEncoder(w).Encode(map[string]string{\"ssn\": v})\n}\n"},
		{"cs list add", "Svc.cs", "class Svc {\n  void Go(string v) {\n    list.Add(new Item { Ssn = v });\n  }\n}\n"},
		{"rb response write", "u.rb", "def h(res, v)\n  res.write({ ssn: v }.to_json)\nend\n"},
		{"literal value", "u.go", "func add(db *gorm.DB) {\n\tdb.Create(&User{SSN: \"\"})\n}\n"},
		// test paths
		{"go test path", "user_test.go", "func add(db *gorm.DB, ssn string) {\n\tdb.Create(&User{SSN: ssn})\n}\n"},
		{"rb spec path", "spec/user_spec.rb", "def add(p)\n  User.create(ssn: p[:ssn])\nend\n"},
		{"cs tests path", "Tests/SvcTests.cs", "class T {\n  void Go(Dto d) {\n    context.Users.Add(new User { Ssn = d.Ssn });\n  }\n}\n"},
		{"php tests path", "tests/UserTest.php", "<?php\nfunction add($r) {\n    User::create(['ssn' => $r->ssn]);\n}\n"},
	} {
		t.Run(c.name, func(t *testing.T) {
			if got, _ := storeLines(c.path, c.src); len(got) != 0 {
				t.Fatalf("reported lines %v, want none", got)
			}
		})
	}
}
