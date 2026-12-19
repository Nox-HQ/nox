package weakcrypto

import "testing"

type langCase struct{ name, path, src, wantCtx string }

type negCase struct{ name, path, src string }

func runLangPositives(t *testing.T, lang string, cases []langCase) {
	t.Helper()
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := scanGo(t, c.path, c.src)
			if len(got) != 1 {
				t.Fatalf("want 1 finding, got %d: %+v", len(got), got)
			}
			if ctx := got[0].Metadata["context"]; ctx != c.wantCtx {
				t.Fatalf("blames %q, want %q", ctx, c.wantCtx)
			}
			if got[0].Metadata["cwe"] != "CWE-338, CWE-330" || got[0].Metadata["language"] != lang {
				t.Fatalf("metadata = %v", got[0].Metadata)
			}
		})
	}
}

func runLangNegatives(t *testing.T, cases []negCase) {
	t.Helper()
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := scanGo(t, c.path, c.src); len(got) != 0 {
				t.Fatalf("want no finding, got %+v", got)
			}
		})
	}
}

func TestCSharpFlagsSecurityUseOfRandom(t *testing.T) {
	runLangPositives(t, "csharp", []langCase{
		{"new Random().Next into a token", "Auth.cs",
			"class A {\n  string Make() {\n    var resetToken = new Random().Next().ToString();\n    return resetToken;\n  }\n}\n", "reset_token"},
		{"seeded Random", "Auth.cs",
			"class A { void F() { var salt = new Random(42).Next(); } }\n", "salt"},
		{"Random.Shared.Next", "Auth.cs",
			"class A { void F() { int sessionKey = Random.Shared.Next(); } }\n", "session_key"},
		{"Random.Shared.NextBytes into a buffer", "Auth.cs",
			"class A {\n void F() {\n  var apiKey = new byte[16];\n  Random.Shared.NextBytes(apiKey);\n }\n}\n", "api_key"},
		{"Random.Shared.NextDouble", "Auth.cs",
			"class A { void F() { var password = Random.Shared.NextDouble().ToString(); } }\n", "password"},
		{"field generator", "Auth.cs",
			"class A {\n  private static readonly Random _rng = new Random();\n  string F() {\n    var nonce = _rng.Next();\n    return nonce.ToString();\n  }\n}\n", "nonce"},
		{"target-typed new", "Auth.cs",
			"class A {\n  Random rnd = new();\n  void F() { var csrfToken = rnd.Next(); }\n}\n", "csrf_token"},
		{"six-digit draw, bare code", "Auth.cs",
			"class A { void F() { var code = new Random().Next(100000, 999999); } }\n", "code"},
		{"six-digit draw, neutral name", "Auth.cs",
			"class A { void F() { var n = Random.Shared.Next(100000, 999999); Send(n); } }\n", shapeOnlyHit},
		{"producer method", "Auth.cs",
			"class A {\n  public int GenerateToken() {\n    return Random.Shared.Next();\n  }\n}\n", "generate_token"},
		{"expression-bodied producer", "Auth.cs",
			"class A {\n  public int GenerateToken() => Random.Shared.Next();\n}\n", "generate_token"},
		{"pick built into a string", "Auth.cs",
			"class A { void F() { var token = new string(Enumerable.Repeat(chars, 8).Select(s => s[rnd.Next(s.Length)]).ToArray()); } Random rnd = new Random(); }\n", "token"},
		{"StringBuilder append of picks", "Auth.cs",
			"class A { void F() { var token = new StringBuilder(); for (var i = 0; i < 8; i++) token.Append(chars[Random.Shared.Next(chars.Length)]); } }\n", "token"},
		{"named argument", "Auth.cs",
			"class A { void F() { Issue(token: new Random().Next()); } }\n", "token"},
		{"forward hop through a neutral local", "Auth.cs",
			"class A {\n  void F(User u) {\n    var v = new Random().Next();\n    u.ResetToken = v.ToString();\n  }\n}\n", "reset_token"},
	})
}

func TestCSharpIgnoresBenignOrSecureRandomness(t *testing.T) {
	runLangNegatives(t, []negCase{
		{"RandomNumberGenerator.GetBytes", "Auth.cs",
			"class A { void F() { var token = RandomNumberGenerator.GetBytes(32); } }\n"},
		{"RandomNumberGenerator.GetInt32", "Auth.cs",
			"class A { void F() { var code = RandomNumberGenerator.GetInt32(100000, 999999); } }\n"},
		{"RNGCryptoServiceProvider", "Auth.cs",
			"class A { void F() { var salt = new byte[16]; using var r = new RNGCryptoServiceProvider(); r.GetBytes(salt); } }\n"},
		{"RandomNumberGenerator.Fill", "Auth.cs",
			"class A { void F() { var key = new byte[16]; RandomNumberGenerator.Fill(key); } }\n"},
		{"Guid.NewGuid as a token", "Auth.cs",
			"class A { string F() { var resetToken = Guid.NewGuid().ToString(\"N\"); return resetToken; } }\n"},
		{"id-named value on a six-digit range", "Auth.cs",
			"class A { void F() { var requestId = new Random().Next(100000, 999999); } }\n"},
		{"uuid-named", "Auth.cs",
			"class A { void F() { var orderRef = Random.Shared.Next(100000, 999999); } }\n"},
		{"slug-named", "Auth.cs",
			"class A { void F() { var slug = Random.Shared.Next(100000, 999999); } }\n"},
		{"jitter", "Net.cs",
			"class A { void F() { var jitter = Random.Shared.Next(100); } }\n"},
		{"backoff beats a token word", "Net.cs",
			"class A { void F() { var tokenRetryDelay = new Random().Next(1000000); } }\n"},
		{"random colour", "Ui.cs",
			"class A { void F() { var color = new Random().Next(0, 16777215); } }\n"},
		{"shuffle a playlist", "Ui.cs",
			"class A { void F() { var order = playlist.OrderBy(_ => rnd.Next()).ToList(); } Random rnd = new Random(); }\n"},
		{"sample data", "Seed.cs",
			"class A { void F() { var sampleKey = new Random().Next(); } }\n"},
		{"pick an element by length", "Ui.cs",
			"class A { void F() { var key = keys[Random.Shared.Next(keys.Length)]; } }\n"},
		{"pick by subscript with a constant bound", "Ui.cs",
			"class A { void F() { var key = keys[Random.Shared.Next(3)]; } }\n"},
		{"length-bounded draw without a subscript", "Ui.cs",
			"class A { void F() { var key = Random.Shared.Next(keys.Length); } }\n"},
		{"index name feeding a key", "Ui.cs",
			"class A {\n  void F() {\n    var slot = Random.Shared.Next(3);\n    var key = keys[slot];\n  }\n}\n"},
		{"quantity name", "Ui.cs",
			"class A { void F() { var maxCount = new Random().Next(100000, 999999); } }\n"},
		{"neutral use", "Ui.cs",
			"class A { void F() { var n = new Random().Next(10); Console.WriteLine(n); } }\n"},
		{"comment", "Auth.cs", "// var token = new Random().Next();\n"},
		{"string", "Auth.cs", "class A { string s = \"var token = new Random().Next()\"; }\n"},
		{"test file", "AuthTests.cs",
			"class A { void F() { var token = new Random().Next(); } }\n"},
		{"test project dir", "src/Foo.Tests/Helpers.cs",
			"class A { void F() { var token = new Random().Next(); } }\n"},
	})
}

func TestPHPFlagsSecurityUseOfRand(t *testing.T) {
	runLangPositives(t, "php", []langCase{
		{"mt_rand token", "auth.php", "<?php\n$token = mt_rand();\n", "token"},
		{"rand password", "auth.php", "<?php\n$password = rand(1000, 9999);\n", "password"},
		{"lcg_value", "auth.php", "<?php\n$apiKey = lcg_value();\n", "api_key"},
		{"uniqid token", "auth.php", "<?php\n$resetToken = uniqid();\n", "reset_token"},
		{"uniqid with entropy flag", "auth.php", "<?php\n$sessionId = uniqid('', true);\n", "session_id"},
		{"str_shuffle password", "auth.php",
			"<?php\n$password = substr(str_shuffle('abcdefghijklmnopqrstuvwxyz0123456789'), 0, 10);\n", "password"},
		{"array_rand building a token", "auth.php",
			"<?php\nfor ($i = 0; $i < 8; $i++) {\n    $token .= $chars[array_rand($chars)];\n}\n", "token"},
		{"mt_rand building a token", "auth.php",
			"<?php\n$token = '';\nfor ($i = 0; $i < 8; $i++) {\n    $token .= $chars[mt_rand(0, strlen($chars) - 1)];\n}\n", "token"},
		{"shuffle then implode", "auth.php",
			"<?php\nshuffle($chars);\n$password = implode('', array_slice($chars, 0, 8));\n", "password"},
		{"md5(uniqid())", "auth.php", "<?php\n$token = md5(uniqid());\n", "token"},
		{"md5(rand())", "auth.php", "<?php\n$token = md5(rand());\n", "token"},
		{"sha1(time())", "auth.php", "<?php\n$resetToken = sha1(time());\n", "reset_token"},
		{"md5(time())", "auth.php", "<?php\n$apiKey = md5(time());\n", "api_key"},
		{"forward hop through a sigiled local", "auth.php",
			"<?php\nfunction f($user) {\n    $v = mt_rand();\n    $user->resetToken = $v;\n}\n", "reset_token"},
		{"six-digit draw", "auth.php", "<?php\n$code = mt_rand(100000, 999999);\n", "code"},
		{"six-digit draw, neutral name", "auth.php",
			"<?php\n$n = mt_rand(100000, 999999);\nsend($n);\n", shapeOnlyHit},
		{"six-digit via str_pad", "auth.php",
			"<?php\n$otp = str_pad(rand(0, 999999), 6, '0', STR_PAD_LEFT);\n", "otp"},
		{"array key", "auth.php", "<?php\n$u = ['token' => mt_rand()];\n", "token"},
		{"property", "auth.php", "<?php\n$this->verificationCode = rand(100000, 999999);\n", "verification_code"},
		{"producer function", "auth.php",
			"<?php\nfunction generateToken() {\n    return mt_rand();\n}\n", "generate_token"},
		{"method", "auth.php",
			"<?php\nclass A {\n    public function newPassword(): string {\n        return (string) rand();\n    }\n}\n", "new_password"},
		{"namespaced call", "auth.php", "<?php\n$token = \\mt_rand();\n", "token"},
	})
}

func TestPHPIgnoresBenignOrSecureRandomness(t *testing.T) {
	runLangNegatives(t, []negCase{
		{"random_bytes", "auth.php", "<?php\n$token = bin2hex(random_bytes(16));\n"},
		{"random_int", "auth.php", "<?php\n$code = random_int(100000, 999999);\n"},
		{"openssl_random_pseudo_bytes", "auth.php", "<?php\n$salt = openssl_random_pseudo_bytes(16);\n"},
		{"Laravel Str::random", "auth.php", "<?php\n$token = Str::random(40);\n$apiKey = \\Illuminate\\Support\\Str::random(32);\n"},
		{"id-named on a six-digit range", "auth.php", "<?php\n$requestId = mt_rand(100000, 999999);\n"},
		{"uniqid for an id", "auth.php", "<?php\n$orderRef = uniqid();\n$uuid = uniqid('', true);\n"},
		{"slug-named", "auth.php", "<?php\n$slug = mt_rand(100000, 999999);\n"},
		{"file name", "auth.php", "<?php\n$filename = uniqid() . '.jpg';\n"},
		{"jitter", "net.php", "<?php\n$jitter = mt_rand(0, 100);\n"},
		{"retry delay beats a key word", "net.php", "<?php\n$keyRetryDelay = rand(0, 1000000);\n"},
		{"random colour", "ui.php", "<?php\n$color = mt_rand(0, 16777215);\n"},
		{"shuffle a playlist", "ui.php", "<?php\nshuffle($playlist);\n"},
		{"shuffle quiz answers", "ui.php", "<?php\n$answers = str_shuffle('abcd');\n"},
		{"pick a random element", "ui.php", "<?php\n$key = array_rand($options);\n"},
		{"sample data", "seed.php", "<?php\n$sampleToken = rand();\n"},
		{"method named rand", "ui.php", "<?php\n$token = $this->rand();\n$other = Foo::rand();\n"},
		{"neutral draw", "ui.php", "<?php\n$n = mt_rand(1, 6);\necho $n;\n"},
		{"comment", "auth.php", "<?php\n// $token = mt_rand();\n"},
		{"string", "auth.php", "<?php\n$doc = '$token = mt_rand();';\n"},
		{"test file", "AuthTest.php", "<?php\n$token = mt_rand();\n"},
		{"tests dir", "tests/Feature/auth.php", "<?php\n$token = mt_rand();\n"},
	})
}

func TestRubyFlagsSecurityUseOfRand(t *testing.T) {
	runLangPositives(t, "ruby", []langCase{
		{"rand token", "auth.rb", "token = rand(36**8).to_s(36)\n", "token"},
		{"Kernel.rand", "auth.rb", "password = Kernel.rand(10000)\n", "password"},
		{"Random.rand", "auth.rb", "api_key = Random.rand(1_000_000_000).to_s\n", "api_key"},
		{"Random.new.rand", "auth.rb", "salt = Random.new.rand(100000000)\n", "salt"},
		{"Random.new(seed).bytes", "auth.rb", "nonce = Random.new(42).bytes(16)\n", "nonce"},
		{"Random.bytes", "auth.rb", "secret = Random.bytes(16)\n", "secret"},
		{"local generator", "auth.rb",
			"rng = Random.new\nsession_key = rng.rand(1 << 32)\n", "session_key"},
		{"bare rand", "auth.rb", "reset_token = rand.to_s\n", "reset_token"},
		{"instance variable", "auth.rb", "@verification_code = rand(100000..999999)\n", "verification_code"},
		{"sample joined", "auth.rb", "token = [*'a'..'z'].sample(8).join\n", "token"},
		{"sample in a map", "auth.rb",
			"password = (0...8).map { chars.sample }.join\n", "password"},
		{"shuffle joined", "auth.rb",
			"api_key = ('a'..'z').to_a.shuffle.first(16).join\n", "api_key"},
		{"sample appended", "auth.rb",
			"token = ''\n8.times { token << chars.sample }\n", "token"},
		{"forward hop through an instance variable", "auth.rb",
			"def f(user)\n  @v = rand(36**8)\n  user.reset_token = @v.to_s\nend\n", "reset_token"},
		{"six-digit range", "auth.rb", "code = rand(100_000..999_999)\n", "code"},
		{"six-digit via pow", "auth.rb", "code = rand(10**6)\n", "code"},
		{"six-digit, neutral name", "auth.rb", "n = rand(100000..999999)\nsend_sms(n)\n", shapeOnlyHit},
		{"hash key", "auth.rb", "user.update(token: rand(10**10))\n", "token"},
		{"hash rocket", "auth.rb", "h = { 'otp' => rand(10**6) }\n", "otp"},
		{"producer method", "auth.rb",
			"class A\n  def generate_token\n    rand(36**10).to_s(36)\n  end\nend\n", "generate_token"},
		{"singleton producer", "auth.rb",
			"class A\n  def self.new_password\n    rand.to_s\n  end\nend\n", "new_password"},
		{"forward hop", "auth.rb",
			"def f(user)\n  v = rand(10**10)\n  user.reset_token = v.to_s\nend\n", "reset_token"},
	})
}

func TestRubyIgnoresBenignOrSecureRandomness(t *testing.T) {
	runLangNegatives(t, []negCase{
		{"SecureRandom.hex", "auth.rb", "token = SecureRandom.hex(16)\n"},
		{"SecureRandom.uuid", "auth.rb", "session_id = SecureRandom.uuid\n"},
		{"SecureRandom.urlsafe_base64", "auth.rb", "reset_token = SecureRandom.urlsafe_base64\n"},
		{"SecureRandom.random_number", "auth.rb", "code = SecureRandom.random_number(100000..999999)\n"},
		{"SecureRandom.alphanumeric", "auth.rb", "password = SecureRandom.alphanumeric(16)\n"},
		{"SecureRandom.bytes", "auth.rb", "salt = SecureRandom.bytes(16)\n"},
		{"Devise.friendly_token", "auth.rb", "token = Devise.friendly_token\n"},
		{"has_secure_token", "auth.rb", "class User < ApplicationRecord\n  has_secure_token :api_key\nend\n"},
		{"id-named on a six-digit range", "auth.rb", "request_id = rand(100000..999999)\n"},
		{"ref-named", "auth.rb", "order_ref = rand(10**6)\n"},
		{"slug-named", "auth.rb", "slug = rand(10**6)\n"},
		{"jitter", "net.rb", "jitter = rand(100)\n"},
		{"backoff beats a key word", "net.rb", "key_retry_delay = rand(10**6)\n"},
		{"random colour", "ui.rb", "color = rand(0..16777215)\n"},
		{"shuffle a playlist", "ui.rb", "playlist = songs.shuffle\n"},
		{"sample one key", "ui.rb", "key = keys.sample\n"},
		{"sample data", "seed.rb", "sample_token = rand\n"},
		{"neutral use", "ui.rb", "n = rand(6)\nputs n\n"},
		{"rand as a hash key", "ui.rb", "opts = { rand: 3 }\ntoken = opts[:rand]\n"},
		{"comment", "auth.rb", "# token = rand(10**8)\n"},
		{"string", "auth.rb", "doc = 'token = rand(10**8)'\n"},
		{"spec file", "auth_spec.rb", "token = rand(10**8)\n"},
		{"spec dir", "spec/support/auth.rb", "token = rand(10**8)\n"},
		{"factories dir", "test/factories/users.rb", "token = rand(10**8)\n"},
	})
}

func TestKotlinFlagsSecurityUseOfRandom(t *testing.T) {
	runLangPositives(t, "kotlin", []langCase{
		{"Random.nextInt", "Auth.kt", "val token = Random.nextInt()\n", "token"},
		{"Random.nextLong", "Auth.kt", "val apiKey = Random.nextLong()\n", "api_key"},
		{"Random.nextBytes into a buffer", "Auth.kt",
			"fun f() {\n    val salt = ByteArray(16)\n    Random.nextBytes(salt)\n}\n", "salt"},
		{"Random.Default", "Auth.kt", "val nonce = Random.Default.nextLong()\n", "nonce"},
		{"seeded Random", "Auth.kt", "val secret = Random(42).nextLong()\n", "secret"},
		{"kotlin.random.Random", "Auth.kt", "val password = kotlin.random.Random.nextInt()\n", "password"},
		{"java.util.Random", "Auth.kt", "val sessionKey = java.util.Random().nextLong()\n", "session_key"},
		{"local generator", "Auth.kt",
			"val rng = Random(1)\nfun f(): Long {\n    val resetToken = rng.nextLong()\n    return resetToken\n}\n", "reset_token"},
		{"Math.random", "Auth.kt", "val csrfToken = Math.random().toString()\n", "csrf_token"},
		{"ThreadLocalRandom", "Auth.kt",
			"val sessionId = ThreadLocalRandom.current().nextLong()\n", "session_id"},
		{"range random, six digits", "Auth.kt", "val code = (100000..999999).random()\n", "code"},
		{"range random, neutral name", "Auth.kt",
			"val n = (100000..999999).random()\nsend(n)\n", shapeOnlyHit},
		{"nextInt six digits", "Auth.kt", "val otp = Random.nextInt(100000, 999999)\n", "otp"},
		{"list random joined", "Auth.kt",
			"val token = (1..16).map { chars.random() }.joinToString(\"\")\n", "token"},
		{"shuffled joined", "Auth.kt",
			"val password = chars.shuffled().take(12).joinToString(\"\")\n", "password"},
		{"buildString", "Auth.kt",
			"val token = buildString {\n    repeat(16) { append(chars.random()) }\n}\n", "token"},
		{"producer function", "Auth.kt",
			"fun generateToken(): Long {\n    return Random.nextLong()\n}\n", "generate_token"},
		{"expression-bodied producer", "Auth.kt",
			"fun newPassword() = Random.nextInt().toString()\n", "new_password"},
		{"named argument", "Auth.kt", "issue(token = Random.nextLong())\n", "token"},
		{"forward hop", "Auth.kt",
			"fun f(user: User) {\n    val v = Random.nextLong()\n    user.resetToken = v.toString()\n}\n", "reset_token"},
	})
}

func TestKotlinIgnoresBenignOrSecureRandomness(t *testing.T) {
	runLangNegatives(t, []negCase{
		{"SecureRandom", "Auth.kt", "val token = SecureRandom().nextLong()\n"},
		{"SecureRandom bytes", "Auth.kt",
			"fun f() {\n    val salt = ByteArray(16)\n    SecureRandom().nextBytes(salt)\n}\n"},
		{"getInstanceStrong", "Auth.kt", "val key = SecureRandom.getInstanceStrong().nextLong()\n"},
		{"local SecureRandom", "Auth.kt",
			"val rng = SecureRandom()\nval code = rng.nextInt(1000000)\n"},
		{"UUID.randomUUID", "Auth.kt", "val sessionId = UUID.randomUUID().toString()\n"},
		{"id-named on a six-digit range", "Auth.kt", "val requestId = Random.nextInt(100000, 999999)\n"},
		{"uuid-named", "Auth.kt", "val orderRef = (100000..999999).random()\n"},
		{"slug-named", "Auth.kt", "val slug = Random.nextInt(100000, 999999)\n"},
		{"jitter", "Net.kt", "val jitter = Random.nextLong(100)\n"},
		{"backoff beats a token word", "Net.kt", "val tokenRetryDelay = Random.nextLong(1000000)\n"},
		{"random colour", "Ui.kt", "val color = Random.nextInt(0, 16777215)\n"},
		{"shuffle a playlist", "Ui.kt", "val order = playlist.shuffled()\n"},
		{"dice roll", "Ui.kt", "val roll = (1..6).random()\n"},
		{"pick one key", "Ui.kt", "val key = keys.random()\n"},
		{"sample data", "Seed.kt", "val sampleToken = Random.nextInt()\n"},
		{"neutral use", "Ui.kt", "val n = Random.nextInt(10)\nprintln(n)\n"},
		{"pick by length", "Ui.kt", "val key = keys[Random.nextInt(keys.size)]\n"},
		{"comment", "Auth.kt", "// val token = Random.nextInt()\n"},
		{"string", "Auth.kt", "val doc = \"val token = Random.nextInt()\"\n"},
		{"test file", "AuthTest.kt", "val token = Random.nextInt()\n"},
		{"src/test", "src/test/kotlin/Helpers.kt", "val token = Random.nextInt()\n"},
	})
}

// Statement splitting is shared between languages; Ruby reads indentation.
func TestRubyStatementsUseIndentAsDepth(t *testing.T) {
	src := "def a\n  x = 1\nend\ndef b = rand\n"
	st := rubyStatements([]byte(src))
	if len(st) != 4 || !st[0].header || st[1].header || st[3].header || st[1].depth != 2 {
		t.Fatalf("statements = %+v", st)
	}
}
