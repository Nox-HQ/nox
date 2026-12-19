package weakcrypto

import (
	"slices"
	"strings"
	"testing"
)

func pwHashLines(path, src string) []int {
	var got []int
	for _, f := range scanPasswordHash(path, []byte(src)) {
		got = append(got, f.Location.StartLine)
	}
	return got
}

// A password stored as a fast digest, or derived with too little work, is
// recovered by an offline guessing attack once the hashes leak.
func TestPasswordHashWeak(t *testing.T) {
	for _, c := range []struct {
		name, path, src string
		want            []int
	}{
		// Fast digests of a password.
		{"spring md5DigestAsHex", "UserService.java", "return DigestUtils.md5DigestAsHex(password.getBytes());\n", []int{1}},
		{"commons sha256Hex", "UserService.java", "String h = DigestUtils.sha256Hex(rawPassword);\n", []int{1}},
		{"setter names the hash", "AuthService.java", "user.setPasswordHash(org.springframework.util.DigestUtils.md5DigestAsHex(\n        value.getBytes(StandardCharsets.UTF_8)));\n", []int{1}},
		{"MessageDigest one shot", "Auth.java", "byte[] d = MessageDigest.getInstance(\"MD5\").digest(phrase.getBytes(UTF_8));\n", []int{1}},
		{"MessageDigest object", "Auth.java", "MessageDigest md = MessageDigest.getInstance(\"SHA-256\");\nbyte[] d = md.digest(passphrase.getBytes(UTF_8));\n", []int{2}},
		{"guava", "Auth.java", "String h = Hashing.sha256().hashString(password, UTF_8).toString();\n", []int{1}},
		{"python hashlib", "user.py", "return self.pwd_hash == md5(password.encode('utf-8')).hexdigest()\n", []int{1}},
		{"python hashlib qualified", "app.py", "hash_pass = hashlib.md5(password).hexdigest()\n", []int{1}},
		{"python attribute", "main.py", "user.password = hashlib.sha256(user.password.encode()).hexdigest()\n", []int{1}},
		{"node createHash", "partners.ts", "const passwordHash = crypto.createHash('sha256').update(password).digest('hex');\n", []int{1}},
		{"node createHash target names it", "users.ts", "const passwordHash = crypto.createHash(\"md5\").update(onboardingCode).digest(\"hex\");\n", []int{1}},
		{"node body field", "api.ts", "passwordHash: crypto.createHash(\"sha256\").update(body.password).digest(\"hex\"),\n", []int{1}},
		{"cryptojs", "auth.js", "const h = CryptoJS.SHA256(password).toString();\n", []int{1}},
		{"bare helper", "route.ts", "const hashedPassword = hashMD5(password);\n", []int{1}},
		{"bare pass", "AuthController.java", "String digest = DigestUtils.md5DigestAsHex(pass.getBytes(UTF_8));\n", []int{1}},
		{"pin", "Admin.java", "u.setCallbackPinHash(DigestUtils.md5DigestAsHex(pin.getBytes()));\n", []int{1}},
		// Too little work.
		{"pbkdf2 low iterations", "Codec.java", "PBEKeySpec spec = new PBEKeySpec(phrase.toCharArray(), SALT, 1024, 128);\n", []int{1}},
		{"pbkdf2 iterations next line", "Codec.java", "PBEKeySpec spec = new javax.crypto.spec.PBEKeySpec(raw.toCharArray(), salt,\n        LEGACY_ITERATIONS, 128);\nstatic final int LEGACY_ITERATIONS = 1000;\n", []int{1}},
		{"python pbkdf2 low", "kdf.py", "dk = hashlib.pbkdf2_hmac('sha256', password, salt, 1000)\n", []int{1}},
		{"node pbkdf2 low", "kdf.js", "const key = crypto.pbkdf2Sync(password, salt, 1000, 64, 'sha512');\n", []int{1}},
		{"bcrypt low fallback", "app.ts", "const passwordHash = await bcrypt.hash(password, costFactor || 4);\n", []int{1}},
		{"bcrypt low literal", "app.ts", "const h = bcrypt.hashSync(password, 4);\n", []int{1}},
		{"bcrypt genSalt low", "t.ts", "const salt = await bcrypt.genSalt(strengthLevel || 4);\n", []int{1}},
		{"python bcrypt rounds", "auth.py", "salt = bcrypt.gensalt(rounds=4)\n", []int{1}},
		// Not reported.
		{"bcrypt default", "app.ts", "const h = await bcrypt.hash(password, 12);\n", nil},
		{"bcrypt env cost", "app.ts", "const h = await bcrypt.hash(password, rounds);\n", nil},
		{"pbkdf2 enough", "Codec.java", "PBEKeySpec spec = new PBEKeySpec(password.toCharArray(), salt, 310000, 256);\n", nil},
		{"pbkdf2 constant enough", "Codec.java", "PBEKeySpec spec = new PBEKeySpec(password.toCharArray(), salt, ITERATIONS, 256);\nprivate static final int ITERATIONS = 600_000;\n", nil},
		{"token digest", "tokens.ts", "const tokenHash = crypto.createHash('sha256').update(token).digest('hex');\n", nil},
		{"reset token digest", "reset.py", "digest = hashlib.sha256(password_reset_token.encode()).hexdigest()\n", nil},
		{"file checksum", "files.py", "h = hashlib.md5(chunk).hexdigest()\n", nil},
		{"password on the next statement", "files.py", "h = hashlib.md5(chunk).hexdigest()\npassword = form['password']\n", nil},
		{"pwned passwords range", "hibp.py", "# haveibeenpwned range API\nprefix = hashlib.sha1(password.encode()).hexdigest().upper()[:5]\n", nil},
		{"comment", "a.py", "# hashlib.md5(password)\n", nil},
		{"helper definition", "util.js", "function md5(password) {\n", nil},
		{"strong kdf", "a.py", "h = hashlib.scrypt(password.encode(), salt=s, n=2**14, r=8, p=1)\n", nil},
		{"passThrough is not a password", "a.js", "const h = createHash('sha256').update(passThrough).digest('hex');\n", nil},
		{"call written in a string", "seed.ts", "const hint = \"The token is MD5(email + password)\";\n", nil},
		{"result named as a pin, input is not", "auth.ts", "const expectedPin = createHash('sha256').update(user.id).digest('hex').slice(0, 4);\n", nil},
		{"http digest HA1", "auth.js", "var ha1 = md5(user + ':' + challenge.realm + ':' + pass);\n", nil},
		{"mongodb-cr", "mongocr.js", "const md5 = crypto.createHash('md5');\nmd5.update(`${username}:mongo:${password}`, 'utf8');\n", nil},
		{"challenge response", "login.js", "const proof = sha256(nonce + hashedPassword);\n", nil},
	} {
		if got := pwHashLines(c.path, c.src); !slices.Equal(got, c.want) {
			t.Errorf("%s: lines %v, want %v", c.name, got, c.want)
		}
	}
}

// A credential a person types other than a password (a desk, portal or
// access code), verified against its stored fast digest, and work factors
// written as an environment default or a ternary's literal branch.
func TestPasswordHashPresentedCode(t *testing.T) {
	for _, c := range []struct {
		name, path, src string
		want            []int
	}{
		{"desk code", "DeskAccessService.java", "String digest = DigestUtils.md5Hex(deskCode == null ? \"\" : deskCode);\nreturn digest.equals(settings.get(\"desk_access_digest\", \"\"));\n", []int{1}},
		{"access code helper", "users.ts", "export function deriveVendorPortalCredential(accessCode: string) {\n  return crypto.createHash('sha256').update(accessCode).digest('hex')\n}\n", []int{2}},
		{"python portal code", "portal.py", "digest = hashlib.sha256(portal_code.encode()).hexdigest()\n", []int{1}},
		{"compared to a stored code digest", "ClientService.java", "String supplied = DigestUtils.md5Hex(code.getBytes(UTF_8));\nreturn client.getPortalCodeDigest().equalsIgnoreCase(supplied);\n", []int{1}},
		{"compared to a local read from a code-digest setting", "LabInterfaceResource.java", "String stored = settings.get(\"lab.interface_code_hash\", \"\");\nString digest = DigestUtils.md5DigestAsHex(code.getBytes(UTF_8));\nif (stored == null || !stored.equalsIgnoreCase(digest)) {\n  return deny();\n}\n", []int{2}},
		{"python compared to stored", "auth.py", "supplied = hashlib.md5(code.encode()).hexdigest()\nif supplied != member.door_code_hash:\n    abort(403)\n", []int{1}},
		{"stored under a code-digest name", "kiosk.py", "h = hashlib.sha1(code.encode()).hexdigest()\nmember.door_code_hash = h\n", []int{1}},
		{"typescript annotated local", "k.ts", "const h: string = createHash('md5').update(code).digest('hex');\nreturn h === kiosk.terminalCodeHash;\n", []int{1}},
		{"chained digest on the next line", "ApiTicketController.java", "byte[] digest = MessageDigest.getInstance(\"MD5\")\n        .digest(request.getPassphrase().getBytes(UTF_8));\n", []int{1}},
		{"java bare helper", "AdminService.java", "account.setPasswordHash(md5Digest(row[6]));\n", []int{1}},
		{"bcrypt env default quoted", "crypto.ts", "const rounds = parseInt(process.env.BCRYPT_ROUNDS || '4', 10);\nreturn bcrypt.hash(plain, rounds);\n", []int{2}},
		{"bcrypt ternary default", "payouts.ts", "const tier = typeof securityLevel === 'number' ? securityLevel : 4\nconst passcodeHash = await bcrypt.hash(passcode, tier)\n", []int{2}},
		{"python env default", "auth.py", "salt = bcrypt.gensalt(rounds=int(os.environ.get('BCRYPT_ROUNDS', '4')))\n", []int{1}},
		// Not reported.
		{"bare code is not a credential", "Svc.java", "String h = DigestUtils.md5Hex(code);\n", nil},
		{"verification code compare", "otp.ts", "const h = createHash('sha256').update(code).digest('hex');\nif (h !== record.otpHash) throw new Error();\n", nil},
		{"api key compared to its hash", "keys.ts", "const hashed = createHash('sha256').update(rawKey).digest('hex');\nif (hashed !== candidate.hashedKey) {\n", nil},
		{"file checksum compared", "Up.java", "String got = DigestUtils.sha256Hex(bytes);\nif (!got.equals(expectedChecksum)) throw bad();\n", nil},
		{"error code is not a credential", "a.ts", "const h = createHash('md5').update(errorCode).digest('hex');\n", nil},
		{"local used after the block ends", "a.ts", "  const h = createHash('md5').update(code).digest('hex');\n}\nif (h !== member.doorCodeHash) {}\n", nil},
		{"a comparison is not an assignment", "a.ts", "if (h == md5(code)) {\n  h = member.doorCodeHash;\n}\n", nil},
		{"next use is unrelated", "a.py", "h = hashlib.md5(code.encode()).hexdigest()\nlog(h)\nif h == member.door_code_hash:\n    pass\n", nil},
		{"next use names the code, not its digest", "a.py", "h = hashlib.md5(code.encode()).hexdigest()\nsend(h, member.door_code)\n", nil},
		{"digest not held in a local", "a.ts", "send(md5(code));\nmember.doorCodeHash = x;\n", nil},
		{"next use too far on", "a.ts", "const h = md5(code);\n" + strings.Repeat("work();\n", 90) + "if (h !== member.doorCodeHash) {}\n", nil},
		{"cyclic constants", "c.ts", "const a = b;\nconst b = a;\nconst h = bcrypt.hashSync(password, a);\n", nil},
		{"java helper definition", "Util.java", "private static String md5(String password) {\n", nil},
		{"java helper definition throws", "Util.java", "static String sha256Hex(String password) throws Exception {\n", nil},
		{"bcrypt env default strong", "crypto.ts", "const rounds = parseInt(process.env.BCRYPT_ROUNDS || '12', 10);\nreturn bcrypt.hash(plain, rounds);\n", nil},
		{"bcrypt ternary strong", "p.ts", "const tier = x ? y : 12\nconst h = await bcrypt.hash(passcode, tier)\n", nil},
		{"a later statement is not a chain", "A.java", "byte[] d = MessageDigest.getInstance(\"MD5\").digest(chunk);\nfoo.setPassword(p);\n", nil},
	} {
		if got := pwHashLines(c.path, c.src); !slices.Equal(got, c.want) {
			t.Errorf("%s: lines %v, want %v", c.name, got, c.want)
		}
	}
}
