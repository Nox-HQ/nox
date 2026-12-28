package weakcrypto

import (
	"strings"
	"testing"
	"time"

	"github.com/nox-hq/nox/internal/testtiming"
)

// The rule claims CWE-649 (encrypted input trusted without an integrity check)
// next to CWE-203, unless the function verifies a MAC before the clause.
func TestPaddingOracleIntegrityClaim(t *testing.T) {
	const both, one = "CWE-203, CWE-649", "CWE-203"
	js := func(before string) string {
		return "function open(req, res) {\n  const [iv, ct, tag] = split(req.body.token)\n" + before +
			"  try {\n    return res.json(decrypt(iv, ct))\n  } catch (err) {\n    if (err.message.includes('bad decrypt')) {\n      return res.status(422).json({})\n    }\n    throw err\n  }\n}\n"
	}
	java := func(before string) string {
		return "class T {\n  String open(byte[] iv, byte[] ct, byte[] tag) throws Exception {\n    Cipher c = Cipher.getInstance(\"AES/CBC/PKCS5Padding\");\n" + before +
			"    try {\n      return new String(c.doFinal(ct));\n    } catch (BadPaddingException e) {\n      return \"padding\";\n    }\n  }\n}\n"
	}
	py := func(before string) string {
		return "def open_token(iv, ct, tag):\n" + before + "    try:\n        return decrypt(iv, ct)\n    except PaddingError as e:\n        return error(422)\n"
	}
	cases := []struct{ name, path, src, cwe string }{
		{"js without a check", "src/a.js", js(""), both},
		{"java without a check", "src/T.java", java(""), both},
		{"python without a check", "a.py", py(""), both},
		{"node timingSafeEqual", "src/a.js", js("  if (!crypto.timingSafeEqual(mac(iv, ct), tag)) return res.sendStatus(400)\n"), one},
		{"own verifier", "src/a.ts", js("  if (!verifyHmac(ct, tag)) return res.sendStatus(400)\n"), one},
		{"java isEqual", "src/T.java", java("    if (!MessageDigest.isEqual(mac(ct), tag)) return null;\n"), one},
		{"java Arrays.equals on a MAC", "src/T.java", java("    if (!Arrays.equals(expectedMac, tag)) return null;\n"), one},
		{"python compare_digest", "a.py", py("    if not hmac.compare_digest(sign(ct), tag):\n        return error(400)\n"), one},
		{"python hmac verify", "a.py", py("    mac.verify(tag)\n"), one},
		{"own snake_case verifier", "a.py", py("    check_mac(ct, tag)\n"), one},
		{"php", "a.php", "<?php\nfunction open($ct, $tag) {\n  if (!hash_equals(mac($ct), $tag)) return null;\n  try {\n    return decrypt($ct);\n  } catch (PaddingException $e) {\n    return 'padding';\n  }\n}\n", one},
		{"go", "a.go", "package a\nfunc open(ct, tag []byte) (string, error) {\n\tif !hmac.Equal(sum(ct), tag) {\n\t\treturn \"\", errMAC\n\t}\n\tp, err := decrypt(ct)\n\tif errors.Is(err, ErrInvalidPadding) {\n\t\treturn \"padding\", nil\n\t}\n\treturn p, err\n}\n", one},
		{"csharp", "A.cs", "class A {\n  string Open(byte[] ct, byte[] tag) {\n    if (!CryptographicOperations.FixedTimeEquals(Mac(ct), tag)) return null;\n    try {\n      return Decrypt(ct);\n    } catch (CryptographicException e) {\n      if (e.Message.Contains(\"Padding is invalid\")) {\n        return \"padding\";\n      }\n      throw;\n    }\n  }\n}\n", one},
		{"ruby", "a.rb", "def open(ct, tag)\n  raise Bad unless OpenSSL.secure_compare(mac(ct), tag)\n  begin\n    decrypt(ct)\n  rescue PaddingError => e\n    return 'padding'\n  end\nend\n", one},
		{"django constant_time_compare", "a.py", py("    if not constant_time_compare(sign(ct), tag):\n        return error(400)\n"), one},
		{"go subtle", "a.go", "package a\nfunc open(ct, tag []byte) (string, error) {\n\tif subtle.ConstantTimeCompare(sum(ct), tag) != 1 {\n\t\treturn \"\", errMAC\n\t}\n\tp, err := decrypt(ct)\n\tif errors.Is(err, ErrInvalidPadding) {\n\t\treturn \"padding\", nil\n\t}\n\treturn p, err\n}\n", one},
		{"rust verify_slice", "src/a.rs", "fn open(ct: &[u8], tag: &[u8]) -> String {\n    h.verify_slice(tag).unwrap();\n    let err = decrypt(ct);\n    if err.to_string().contains(\"bad decrypt\") {\n        return bad(422);\n    }\n    done()\n}\n", one},
		{"swift", "A.swift", "func open(ct: Data, tag: Data) -> String {\n    guard HMAC<SHA256>.isValidAuthenticationCode(tag, authenticating: ct, using: key) else { return bad() }\n    let error = decrypt(ct)\n    if error.message.contains(\"bad decrypt\") {\n        return bad(422)\n    }\n    return done()\n}\n", one},
		{"a check, then a local function", "src/a.js", js("  if (!verifyHmac(ct, tag)) return res.sendStatus(400)\n  const parse = (x) => JSON.parse(x)\n"), one},
		{"a check outside the block around the try", "src/T.java", "class T {\n  String open(byte[] ct, byte[] tag) throws Exception {\n    if (!MessageDigest.isEqual(mac(ct), tag)) return null;\n    if (ready(ct)) {\n      try {\n        return new String(cipher.doFinal(ct));\n      } catch (BadPaddingException e) {\n        return \"padding\";\n      }\n    }\n    return null;\n  }\n}\n", one},
		// A clause at its function's own indentation, or outside any function.
		{"ruby rescue on the method, check in the method above", "a.rb", "def same(a, b)\n  OpenSSL.secure_compare(a, b)\nend\n\ndef open(ct)\n  decrypt(ct)\nrescue PaddingError => e\n  return 'padding'\nend\n", both},
		{"ruby rescue on the method, condition inside", "a.rb", "def same(a, b)\n  OpenSSL.secure_compare(a, b)\nend\n\ndef open(ct)\n  decrypt(ct)\nrescue StandardError => e\n  if e.message.include?('bad decrypt')\n    return 'padding'\n  end\nend\n", both},
		{"ruby rescue on the method, its own check", "a.rb", "def open(ct, tag)\n  raise Bad unless OpenSSL.secure_compare(mac(ct), tag)\n  decrypt(ct)\nrescue PaddingError => e\n  return 'padding'\nend\n", one},
		{"ruby rescue on the method, condition inside, its own check", "a.rb", "def open(ct, tag)\n  raise Bad unless OpenSSL.secure_compare(mac(ct), tag)\n  decrypt(ct)\nrescue StandardError => e\n  if e.message.include?('bad decrypt')\n    return 'padding'\n  end\nend\n", one},
		{"promise catch, its function's check", "src/a.js", "function open(ct, tag, res) {\n  if (!verifyHmac(ct, tag)) return res.sendStatus(400)\n  return decrypt(ct).catch((err) => {\n    if (err.message.includes('bad decrypt')) {\n      return res.sendStatus(422)\n    }\n  })\n}\n", one},
		{"route callback, check in the route above", "src/a.js", "router.post('/hook', (req, res) => {\n  if (!crypto.timingSafeEqual(a, b)) return res.sendStatus(400)\n})\nrouter.post('/open', (req, res) => {\n  try {\n    decrypt(req.body.ct)\n  } catch (err) {\n    if (err.message.includes('bad decrypt')) {\n      return res.sendStatus(422)\n    }\n  }\n})\n", both},
		{"ruby top level, check in a method", "a.rb", "def same(a, b)\n  OpenSSL.secure_compare(a, b)\nend\nbegin\n  decrypt(ct)\nrescue PaddingError => e\n  return 'padding'\nend\n", both},
		{"python top level, check in a function", "a.py", "def same(a, b):\n    return hmac.compare_digest(a, b)\n\ntry:\n    decrypt(ct)\nexcept PaddingError as e:\n    raise SystemExit('padding')\n", both},
		{"python top level, check in a function with long parameters", "a.py", "def same(\n    a,\n    b,\n):\n    return hmac.compare_digest(a, b)\n\ntry:\n    decrypt(ct)\nexcept PaddingError as e:\n    raise SystemExit('padding')\n", both},
		{"python top level, its own check", "a.py", "if not hmac.compare_digest(sign(ct), tag):\n    raise SystemExit('forged')\ntry:\n    decrypt(ct)\nexcept PaddingError as e:\n    raise SystemExit('padding')\n", one},
		{"node top level, check in a function", "src/a.js", "function same(a, b) {\n  return crypto.timingSafeEqual(a, b)\n}\ntry {\n  decrypt(ct)\n} catch (err) {\n  if (err.message.includes('bad decrypt')) {\n    throw new Error('padding')\n  }\n}\n", both},
		{"a check inside the try", "a.py", "def open_token(ct, tag):\n    try:\n        log(ct)\n        check_mac(ct, tag)\n        return decrypt(ct)\n    except PaddingError as e:\n        return error(422)\n", one},
		{"a check inside a long try", "a.py", "def open_token(ct, tag):\n    try:\n" + strings.Repeat("        step()\n", 40) + "        check_mac(ct, tag)\n        return decrypt(ct)\n    except PaddingError as e:\n        return error(422)\n", both},
		{"node top level, check in an arrow function", "src/a.js", "const same = (a, b) => {\n  return crypto.timingSafeEqual(a, b)\n}\ntry {\n  decrypt(ct)\n} catch (err) {\n  if (err.message.includes('bad decrypt')) {\n    throw new Error('padding')\n  }\n}\n", both},
		{"a check in a callback", "src/a.js", js("  const known = keys.some((k) => {\n    log(k)\n    return crypto.timingSafeEqual(mac(k, ct), tag)\n  })\n  if (!known) return res.sendStatus(400)\n"), both},
		{"a check in a nested function that is never the clause's", "a.py", "def open_token(ct):\n    def same(a, b):\n        return hmac.compare_digest(a, b)\n    try:\n        return decrypt(ct)\n    except PaddingError as e:\n        return error(422)\n", both},
		// Classes and modules hold functions the clause does not run.
		{"ruby class above top-level code", "a.rb", "class Mac\n  def same(a, b)\n    OpenSSL.secure_compare(a, b)\n  end\nend\nbegin\n  decrypt(ct)\nrescue PaddingError => e\n  return 'padding'\nend\n", both},
		{"ruby class between two methods", "a.rb", "module Tokens\n  def self.same(a, b)\n    OpenSSL.secure_compare(a, b)\n  end\n  class Box\n    LIMIT = 3\n  end\n  def self.open(ct)\n    decrypt(ct)\n  rescue PaddingError => e\n    return 'padding'\n  end\nend\n", both},
		{"clause in a class body, check in the method above the class", "a.py", "def outer(a, b):\n    hmac.compare_digest(a, b)\n    class Box:\n        try:\n            decrypt(ct)\n        except PaddingError as e:\n            raise SystemExit('padding')\n", both},
		{"java method with a header on several lines", "src/T.java", "class T {\n  boolean same(byte[] a, byte[] b) { return MessageDigest.isEqual(a, b); }\n  boolean also(byte[] a, byte[] b) {\n    return MessageDigest.isEqual(a, b);\n  }\n  String open(\n      byte[] ct,\n      int n) throws Exception {\n    try {\n      return new String(cipher.doFinal(ct));\n    } catch (BadPaddingException e) {\n      return \"padding\";\n    }\n  }\n}\n", both},
		{"ruby begin in a method, its own check", "a.rb", "def same(a, b)\n  OpenSSL.secure_compare(a, b)\nend\ndef open(ct, tag)\n  return unless OpenSSL.secure_compare(mac(ct), tag)\n  begin\n    decrypt(ct)\n  rescue PaddingError => e\n    return 'padding'\n  end\nend\n", one},
		{"ruby begin in a method, check in the method above", "a.rb", "def same(a, b)\n  OpenSSL.secure_compare(a, b)\nend\ndef open(ct)\n  begin\n    decrypt(ct)\n  rescue PaddingError => e\n    return 'padding'\n  end\nend\n", both},
		{"ruby begin with the check in it", "a.rb", "def open(ct, tag)\n  begin\n    check_mac(ct, tag)\n    decrypt(ct)\n  rescue PaddingError => e\n    return 'padding'\n  end\nend\n", one},
		{"ruby block with the check in it", "a.rb", "def open(all)\n  all.each do |ct, tag|\n    check_mac(ct, tag)\n    decrypt(ct)\n  rescue PaddingError => e\n    return 'padding'\n  end\nend\n", one},
		{"ruby block, check in a method beside it", "a.rb", "def same(a, b)\n  OpenSSL.secure_compare(a, b)\nend\nall.each do |ct|\n  decrypt(ct)\nrescue PaddingError => e\n  return 'padding'\nend\n", both},
		{"a helper with a name that does not say", "a.py", "def ensure(ct, tag):\n    if not hmac.compare_digest(sign(ct), tag):\n        raise Forged()\n\ndef open_token(ct, tag):\n    ensure(ct, tag)\n    try:\n        return decrypt(ct)\n    except PaddingError as e:\n        return error(422)\n", both},
		{"a check in a condition on several lines", "src/a.js", js("  if (\n    !crypto.timingSafeEqual(mac(iv, ct), tag)\n  ) {\n    return res.sendStatus(400)\n  }\n"), one},
		{"a check assigned on the next line", "src/a.js", js("  const same =\n    crypto.timingSafeEqual(mac(iv, ct), tag)\n  if (!same) return res.sendStatus(400)\n"), one},
		{"a check in an arrow passed to a call on one line", "src/a.js", js("  if (!keys.some((k) => crypto.timingSafeEqual(mac(k, ct), tag))) return res.sendStatus(400)\n"), one},
		{"a one-line function beside top-level code", "src/a.js", "function same(a, b) { return crypto.timingSafeEqual(a, b) }\ntry {\n  decrypt(ct)\n} catch (err) {\n  if (err.message.includes('bad decrypt')) {\n    throw new Error('padding')\n  }\n}\n", both},
		{"a condition above a function with a check", "a.py", "if DEBUG:\n    log()\ndef same(a, b):\n    return hmac.compare_digest(a, b)\ntry:\n    decrypt(ct)\nexcept PaddingError as e:\n    raise SystemExit('padding')\n", both},
		{"a check where the route is set up", "src/a.js", "checkSignature(library)\nrouter.post('/open', (req, res) => {\n\n  try {\n    decrypt(req.body.ct)\n  } catch (err) {\n    if (err.message.includes('bad decrypt')) {\n      return res.sendStatus(422)\n    }\n  }\n})\n", both},
		{"a check where a lambda is set up", "src/A.kt", "checkSignature(library)\nhandlers.add { ct ->\n  try {\n    decrypt(ct)\n  } catch (e: BadPaddingException) {\n    return bad(422)\n  }\n}\n", both},
		{"a check in a field above the method", "src/T.java", "class T {\n  static final boolean OK = checkSignature(LIBRARY);\n  String open(byte[] ct) throws Exception {\n    try {\n      return new String(cipher.doFinal(ct));\n    } catch (BadPaddingException e) {\n      return \"padding\";\n    }\n  }\n}\n", both},
		{"a check above the module", "a.rb", "check_signature(LIBRARY)\nmodule Tokens\n  begin\n    decrypt(ct)\n  rescue PaddingError => e\n    return 'padding'\n  end\nend\n", both},
		{"a one-line arrow function beside top-level code", "src/a.js", "const same = (a, b) => crypto.timingSafeEqual(a, b)\ntry {\n  decrypt(ct)\n} catch (err) {\n  if (err.message.includes('bad decrypt')) {\n    throw new Error('padding')\n  }\n}\n", both},
		// Not checks of this ciphertext.
		{"a check in the python function above", "a.py", "def same(a, b):\n    return hmac.compare_digest(a, b)\n" + py(""), both},
		{"a check in the function above, blank line between", "src/a.js", "function other(a, b) {\n  return crypto.timingSafeEqual(a, b)\n}\n" + js("\n"), both},
		{"a digest of the key", "src/a.js", js("  const key = crypto.createHash('sha256').update(secret).digest()\n"), both},
		{"a check named for something else", "src/a.js", js("  checkMachine(ct)\n  validateStage(tag)\n"), both},
		// A check that does not always run before the decryption.
		{"a check after the decryption", "a.py", "def f(iv, ct, tag):\n    try:\n        pt = decrypt(iv, ct)\n        check_mac(ct, tag)\n        return pt\n    except PaddingError as e:\n        return error(422)\n", both},
		{"a check before and after the decryption", "a.py", "def f(iv, ct, tag):\n    try:\n        check_mac(ct, tag)\n        pt = aesDecrypt(iv, ct)\n        check_mac(pt, tag)\n        return pt\n    except PaddingError as e:\n        return error(422)\n", one},
		{"a check after the decryptor is made", "a.py", "def f(iv, ct, tag):\n    try:\n        d = createDecryptor(iv)\n        check_mac(ct, tag)\n        return d.finish(ct)\n    except PaddingError as e:\n        return error(422)\n", one},
		{"a ruby method that checks after the decryption", "a.rb", "def open(ct, tag)\n  pt = decrypt(ct)\n  check_mac(ct, tag)\n  pt\nrescue PaddingError => e\n  return 'padding'\nend\n", both},
		{"a check only when there is a tag", "a.py", py("    if tag:\n        check_mac(ct, tag)\n"), both},
		{"a check in an else", "src/a.js", js("  if (legacy) {\n    warn()\n  } else {\n    verifyHmac(ct, tag)\n  }\n"), both},
		{"a ruby check only when there is a tag", "a.rb", "def open(ct, tag)\n  if tag\n    check_mac(ct, tag)\n  end\n  begin\n    decrypt(ct)\n  rescue PaddingError => e\n    return 'padding'\n  end\nend\n", both},
		{"a check only when there is a tag, inside the try", "a.py", "def f(iv, ct, tag):\n    try:\n        if tag:\n            check_mac(ct, tag)\n        return decrypt(iv, ct)\n    except PaddingError as e:\n        return error(422)\n", both},
		{"a rejecting check, inside the try", "a.py", "def f(iv, ct, tag):\n    try:\n        if not verify_hmac(ct, tag):\n            return error(400)\n        return decrypt(iv, ct)\n    except PaddingError as e:\n        return error(422)\n", one},
		{"a check in a loop over the keys", "a.py", py("    for key in keys:\n        check_mac(key, ct, tag)\n"), one},
		{"a condition continued without parentheses", "a.go", "package a\nfunc open(ct, tag []byte) (string, error) {\n\tif len(tag) == 0 ||\n\t\t!hmac.Equal(sum(ct), tag) {\n\t\treturn \"\", errMAC\n\t}\n\tp, err := decrypt(ct)\n\tif errors.Is(err, ErrInvalidPadding) {\n\t\treturn \"padding\", nil\n\t}\n\treturn p, nil\n}\n", one},
		{"a swift guard on its own line", "A.swift", "func open(ct: Data, tag: Data) -> String {\n    guard\n        HMAC<SHA256>.isValidAuthenticationCode(tag, authenticating: ct, using: key)\n    else { return bad() }\n    let error = decrypt(ct)\n    if error.message.contains(\"bad decrypt\") {\n        return bad(422)\n    }\n    return ok()\n}\n", one},
		{"a check only when there is a tag, after a blank line", "a.py", "def f(iv, ct, tag):\n    try:\n        if tag:\n\n            check_mac(ct, tag)\n        return decrypt(iv, ct)\n    except PaddingError as e:\n        return error(422)\n", both},
		{"a check beside a condition", "a.py", "def f(iv, ct, tag):\n    try:\n        if debug:\n            log(ct)\n        check_mac(ct, tag)\n        return decrypt(iv, ct)\n    except PaddingError as e:\n        return error(422)\n", one},
		{"a check in a loop beside a condition", "a.py", "def f(iv, ct, tag):\n    try:\n        if debug:\n            log(ct)\n        for key in keys:\n            check_mac(key, ct, tag)\n        return decrypt(iv, ct)\n    except PaddingError as e:\n        return error(422)\n", one},
		{"a check after a named decryption", "a.py", "def f(iv, ct, tag):\n    try:\n        pt = aesDecrypt(iv, ct)\n        check_mac(ct, tag)\n        return pt\n    except PaddingError as e:\n        return error(422)\n", both},
		{"a check after the cipher's last block", "src/T.java", "class T {\n  String open(byte[] ct, byte[] tag) throws Exception {\n    try {\n      byte[] p = cipher.doFinal(ct);\n      checkMac(ct, tag);\n      return new String(p);\n    } catch (BadPaddingException e) {\n      return \"padding\";\n    }\n  }\n}\n", both},
		{"a check after the MAC is computed", "src/T.java", "class T {\n  String open(byte[] ct, byte[] tag) throws Exception {\n    try {\n      byte[] want = mac.doFinal(ct);\n      if (!MessageDigest.isEqual(want, tag)) return null;\n      return new String(cipher.doFinal(ct));\n    } catch (BadPaddingException e) {\n      return \"padding\";\n    }\n  }\n}\n", one},
		// The try, its body and the clause on one line.
		{"one line, checked", "src/T.java", "class T {\n  String open(byte[] ct, byte[] tag) throws Exception {\n    try { checkMac(ct, tag); return new String(cipher.doFinal(ct)); } catch (BadPaddingException e) { return \"padding\"; }\n  }\n}\n", one},
		{"one line, checked, the decryption in a helper", "src/T.java", "class T {\n  String open(byte[] ct, byte[] tag) throws Exception {\n    try { checkMac(ct, tag); return read(ct); } catch (BadPaddingException e) { return \"padding\"; }\n  }\n}\n", one},
		{"one line, checked after the decryption", "src/T.java", "class T {\n  String open(byte[] ct, byte[] tag) throws Exception {\n    try { String p = decrypt(ct); checkMac(ct, tag); return p; } catch (BadPaddingException e) { return \"padding\"; }\n  }\n}\n", both},
		{"one line, checked in the clause", "src/T.java", "class T {\n  String open(byte[] ct, byte[] tag) throws Exception {\n    try { return decrypt(ct); } catch (BadPaddingException e) { return checkMac(ct, tag) ? \"a\" : \"b\"; }\n  }\n}\n", both},
		{"one line, checked in the clause, a second clause", "src/T.java", "class T {\n  String open(byte[] ct, byte[] tag) throws Exception {\n    try { return read(ct); } catch (BadPaddingException e) { return checkMac(ct, tag) ? \"a\" : \"b\"; } catch (Exception e) { return null; }\n  }\n}\n", both},
		{"a check in the condition itself", "src/a.js", "function f(ct, tag) {\n  const err = decrypt(ct)\n  if (err.message.includes('bad decrypt') && verifyHmac(ct, tag)) {\n    return bad(422)\n  }\n}\n", both},
		{"one line, checked in an earlier try", "src/T.java", "class T {\n  String open(byte[] ct, byte[] tag) throws Exception {\n    try { checkMac(a, b); } catch (IOException e) { log(e); } try { return decrypt(ct); } catch (BadPaddingException e) { return \"padding\"; }\n  }\n}\n", both},
		{"one line, a check in a later try", "src/T.java", "class T {\n  String open(byte[] ct, byte[] tag) throws Exception {\n    try { return decrypt(ct); } catch (BadPaddingException e) { return \"p\"; } try { checkMac(a, b); } catch (IOException e) {}\n  }\n}\n", both},
		{"one line, a check in a try inside the clause", "src/T.java", "class T {\n  String open(byte[] ct, byte[] tag) throws Exception {\n    try { return decrypt(ct); } catch (BadPaddingException e) { try { verifyMac(x); } catch (IOException y) {} return \"p\"; }\n  }\n}\n", both},
		{"one line, a check in a try inside the try, after the decryption", "src/T.java", "class T {\n  String open(byte[] ct, byte[] tag) throws Exception {\n    try { p = decrypt(ct); try { checkMac(ct, tag); } catch (IOException y) {} return p; } catch (BadPaddingException e) { return \"p\"; }\n  }\n}\n", both},
		{"one line, checked, another clause first", "src/T.java", "class T {\n  String open(byte[] ct, byte[] tag) throws Exception {\n    try { checkMac(ct, tag); return decrypt(ct); } catch (IOException e) { return \"io\"; } catch (BadPaddingException e) { return \"p\"; }\n  }\n}\n", one},
		{"one line, checked, a try inside the try: not clear", "src/T.java", "class T {\n  String open(byte[] ct, byte[] tag) throws Exception {\n    try { checkMac(ct, tag); try { log(ct); } catch (IOException y) {} return decrypt(ct); } catch (BadPaddingException e) { return \"p\"; }\n  }\n}\n", both},
		{"one line, checked, the exception declared before it", "src/T.java", "class T {\n  String open(byte[] ct, byte[] tag) throws Exception {\n    String o() throws BadPaddingException { try { checkMac(ct, tag); return decrypt(ct); } catch (BadPaddingException e) { return \"p\"; } }\n  }\n}\n", one},
		{"one line, checked only when there is a tag", "src/T.java", "class T {\n  String open(byte[] ct, byte[] tag) throws Exception {\n    try { if (tag != null) checkMac(ct, tag); return decrypt(ct); } catch (BadPaddingException e) { return \"p\"; }\n  }\n}\n", both},
		{"one line, checked only in a branch with braces", "src/T.java", "class T {\n  String open(byte[] ct, byte[] tag) throws Exception {\n    try { if (tag != null) { log(tag); checkMac(ct, tag); } return decrypt(ct); } catch (BadPaddingException e) { return \"p\"; }\n  }\n}\n", both},
		{"one line, checked only when there is a tag, after another condition", "src/T.java", "class T {\n  String open(byte[] ct, byte[] tag) throws Exception {\n    try { if (ct == null) return null; if (tag != null) checkMac(ct, tag); return decrypt(ct); } catch (BadPaddingException e) { return \"p\"; }\n  }\n}\n", both},
		{"one line, checked in an earlier clause", "src/T.java", "class T {\n  String open(byte[] ct, byte[] tag) throws Exception {\n    try { return read(ct); } catch (IOException e) { checkMac(ct, tag); } catch (BadPaddingException e) { return \"p\"; }\n  }\n}\n", both},
		{"one line, checked in a try whose clause throws the padding exception", "src/T.java", "class T {\n  String open(byte[] ct, byte[] tag) throws Exception {\n    try { checkMac(a, b); } catch (IOException e) { throw new BadPaddingException(); } try { return decrypt(ct); } catch (BadPaddingException e) { return \"p\"; }\n  }\n}\n", both},
		{"one line, two tries, the first checked", "src/T.java", "class T {\n  String open(byte[] ct, byte[] tag) throws Exception {\n    try { checkMac(ct, tag); return decrypt(ct); } catch (BadPaddingException e) { return \"p\"; } try { return decrypt(c); } catch (BadPaddingException e) { return \"p\"; }\n  }\n}\n", both},
		{"one line, two tries, both checked: not clear", "src/T.java", "class T {\n  String open(byte[] ct, byte[] tag) throws Exception {\n    try { checkMac(ct, tag); return decrypt(ct); } catch (BadPaddingException e) { return \"p\"; } try { checkMac(c, t); return decrypt(c); } catch (BadPaddingException e) { return \"p\"; }\n  }\n}\n", both},
		{"the clause of a try above, then a checked try", "src/T.java", "class T {\n  String open(byte[] ct, byte[] tag) throws Exception {\n    try {\n      return decrypt(ct);\n    } catch (BadPaddingException e) { try { checkMac(ct, tag); } catch (IOException y) {} return \"p\"; }\n  }\n}\n", both},
		{"one line, a check in a method beside it", "src/T.java", "class T {\n  boolean same(byte[] a, byte[] b) { return checkMac(a, b); } String open(byte[] ct) { try { return decrypt(ct); } catch (BadPaddingException e) { return \"p\"; } }\n}\n", both},
		{"a try opened on the line of the condition", "src/a.js", "function f(ct) {\n  const err = decrypt(ct)\n  if (err.message.includes('bad decrypt')) { try {\n    return bad(422)\n  } finally { done() } }\n}\n", both},
		{"one line, checked in the condition", "src/T.java", "class T {\n  String open(byte[] ct, byte[] tag) throws Exception {\n    try { if (tag == null || !checkMac(ct, tag)) return null; return decrypt(ct); } catch (BadPaddingException e) { return \"p\"; }\n  }\n}\n", one},
		{"one line, checked after a condition", "src/T.java", "class T {\n  String open(byte[] ct, byte[] tag) throws Exception {\n    try { if (tag == null) return null; checkMac(ct, tag); return decrypt(ct); } catch (BadPaddingException e) { return \"p\"; }\n  }\n}\n", one},
		{"one line, checked after a branch with braces", "src/T.java", "class T {\n  String open(byte[] ct, byte[] tag) throws Exception {\n    try { if (tag == null) { log(tag) } checkMac(ct, tag); return decrypt(ct); } catch (BadPaddingException e) { return \"p\"; }\n  }\n}\n", one},
		{"a decryption and a check on one line of the try", "a.py", "def f(iv, ct, tag):\n    try:\n        pt = decrypt(iv, ct); check_mac(ct, tag)\n        return pt\n    except PaddingError as e:\n        return error(422)\n", both},
		{"a check and a decryption on one line of the try", "a.py", "def f(iv, ct, tag):\n    try:\n        check_mac(ct, tag); pt = decrypt(iv, ct)\n        return pt\n    except PaddingError as e:\n        return error(422)\n", one},
		// Strings are blanked before the checks are read, their line and the call
		// around them are not.
		{"a check with string arguments", "src/a.js", js("  if (!crypto.timingSafeEqual(mac('sha256', ct), Buffer.from(tag, 'hex'))) return res.sendStatus(400)\n"), one},
		{"a verifier with only strings", "a.py", py("    verify_signature('X-Signature', \"X-Body\")\n"), one},
		{"a check after strings on its line", "src/a.js", js("  assert('forged', `tag ${tag}`, verifyHmac('sha256', ct))\n"), one},
		{"a check in a template", "src/a.js", js("  log(`tag ok: ${verifyHmac(ct, tag)}`)\n"), one},
		{"a check after a text of several lines", "a.py", py("    note = \"\"\"é\nverified below\n\"\"\"\n    check_mac(ct, tag)\n"), one},
		{"a check after a literal with an escaped quote", "src/T.java", java("    char q = '\\''; String s = \"a\\\"b\"; if (!MessageDigest.isEqual(mac(ct, \"HmacSHA256\"), tag)) return null;\n"), one},
		{"ruby without parentheses", "a.rb", "def open(ct, tag)\n  raise Bad unless secure_compare mac(ct), tag\n  begin\n    decrypt(ct)\n  rescue PaddingError => e\n    return 'padding'\n  end\nend\n", one},
		{"ruby without parentheses, a string first", "a.rb", "def open(ct, tag)\n  raise Bad unless Rack::Utils.secure_compare \"sha256=#{mac(ct)}\", tag\n  begin\n    decrypt(ct)\n  rescue PaddingError => e\n    return 'padding'\n  end\nend\n", one},
		{"an optional call", "src/a.js", js("  if (!crypto.timingSafeEqual?.(mac(ct), tag)) return res.sendStatus(400)\n"), one},
		// The name of a check, which checks nothing.
		{"a check named in a string", "src/a.js", js("  logger.info(\"verifyHmac(ct, tag)\")\n"), both},
		{"a check named in a python string", "a.py", py("    log('compare_digest(ct, tag) failed')\n"), both},
		{"a check stored under another name", "src/a.js", js("  const compare = crypto.timingSafeEqual\n"), both},
		{"a check imported in the function", "a.py", py("    from hmac import compare_digest\n"), both},
		{"a java method reference", "src/T.java", java("    var same = Check.of(MessageDigest::isEqual);\n"), both},
		{"a go function value", "a.go", "package a\nfunc open(ct, tag []byte) (string, error) {\n\tsame := hmac.Equal\n\tp, err := decrypt(ct)\n\tif errors.Is(err, ErrInvalidPadding) {\n\t\treturn \"padding\", nil\n\t}\n\treturn p, same\n}\n", both},
		{"a ruby method object", "a.rb", "def open(ct, tag)\n  same = method(:secure_compare)\n  begin\n    decrypt(ct)\n  rescue PaddingError => e\n    return 'padding'\n  end\nend\n", both},
		{"a check in a comment", "src/a.js", js("  // TODO: verifyHmac(ct, tag)\n"), both},
		{"a check in the function above", "src/a.js", "function other(a, b) {\n  return crypto.timingSafeEqual(a, b)\n}\n" + js(""), both},
		{"a check in the java method above", "src/T.java", "class U {\n  boolean same(byte[] a, byte[] b) {\n    return MessageDigest.isEqual(a, b);\n  }\n  String open(byte[] ct) throws Exception {\n    try {\n      return new String(cipher.doFinal(ct));\n    } catch (BadPaddingException e) {\n      return \"padding\";\n    }\n  }\n}\n", both},
		{"a check after the clause", "src/a.js", js("") + "function later(a, b) { return crypto.timingSafeEqual(a, b) }\n", both},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := scanPaddingOracle(tc.path, []byte(tc.src))
			if len(got) != 1 {
				t.Fatalf("want one finding, got %d in\n%s", len(got), tc.src)
			}
			if cwe := got[0].Metadata["cwe"]; cwe != tc.cwe {
				t.Errorf("cwe = %q, want %q", cwe, tc.cwe)
			}
		})
	}
}

// Checks are read a file at a time, and a line can be as long as the file.
func TestPaddingOracleIntegrity_LongLine(t *testing.T) {
	for _, tc := range []struct{ name, path, unit, clause string }{
		{"array comparisons", "src/T.java", "Arrays.equals( verifySignature( ", "\ntry { d(ct); } catch (BadPaddingException e) { return 1; }\n"},
		{"clauses without blocks", "src/T.java", "try catch ", "try { d(ct); } catch (BadPaddingException e) { return 1; }\n"},
		{"clauses with blocks", "src/T.java", "try { a(); } catch (IOException e) { b(); } ", "try { d(ct); } catch (BadPaddingException e) { return 1; }\n"},
		{"a condition for each check", "src/T.java", "if (a) checkMac(b); ", "\ntry { d(ct); } catch (BadPaddingException e) { return 1; }\n"},
		{"ruby calls without parentheses", "a.rb", "secure_compare x verifyMac( ", "\nbegin\n  d(ct)\nrescue PaddingError => e\n  return 'padding'\nend\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			testtiming.Growth{Small: 20_000, Large: 80_000, MaxRatio: 8, Floor: time.Second}.Check(t, func(size int) time.Duration {
				src := []byte(strings.Repeat(tc.unit, size/len(tc.unit)) + tc.clause)
				elapsed := testtiming.Stopwatch()
				if got := scanPaddingOracle(tc.path, src); len(got) != 1 {
					t.Fatalf("want one finding, got %d", len(got))
				}
				return elapsed()
			})
		})
	}
}
