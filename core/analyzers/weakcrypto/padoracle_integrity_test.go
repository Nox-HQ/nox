package weakcrypto

import "testing"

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
		// Not checks of this ciphertext.
		{"a check in the python function above", "a.py", "def same(a, b):\n    return hmac.compare_digest(a, b)\n" + py(""), both},
		{"a check in the function above, blank line between", "src/a.js", "function other(a, b) {\n  return crypto.timingSafeEqual(a, b)\n}\n" + js("\n"), both},
		{"a digest of the key", "src/a.js", js("  const key = crypto.createHash('sha256').update(secret).digest()\n"), both},
		{"a check named for something else", "src/a.js", js("  checkMachine(ct)\n  validateStage(tag)\n"), both},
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
