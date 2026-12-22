package weakcrypto

import (
	"testing"
)

// A padding oracle is a decryption failure the caller can tell apart: the
// handler catches the error, tests it for a padding failure, and answers that
// case differently. Each vulnerable case below has a clean twin that differs
// only in the property the rule claims.
func TestPaddingOracle(t *testing.T) {
	cases := []struct {
		name, path, src string
		line            int // 0: no finding
	}{
		{"js message test", "routes/cookie.js", `const crypto = require('crypto');
function read(req, res) {
  const d = crypto.createDecipheriv('aes-256-cbc', key, iv);
  try {
    return Buffer.concat([d.update(buf), d.final()]);
  } catch (err) {
    if (err.message.includes('bad decrypt')) {
      return res.status(422).json({ error: 'invalid padding' });
    }
    return res.status(400).json({ error: 'invalid' });
  }
}
`, 7},
		{"js one answer for every failure", "routes/cookie.js", `const crypto = require('crypto');
function read(req, res) {
  const d = crypto.createDecipheriv('aes-256-cbc', key, iv);
  try {
    return Buffer.concat([d.update(buf), d.final()]);
  } catch (err) {
    return res.status(400).json({ error: 'invalid' });
  }
}
`, 0},
		{"ts padding error type at the caller", "src/app/api/draft/route.ts", `import { openDraft, DraftPaddingError } from "@/lib/sealed";
export async function POST(req: Request) {
  try {
    return NextResponse.json({ data: openDraft(body.token) });
  } catch (err) {
    if (err instanceof DraftPaddingError) {
      return NextResponse.json({ error: err.message, reason: "padding" }, { status: 422 });
    }
    throw err;
  }
}
`, 6},
		{"ts regex on the message", "server/routes/payouts.ts", `import crypto from "crypto";
function open(hex: string) {
  try {
    const decipher = crypto.createDecipheriv("aes-256-cbc", key, iv);
    return decipher.update(hex, "hex", "utf8") + decipher.final("utf8");
  } catch (err) {
    const message = err instanceof Error ? err.message : "";
    if (/bad decrypt|wrong final block length/i.test(message)) {
      throw badRequest("Settlement ping padding was invalid");
    }
    throw badRequest("Settlement ping could not be read");
  }
}
`, 8},
		{"one-line branch", "src/server/app.ts", `app.post("/extract", async (req, res) => {
  try {
    res.json({ record: await openLegacyExtract(req.body) });
  } catch (err) {
    const message = err instanceof Error ? err.message : "could not be decoded";
    if (message.includes("padding")) return res.status(422).json({ error: message });
    res.status(500).json({ error: message });
  }
});
function openLegacyExtract(b) { return decipherCbc(b); }
`, 6},
		{"padding in a comment", "routes/cookie.js", `const crypto = require('crypto');
function read(req, res) {
  try {
    return decrypt(buf);
  } catch (err) {
    // do not tell bad decrypt apart from other errors: padding oracle
    if (err) {
      return res.status(400).json({ error: 'invalid' });
    }
  }
}
`, 0},
		{"layout padding in a file that decrypts", "src/view.js", `const crypto = require('crypto');
function render(opts) {
  const text = decrypt(opts.blob);
  if (opts.padding > 2) {
    return layout(text, opts.padding);
  }
}
`, 0},
		{"a cipher implementation rejecting bad padding", "lib/aes.js", `function unpad(buf) {
  const pad = buf[buf.length - 1];
  if (pad < 1 || pad > 16) throw new Error('Invalid padding');
  return buf.slice(0, buf.length - pad);
}
function decrypt(b) { return unpad(raw(b)); }
`, 0},
		{"padding test that only logs", "routes/cookie.js", `const crypto = require('crypto');
function read(req, res) {
  try {
    return decrypt(buf);
  } catch (err) {
    if (err.message.includes('bad decrypt')) {
      logger.warn('padding failure');
    }
    return res.status(400).json({ error: 'invalid' });
  }
}
`, 0},
		{"padding named only in the one answer", "routes/cookie.js", `const crypto = require('crypto');
function read(req, res) {
  try {
    return decrypt(buf);
  } catch (err) {
    if (err) return res.status(400).json({ error: 'invalid padding or key' });
  }
}
`, 0},
		{"python padding test that only logs", "app/views.py", `from Crypto.Cipher import AES

def resume(request):
    try:
        data = AES.new(KEY, AES.MODE_CBC, iv).decrypt(blob)
    except ValueError as e:
        if "Padding is incorrect" in str(e):
            log.warning("padding")
        return JsonResponse({"error": "invalid"}, status=400)
`, 0},
		{"python padding in a trailing comment", "app/views.py", `from Crypto.Cipher import AES

def resume(request):
    try:
        data = AES.new(KEY, AES.MODE_CBC, iv).decrypt(blob)
    except ValueError as e:
        if e:  # padding or not, one answer
            return JsonResponse({"error": "invalid"}, status=400)
`, 0},
		{"no decryption in the file", "routes/layout.js", `function read(req, res) {
  try {
    return parse(buf);
  } catch (err) {
    if (err.message.includes('padding')) {
      return res.status(422).json({ error: 'bad padding' });
    }
  }
}
`, 0},
		{"python pycryptodome", "app/views.py", `from Crypto.Cipher import AES
from Crypto.Util.Padding import unpad

def resume(request):
    try:
        data = unpad(AES.new(KEY, AES.MODE_CBC, iv).decrypt(blob), 16)
    except ValueError as e:
        if "Padding is incorrect" in str(e):
            return JsonResponse({"error": "bad padding"}, status=422)
        return JsonResponse({"error": "invalid"}, status=400)
`, 8},
		{"python one answer", "app/views.py", `from Crypto.Cipher import AES
from Crypto.Util.Padding import unpad

def resume(request):
    try:
        data = unpad(AES.new(KEY, AES.MODE_CBC, iv).decrypt(blob), 16)
    except ValueError:
        return JsonResponse({"error": "invalid"}, status=400)
`, 0},
		{"java catch clause", "src/main/java/a/TokenController.java", `package a;
import javax.crypto.BadPaddingException;
import javax.crypto.Cipher;
class TokenController {
  ResponseEntity<?> open(String t) {
    try {
      Cipher c = Cipher.getInstance("AES/CBC/PKCS5Padding");
      return ResponseEntity.ok(new String(c.doFinal(decode(t))));
    } catch (BadPaddingException e) {
      return ResponseEntity.status(422).body("padding");
    } catch (Exception e) {
      return ResponseEntity.badRequest().build();
    }
  }
}
`, 9},
		{"java one catch", "src/main/java/a/TokenController.java", `package a;
import javax.crypto.Cipher;
class TokenController {
  ResponseEntity<?> open(String t) {
    try {
      Cipher c = Cipher.getInstance("AES/CBC/PKCS5Padding");
      return ResponseEntity.ok(new String(c.doFinal(decode(t))));
    } catch (Exception e) {
      return ResponseEntity.badRequest().build();
    }
  }
}
`, 0},
		{"java rethrow leaves the answer to the caller", "src/main/java/a/LabCardCodec.java", `package a;
import javax.crypto.BadPaddingException;
import javax.crypto.Cipher;
class LabCardCodec {
  static long decode(String card) throws BadPaddingException {
    try {
      Cipher c = Cipher.getInstance("AES/CBC/PKCS5Padding");
      return Long.parseLong(new String(c.doFinal(raw(card))));
    } catch (BadPaddingException | IllegalBlockSizeException e) {
      throw e;
    } catch (Exception e) {
      throw new IllegalArgumentException(e);
    }
  }
}
`, 0},
		{"csharp exception filter", "Controllers/TokenController.cs", `using System.Security.Cryptography;
public class TokenController : Controller {
  public IActionResult Open(string t) {
    try {
      return Ok(Decrypt(t));
    } catch (CryptographicException ex) when (ex.Message.Contains("Padding is invalid")) {
      return StatusCode(422, "padding");
    }
  }
}
`, 6},
		{"go sentinel error", "internal/api/token.go", `package api

import "crypto/cipher"

func open(w http.ResponseWriter, r *http.Request) {
	plain, err := decryptCBC(r.FormValue("t"))
	if errors.Is(err, ErrInvalidPadding) {
		http.Error(w, "bad padding", 422)
		return
	}
	_ = plain
}
`, 7},
		{"ruby rescue", "app/controllers/tokens_controller.rb", `class TokensController < ApplicationController
  def show
    cipher = OpenSSL::Cipher.new("aes-256-cbc").decrypt
    plain = cipher.update(blob) + cipher.final
  rescue OpenSSL::Cipher::CipherError => e
    if e.message.include?("bad decrypt")
      render json: { error: "padding" }, status: 422
    end
  end
end
`, 6},
		{"test files are skipped", "routes/cookie.test.js", `const crypto = require('crypto');
try { d.final() } catch (err) {
  if (err.message.includes('bad decrypt')) {
    return res.status(422).json({});
  }
}
`, 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := scanPaddingOracle(tc.path, []byte(tc.src))
			if tc.line == 0 {
				if len(got) != 0 {
					t.Fatalf("want no finding, got line %d: %s", got[0].Location.StartLine, got[0].Message)
				}
				return
			}
			if len(got) != 1 {
				t.Fatalf("want one finding at line %d, got %d", tc.line, len(got))
			}
			if got[0].Location.StartLine != tc.line || got[0].RuleID != paddingOracleRuleID || got[0].Metadata["cwe"] != paddingOracleCWEs {
				t.Fatalf("got %s at line %d (%s), want %s at %d", got[0].RuleID, got[0].Location.StartLine, got[0].Metadata["cwe"], paddingOracleRuleID, tc.line)
			}
		})
	}
}
