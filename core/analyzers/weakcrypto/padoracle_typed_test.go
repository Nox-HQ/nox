package weakcrypto

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
)

// Typed padding failures: a catch clause wherever it stands on its line, and
// the handler a framework calls for the exception. Lines lists the findings.
func TestPaddingOracle_Typed(t *testing.T) {
	const java = "src/main/java/a/TokenController.java"
	cases := []struct {
		name, path, src string
		lines           []int
	}{
		{"spring exception handler", java, `class TokenController {
  @ExceptionHandler(BadPaddingException.class)
  public ResponseEntity<?> unreadable(BadPaddingException e) {
    return ResponseEntity.status(400).body("could not be opened");
  }
}
`, []int{2}},
		{"handler answering like the general one", java, `class TokenController {
  @ExceptionHandler(BadPaddingException.class)
  public ResponseEntity<?> unreadable(BadPaddingException e) {
    return ResponseEntity.status(400).body("invalid");
  }
  @ExceptionHandler(GeneralSecurityException.class)
  public ResponseEntity<?> failed(GeneralSecurityException e) {
    return ResponseEntity.status(400).body("invalid");
  }
}
`, nil},
		{"handler for every crypto failure", java, `class TokenController {
  @ExceptionHandler({BadPaddingException.class, GeneralSecurityException.class})
  public ResponseEntity<?> unreadable(Exception e) {
    return ResponseEntity.status(400).body("invalid");
  }
}
`, nil},
		{"handler with a sibling exception", java, `class TokenController {
  @ExceptionHandler({javax.crypto.BadPaddingException.class, javax.crypto.IllegalBlockSizeException.class})
  public ResponseEntity<?> unreadable(Exception e) {
    return ResponseEntity.status(400).body("invalid");
  }
}
`, []int{2}},
		{"handler naming the exception in its parameter", java, `class TokenController {
  @ExceptionHandler
  @ResponseStatus(HttpStatus.BAD_REQUEST)
  public String unreadable(BadPaddingException e) {
    return "expired";
  }
}
`, []int{2}},
		{"handler for another exception before a padding helper", java, `class TokenController {
  @ExceptionHandler
  public String missing(NotFoundException e) { return "missing"; }
  byte[] open(String s) throws BadPaddingException { return cipher.doFinal(raw(s)); }
}
`, nil},
		{"handler that rethrows", java, `class TokenController {
  @ExceptionHandler(BadPaddingException.class)
  public void unreadable(BadPaddingException e) throws Exception { throw e; }
}
`, nil},
		{"handler in a comment", java, `class TokenController {
  // @ExceptionHandler(BadPaddingException.class)
  public String show() { return "x"; }
}
`, nil},
		{"micronaut error route", java, `class TokenController {
  @Error(exception = BadPaddingException.class, global = true)
  HttpResponse<?> unreadable(HttpRequest<?> r, BadPaddingException e) {
    return HttpResponse.badRequest("expired");
  }
}
`, []int{2}},
		{"jax-rs exception mapper", "src/main/java/a/PaddingMapper.java", `@Provider
public class PaddingMapper implements ExceptionMapper<BadPaddingException> {
  public Response toResponse(BadPaddingException e) {
    return Response.status(400).entity("expired").build();
  }
}
`, []int{2}},
		{"kotlin exception handler", "src/main/kotlin/a/TokenController.kt", `class TokenController {
  @ExceptionHandler(BadPaddingException::class)
  fun unreadable(e: BadPaddingException): ResponseEntity<String> {
    return ResponseEntity.status(400).body("expired")
  }
}
`, []int{2}},
		{"kotlin expression handler", "src/main/kotlin/a/TokenController.kt", `class TokenController {
  @ExceptionHandler(BadPaddingException::class)
  fun unreadable(e: BadPaddingException) = ResponseEntity.status(400).body("expired")
}
`, []int{2}},
		{"kotlin catch", "src/main/kotlin/a/TokenController.kt", `fun open(t: String): ResponseEntity<String> {
  try { return ResponseEntity.ok(codec.open(t)) } catch (e: BadPaddingException) { return ResponseEntity.status(400).body("expired") }
}
`, []int{2}},
		{"catch after its try on one line", java, `class TokenController {
  ResponseEntity<?> open(String c) {
    try{scope=seals.open(c);}catch(javax.crypto.BadPaddingException e){return ResponseEntity.status(403).body("Seal rejected");}catch(RuntimeException e){return ResponseEntity.status(422).body("Seal content invalid");}
  }
}
`, []int{3}},
		{"one-line catch that answers like the others", java, `class TokenController {
  ResponseEntity<?> open(String c) {
    try{scope=seals.open(c);}catch(BadPaddingException e){return bad("x");}catch(RuntimeException ex){return bad( "x" );}
  }
}
`, nil},
		{"catch answering like a later clause", java, `class TokenController {
  ResponseEntity<?> open(String c) {
    try {
      return ok(codec.open(c));
    } catch (BadPaddingException e) {
      return ResponseEntity.badRequest().build();
    } catch (IllegalBlockSizeException e) {
      return ResponseEntity.status(422).build();
    } catch (Exception e) {
      return ResponseEntity.badRequest().build();
    }
  }
}
`, nil},
		{"one-line rethrow", java, `class Codec {
  long open(String c) throws BadPaddingException {
    try { return raw(c); } catch (BadPaddingException e) { throw e; } catch (Exception e) { throw new IllegalArgumentException(e); }
  }
}
`, nil},
		{"one-line catch that only logs", java, `class Codec {
  long open(String c) {
    try { return raw(c); } catch (BadPaddingException e) { log.warn("padding"); } catch (Exception e) { return -1; }
  }
}
`, nil},
		{"bean message shown on the page", java, `@Named class ChartLinkBean {
  public String open(){
    try{long id=codec.open(ref);notice="Opened.";}
    catch(BadPaddingException e){notice="This chart link is not valid.";}
    catch(GeneralSecurityException e){notice="No chart matches this link.";}
    return null;
  }
}
`, []int{4}},
		{"local text that is not an answer", java, `class Codec {
  long open(String c) {
    try { return raw(c); }
    catch (BadPaddingException e) { String why = "padding"; log.warn(why); }
    catch (Exception e) { log.warn("other"); }
    return -1;
  }
}
`, nil},
		{"answer nested deep in the clause", java, `class TokenController {
  ResponseEntity<?> open(String c) {
    try {
      return ok(codec.open(c));
    } catch (BadPaddingException e) {
      metrics.increment();
      audit.write(a);
      audit.write(b);
      if (strict) {
        return ResponseEntity.status(422).build();
      }
    } catch (Exception e) {
      return ResponseEntity.badRequest().build();
    }
  }
}
`, []int{5}},
		{"two oracles on one line", java, `class T {
  R a(String c){try{return ok(x.open(c));}catch(BadPaddingException e){return bad(1);}catch(Exception e){return bad(2);}} R b(String c){try{return ok(x.open(c));}catch(BadPaddingException e){return bad(1);}catch(Exception e){return bad(2);}}
}
`, []int{2}},
		// AEADBadTagException extends BadPaddingException: with GCM alone the
		// clause handles a failed tag, which tells an attacker nothing.
		{"authenticated cipher", java, `class TokenController {
  ResponseEntity<?> open(String t) throws Exception {
    Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
    try {
      return ResponseEntity.ok(new String(c.doFinal(decode(t))));
    } catch (BadPaddingException e) {
      return ResponseEntity.status(422).body("tampered");
    } catch (Exception e) {
      return ResponseEntity.badRequest().build();
    }
  }
}
`, nil},
		{"authenticated cipher beside a legacy one", java, `class TokenController {
  static final String NOW = "AES/GCM/NoPadding", OLD = "AES/CBC/PKCS5Padding";
  ResponseEntity<?> open(String t) throws Exception {
    try {
      return ResponseEntity.ok(dec(t));
    } catch (BadPaddingException e) {
      return ResponseEntity.status(422).body("tampered");
    } catch (Exception e) {
      return ResponseEntity.badRequest().build();
    }
  }
}
`, []int{6}},
		{"scala case clause", "app/controllers/Tokens.scala", `object Tokens {
  def open(t: String) = try Ok(codec.open(t)) catch {
    case e: BadPaddingException => BadRequest("expired")
    case e: Exception => InternalServerError("failed")
  }
}
`, []int{3}},
		{"a wrong length answered like the padding", java, `class T {
  R open(String c) {
    try { return ok(codec.open(c)); }
    catch (BadPaddingException e) { return bad("x"); }
    catch (IllegalBlockSizeException e) { return bad("x"); }
    catch (Exception e) { return failed(); }
  }
}
`, []int{4}},
		{"unclosed clause", java, `class T { R a(String c){ try { return x; } catch (BadPaddingException e) { return bad(1);`, nil},
		{"handler annotated by its full name", java, `class T {
  @org.springframework.web.bind.annotation.ExceptionHandler(javax.crypto.BadPaddingException.class)
  public org.springframework.http.ResponseEntity<String> unreadable(javax.crypto.BadPaddingException e) { return bad("expired"); }
}
`, []int{2}},
		{"handler with an authenticated cipher", java, `class T {
  static final String ALG = "AES/GCM/NoPadding";
  @ExceptionHandler(BadPaddingException.class)
  R tampered(BadPaddingException e) { return bad("tampered"); }
}
`, nil},
		{"handler with empty arguments and other annotations", java, `class T {
  @ExceptionHandler()
  @RequestMapping(produces = {"text/plain"})
  R unreadable(BadPaddingException e) { return bad("expired"); }
}
`, []int{2}},
		{"handler without a body before a padding helper", java, `interface T {
  @ExceptionHandler
  R missing(NotFoundException e);
  default byte[] open(String s) throws BadPaddingException { return cipher.doFinal(raw(s)); }
}
`, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var got []int
			for _, f := range scanPaddingOracle(tc.path, []byte(tc.src)) {
				got = append(got, f.Location.StartLine)
				if strings.Contains(f.Message, "oracle:  is") {
					t.Errorf("message names nothing: %s", f.Message)
				}
			}
			if !slices.Equal(got, tc.lines) {
				t.Fatalf("got findings at %v, want %v", got, tc.lines)
			}
		})
	}
}

// Repeated clauses and handlers must cost linear time, closed or not.
func TestPaddingOracle_LargeFiles(t *testing.T) {
	shapes := map[string]string{
		"handlers":        "  @ExceptionHandler(BadPaddingException.class)\n  R h%d(BadPaddingException e) { return bad(%[1]d); }\n",
		"bare handlers":   "  @ExceptionHandler\n  R h%d(BadPaddingException e)\n",
		"catches":         "  try { a(); } catch (BadPaddingException e) { return bad(%d); } catch (Exception e) { return bad(-1); }\n",
		"catch chain":     "  catch (BadPaddingException e) { x%d(); }\n",
		"unclosed":        "  try { a%d(); } catch (BadPaddingException e) {\n",
		"unclosed params": "  catch (BadPaddingException e%d\n",
	}
	for name, shape := range shapes {
		t.Run(name, func(t *testing.T) {
			var b strings.Builder
			b.WriteString("class T {\n")
			for i := 0; b.Len() < 400_000; i++ {
				fmt.Fprintf(&b, shape, i)
			}
			start := time.Now()
			scanPaddingOracle("src/main/java/a/T.java", []byte(b.String()))
			if d := time.Since(start); d > 10*time.Second {
				t.Fatalf("scan took %s", d)
			}
		})
	}
}
