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
		{"clause that logs and rethrows", java, `class T {
  R open(String c) {
    try { return ok(codec.open(c)); }
    catch (BadPaddingException e) { log.warn("x"); throw e; }
    catch (Exception e) { return failed(); }
  }
}
`, nil},
		{"clause that logs and throws another error", java, `class T {
  R open(String c) {
    try { return ok(codec.open(c)); }
    catch (BadPaddingException e) { log.warn("x"); throw expired; }
    catch (Exception e) { return failed(); }
  }
}
`, []int{4}},
		{"clause that may answer before it rethrows", java, `class T {
  R open(String c) {
    try { return ok(codec.open(c)); }
    catch (BadPaddingException e) { if (strict) { return bad("x"); } throw e; }
    catch (Exception e) { return failed(); }
  }
}
`, []int{4}},
		{"handler that logs and rethrows", java, `class T {
  @ExceptionHandler(BadPaddingException.class)
  R unreadable(BadPaddingException e) throws Exception { log.warn("x"); throw e; }
}
`, nil},
		{"handler that throws another error", java, `class T {
  @ExceptionHandler(BadPaddingException.class)
  R unreadable(BadPaddingException e) { log.warn("x"); throw new Expired(); }
}
`, []int{2}},
		{"handler that may answer before it rethrows", java, `class T {
  @ExceptionHandler(BadPaddingException.class)
  R unreadable(BadPaddingException e) throws Exception { if (strict) { return bad("x"); } throw e; }
}
`, []int{2}},
		{"bare handler declared to throw", java, `class T {
  @ExceptionHandler
  R unreadable(BadPaddingException e) throws Exception { return bad("x"); }
}
`, []int{2}},
		{"handler answering like an unrelated one", java, `class T {
  @ExceptionHandler(BadPaddingException.class)
  R unreadable(BadPaddingException e) { return bad("x"); }
  @ExceptionHandler(UserNotFoundException.class)
  R other(UserNotFoundException e) { return bad("x"); }
}
`, []int{2}},
		{"handler answering like the one for keys", java, `class T {
  @ExceptionHandler(BadPaddingException.class)
  R unreadable(BadPaddingException e) { return bad("x"); }
  @ExceptionHandler(InvalidKeyException.class)
  R other(InvalidKeyException e) { return bad("x"); }
}
`, nil},
		{"clause for every cipher failure", java, `class T {
  R open(String c) {
    try { return ok(codec.open(c)); }
    catch (NoSuchAlgorithmException | InvalidKeyException | BadPaddingException e) { return bad("x"); }
    catch (Exception e) { return failed(); }
  }
}
`, nil},
		{"padding scheme that does not exist", java, `class T {
  R open(String c) {
    try { return ok(codec.open(c)); }
    catch (NoSuchPaddingException e) { return bad("x"); }
    catch (Exception e) { return failed(); }
  }
}
`, nil},
		{"scala with an authenticated cipher", "app/controllers/Tokens.scala", `object Tokens {
  val alg = "AES/GCM/NoPadding"
  def open(t: String) = try Ok(codec.open(t)) catch {
    case e: BadPaddingException => BadRequest("expired")
    case e: Exception => InternalServerError("failed")
  }
}
`, nil},
		{"scala clause answering like the next", "app/controllers/Tokens.scala", `object Tokens {
  def open(t: String) = try Ok(codec.open(t)) catch {
    case e: BadPaddingException => BadRequest("x")
    case e: Exception => BadRequest("x")
  }
}
`, nil},
		{"scala clause answering like the catch-all", "app/controllers/Tokens.scala", `object Tokens {
  def open(t: String) = try Ok(codec.open(t)) catch {
    case e: BadPaddingException => BadRequest("x")
    case _ => BadRequest("x")
  }
}
`, nil},
		{"scala clause answering like an unrelated one", "app/controllers/Tokens.scala", `object Tokens {
  def open(t: String) = try Ok(codec.open(t)) catch {
    case e: BadPaddingException => BadRequest("x")
    case e: UserNotFoundException => BadRequest("x")
  }
}
`, []int{3}},
		{"scala clause that logs and rethrows", "app/controllers/Tokens.scala", `object Tokens {
  def open(t: String) = try Ok(codec.open(t)) catch {
    case e: BadPaddingException => 
      log.warn("x")
      throw e
    case e: Exception => BadRequest("x")
  }
}
`, nil},
		{"scala clause with a block", "app/controllers/Tokens.scala", `object Tokens {
  def open(t: String) = try Ok(codec.open(t)) catch {
    case e: BadPaddingException => {
      log.warn("x")
      BadRequest("y")
    }
    case e: Exception => BadRequest("x")
  }
}
`, []int{3}},
		{"js branch that rethrows on its line", "routes/cookie.js", `function read(req, res) {
  try { return decrypt(buf); } catch (err) {
    if (err.message.includes("bad decrypt")) throw err;
    return res.status(400).json({});
  }
}
`, nil},
		{"scala clause with a nested match", "app/controllers/Tokens.scala", `object Tokens {
  def open(t: String) = try Ok(codec.open(t)) catch {
    case e: BadPaddingException => mode match {
      case "strict" => metrics.increment()
      case _ => BadRequest("expired")
    }
    case e: Exception => InternalServerError("failed")
  }
}
`, []int{3}},
		{"padding type named for decryption", java, `class T {
  R open(String c) {
    try { return ok(codec.open(c)); }
    catch (DecryptionPaddingException e) { return bad("padding"); }
    catch (Exception e) { return bad("error"); }
  }
}
`, []int{4}},
		{"two padding types answered alike", java, `class T {
  R open(String c) {
    try { return ok(codec.open(c)); }
    catch (BadPaddingException e) { return bad("x"); }
    catch (CryptoPaddingException e) { return bad("x"); }
    catch (Exception e) { return bad("error"); }
  }
}
`, []int{4, 5}},
		{"padding type caught with a decryption type", java, `class T {
  R open(String c) {
    try { return ok(codec.open(c)); }
    catch (DecryptionPaddingException | DecryptionFailedException e) { return bad("x"); }
    catch (Exception e) { return bad("error"); }
  }
}
`, nil},
		{"handler for a padding type named for decryption", java, `class T {
  @ExceptionHandler(DecryptionPaddingException.class)
  R unreadable(DecryptionPaddingException e) { return bad("x"); }
}
`, []int{2}},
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
		"kotlin one line": "@ExceptionHandler(BadPaddingException::class) fun h%d()=a ",
		"scala clauses":   "case e: BadPaddingException => x%d()\n",
		"handlers":        "  @ExceptionHandler(BadPaddingException.class)\n  R h%d(BadPaddingException e) { return bad(%[1]d); }\n",
		"bare handlers":   "  @ExceptionHandler\n  R h%d(BadPaddingException e)\n",
		"catches":         "  try { a(); } catch (BadPaddingException e) { return bad(%d); } catch (Exception e) { return bad(-1); }\n",
		"catch chain":     "  catch (BadPaddingException e) { x%d(); }\n",
		"unclosed":        "  try { a%d(); } catch (BadPaddingException e) {\n",
		"unclosed params": "  catch (BadPaddingException e%d\n",
	}
	for name, shape := range shapes {
		t.Run(name, func(t *testing.T) {
			path := "src/main/java/a/T.java"
			if strings.HasPrefix(name, "scala") {
				path = "app/T.scala"
			}
			scan := func(size int) time.Duration {
				var b strings.Builder
				b.WriteString("class T {\n")
				for i := 0; b.Len() < size; i++ {
					fmt.Fprintf(&b, shape, i)
				}
				start := time.Now()
				scanPaddingOracle(path, []byte(b.String()))
				return time.Since(start)
			}
			// Four times the input: about 4x when linear, 16x when quadratic.
			small, large := scan(100_000), scan(400_000)
			t.Logf("100 KB %s, 400 KB %s", small, large)
			if large > 2*time.Second && large > 8*small {
				t.Fatalf("400 KB took %s, 100 KB %s", large, small)
			}
		})
	}
}
