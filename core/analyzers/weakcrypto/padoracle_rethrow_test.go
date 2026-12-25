package weakcrypto

import "testing"

// A branch that throws a new error answers; one that passes on the error its
// clause caught does not.
func TestPaddingOracleRethrow(t *testing.T) {
	py := func(body string) string {
		return "def decrypt(token):\n    try:\n        return decrypt_cbc(token)\n    except Exception as e:\n" + body + "        raise Invalid('token')\n"
	}
	js := func(body string) string {
		return "function f(t) {\n  try {\n    return decipher(t);\n  } catch (err) {\n" + body + "    return null;\n  }\n}\n"
	}
	for name, c := range map[string]struct {
		path, src string
		want      int
	}{
		"python new error, same line":            {"a.py", py("        if 'padding' in str(e): raise PaddingFailed\n"), 1},
		"python new error, next line":            {"a.py", py("        if 'padding' in str(e):\n            raise PaddingFailed\n"), 1},
		"js prepared error, same line":           {"a.js", js("    if (err.message.includes('bad decrypt')) throw paddingError;\n"), 1},
		"js prepared error, next line":           {"a.js", js("    if (err.message.includes('bad decrypt')) {\n      throw paddingError;\n    }\n"), 1},
		"js prepared error, one line":            {"a.js", js("    if (err.message.includes('bad decrypt')) { throw paddingError; }\n"), 1},
		"js typed catch, prepared error":         {"a.ts", "function f(t) {\n  try {\n    return decipher(t);\n  } catch (err: unknown) {\n    if (String(err).includes('bad decrypt')) throw unknown;\n    return null;\n  }\n}\n", 1},
		"nearer clause names the error":          {"a.js", "function f(t) {\n  try { g(); } catch (old) {\n    try {\n      return decipher(t);\n    } catch (err) {\n      if (err.message.includes('bad decrypt')) throw old;\n    }\n  }\n}\n", 1},
		"python bare raise, same line":           {"a.py", py("        if 'padding' in str(e): raise\n"), 0},
		"python bare raise, next line":           {"a.py", py("        if 'padding' in str(e):\n            raise\n"), 0},
		"python raise e, same line":              {"a.py", py("        if 'padding' in str(e): raise e\n"), 0},
		"python raise e, next line":              {"a.py", py("        if 'padding' in str(e):\n            raise e\n"), 0},
		"python raise e from None":               {"a.py", py("        if 'padding' in str(e):\n            raise e from None\n"), 0},
		"js throw err, same line":                {"a.js", js("    if (err.message.includes('bad decrypt')) throw err;\n"), 0},
		"js throw err, next line":                {"a.js", js("    if (err.message.includes('bad decrypt')) {\n      throw err;\n    }\n"), 0},
		"js throw err, one line":                 {"a.js", js("    if (err.message.includes('bad decrypt')) { throw err; }\n"), 0},
		"js message local, throw err":            {"a.js", js("    const message = err.message;\n    if (message.includes('bad decrypt')) throw err;\n"), 0},
		"js promise catch":                       {"a.js", "function f(t) {\n  return decipher(t).catch((err) => {\n    if (err.message.includes('bad decrypt')) throw err;\n    return null;\n  });\n}\n", 0},
		"ts typed catch":                         {"a.ts", "function f(t) {\n  try {\n    return decipher(t);\n  } catch (err: any) {\n    if (err.message.includes('bad decrypt')) throw err;\n    return null;\n  }\n}\n", 0},
		"ruby rescue":                            {"a.rb", "def f(t)\n  decrypt(t)\nrescue StandardError => e\n  if e.message.include?('bad decrypt')\n    raise e\n  end\n  nil\nend\n", 0},
		"ruby rescue, new error":                 {"a.rb", "def f(t)\n  decrypt(t)\nrescue StandardError => e\n  if e.message.include?('bad decrypt')\n    raise PaddingFailed\n  end\n  nil\nend\n", 1},
		"php":                                    {"a.php", "<?php\nfunction f($t) {\n  try {\n    return decrypt($t);\n  } catch (Exception $e) {\n    if (str_contains($e->message, 'padding')) {\n      throw $e;\n    }\n    return null;\n  }\n}\n", 0},
		"csharp bare throw":                      {"A.cs", "class A {\n  string F(string t) {\n    try {\n      return Decrypt(t);\n    } catch (Exception ex) {\n      if (ex.Message.Contains(\"Padding\")) {\n        throw;\n      }\n      return null;\n    }\n  }\n}\n", 0},
		"closed clause in between":               {"a.js", "function f(t) {\n  try {\n    return decipher(t);\n  } catch (err) {\n    try {\n      log();\n    } catch (ignored) {\n    }\n    if (err.message.includes('bad decrypt')) throw err;\n    return null;\n  }\n}\n", 0},
		"php, no clause in sight":                {"a.php", "<?php\nfunction onError($e) {\n  if (str_contains($e->message, 'padding')) {\n    throw $e;\n  }\n  decrypt();\n}\n", 0},
		"sibling closed, caught error":           {"a.js", "function f(t) {\n  try {\n    return decipher(t);\n  } catch (err) {\n    try {\n      cleanup();\n    }\n    catch (ignored) {\n    }\n    if (debug) {\n      if (err.message.includes('bad decrypt')) throw err;\n    }\n    return null;\n  }\n}\n", 0},
		"sibling closed, its name thrown":        {"a.js", "function f(t) {\n  try {\n    return decipher(t);\n  } catch (err) {\n    try {\n      cleanup();\n    }\n    catch (ignored) {\n    }\n    if (debug) {\n      if (err.message.includes('bad decrypt')) throw ignored;\n    }\n    return null;\n  }\n}\n", 1},
		"sibling on one line, caught error":      {"a.js", "function f(t) {\n  try {\n    return decipher(t);\n  } catch (err) {\n    try { cleanup(); } catch (ignored) { }\n    if (debug) {\n      if (err.message.includes('bad decrypt')) throw err;\n    }\n    return null;\n  }\n}\n", 0},
		"sibling on one line, its name thrown":   {"a.js", "function f(t) {\n  try {\n    return decipher(t);\n  } catch (err) {\n    try { cleanup(); } catch (ignored) { }\n    if (debug) {\n      if (err.message.includes('bad decrypt')) throw ignored;\n    }\n    return null;\n  }\n}\n", 1},
		"python sibling, caught error":           {"a.py", "def f(t):\n    try:\n        return decrypt(t)\n    except Exception as e:\n        try:\n            cleanup()\n        except OSError as ignored:\n            pass\n        if debug:\n            if 'padding' in str(e):\n                raise e\n        return None\n", 0},
		"python sibling, its name raised":        {"a.py", "def f(t):\n    try:\n        return decrypt(t)\n    except Exception as e:\n        try:\n            cleanup()\n        except OSError as ignored:\n            pass\n        if debug:\n            if 'padding' in str(e):\n                raise ignored\n        return None\n", 1},
		"in an else":                             {"a.js", "function f(t) {\n  try {\n    return decipher(t);\n  } catch (err) {\n    if (quiet) {\n      log();\n    } else {\n      if (err.message.includes('bad decrypt')) throw err;\n    }\n    return null;\n  }\n}\n", 0},
		"two clauses on the opening line":        {"a.js", "function f(t) {\n  try { return decipher(t); } catch (a) { log(a); } try { g(); } catch (err) {\n    if (err.message.includes('bad decrypt')) throw err;\n    return null;\n  }\n}\n", 0},
		"named callback":                         {"a.js", "function f(t) {\n  try {\n    return decipher(t).catch(function (err) {\n      if (err.message.includes('bad decrypt')) throw err;\n    });\n  } catch (outer) {\n    return null;\n  }\n}\n", 0},
		"callback inside a clause":               {"a.js", "function f(t) {\n  try {\n    return decipher(t);\n  } catch (err) {\n    retry(function (e2) {\n      if (e2.message.includes('bad decrypt')) throw e2;\n    });\n    return null;\n  }\n}\n", 0},
		"arrow inside a clause, outer error":     {"a.js", "function f(t) {\n  try {\n    return decipher(t);\n  } catch (err) {\n    retry((e2) => {\n      if (e2.message.includes('bad decrypt')) throw other;\n    });\n    return null;\n  }\n}\n", 1},
		"clause with no name":                    {"a.js", "function f(t) {\n  try {\n    return decipher(t);\n  } catch ({ message }) {\n    if (message.includes('bad decrypt')) throw paddingError;\n    return null;\n  }\n}\n", 1},
		"clause with no name inside a named one": {"a.js", "function f(t) {\n  try {\n    return decipher(t);\n  } catch (err) {\n    try {\n      return decipher(t);\n    } catch {\n      if (lastError.message.includes('bad decrypt')) throw lastError;\n    }\n    return null;\n  }\n}\n", 0},
		"log and rethrow on one line":            {"a.js", "function f(t) {\n  try {\n    return decipher(t);\n  } catch (err) {\n    if (err.message.includes('bad decrypt')) {\n      log(err); throw err;\n    }\n    return null;\n  }\n}\n", 0},
		"log and throw another on one line":      {"a.js", "function f(t) {\n  try {\n    return decipher(t);\n  } catch (err) {\n    if (err.message.includes('bad decrypt')) {\n      log(err); throw paddingError;\n    }\n    return null;\n  }\n}\n", 1},
		"typescript cast":                        {"a.ts", "function f(t) {\n  try {\n    return decipher(t);\n  } catch (err) {\n    if (err.message.includes('bad decrypt')) throw err as Error;\n    return null;\n  }\n}\n", 0},
		"python with traceback":                  {"a.py", "def f(t):\n    try:\n        return decrypt(t)\n    except Exception as e:\n        if 'padding' in str(e):\n            raise e.with_traceback(None)\n        return None\n", 0},
		"clause above, on its own line":          {"A.java", "class A {\n  String f(String t) {\n    try {\n      return decrypt(t);\n    }\n    catch (Exception ex)\n    {\n      if (ex.getMessage().contains(\"padding\"))\n        throw ex;\n      return null;\n    }\n  }\n}\n", 0},
		"clause itself, inside another":          {"a.py", "def f(t):\n    try:\n        g()\n    except Exception as outer:\n        try:\n            return decrypt(t)\n        except InvalidPadding as e:\n            raise e\n", 0},
		"blank line under the clause":            {"a.js", "function f(t) {\n  try {\n    return decipher(t);\n  } catch (err) {\n    const message = err.message;\n\n    if (message.includes('bad decrypt')) throw err;\n    return null;\n  }\n}\n", 0},
		"no semicolon":                           {"a.js", "function f(t) {\n  try {\n    return decipher(t);\n  } catch (err) {\n    if (err.message.includes('bad decrypt')) { throw err }\n    return null;\n  }\n}\n", 0},
		"named callback, message local":          {"a.js", "function f(t) {\n  return decipher(t).catch(function (err) {\n    const message = err.message;\n    if (message.includes('bad decrypt')) throw err;\n    return null;\n  });\n}\n", 0},
		"no clause in sight, tested name":        {"a.js", "function onError(err) {\n  if (err.message.includes('bad decrypt')) throw err;\n  decipher();\n}\n", 0},
		"no clause in sight, other name":         {"a.js", "function onError(err) {\n  if (err.message.includes('bad decrypt')) throw paddingError;\n  decipher();\n}\n", 1},
	} {
		if got := scanPaddingOracle(c.path, []byte(c.src)); len(got) != c.want {
			t.Errorf("%s: %d findings, want %d\n%s", name, len(got), c.want, c.src)
		}
	}
}
