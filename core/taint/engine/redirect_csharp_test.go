package engine

import (
	"strings"
	"testing"

	"github.com/nox-hq/nox/core/lexctx"
	"github.com/nox-hq/nox/internal/testenv"
)

// A redirect to a target that ASP.NET has checked stays on the site.
func TestCSharpCheckedRedirect(t *testing.T) {
	for name, c := range map[string]struct {
		body string
		want bool
	}{
		"unchecked": {"return Redirect(u);", true},
		"permanent": {"return RedirectPermanent(u);", true},
		"member":    {"return Redirect(m.Url);", true},

		"checked, block":         {"if (Url.IsLocalUrl(u))\n{\n    log(u);\n    return Redirect(u);\n}\nreturn null;", false},
		"checked, brace on line": {"if (Url.IsLocalUrl(u)) {\n    return Redirect(u);\n}\nreturn null;", false},
		"checked, next line":     {"if (Url.IsLocalUrl(u))\n    return Redirect(u);\nreturn null;", false},
		"checked, same line":     {"if (Url.IsLocalUrl(u)) return Redirect(u);\nreturn null;", false},
		"read in a tuple":        {"if (!Url.IsLocalUrl(u)) return BadRequest();\nvar key = (u, 1);\nlog((u, (2, u)));\nreturn Redirect(u);", false},
		"set in a tuple of one":  {"if (!Url.IsLocalUrl(u)) return BadRequest();\nvar v = \"/\"; var w = 1;\n((u, v), w) = ((v, u), 2);\nreturn Redirect(u);", true},
		"set by a loop":          {"if (!Url.IsLocalUrl(u)) return BadRequest();\nvar w = \"/\";\nforeach ((u, w) in pairs) { }\nreturn Redirect(u);", true},
		"read on the right":      {"if (!Url.IsLocalUrl(u)) return BadRequest();\nvar w = (\"/\", 1);\nw = (u, 2);\nreturn Redirect(u);", false},
		"swapped after":          {"if (!Url.IsLocalUrl(u)) return BadRequest();\nvar v = \"/\";\n(u, v) = (v, u);\nreturn Redirect(u);", true},
		"set in brackets":        {"if (!Url.IsLocalUrl(u)) return BadRequest();\n(u) = Request.Query[\"v\"];\nreturn Redirect(u);", true},
		"read in brackets":       {"if (!Url.IsLocalUrl(u)) return BadRequest();\nlog((u));\nreturn Redirect(u);", false},
		"checked member":         {"if (Url.IsLocalUrl(m.Url))\n{\n    return Redirect(m.Url);\n}\nreturn null;", false},
		"and more":               {"if (!string.IsNullOrEmpty(u) && Url.IsLocalUrl(u))\n{\n    return Redirect(u);\n}\nreturn null;", false},
		"by a helper":            {"if (this.Url.IsLocalUrl(u))\n{\n    return Redirect(u);\n}\nreturn null;", false},
		"refused before":         {"if (!Url.IsLocalUrl(u))\n{\n    log(u);\n    return BadRequest();\n}\nreturn Redirect(u);", false},
		"refused, throws":        {"if (!Url.IsLocalUrl(u))\n    throw new Exception(\"x\");\nreturn Redirect(u);", false},
		"refused, same line":     {"if (!Url.IsLocalUrl(u)) return BadRequest();\nreturn Redirect(u);", false},
		"refused, or empty":      {"if (string.IsNullOrEmpty(u) || !Url.IsLocalUrl(u)) return BadRequest();\nreturn Redirect(u);", false},
		"else":                   {"if (!Url.IsLocalUrl(u))\n{\n    log(u);\n}\nelse\n{\n    return Redirect(u);\n}\nreturn null;", false},
		"ternary":                {"return Url.IsLocalUrl(u) ? Redirect(u) : BadRequest();", false},
		"else if":                {"if (!Url.IsLocalUrl(u))\n    log(u);\nelse if (x)\n    return Redirect(u);\nreturn null;", false},
		"refused, or two":        {"if (x && y || !Url.IsLocalUrl(u)) return BadRequest();\nreturn Redirect(u);", false},
		"nested":                 {"if (Url.IsLocalUrl(u))\n{\n    if (x)\n    {\n        return Redirect(u);\n    }\n}\nreturn null;", false},
		"fixed path":             {"return Redirect(\"/items/\" + u);", false},
		"fixed path, text":       {"return Redirect($\"/items/{u}\");", false},
		"behind the app's path":  {"return Redirect(Url.Content(\"~/\") + \"#to=\" + u);", false},
		"fixed path of the app":  {"return Redirect(\"~/items/\" + u);", false},

		"other value checked":            {"if (Url.IsLocalUrl(v))\n{\n    return Redirect(u);\n}\nreturn null;", true},
		"after the block":                {"if (Url.IsLocalUrl(u))\n{\n    log(u);\n}\nreturn Redirect(u);", true},
		"after the next line":            {"if (Url.IsLocalUrl(u))\n    log(u);\nreturn Redirect(u);", true},
		"in the wrong branch":            {"if (!Url.IsLocalUrl(u))\n{\n    return Redirect(u);\n}\nreturn null;", true},
		"in the else":                    {"if (Url.IsLocalUrl(u))\n{\n    log(u);\n}\nelse\n{\n    return Redirect(u);\n}\nreturn null;", true},
		"refused, goes on":               {"if (!Url.IsLocalUrl(u))\n{\n    log(u);\n}\nreturn Redirect(u);", true},
		"refused, returns inside":        {"if (!Url.IsLocalUrl(u))\n{\n    if (x)\n    {\n        return null;\n    }\n}\nreturn Redirect(u);", true},
		"or, with and":                   {"if (x || y && Url.IsLocalUrl(u))\n{\n    return Redirect(u);\n}\nreturn null;", true},
		"ternary, another":               {"return Url.IsLocalUrl(v) ? Redirect(u) : BadRequest();", true},
		"a part that is there":           {"if (m.Child == null) return BadRequest();\nif (!Url.IsLocalUrl(m.Child.Url)) return BadRequest();\nreturn Redirect(m.Child.Url);", false},
		"a part that is not null":        {"if (m.Child is null) return BadRequest();\nif (!Url.IsLocalUrl(m.Child.Url)) return BadRequest();\nreturn Redirect(m.Child.Url);", false},
		"a part named by a pattern":      {"if (!Url.IsLocalUrl(m.Child.Url)) return BadRequest();\nif (m.Child is Child other) other.Url = Request.Query[\"v\"];\nreturn Redirect(m.Child.Url);", true},
		"a part by another name, then":   {"if (!Url.IsLocalUrl(m.Child.Url)) return BadRequest();\nvar other = m.Child ?? none;\nother.Url = Request.Query[\"v\"];\nreturn Redirect(m.Child.Url);", true},
		"beside another alphabet":        {"int café = 1;\nif (!Url.IsLocalUrl(u)) return BadRequest();\nreturn Redirect(u);", false},
		"under an escaped spelling":      {"if (!Url.IsLocalUrl(u)) return BadRequest();\n\\u0075 = Request.Query[\"v\"];\nreturn Redirect(u);", true},
		"a path, a name in escapes":      {"int \\u0076 = 1;\nreturn Redirect(\"/items/\" + u);", false},
		"under its other spelling":       {"if (!Url.IsLocalUrl(u)) return BadRequest();\n@u = Request.Query[\"v\"];\nreturn Redirect(u);", true},
		"a reference to it":              {"ref string other = ref u;\nif (!Url.IsLocalUrl(u)) return BadRequest();\nother = Request.Query[\"v\"];\nreturn Redirect(u);", true},
		"by another name for a part":     {"if (!Url.IsLocalUrl(m.Child.Url)) return BadRequest();\nvar other = m.Child;\nother.Url = Request.Query[\"v\"];\nreturn Redirect(m.Child.Url);", true},
		"set again by a name":            {"if (!Url.IsLocalUrl(u)) return BadRequest();\nReadNext(value: out u);\nreturn Redirect(u);", true},
		"its object set again":           {"if (!Url.IsLocalUrl(m.Url)) return BadRequest();\nm = Request.Query[\"v\"];\nreturn Redirect(m.Url);", true},
		"or something else":              {"if (x || Url.IsLocalUrl(u))\n{\n    return Redirect(u);\n}\nreturn null;", true},
		"refused, and more":              {"if (x && !Url.IsLocalUrl(u)) return BadRequest();\nreturn Redirect(u);", true},
		"checked in a block":             {"if (x)\n{\n    if (!Url.IsLocalUrl(u)) return BadRequest();\n}\nreturn Redirect(u);", true},
		"set again":                      {"if (!Url.IsLocalUrl(u)) return BadRequest();\nu = Request.Query[\"v\"];\nreturn Redirect(u);", true},
		"more behind it":                 {"if (Url.IsLocalUrl(u))\n{\n    return Redirect(u + v);\n}\nreturn null;", true},
		"wrong side":                     {"return Url.IsLocalUrl(u) ? BadRequest() : Redirect(u);", true},
		"path from the value":            {"return Redirect(\"/\" + u);", true},
		"path in the text":               {"return Redirect($\"/{u}\");", true},
		"path of the app":                {"return Redirect(\"~/\" + u);", true},
		"negated in a ternary":           {"return !Url.IsLocalUrl(u) ? Redirect(u) : BadRequest();", true},
		"or, in a ternary":               {"return x || Url.IsLocalUrl(u) ? Redirect(u) : BadRequest();", true},
		"one of two":                     {"return x ? Redirect(\"/home\") : Redirect(u);", true},
		"behind an if without braces":    {"if (strict)\n    if (!Url.IsLocalUrl(u)) return BadRequest();\nreturn Redirect(u);", true},
		"in a function value":            {"if (!Url.IsLocalUrl(u)) return BadRequest();\nreturn run(() => Redirect(u));", true},
		"handed out":                     {"if (!Url.IsLocalUrl(u)) return BadRequest();\nread(out u);\nreturn Redirect(u);", true},
		"its object handed on":           {"if (!Url.IsLocalUrl(m.Url)) return BadRequest();\nfill(m);\nreturn Redirect(m.Url);", true},
		"fixed, then replaced":           {"return Redirect(\"/home\".Replace(\"/home\", u));", true},
		"fixed, but cut off":             {"return Redirect(\"/home\"[5..] + u);", true},
		"fixed, filled in, cut":          {"return Redirect($\"/home{u}\"[5..]);", true},
		"checked by its own":             {"if (IsLocalUrl(u)) return Redirect(u);\nreturn null;", true},
		"set by another name":            {"if (!Url.IsLocalUrl(m.Url)) return BadRequest();\nvar alias = m;\nalias.Url = v;\nreturn Redirect(m.Url);", true},
		"set by a function":              {"Action set = () => u = v;\nif (!Url.IsLocalUrl(u)) return BadRequest();\nset();\nreturn Redirect(u);", true},
		"its object used before":         {"log(m.Name);\nif (!Url.IsLocalUrl(m.Url)) return BadRequest();\nreturn Redirect(m.Url);", false},
		"cut behind the app's path":      {"return Redirect(Url.Content(\"~/\") + \"#to\"[1..] + u);", true},
		"its object used below":          {"if (Url.IsLocalUrl(m.Url)) return Redirect(m.Url);\nreturn View(m);", false},
		"replaced behind the app's path": {"return Redirect(Url.Content(\"~/\") + \"x\".Replace(\"x\", u));", true},
		"set for the next round":         {"if (!Url.IsLocalUrl(u)) return BadRequest();\nwhile (x)\n{\n    if (y) return Redirect(u);\n    u = Request.Query[\"v\"];\n}\nreturn null;", true},
		"checked in every round":         {"while (x)\n{\n    if (Url.IsLocalUrl(u)) return Redirect(u);\n    u = Request.Query[\"v\"];\n}\nreturn null;", true}, // a limit: no check in a loop counts
		"a property of the class":        {"Next = u;\nif (!Url.IsLocalUrl(Next)) return BadRequest();\nLoad(u);\nreturn Redirect(Next);", true},
		"set by a method of it":          {"if (!Url.IsLocalUrl(m.Url)) return BadRequest();\nm.SetUrl(v);\nreturn Redirect(m.Url);", true},
		"set before the check":           {"m.SetUrl(v);\nif (!Url.IsLocalUrl(m.Url)) return BadRequest();\nreturn Redirect(m.Url);", false},
		"asked for its length":           {"if (!Url.IsLocalUrl(m.Url)) return BadRequest();\nlog(m.Url.Trim());\nreturn Redirect(m.Url);", false},
		"fixed, or not":                  {"return Redirect(\"/home\" == v ? \"/home\" : u);", true},
		"other host":                     {"return Redirect(\"//\" + u);", true},
	} {
		src := "public class AController : Controller\n{\n    public IActionResult Other(string v)\n    {\n        if (!Url.IsLocalUrl(v)) return null;\n        return Ok();\n    }\n" +
			"    public async Task<IActionResult> X(string u, string v, Model m)\n    {\n        " + c.body + "\n    }\n}\n"
		if got := csharpRule(t, src, "TAINT-007"); got != c.want {
			t.Errorf("%s: reported %v, want %v", name, got, c.want)
		}
	}
	// The project template's own helper.
	helper := "public class AController : Controller\n{\n    public IActionResult Login(string returnUrl)\n    {\n        return RedirectToLocal(returnUrl);\n    }\n" +
		"    private IActionResult RedirectToLocal(string returnUrl)\n    {\n        if (Url.IsLocalUrl(returnUrl))\n        {\n            return Redirect(returnUrl);\n        }\n        return RedirectToAction(\"Index\");\n    }\n}\n"
	if csharpRule(t, helper, "TAINT-007") {
		t.Error("reported through RedirectToLocal")
	}
}

// Every redirect looks at what stands before it. In a method with thousands of them that
// ends at a limit, and those behind it count as not checked.
func TestCSharpManyRedirects(t *testing.T) {
	for n, all := range map[int]bool{100: true, 2500: false} {
		src := "public class A : Controller\n{\n    public void X(string u)\n    {\n" + strings.Repeat("if (Url.IsLocalUrl(u)) Response.Redirect(u);\n", n) + "    }\n}\n"
		units := ExtractUnits("a.cs", lexctx.LangCSharp, []byte(src))
		first, last := false, false
		for i := range units {
			first = first || units[i].LocalRedirects[5]
			last = last || units[i].LocalRedirects[4+n]
		}
		if !first || last != all {
			t.Errorf("%d redirects: the first counts as checked: %v, the last: %v, want %v", n, first, last, all)
		}
	}
}

// A long chain of calls is not read again for each of them.
func TestLongChainBesideARedirect(t *testing.T) {
	testenv.Linear(t, 1000, func(n int) func() {
		src := []byte("class A : Controller {\n  public IActionResult X(string d) {\n    var a = b" + strings.Repeat(".c()", n) + ";\n    return Redirect(d);\n  }\n}\n")
		return func() { ExtractUnits("A.cs", lexctx.LangCSharp, src) }
	})
}
