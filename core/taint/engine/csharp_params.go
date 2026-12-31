package engine

import (
	"regexp"
	"slices"
	"strings"
)

// ASP.NET binds the request into the parameters of a controller's actions: by attribute
// ([FromQuery] string d), and without one, by name, from the route, the query, the form
// or the body. Such a parameter is seeded like an annotated one in Java
// (annotated_params.go).

// csharpBindingAttributes maps a parameter's attribute to the part of the request it binds.
var csharpBindingAttributes = map[string]string{
	"FromQuery": requestBoundQuery, "FromRoute": requestBoundQuery, "FromUri": requestBoundQuery,
	"FromHeader": requestBoundHeader,
	"FromForm":   requestBoundBody, "FromBody": requestBoundBody,
}

var (
	csharpClass = regexp.MustCompile(`\b(?:class|record)\s+(\w+)`)
	// csharpControllerBase is a base class that makes a class a controller.
	csharpControllerBase = regexp.MustCompile(`:[^{]*\b\w*Controller(?:Base)?\b`)
	csharpActionResult   = regexp.MustCompile(`\bI?ActionResult\b`)
	// csharpInjected are types an action gets from the framework or from its services,
	// not from what the client sent.
	csharpInjected = regexp.MustCompile(`^(?:CancellationToken|ClaimsPrincipal|HttpContext|HttpRequest|HttpResponse|I[A-Z]\w*|\w+(?:Service|Repository|Context|Manager|Factory|Client|Logger))$`)
	csharpUploaded = regexp.MustCompile(`^I(?:FormFile|FormFileCollection|FormCollection|Enumerable|List|Collection|Set|Dictionary|ReadOnly(?:List|Collection|Set|Dictionary))$`)
)

var csharpRouteAttributes = []string{
	"HttpGet", "HttpPost", "HttpPut", "HttpPatch", "HttpDelete", "HttpHead", "HttpOptions", "Route", "AcceptVerbs",
}

var csharpModifiers = []string{"public", "async", "virtual", "new", "sealed", "partial", "unsafe"}

// csharpAttributes splits the attributes off the front of a declaration or a parameter:
// `[HttpGet("x"), Authorize] public string X()` gives HttpGet and Authorize, and the rest.
func csharpAttributes(s string) (names []string, rest string) {
	s = strings.TrimSpace(s)
	for strings.HasPrefix(s, "[") {
		end := matchSquare(s)
		if end < 0 {
			break
		}
		for _, a := range splitTopLevelArgs(s[1:end]) {
			name, _, _ := strings.Cut(strings.TrimSpace(a), "(")
			name = name[strings.LastIndexByte(name, '.')+1:]
			names = append(names, strings.TrimSuffix(strings.TrimSpace(name), "Attribute"))
		}
		s = strings.TrimSpace(s[end+1:])
	}
	return names, s
}

// matchSquare is the bracket that closes the one s starts with, or -1.
func matchSquare(s string) int {
	depth := 0
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '[':
			depth++
		case ']':
			depth--
			if depth == 0 {
				return i
			}
		}
	}
	return -1
}

// csharpTypes follows the classes a file declares, and the attributes above a member.
type csharpTypes struct {
	open  []csharpType
	attrs []string // of the lines right above
}

type csharpType struct {
	depth      int
	controller bool
	opened     bool // its brace was there
	head       string
}

// member takes the attributes off a line and returns the rest with all attributes of the
// member it declares. It is to be called for every line, at its depth. ended says that a
// semicolon stood behind it.
func (c *csharpTypes) member(line string, depth int, ended bool) (attrs []string, rest string) {
	own, rest := csharpAttributes(line)
	c.attrs = append(c.attrs, own...)
	if rest == "" {
		return nil, ""
	}
	attrs, c.attrs = c.attrs, nil
	if n := len(c.open); n > 0 && !c.open[n-1].opened && c.open[n-1].depth == depth { // class A
		t := &c.open[n-1]       //     : ControllerBase
		if len(t.head) < 4096 { // no line is read more than a few times
			t.head += " " + rest
			t.controller = t.controller || csharpControllerBase.MatchString(t.head)
		}
		t.opened = ended || strings.Contains(rest, "{")
		return attrs, rest
	}
	for len(c.open) > 0 && c.open[len(c.open)-1].depth >= depth && !strings.HasPrefix(rest, "{") {
		c.open = c.open[:len(c.open)-1]
	}
	if m := csharpClass.FindStringSubmatch(rest); m != nil {
		c.open = append(c.open, csharpType{depth, strings.HasSuffix(m[1], "Controller") ||
			slices.Contains(attrs, "ApiController") || csharpControllerBase.MatchString(rest), ended || strings.Contains(rest, "{"), rest})
	}
	return attrs, rest
}

// isAction reports whether a request can call the method with this header.
func (c *csharpTypes) isAction(header string, attrs []string) bool {
	head, _, _ := strings.Cut(header, "(")
	words := strings.Fields(head)
	if !slices.Contains(words, "public") || slices.Contains(words, "static") || slices.Contains(attrs, "NonAction") {
		return false
	}
	routed := slices.ContainsFunc(attrs, func(a string) bool { return slices.Contains(csharpRouteAttributes, a) })
	if slices.Contains(words, "override") {
		return routed // most override a method of the framework
	}
	words = slices.DeleteFunc(words, func(w string) bool { return slices.Contains(csharpModifiers, w) })
	if len(words) < 2 {
		return false // a constructor
	}
	return len(c.open) > 0 && c.open[len(c.open)-1].controller || csharpActionResult.MatchString(head) || routed
}

// csharpRequestBound maps the parameters a request fills to their source, and returns the
// parameters without their attributes.
func csharpRequestBound(header string, action bool) (bound map[string]string, slots []string) {
	for _, slot := range splitTopLevelArgs(headerParamList(header)) {
		attrs, rest := csharpAttributes(slot)
		slots = append(slots, rest)
		kind := ""
		for _, a := range attrs {
			if k := csharpBindingAttributes[a]; k != "" {
				kind = k
			}
		}
		if kind == "" && (!action || slices.Contains(attrs, "FromServices") || slices.Contains(attrs, "FromKeyedServices") || csharpIsInjected(rest)) {
			continue
		}
		for _, name := range parseCSharpParams(rest) {
			if bound == nil {
				bound = map[string]string{}
			}
			if bound[name] = kind; kind == "" {
				bound[name] = requestBoundQuery
			}
		}
	}
	return bound, slots
}

func csharpIsInjected(slot string) bool {
	typ, _, _ := strings.Cut(strings.TrimSpace(slot), " ")
	typ, _, _ = strings.Cut(typ, "<")
	typ = strings.TrimSuffix(typ[strings.LastIndexByte(typ, '.')+1:], "?")
	return csharpInjected.MatchString(typ) && !csharpUploaded.MatchString(typ)
}

// csharpExpressionBody splits `public string X(string d) => Read(d);` into its header and
// the offset of its expression.
func csharpExpressionBody(line string) (header string, at int, ok bool) {
	open := strings.IndexByte(line, '(')
	if open < 0 {
		return "", 0, false
	}
	end := matchParen(line, open)
	if end < 0 || !strings.HasPrefix(strings.TrimSpace(line[end+1:]), "=>") {
		return "", 0, false
	}
	return line[:end+1], end + 1 + strings.Index(line[end+1:], "=>") + len("=>"), true
}
