package authz

import (
	"regexp"
	"strings"

	"github.com/nox-hq/nox/core/srcfile"
)

// AUTHN-002 reads an ASP.NET handler (a controller action or a minimal API
// delegate) for the password checks it makes and for attempt limiting: its own
// body, the methods of its class it calls without a receiver (or through
// this), and methods called through a field or parameter whose declared type
// is a class of the project, or one that names that type as its base or
// interface. A second hop stays in the class the first was found in.

var (
	csOwnCallRe  = regexp.MustCompile(`(?:this\s*\.\s*)?([A-Za-z_]\w*)\s*(?:<[^<>()]*>)?\s*\(`)
	csRecvCallRe = regexp.MustCompile(`\b([A-Za-z_]\w*)\s*\.\s*([A-Za-z_]\w*)\s*(?:<[^<>()]*>)?\s*\(`)
	// csGlobalLimiterRe is a limiter that applies to every endpoint of a project.
	csGlobalLimiterRe = regexp.MustCompile(`\bGlobalLimiter\b|\bUse(?:Ip|Client)RateLimiting\s*\(|\bMapControllers\s*\(\s*\)\s*\.\s*RequireRateLimiting\b`)
)

// methodsOf lists the methods of a class by name.
func (p *csProject) methodsOf(c *csClass) map[string][]*csFunc {
	if p.methods == nil {
		p.methods = map[*csClass]map[string][]*csFunc{}
	}
	if m, ok := p.methods[c]; ok {
		return m
	}
	m := map[string][]*csFunc{}
	for _, mm := range csScan(c.file.code, c.body.start, c.body.end) {
		if fn := p.readFunc(c.file, mm); fn != nil {
			m[fn.name] = append(m[fn.name], fn)
		}
	}
	p.methods[c] = m
	return m
}

// classOf is the innermost class of the project that holds fn.
func (p *csProject) classOf(fn *csFunc) *csClass {
	var best *csClass
	for _, cs := range p.classes {
		for _, c := range cs {
			if c.file == fn.file && fn.member.declStart >= c.body.start && fn.member.end <= c.body.end && (best == nil || c.body.end-c.body.start < best.body.end-best.body.start) {
				best = c
			}
		}
	}
	return best
}

// csDeclaredType is the type a field, parameter or local named recv has in f.
func csDeclaredType(f *csFile, recv string) string {
	re := regexp.MustCompile(`\b([A-Z]\w*)(?:<[^<>;]*>)?\s+` + srcfile.Quote(recv) + `\b\s*[;,)=]`)
	if m := re.FindStringSubmatch(f.code); m != nil {
		return m[1]
	}
	return ""
}

// typeClasses are the classes a declared type stands for: the class of that
// name and the classes that extend or implement it.
func (p *csProject) typeClasses(typ string) []*csClass {
	var out []*csClass
	for name, cs := range p.classes {
		for _, c := range cs {
			if name == typ || c.base == typ {
				out = append(out, c)
			}
		}
	}
	return out
}

func csFuncBody(fn *csFunc) codeBody {
	return codeBody{path: fn.file.path, sans: fn.file.sans, lineStarts: fn.file.lineStarts, from: fn.member.declStart, to: fn.member.end}
}

// handlerCallees reads own, and what it calls. owner is the class own belongs
// to, nil for a delegate written in a registration.
func (p *csProject) handlerCallees(own codeBody, owner *csClass, file *csFile) (string, []siteRef) {
	if !own.valid() {
		return "", nil
	}
	owners := map[string]*csClass{own.key(): owner}
	files := map[string]*csFile{own.path: file}
	return readHops(own, func(b codeBody, hop int) []codeBody {
		cls, f := owners[b.key()], files[b.path]
		if f == nil {
			return nil
		}
		var out []codeBody
		seen := map[string]bool{b.key(): true}
		add := func(fn *csFunc) {
			cb := csFuncBody(fn)
			if seen[cb.key()] || len(out) >= maxCallees {
				return
			}
			seen[cb.key()] = true
			owners[cb.key()], files[cb.path] = p.classOf(fn), fn.file
			out = append(out, cb)
		}
		named := map[string]bool{}
		for _, name := range receiverlessCalls(csOwnCallRe, b.text()) {
			if named[name] {
				continue
			}
			named[name] = true
			if cls != nil {
				for _, fn := range p.methodsOf(cls)[name] {
					add(fn)
				}
			} else if fn := p.funcs[name]; fn != nil && !fn.dup {
				add(fn)
			}
		}
		if hop > 1 {
			return out
		}
		for _, m := range csRecvCallRe.FindAllStringSubmatch(b.text(), -1) {
			if named[m[1]+"."+m[2]] || m[1] == "this" || m[1] == "base" {
				continue
			}
			named[m[1]+"."+m[2]] = true
			typ := csDeclaredType(f, m[1])
			if typ == "" {
				continue
			}
			for _, c := range p.typeClasses(typ) {
				for _, fn := range p.methodsOf(c)[m[2]] {
					add(fn)
				}
			}
		}
		return out
	})
}

// csAttrText is the text of attributes, for attempt limiting: [EnableRateLimiting("login")].
func csAttrText(f *csFile, attrs []csAttr) string {
	var out strings.Builder
	for _, a := range attrs {
		out.WriteString(" " + f.sans[a.start:attrEnd(f, a)])
	}
	return out.String()
}

// globalLimiter is the text of what limits every endpoint of the project.
func (p *csProject) globalLimiter() string {
	if !p.globalRead {
		p.globalRead = true
		for _, f := range p.files {
			for _, m := range csGlobalLimiterRe.FindAllString(f.sans, -1) {
				p.global += " " + m
			}
		}
	}
	return p.global
}
