package authz

import (
	"regexp"
	"strings"

	"github.com/nox-hq/nox/core/srcfile"
)

// A Spring or JAX-RS handler hands its work to a service: `authService.login(dto)`
// resolves, one level, to the method `login` of the class that field's type
// names (or of a class that implements it). AUTHN-002 reads that method for a
// password check, because that is where attempt counting belongs. Only a call
// through a field or parameter whose declared type is a class in this
// repository resolves; nothing is guessed from a method name alone.

// jvmClassRef is a class body located in a file.
type jvmClassRef struct {
	file      *jvmFile
	name      string
	header    string // text before the body's `{`
	body, end int
}

var (
	jvmReceiverCallRe = regexp.MustCompile(`\b([a-z_]\w*)\s*\.\s*([A-Za-z_]\w*)\s*\(`)
	jvmMemberNameRe   = regexp.MustCompile(`([A-Za-z_]\w*)\s*\(`)
)

// classesByName indexes every class of the JVM files by simple name, built on
// first use.
func (ix *jvmIndex) classesByName() map[string][]jvmClassRef {
	if ix.classes != nil {
		return ix.classes
	}
	ix.classes = map[string][]jvmClassRef{}
	for _, f := range ix.files {
		for _, c := range nestScan(f.code, 0, len(f.code)) {
			if c.body < 0 {
				continue
			}
			cm := jvmClassRe.FindStringSubmatch(f.code[c.start:c.body])
			if cm == nil {
				continue
			}
			if end := matchClose(f.code, c.body); end > 0 {
				ix.classes[cm[1]] = append(ix.classes[cm[1]], jvmClassRef{file: f, name: cm[1], header: f.code[c.start:c.body], body: c.body, end: end})
			}
		}
	}
	return ix.classes
}

// implementations returns the classes a declared type stands for: the class
// of that name and the classes that implement or extend it.
func (ix *jvmIndex) implementations(typ string) []jvmClassRef {
	var out []jvmClassRef
	supertype := regexp.MustCompile(`\b(?:implements|extends)\b[^{]*\b` + srcfile.Quote(typ) + `\b|:[^{]*\b` + srcfile.Quote(typ) + `\b`)
	for name, refs := range ix.classesByName() {
		for _, c := range refs {
			if name == typ || supertype.MatchString(c.header) {
				out = append(out, c)
			}
		}
	}
	return out
}

// declaredType returns the type a field, parameter or local named recv has in
// f: `AuthService recv` (Java) or `recv: AuthService` (Kotlin).
func declaredType(f *jvmFile, recv string) string {
	q := srcfile.Quote(recv)
	if m := regexp.MustCompile(`\b([A-Z]\w*)(?:<[^>;]*>)?\s+` + q + `\b\s*[;,)=]`).FindStringSubmatch(f.code); m != nil {
		return m[1]
	}
	if m := regexp.MustCompile(`\b` + q + `\s*:\s*([A-Z]\w*)`).FindStringSubmatch(f.code); m != nil {
		return m[1]
	}
	return ""
}

// handlerCallees resolves the service methods the handler (the member m of f)
// calls through a typed field. It returns the callees' text, for attempt
// limiting, and the password checks in their bodies.
func (ix *jvmIndex) handlerCallees(f *jvmFile, m nestMember) (string, []siteRef) {
	var text strings.Builder
	var sites []siteRef
	if m.body >= 0 {
		sites = passwordCheckSites(f.path, f.sans, f.lineStarts, m.body, m.end)
	}
	seen := map[string]bool{}
	for _, call := range jvmReceiverCallRe.FindAllStringSubmatch(f.code[m.start:m.end], -1) {
		recv, method := call[1], call[2]
		if seen[recv+"."+method] || len(seen) >= maxCallees {
			continue
		}
		seen[recv+"."+method] = true
		typ := declaredType(f, recv)
		if typ == "" {
			continue
		}
		for _, c := range ix.implementations(typ) {
			for _, cm := range nestScan(c.file.code, c.body+1, c.end) {
				if cm.body < 0 || (c.file == f && cm.start == m.start) {
					continue
				}
				nm := jvmMemberNameRe.FindStringSubmatch(c.file.code[cm.start:cm.body])
				if len(nm) < 2 || nm[1] != method {
					continue
				}
				text.WriteString(c.file.sans[cm.start:cm.end])
				text.WriteByte('\n')
				sites = append(sites, passwordCheckSites(c.file.path, c.file.sans, c.file.lineStarts, cm.body, cm.end)...)
				// One more level, within the same class: an unqualified or
				// this.<method>( call.
				for _, m2 := range sameClassCallees(c, cm, method) {
					text.WriteString(c.file.sans[m2.start:m2.end])
					text.WriteByte('\n')
					sites = append(sites, passwordCheckSites(c.file.path, c.file.sans, c.file.lineStarts, m2.body, m2.end)...)
				}
			}
		}
	}
	return text.String(), sites
}

var jvmOwnCallRe = regexp.MustCompile(`(?:^|[^\w.])(?:this\s*\.\s*)?([A-Za-z_]\w*)\s*\(`)

// sameClassCallees returns the members of class c that member cm calls without
// a receiver (or through this), other than cm itself.
func sameClassCallees(c jvmClassRef, cm nestMember, self string) []nestMember {
	members := nestScan(c.file.code, c.body+1, c.end)
	var out []nestMember
	seen := map[string]bool{self: true}
	for _, call := range jvmOwnCallRe.FindAllStringSubmatch(c.file.code[cm.body:cm.end], -1) {
		name := call[1]
		if seen[name] {
			continue
		}
		seen[name] = true
		for _, m2 := range members {
			if m2.body < 0 || m2.start == cm.start {
				continue
			}
			if nm := jvmMemberNameRe.FindStringSubmatch(c.file.code[m2.start:m2.body]); len(nm) > 1 && nm[1] == name {
				out = append(out, m2)
			}
		}
	}
	return out
}
