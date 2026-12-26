package vex

import (
	"cmp"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/nox-hq/nox/core/findings"
)

// Project is what a scan knows of the project it reads.
type Project struct {
	// Names are its module and package names and its Git address, "host/owner/name".
	Names []string
	// Owner is the owner in the Git address.
	Owner string
	// Dockerfiles counts the project's Dockerfiles. Asked only for a statement about
	// an image of the project's own.
	Dockerfiles func() int
}

// Note is something about a document its author should know: a statement that was not
// applied, or one that counts for more than it says.
type Note struct{ Detail, Impact string }

// How narrow a statement is for a finding. The names say what it was matched by.
const (
	notHere = iota
	byNoProduct
	byProject
	byImage
	byPackage
	byVersion
	byFingerprint
)

// product is one entry of a statement's products.
type product struct {
	id            string
	subcomponents []string
}

// reference is a product's or subcomponent's identifier, taken apart.
type reference struct {
	typ     string // of a purl: "oci", "npm"; "" for a plain name
	name    string // with its namespace
	version string
	repo    string // repository_url of an image
	tag     string
}

var tagRe = regexp.MustCompile(`:[A-Za-z0-9_][A-Za-z0-9_.-]*$`)

func parseReference(id string) reference {
	id = strings.TrimSpace(id)
	rest, purl := strings.CutPrefix(id, "pkg:")
	if !purl {
		// An image is written name:tag or name@sha256:…, a package name@version.
		r := reference{name: id}
		if name, digest, ok := strings.Cut(id, "@sha256:"); ok {
			r = reference{typ: "oci", name: name, version: "sha256:" + digest}
		}
		if m := tagRe.FindString(r.name); m != "" && !strings.Contains(id, "://") {
			r.typ, r.name, r.tag = "oci", strings.TrimSuffix(r.name, m), m[1:]
		}
		if r.typ == "oci" {
			r.repo = r.name
		} else if i := strings.LastIndexByte(id, '@'); i > 0 && !strings.Contains(id, "://") && !strings.HasPrefix(id, "git@") {
			r.name, r.version = id[:i], id[i+1:]
		}
		return r
	}
	rest, _, _ = strings.Cut(rest, "#")
	rest, query, _ := strings.Cut(rest, "?")
	typ, name, _ := strings.Cut(strings.TrimLeft(rest, "/"), "/")
	r := reference{typ: strings.ToLower(typ)}
	if i := strings.LastIndexByte(name, '@'); i > 0 {
		name, r.version = name[:i], unescape(name[i+1:])
	}
	r.name = unescape(strings.Trim(name, "/"))
	if q, err := url.ParseQuery(query); err == nil {
		r.repo, r.tag = q.Get("repository_url"), q.Get("tag")
	}
	if r.typ == "docker" { // its version is a tag, or a digest
		r.typ = "oci"
		if !strings.HasPrefix(r.version, "sha256:") {
			r.tag, r.version = cmp.Or(r.tag, r.version), ""
		}
		if r.repo == "" {
			r.repo = r.name
		}
	}
	return r
}

func unescape(s string) string {
	if u, err := url.PathUnescape(s); err == nil {
		return u
	}
	return s
}

// IsDockerfile reports whether the file builds an image, by its name.
func IsDockerfile(file string) bool {
	base := strings.ToLower(lastPart(strings.ReplaceAll(file, `\`, "/")))
	return base == "dockerfile" || base == "containerfile" || strings.HasPrefix(base, "dockerfile.") || strings.HasSuffix(base, ".dockerfile")
}

func lastPart(s string) string { return s[strings.LastIndexByte(s, '/')+1:] }

// repository is an image's name as Docker reads it: alpine is
// docker.io/library/alpine.
func repository(name string) string {
	name = strings.ToLower(name)
	for _, hub := range []string{"index.docker.io/", "registry-1.docker.io/", "docker.io/"} {
		name = strings.TrimPrefix(name, hub)
	}
	return strings.TrimPrefix(name, "library/")
}

// isImage reports whether the finding is about the image r names.
func (r *reference) isImage(f *findings.Finding) bool {
	image := f.Metadata["image"]
	if r.typ != "oci" && r.typ != "" || image == "" {
		return false
	}
	has := parseReference(image)
	if f.Metadata["ecosystem"] == "docker" {
		if v := f.Metadata["version"]; strings.HasPrefix(v, "sha256:") {
			has.version = v
		} else {
			has.tag = v
		}
	}
	return repository(cmp.Or(r.repo, r.name)) == repository(has.name) &&
		(r.tag == "" || r.tag == has.tag) && (r.version == "" || r.version == has.version)
}

// ecosystems are the names nox uses for a purl's type.
var ecosystems = map[string]string{"golang": "go", "gem": "rubygems", "cargo": "crates.io", "composer": "packagist"}

// isPackage reports whether the finding is about the package r names, in this version
// if r has one.
func (r *reference) isPackage(f *findings.Finding) bool {
	return r.isPackageInAnyVersion(f) &&
		(r.version == "" || strings.TrimPrefix(r.version, "v") == strings.TrimPrefix(f.Metadata["version"], "v"))
}

// ecosystem is the finding's, without the release: "alpine" for "alpine:v3.25".
func ecosystem(f *findings.Finding) string {
	eco, _, _ := strings.Cut(strings.ToLower(f.Metadata["ecosystem"]), ":")
	return eco
}

func (r *reference) isPackageInAnyVersion(f *findings.Finding) bool {
	name := f.Metadata["package"]
	eco := ecosystem(f)
	if name == "" || eco == "docker" {
		return false
	}
	want := r.name
	switch r.typ {
	case "":
		return strings.EqualFold(want, name)
	case "apk", "deb", "rpm":
		distro, short, ok := strings.Cut(want, "/")
		return ok && strings.EqualFold(short, name) && strings.EqualFold(distro, eco)
	case "maven":
		want = strings.Replace(want, "/", ":", 1)
	}
	return strings.EqualFold(want, name) && (eco == r.typ || eco == ecosystems[r.typ])
}

// isProject reports whether r names the scanned project itself.
func (r *reference) isProject(p *Project) bool {
	name := strings.TrimSuffix(strings.TrimSuffix(r.name, "/"), ".git")
	if r.typ == "" {
		if _, rest, ok := strings.Cut(name, "://"); ok {
			name = rest
		}
		name = strings.Replace(strings.TrimPrefix(name, "git@"), ":", "/", 1)
	}
	return name != "" && slices.ContainsFunc(p.Names, func(n string) bool {
		switch r.typ {
		case "oci":
			return false
		case "github", "gitlab", "bitbucket":
			return strings.HasSuffix(strings.ToLower(n), "/"+strings.ToLower(name))
		case "", "generic":
			return strings.EqualFold(n, name) || strings.EqualFold(lastPart(n), name)
		}
		return strings.EqualFold(n, name) || strings.HasPrefix(strings.ToLower(name), strings.ToLower(n)+"/")
	})
}

// isOwnersImage reports whether r names an image of the project's owner: one of the
// project itself, or of another project.
func (r *reference) isOwnersImage(p *Project) bool {
	if r.typ != "oci" {
		return false
	}
	if strings.Contains(r.repo, "/") {
		return p.Owner != "" && slices.Contains(strings.Split(strings.ToLower(r.repo), "/"), strings.ToLower(p.Owner))
	}
	return r.isNamedLike(p)
}

// isNamedLike reports whether the image has the project's name.
func (r *reference) isNamedLike(p *Project) bool {
	name := lastPart(cmp.Or(r.repo, r.name))
	return slices.ContainsFunc(p.Names, func(n string) bool { return strings.EqualFold(lastPart(n), name) })
}

// candidate is a statement that fits a finding.
type candidate struct {
	*Statement
	scope, at int
	time      time.Time
}

func (c *candidate) hides() bool {
	switch c.Status {
	case StatusNotAffected, StatusFixed, StatusUnderInvestigation:
		return true
	}
	return false
}

// overrules reports whether c, which says that the finding matters, counts more than
// h, which hides it: c is narrower or newer. In doubt it does.
func (c *candidate) overrules(h *candidate) bool {
	if c.scope > h.scope {
		return true
	}
	if c.time.IsZero() != h.time.IsZero() {
		return true
	}
	if !c.time.Equal(h.time) {
		return c.time.After(h.time)
	}
	return c.at > h.at
}

// decide returns the statement that hides the finding: the narrowest, then the
// newest, that nothing overrules. Nil when the finding stays visible.
func decide(all []candidate) *candidate {
	var best *candidate
	for i := range all {
		h := &all[i]
		if !h.hides() || slices.ContainsFunc(all, func(c candidate) bool { return !c.hides() && c.overrules(h) }) {
			continue
		}
		if best == nil || h.scope > best.scope || h.scope == best.scope && (h.time.After(best.time) || h.time.Equal(best.time)) {
			best = h
		}
	}
	return best
}

// placer finds out for which findings a statement's products count.
type placer struct {
	project *Project
	items   []findings.Finding
	notes   notes
	// seen are the answers of inScan, read the identifiers taken apart.
	seen map[string]bool
	read map[string]*reference
}

// scope returns how narrow the statement is for f, or notHere.
func (p *placer) scope(s *Statement, f *findings.Finding) int {
	part := notHere
	if len(s.Subcomponents) > 0 {
		if part = p.part(s, s.Subcomponents, f); part == notHere {
			return notHere
		}
	}
	best := notHere
	if len(s.products()) == 0 {
		best = byNoProduct
	}
	for _, prod := range s.products() {
		inner := notHere
		if len(prod.subcomponents) > 0 {
			if inner = p.part(s, prod.subcomponents, f); inner == notHere {
				continue
			}
		}
		if scope := p.place(s, prod.id, f, max(part, inner) != notHere); scope != notHere {
			best = max(best, scope, inner)
		}
	}
	if best == notHere {
		return notHere
	}
	return max(best, part)
}

// part returns how narrowly one of the subcomponents names the finding's package.
func (p *placer) part(s *Statement, subcomponents []string, f *findings.Finding) int {
	best := notHere
	for _, id := range subcomponents {
		best = max(best, p.asPackage(s, id, f))
	}
	return best
}

// asPackage returns how narrowly id names the finding's package. A statement that it is
// fixed names the version with the fix, which the project installs over the one nox
// sees in the base image; so a newer version than the finding's counts there too, but
// less than the exact one.
func (p *placer) asPackage(s *Statement, id string, f *findings.Finding) int {
	r := p.reference(id)
	switch {
	case !r.isPackageInAnyVersion(f):
		if !p.inScan("package "+id, r.isPackageInAnyVersion) {
			p.notes.add(s, noteUnplaced, id)
		}
		return notHere
	case r.version == "":
		return byPackage
	case r.isPackage(f):
		return byVersion
	case s.Status == StatusFixed && newer(ecosystem(f), r.version, f.Metadata["version"]):
		return byPackage
	case !p.inScan(id, r.isPackage):
		p.notes.add(s, noteVersion, id)
	}
	return notHere
}

// fixedLater returns what to say about a statement that hides f by a newer version, or
// "".
func fixedLater(s *Statement, f *findings.Finding) string {
	if s.Status != StatusFixed {
		return ""
	}
	ids := slices.Clone(s.Subcomponents)
	for _, prod := range s.products() {
		ids = append(append(ids, prod.id), prod.subcomponents...)
	}
	for _, id := range ids {
		if r := parseReference(id); r.version != "" && r.isPackageInAnyVersion(f) && !r.isPackage(f) {
			return fmt.Sprintf("%s: fixed in %s, scan sees %s", f.Metadata["package"], r.version, f.Metadata["version"])
		}
	}
	return ""
}

// place returns how narrowly the product id names what f is about. partNamed says that
// the statement's subcomponents name the finding's package.
func (p *placer) place(s *Statement, id string, f *findings.Finding, partNamed bool) int {
	r := p.reference(id)
	switch {
	case r.isPackageInAnyVersion(f):
		return p.asPackage(s, id, f)
	case r.isImage(f):
		return byImage
	case r.isProject(p.project):
		return byProject
	case p.inScan("any "+id, func(f *findings.Finding) bool { return r.isPackageInAnyVersion(f) || r.isImage(f) }):
		return notHere // a package or an image of this scan, but not this finding's
	case r.isOwnersImage(p.project):
		if f.Metadata["image"] != "" && !IsDockerfile(f.Location.FilePath) {
			return notHere // an image the project only runs, from a compose file or a manifest
		}
		switch n := p.project.Dockerfiles; {
		case r.isNamedLike(p.project) && n != nil && n() == 1:
			return byProject
		case partNamed:
			p.notes.add(s, noteOwnersPackage, id)
			return byProject
		}
		p.notes.add(s, noteOwnersImage, id)
		return notHere
	case r.typ == "" && id != "":
		p.notes.add(s, notePlain, id)
		return byNoProduct
	}
	p.notes.add(s, noteUnplaced, id)
	return notHere
}

func (p *placer) reference(id string) *reference {
	r := p.read[id]
	if r == nil {
		if p.read == nil {
			p.read = map[string]*reference{}
		}
		made := parseReference(id)
		r = &made
		p.read[id] = r
	}
	return r
}

// inScan reports whether some finding is what names says; id is what it was made from.
func (p *placer) inScan(id string, names func(*findings.Finding) bool) bool {
	found, known := p.seen[id]
	if !known {
		for i := range p.items {
			if found = names(&p.items[i]); found {
				break
			}
		}
		if p.seen == nil {
			p.seen = map[string]bool{}
		}
		p.seen[id] = found
	}
	return found
}

type noteKind int

const (
	noteUnplaced noteKind = iota
	noteVersion
	noteOwnersImage
	noteOwnersPackage
	notePlain
	noteNoProduct
	notePinned
	noteStatus
	noteFixed
)

// notes collects what to say, once for each product or status.
type notes struct {
	order []noteKey
	seen  map[noteKey]map[*Statement]bool
}

type noteKey struct {
	kind noteKind
	what string
}

func (n *notes) add(s *Statement, kind noteKind, what string) {
	k := noteKey{kind, what}
	if n.seen == nil {
		n.seen = map[noteKey]map[*Statement]bool{}
	}
	if n.seen[k] == nil {
		n.seen[k] = map[*Statement]bool{}
		n.order = append(n.order, k)
	}
	n.seen[k][s] = true
}

func (n *notes) list() []Note {
	slices.SortFunc(n.order, func(a, b noteKey) int { return cmp.Or(cmp.Compare(a.kind, b.kind), cmp.Compare(a.what, b.what)) })
	out := make([]Note, 0, len(n.order))
	for _, k := range n.order {
		count := fmt.Sprintf("%d statements", len(n.seen[k]))
		if len(n.seen[k]) == 1 {
			count = "1 statement"
		}
		what := cmp.Or(k.what, "a product or package without an @id")
		switch k.kind {
		case noteUnplaced:
			out = append(out, Note{count + " for " + what + ", which this scan does not contain", "Not applied: the findings stay visible."})
		case noteVersion:
			out = append(out, Note{count + " for " + what + ", but this scan has it in another version", "Not applied: the findings stay visible. Only the status `fixed` may name another version, and a newer one."})
		case noteOwnersImage:
			out = append(out, Note{count + " for " + what + ", which may be another project's image", "Not applied: the findings stay visible. If it is this project's image, name the package in `subcomponents`."})
		case noteOwnersPackage:
			out = append(out, Note{count + " for " + what + ", which may be another project's image", "Applied to the packages in its `subcomponents` only."})
		case notePlain:
			out = append(out, Note{count + " for " + what + ", a name nox doesn't know", "Applied to every finding with this ID. Name the project as its module or its Git address does, or use a package URL."})
		case noteNoProduct:
			out = append(out, Note{count + " without a product", "Applied to every finding with this ID, wherever it is. Add the product it is about."})
		case notePinned:
			out = append(out, Note{count + " for " + what + " pinned to a finding that is not there, while other findings of this rule are", "Not applied: a pinned statement counts for its own finding only."})
		case noteFixed:
			out = append(out, Note{"taken from " + count + ": " + what, "Applied. nox doesn't check that the fixed version is installed."})
		case noteStatus:
			out = append(out, Note{count + " with the status " + what + ", which OpenVEX doesn't know", "The findings stay visible."})
		}
	}
	return out
}
