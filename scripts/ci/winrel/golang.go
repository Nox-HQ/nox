package main

import (
	"fmt"
	"go/parser"
	"go/scanner"
	"go/token"
	"maps"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// line is one line of Go: its code with every literal replaced by "", and the
// string literals it starts. Comments are in neither, and the inner lines of a
// raw string are empty.
type line struct {
	code     string
	literals []string
}

// source is a Go file as far as the questions below need it.
type source struct {
	lines map[int]*line
	// packages maps the name a file uses to the import path.
	packages map[string]string
	text     string
	tagged   bool
}

var buildTag = regexp.MustCompile(`(?m)^(//go:build|// \+build) `)

func read(content []byte) source {
	s := source{lines: map[int]*line{}, packages: map[string]string{}, tagged: buildTag.Match(content)}

	// Imports only; a file that does not parse keeps the ones before the error.
	if f, _ := parser.ParseFile(token.NewFileSet(), "", content, parser.ImportsOnly); f != nil {
		for _, imp := range f.Imports {
			p, err := strconv.Unquote(imp.Path.Value)
			if err != nil {
				continue
			}
			name := path.Base(p)
			if imp.Name != nil {
				name = imp.Name.Name
			}
			s.packages[name] = p
		}
	}

	fset := token.NewFileSet()
	file := fset.AddFile("", fset.Base(), len(content))
	var scan scanner.Scanner
	scan.Init(file, content, nil, 0)
	var all strings.Builder
	word := false // the last token was one, and another needs a space
	for {
		pos, tok, lit := scan.Scan()
		if tok == token.EOF {
			break
		}
		n := file.Line(pos)
		l := s.lines[n]
		if l == nil {
			l = &line{}
			s.lines[n] = l
		}
		text := lit
		switch {
		case tok == token.STRING || tok == token.CHAR:
			if v, err := strconv.Unquote(lit); err == nil && tok == token.STRING {
				l.literals = append(l.literals, v)
			}
			text = `""`
		case tok == token.SEMICOLON:
			continue
		case lit == "":
			text = tok.String()
		}
		if tok.IsKeyword() {
			text += " "
		}
		if word && tok == token.IDENT && l.code != "" {
			l.code += " "
		}
		word = tok == token.IDENT || tok == token.INT
		l.code += text
		all.WriteString(text)
		all.WriteByte('\n')
	}
	s.text = all.String()
	return s
}

// platformPackages behave differently from one system to another. path and
// io/fs do not: they use slashes everywhere.
var platformPackages = map[string]bool{
	"os": true, "os/exec": true, "os/signal": true, "os/user": true,
	"syscall": true, "path/filepath": true, "io/ioutil": true,
}

// testPackages are the ones that still differ inside a test: writing a file
// into t.TempDir with filepath.Join is the same everywhere, running a program or
// sending a signal is not.
var testPackages = map[string]bool{"os/exec": true, "os/signal": true, "os/user": true, "syscall": true}

var (
	selector = regexp.MustCompile(`(^|[^A-Za-z0-9_.])([A-Za-z_][A-Za-z0-9_]*)\.`)
	// Permissions, links and temporary folders, however the value was named.
	anywhere    = regexp.MustCompile(`\.(Chmod|Chown|Symlink|Link|Readlink|Perm)\(|FileMode|ModeSymlink|ModePerm`)
	nonTestOnly = regexp.MustCompile(`\.(TempDir|MkdirTemp|CreateTemp)\(|(^|[^A-Za-z0-9_.])(0o[0-7]{3}|0[0-7]{3})($|[^0-9])`)
	goos        = regexp.MustCompile(`(^|[^A-Za-z0-9_.])runtime\.GOOS`)

	compares = regexp.MustCompile(`HasPrefix|HasSuffix|Contains|Cut|Trim(Prefix|Suffix)|Split|Index|Equal|Match|==|!=|^case |want|expect`)
	walks    = regexp.MustCompile(`(^|\n)(Walk|WalkDir|ReadDir|Glob)\n`)
	// pathLike is a literal written as a path: segments joined by slashes.
	pathLike  = regexp.MustCompile(`^[A-Za-z0-9_.~-]*(/[A-Za-z0-9_.~-]*)+$`)
	mediaType = regexp.MustCompile(`^(application|audio|font|image|multipart|text|video)/`)
)

func platformUse(l *line, packages map[string]string, test bool) string {
	for _, m := range selector.FindAllStringSubmatch(l.code, -1) {
		p, ok := packages[m[2]]
		if !ok {
			continue
		}
		if testPackages[p] || (!test && platformPackages[p]) {
			return "uses " + p
		}
	}
	switch {
	case goos.MatchString(l.code):
		return "asks runtime.GOOS"
	case anywhere.MatchString(l.code):
		return "is about permissions or links"
	case !test && nonTestOnly.MatchString(l.code):
		return "is about permissions or temporary folders"
	}
	return ""
}

// slashPath says whether the line compares something with a path written with
// slashes, which a path built on Windows does not have.
func slashPath(l *line, s source, test bool) string {
	if !compares.MatchString(l.code) {
		return ""
	}
	handlesFiles := walks.MatchString(s.text)
	for _, p := range s.packages {
		handlesFiles = handlesFiles || p == "path/filepath"
	}
	if test {
		// A test that hands an analyzer a path it wrote itself sees the same
		// string everywhere; one that reads paths back from the disk does not.
		if !handlesFiles {
			return ""
		}
	} else if !handlesFiles && !strings.Contains(strings.ToLower(l.code), "path") {
		return ""
	}
	for _, lit := range l.literals {
		if lit != "//" && pathLike.MatchString(lit) && !mediaType.MatchString(lit) {
			return fmt.Sprintf("compares a path as text with %q", lit)
		}
	}
	return ""
}

// platformSuffix is a file name Go builds on some systems or processors only (go help
// buildconstraint), and the names used beside a build tag.
var platformSuffix = regexp.MustCompile(`_(aix|android|darwin|dragonfly|freebsd|hurd|illumos|ios|js|linux|nacl|netbsd|openbsd|plan9|solaris|wasip1|windows|zos|` +
	`386|amd64|arm|arm64|loong64|mips|mips64|mips64le|mipsle|ppc64|ppc64le|riscv64|s390x|wasm|` +
	`unix|bsd|posix|other|notwindows)(_test)?\.go$`)

func (r repository) judgeGo(c change) (string, error) {
	if platformSuffix.MatchString(c.path) || platformSuffix.MatchString(c.old) {
		return c.path + " is or was for one platform", nil
	}
	before, err := at(r.base, c.old)
	if err != nil {
		return "", err
	}
	after, err := at(r.head, c.path)
	if err != nil {
		return "", err
	}
	old, head := read(before), read(after)
	if old.tagged || head.tagged {
		return c.path + " has a build tag", nil
	}
	removed, added, err := r.changedLines(c)
	if err != nil {
		return "", err
	}
	test := strings.HasSuffix(c.path, "_test.go")
	for _, side := range []struct {
		src   source
		lines map[int]bool
		verb  string
	}{{head, added, "adds"}, {old, removed, "removes"}} {
		for _, n := range slices.Sorted(maps.Keys(side.lines)) {
			l := side.src.lines[n]
			if l == nil {
				continue
			}
			why := platformUse(l, side.src.packages, test)
			if why == "" {
				why = slashPath(l, side.src, test)
			}
			if why == "" && !test {
				why = platformImport(l)
			}
			if why != "" {
				return fmt.Sprintf("%s:%d %s a line that %s", c.path, n, side.verb, why), nil
			}
		}
	}
	return "", nil
}

var importLine = regexp.MustCompile(`^(import )?([A-Za-z_.][A-Za-z0-9_]*)?""$`)

// platformImport: a file that starts or stops importing one of these changes
// what it does with the system, however the calls are written.
func platformImport(l *line) string {
	if importLine.MatchString(l.code) && len(l.literals) == 1 && platformPackages[l.literals[0]] {
		return "imports " + l.literals[0]
	}
	return ""
}
