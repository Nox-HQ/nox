package csvinject

import (
	"path"
	"regexp"
	"strings"

	"github.com/nox-hq/nox/core/lexctx"
)

// imported is what a local name stands for: name, from the last part of the
// module or class it came from.
type imported struct{ name, from string }

var (
	pyFromRe    = regexp.MustCompile(`(?m)^[ \t]*from\s+([\w.]+)\s+import\s+(?:\(([^)]*)\)|([^\n]+))`)
	pyImportRe  = regexp.MustCompile(`(?m)^[ \t]*import\s+([^\n(]+)`)
	jsImportRe  = regexp.MustCompile(`\bimport\s+(?:type\s+)?(?:(\w+)\s*,?\s*)?(?:\{([^}]*)\}|\*\s*as\s+(\w+))?\s*from\s*['"]([^'"\n]+)['"]`)
	jsRequireRe = regexp.MustCompile(`\b(?:const|let|var)\s+(?:(\w+)|\{([^}]*)\})\s*=\s*require\s*\(\s*['"]([^'"\n]+)['"]`)
	jvmImportRe = regexp.MustCompile(`(?m)^[ \t]*import\s+(?:static\s+)?([\w.]+)(\*)?(?:\s+as\s+(\w+))?`)
	aliasRe     = regexp.MustCompile(`^(?:type\s+)?([\w.]+)\s*(?:(?:\bas\b|:)\s*(\w+))?$`)
	jsExtRe     = regexp.MustCompile(`\.(?:[cm]?[jt]sx?)$`)
	typeRe      = regexp.MustCompile(`\b(?:class|interface|object|struct|trait|enum|namespace)\s+(\w+)[^{};]*$`)
)

// readImports fills in what f's names were imported as, in the languages whose
// imports can rename.
func (f *file) readImports() {
	list := func(names, from string) {
		for _, item := range strings.Split(names, ",") {
			item = strings.TrimSpace(item)
			if item == "*" {
				f.wildcards = append(f.wildcards, from)
			} else if m := aliasRe.FindStringSubmatch(item); m != nil {
				f.bring(m[1], m[2], from)
			}
		}
	}
	defer func() { f.wildcards = f.wildcards[:min(len(f.wildcards), maxWildcards)] }()
	switch f.lang {
	case lexctx.LangPython:
		for _, m := range pyFromRe.FindAllStringSubmatch(f.code, -1) {
			list(m[2]+m[3], lastPart(m[1]))
		}
		for _, m := range pyImportRe.FindAllStringSubmatch(f.code, -1) {
			list(m[1], "")
		}
	case lexctx.LangJavaScript:
		for _, m := range jsImportRe.FindAllStringSubmatch(f.view, -1) {
			module := jsModule(m[4])
			f.bring(module, m[1], module)
			f.bring(module, m[3], module)
			list(m[2], module)
		}
		for _, m := range jsRequireRe.FindAllStringSubmatch(f.view, -1) {
			module := jsModule(m[3])
			f.bring(module, m[1], module)
			list(m[2], module)
		}
	case lexctx.LangJava, lexctx.LangKotlin:
		for _, m := range jvmImportRe.FindAllStringSubmatch(f.code, -1) {
			if m[2] != "" {
				f.wildcards = append(f.wildcards, lastPart(strings.TrimSuffix(m[1], ".")))
				continue
			}
			f.bring(m[1], m[3], lastPart(strings.TrimSuffix(m[1], "."+lastPart(m[1]))))
		}
	}
}

// bring records that alias, or the last part of name without one, is name from
// that module.
func (f *file) bring(name, alias, from string) {
	name = lastPart(name)
	if alias == "" {
		alias = name
	}
	if alias == "" {
		return
	}
	f.imports[alias] = imported{name: name, from: from}
	if alias != name {
		f.aliases[name] = append(f.aliases[name], alias)
	}
}

func lastPart(dotted string) string { return dotted[strings.LastIndexByte(dotted, '.')+1:] }

func jsModule(spec string) string {
	spec = strings.TrimSuffix(jsExtRe.ReplaceAllString(spec, ""), "/index")
	return path.Base(spec)
}

// sameSource folds the spellings of one module or class: csv_utils, csv-utils
// and CsvUtils.
func sameSource(name string) string {
	return strings.ToLower(strings.NewReplacer("_", "", "-", "").Replace(name))
}

// sources are the names by which another file can say it means fn of this one:
// its file or package, and the classes fn stands in.
func (f *file) sources(fn span) []string {
	stem := strings.TrimSuffix(f.path, path.Ext(f.path))
	out := []string{path.Base(stem), path.Base(path.Dir(stem))}
	if indented(f.lang) {
		return out
	}
	for i, depth := f.innermost(fn.start), 0; i >= 0 && depth < 4; i, depth = f.braces[i].parent, depth+1 {
		open := f.braces[i].open
		if m := typeRe.FindStringSubmatch(f.code[max(0, open-200):open]); m != nil {
			out = append(out, m[1])
		}
	}
	return out
}
