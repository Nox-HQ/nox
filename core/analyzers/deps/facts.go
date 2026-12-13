package deps

import (
	"github.com/nox-hq/nox/core/depimports"
	"github.com/nox-hq/nox/core/source"
)

// PackageFacts are what the scan knows about whether a package ships and is
// used, beyond its name and version (#1251). The SBOM carries them, and the
// threat model reads them there: a package that only a build stage holds, or
// that no non-test source imports, is not evidence that the application can
// reach a data store or service.
type PackageFacts struct {
	// BuildStage names the Dockerfile stage the package was read from when
	// that stage does not reach the final image. Empty otherwise.
	BuildStage string
	// Imported is ImportedYes or ImportedNo when the project's non-test
	// source was read for the package's ecosystem, and "" when nox cannot
	// tell (an ecosystem whose imports it does not read, or no source of it).
	Imported string
}

// Imported values.
const (
	ImportedYes = "true"
	ImportedNo  = "false"
)

// SetFacts records the facts for the package at the given index.
func (pi *PackageInventory) SetFacts(pkgIdx int, f PackageFacts) {
	pi.mu.Lock()
	defer pi.mu.Unlock()
	if pkgIdx < 0 || pkgIdx >= len(pi.pkgs) {
		return
	}
	if pi.facts == nil {
		pi.facts = map[int]PackageFacts{}
	}
	pi.facts[pkgIdx] = f
}

// Facts returns the facts for the package at the given index; the zero value
// when none were recorded.
func (pi *PackageInventory) Facts(pkgIdx int) PackageFacts {
	pi.mu.Lock()
	defer pi.mu.Unlock()
	return pi.facts[pkgIdx]
}

// importedFact answers whether non-test source imports p, from an index built
// over non-test source only. A test-only import is not a dependency the
// application uses.
func importedFact(ix *depimports.Index, p Package) string {
	switch {
	case p.Origin == OriginImage || p.Origin == OriginGoBinary:
		// Software inside an image or a binary is not imported by this tree.
		return ""
	case p.Ecosystem == "go":
		if !ix.Known("go") || p.Name == "stdlib" {
			return ""
		}
		return boolFact(ix.ImportsModule(p.Name))
	case depimports.Supported(p.Ecosystem) && ix.Known(p.Ecosystem):
		return boolFact(ix.Imports(p.Ecosystem, p.Name))
	}
	return ""
}

func boolFact(b bool) string {
	if b {
		return ImportedYes
	}
	return ImportedNo
}

// isTestSource reports whether a source path is test code.
func isTestSource(rel string) bool { return source.IsTestPath(rel) }
