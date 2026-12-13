package deps

import (
	"bytes"
	"fmt"
	"strings"
)

// The Go standard library is a dependency like any other, and the Go
// vulnerability database publishes advisories against it as the module
// "stdlib" (#1270). A compiled binary records the release it was linked with
// (gobinary.go); a source tree states it in go.mod:
//
//   - `toolchain go1.26.11` names the release the go command builds with (it
//     switches to at least that toolchain), so it is read as the version.
//   - Without one, `go 1.26.3` is the minimum release the module accepts. A
//     newer local toolchain may build it instead, so a finding read from it
//     says the version is a minimum.
//
// Reachability needs nothing new: `go list -deps` lists standard-library
// packages alongside module ones, so an advisory scoped to net/http is judged
// against the build's link set exactly like a module advisory.

// OriginGoToolchain marks the standard library read from go.mod's toolchain
// directive; OriginGoDirective from its go directive. Both describe this
// source tree, so unlike OriginGoBinary the tree's link set judges them.
const (
	OriginGoToolchain = "go-toolchain-directive"
	OriginGoDirective = "go-directive"
)

// goModStdlib returns the standard library a go.mod builds with, and the
// 1-based line it was read from. ok is false when go.mod names no release a
// stdlib advisory range can match (no directive, a release candidate, or
// `toolchain default`).
func goModStdlib(content []byte) (pkg Package, line int, ok bool) {
	var goVer, toolVer string
	var goLine, toolLine int
	sc := newLineScanner(bytes.NewReader(content))
	for n := 1; sc.Scan(); n++ {
		text := sc.Text()
		if i := strings.Index(text, "//"); i >= 0 {
			text = text[:i]
		}
		f := strings.Fields(text)
		if len(f) != 2 {
			continue
		}
		switch f[0] {
		case "go":
			if v := stdlibRelease(f[1]); v != "" {
				goVer, goLine = v, n
			}
		case "toolchain":
			if v := stdlibRelease(strings.TrimPrefix(f[1], "go")); v != "" && strings.HasPrefix(f[1], "go") {
				toolVer, toolLine = v, n
			}
		}
	}
	switch {
	case toolVer != "":
		return Package{Name: "stdlib", Version: toolVer, Ecosystem: "go", Origin: OriginGoToolchain}, toolLine, true
	case goVer != "":
		return Package{Name: "stdlib", Version: goVer, Ecosystem: "go", Origin: OriginGoDirective}, goLine, true
	}
	return Package{}, 0, false
}

// stdlibRelease normalises a Go release ("1.26.11", "1.22") to the three-part
// version stdlib advisories use. A language version names its .0 release.
// Anything else (a prerelease such as "1.27rc1", a custom suffix) is "".
func stdlibRelease(v string) string {
	parts := strings.Split(v, ".")
	if len(parts) < 2 || len(parts) > 3 || parts[0] != "1" {
		return ""
	}
	for _, p := range parts {
		if p == "" || strings.Trim(p, "0123456789") != "" {
			return ""
		}
	}
	if len(parts) == 2 {
		return v + ".0"
	}
	return v
}

// isStdlib reports whether pkg is the Go standard library.
func isStdlib(p Package) bool { return p.Ecosystem == "go" && p.Name == "stdlib" }

// addStdlibRemediation replaces the module-upgrade advice a stdlib finding
// would otherwise get. From go.mod the fix is the toolchain directive, which
// `go get toolchain@goX` moves; from a binary it is a rebuild with that
// release, which nox cannot do.
func addStdlibRemediation(meta map[string]string, pkg Package, fixVer string) {
	switch pkg.Origin {
	case OriginGoToolchain, OriginGoDirective:
		meta["remediation_action"] = "upgrade"
		meta["remediation_command"] = "go get toolchain@go" + fixVer
		meta["remediation_note"] = fmt.Sprintf(
			"the standard library is fixed in Go %s: move go.mod's toolchain directive to go%s and build with that release", fixVer, fixVer)
	default:
		delete(meta, "remediation_command")
		meta["remediation_action"] = "manual"
		meta["remediation_note"] = fmt.Sprintf(
			"the standard library is fixed in Go %s: rebuild the binary with Go %s or later; nox fix does not rebuild binaries", fixVer, fixVer)
	}
}

// stdlibNote is what a stdlib finding read from go.mod adds to its message:
// the fixed release, and for the go directive, that the version is a minimum.
func stdlibNote(meta map[string]string, pkg Package) string {
	// A binary's message is left as it was: its text is its fingerprint.
	var note string
	switch pkg.Origin {
	case OriginGoToolchain:
		meta["stdlib_version_source"] = "toolchain"
	case OriginGoDirective:
		meta["stdlib_version_source"] = "go_directive"
		note = " [Go " + pkg.Version + " is go.mod's minimum release; a newer local toolchain may build it]"
	default:
		return ""
	}
	if fixed := meta["fixed_in"]; fixed != "" {
		note += " [fixed in Go " + fixed + "]"
	}
	return note
}
