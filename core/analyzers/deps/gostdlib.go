package deps

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/nox-hq/nox/core/discovery"
	"github.com/nox-hq/nox/core/findings"
)

// The Go standard library is a dependency like any other, and the Go
// vulnerability database publishes advisories against it as the module
// "stdlib" (#1270). A compiled binary records the release it was linked with
// (gobinary.go); a source tree states it in go.mod:
//
//   - `toolchain go1.26.11` makes the go command build with at least that
//     release, and never below the go line, so the version read is the higher
//     of the two. It is a minimum (a newer local toolchain wins under
//     GOTOOLCHAIN=auto): matched at medium confidence, and the finding says so.
//   - Without one, `go 1.26.3` is only the minimum the module accepts, and for
//     a library it says nothing about the toolchain its consumers build with.
//     Before Go 1.21 it is a language version and constrains no toolchain. So
//     a bare go line is read only for a module that builds a program (a
//     package main) and only from 1.21 on, and its findings are info.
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
	case toolVer != "" && goVer != "" && compareGoVersions(goVer, toolVer) > 0:
		// The go command never builds below the go line.
		return Package{Name: "stdlib", Version: goVer, Ecosystem: "go", Origin: OriginGoToolchain}, goLine, true
	case toolVer != "":
		return Package{Name: "stdlib", Version: toolVer, Ecosystem: "go", Origin: OriginGoToolchain}, toolLine, true
	case goVer != "" && compareGoVersions(goVer, "1.21.0") >= 0:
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
// would otherwise get. From go.mod's toolchain line the fix is moving it,
// which `go get toolchain@goX` does. A bare go line is only a minimum: the
// release that builds the module is whichever local toolchain meets it, so
// the fix is building with a fixed release, and pinning one is the module
// owner's choice, not nox fix's. From a binary it is a rebuild with that
// release, which nox cannot do.
func addStdlibRemediation(meta map[string]string, pkg Package, fixVer string) {
	switch pkg.Origin {
	case OriginGoToolchain:
		meta["remediation_action"] = "upgrade"
		meta["remediation_command"] = "go get toolchain@go" + fixVer
		meta["remediation_note"] = fmt.Sprintf(
			"the standard library is fixed in Go %s: move go.mod's toolchain directive to go%s and build with that release", fixVer, fixVer)
	case OriginGoDirective:
		delete(meta, "remediation_command")
		meta["remediation_action"] = "manual"
		meta["remediation_note"] = fmt.Sprintf(
			"the standard library is fixed in Go %s: build with Go %s or later; to require it, add a toolchain line (go get toolchain@go%s). nox fix does not add a toolchain line go.mod does not have", fixVer, fixVer, fixVer)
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
		note = " [Go " + pkg.Version + " is the minimum release go.mod's go and toolchain lines allow; a newer local toolchain may build it]"
	case OriginGoDirective:
		meta["stdlib_version_source"] = "go_directive"
		note = " [Go " + pkg.Version + " is go.mod's minimum release and no toolchain line pins one; a newer local toolchain may build it, so this is info]"
	default:
		return ""
	}
	if fixed := meta["fixed_in"]; fixed != "" {
		note += " [fixed in Go " + fixed + "]"
	}
	return note
}

// buildsProgram reports whether the module rooted at modDir has a package
// main of its own (not in a nested module, not test code): a bare go line
// is read only for such a module. Only the first lines of each file are read.
func buildsProgram(modDir string, artifacts []discovery.Artifact, nested map[string]bool) bool {
	for _, art := range artifacts {
		if art.Type != discovery.Source || !strings.HasSuffix(art.AbsPath, ".go") || strings.HasSuffix(art.AbsPath, "_test.go") {
			continue
		}
		if moduleDirOf(filepath.Dir(art.AbsPath), modDir, nested) != modDir {
			continue
		}
		if declaresPackageMain(art.AbsPath) {
			return true
		}
	}
	return false
}

// moduleDirOf is the nearest module root at or above dir, stopping at modDir.
func moduleDirOf(dir, modDir string, nested map[string]bool) string {
	for d := dir; ; d = filepath.Dir(d) {
		if d == modDir || nested[d] {
			return d
		}
		if !strings.HasPrefix(d, modDir+string(filepath.Separator)) {
			return ""
		}
	}
}

// declaresPackageMain reads the package clause from the head of a Go file.
func declaresPackageMain(path string) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer func() { _ = f.Close() }()
	sc := newLineScanner(io.LimitReader(f, 16<<10))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if strings.HasPrefix(line, "package ") {
			return strings.Fields(line)[1] == "main"
		}
	}
	return false
}

// goModDirs is the directory of every go.mod among the artifacts.
func goModDirs(artifacts []discovery.Artifact) map[string]bool {
	out := map[string]bool{}
	for _, a := range artifacts {
		if filepath.Base(a.AbsPath) == "go.mod" {
			out[filepath.Dir(a.AbsPath)] = true
		}
	}
	return out
}

// shownDirectiveIDs is how many advisory IDs a collapsed finding's message
// names; metadata vuln_ids lists them all.
const shownDirectiveIDs = 8

// collapseGoDirectiveStdlib folds the stdlib advisories read from a bare go
// line into one info finding per go.mod. The line is a minimum no toolchain
// line pins, so each advisory is not an alert of its own: two example
// modules on `go 1.25` raised about a hundred (#1273). A toolchain line or a
// binary names the release that builds the code, and those advisories stay
// one finding each. The collapsed finding names no single vuln_id, so VEX,
// advisory enrichment and change reports, which work per advisory, pass it
// by; its fingerprint is the module's go line and release, not the advisory
// list, so a newly published advisory does not open a new alert.
func collapseGoDirectiveStdlib(fs *findings.FindingSet) *findings.FindingSet {
	type group struct {
		at   int
		list []findings.Finding
	}
	groups := map[string]*group{}
	all := fs.Findings()
	for i, f := range all {
		if f.RuleID != "VULN-001" || f.Metadata["package"] != "stdlib" || f.Metadata["stdlib_version_source"] != "go_directive" {
			continue
		}
		key := f.Location.FilePath + "\x00" + f.Metadata["version"]
		g := groups[key]
		if g == nil {
			g = &group{at: i}
			groups[key] = g
		}
		g.list = append(g.list, f)
	}
	if len(groups) == 0 {
		return fs
	}
	out := findings.NewFindingSet()
	for i, f := range all {
		if f.RuleID == "VULN-001" && f.Metadata["package"] == "stdlib" && f.Metadata["stdlib_version_source"] == "go_directive" {
			key := f.Location.FilePath + "\x00" + f.Metadata["version"]
			if g := groups[key]; g.at == i {
				out.Add(collapsedDirectiveFinding(g.list))
			}
			continue
		}
		out.Add(f)
	}
	return out
}

func collapsedDirectiveFinding(list []findings.Finding) findings.Finding {
	first := list[0]
	version := first.Metadata["version"]
	var ids, aliases []string
	fixed := ""
	for _, f := range list {
		ids = append(ids, f.Metadata["vuln_id"])
		for _, a := range strings.Split(f.Metadata["aliases"], ",") {
			if a != "" {
				aliases = append(aliases, a)
			}
		}
		if v := f.Metadata["fixed_in"]; v != "" && (fixed == "" || compareGoVersions(v, fixed) > 0) {
			fixed = v
		}
	}
	ids, aliases = dedupStrings(ids), dedupStrings(aliases)
	sort.Strings(ids)
	sort.Strings(aliases)

	meta := map[string]string{
		"ecosystem":             "go",
		"package":               "stdlib",
		"version":               version,
		"stdlib_version_source": "go_directive",
		"vuln_ids":              strings.Join(ids, ","),
		"advisory_count":        strconv.Itoa(len(ids)),
		"collapsed":             "go_directive",
	}
	if len(aliases) > 0 {
		meta["aliases"] = strings.Join(aliases, ",")
	}
	shown := ids
	more := ""
	if len(shown) > shownDirectiveIDs {
		shown = shown[:shownDirectiveIDs]
		more = fmt.Sprintf(" and %d more (metadata vuln_ids)", len(ids)-shownDirectiveIDs)
	}
	noun := "advisories"
	if len(ids) == 1 {
		noun = "advisory"
	}
	msg := fmt.Sprintf("Go standard library %s has %d known %s: %s%s"+
		" [Go %s is go.mod's minimum release and no toolchain line pins one; a newer local toolchain may build it, so this is info]",
		version, len(ids), noun, strings.Join(shown, ", "), more, version)
	if fixed != "" {
		meta["fixed_in"] = fixed
		msg += " [all fixed in Go " + fixed + "]"
		meta["remediation_action"] = "manual"
		meta["remediation_note"] = fmt.Sprintf(
			"the standard library is fixed in Go %s: build with Go %s or later; to require it, add a toolchain line (go get toolchain@go%s). nox fix does not add a toolchain line go.mod does not have", fixed, fixed, fixed)
	}
	return findings.Finding{
		RuleID:      "VULN-001",
		Severity:    findings.SeverityInfo,
		Confidence:  findings.ConfidenceMedium,
		Location:    first.Location,
		Message:     msg,
		Fingerprint: findings.ComputeFingerprint("VULN-001", first.Location, "Go standard library advisories at go.mod's minimum release stdlib@"+version),
		Metadata:    meta,
	}
}
