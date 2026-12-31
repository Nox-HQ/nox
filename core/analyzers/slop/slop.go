// Package slop detects slopsquatting / package-hallucination risk: source-code
// imports that reference an external package which is not declared in any of the
// project's dependency manifests, is not part of the language standard library,
// and is not a first-party/local module.
//
// Such "phantom" imports are the attack surface for slopsquatting — an LLM
// hallucinates a plausible-sounding package name in generated code, a developer
// installs it, and an attacker who pre-registered that name executes code on the
// developer's machine. The check is fully deterministic and offline: it compares
// import roots against embedded standard-library lists and the packages the
// project actually declares. It never contacts a registry.
package slop

import (
	"context"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/nox-hq/nox-core/evidence"
	"github.com/nox-hq/nox-core/slopfeed"
	"github.com/nox-hq/nox/core/discovery"
	"github.com/nox-hq/nox/core/findings"
	"github.com/nox-hq/nox/core/reasoning"
	"github.com/nox-hq/nox/core/rules"
	"github.com/nox-hq/nox/core/srcfile"
)

// Analyzer performs phantom-import detection and, when a predictive feed is
// loaded, high-risk slopsquat-target detection (SLOP-002).
type Analyzer struct {
	// feed is an optional, verified predictive slopsquat blocklist. When nil
	// (the default), the analyzer's behavior is exactly the reactive SLOP-001
	// check and nothing else — no feed means zero behavior change. When set, an
	// imported name that matches a feed entry additionally raises a distinct
	// SLOP-002 predictive finding; the SLOP-001 baseline is never altered.
	feed *slopfeed.Loaded
	// feedKey names the key the feed verified under ("built-in:slopfeed-key-v1",
	// "project:sha256:..."), recorded on SLOP-002 findings. Empty when unknown.
	feedKey string

	// reasoning receives the refutations. Nil until asked for, and every
	// recording call is nil-safe.
	reasoning *reasoning.Store
}

// RecordReasoningTo directs this analyzer's refutations at store.
//
// SLOP-001 fires on an import that resolves to nothing, so every check that
// RESOLVES one is a refutation: it is in the standard library, it is a
// first-party module, it is a private module no registry can hold, it is
// declared in a manifest. Stage accounting reported SLOP as refuting nothing,
// which was true of the ledger and false of the analyzer — and this family
// refutes more often than it reports.
//
// The other `continue`s here are scope: a vendored path, an ecosystem with no
// extractor, a relative specifier. None produced a candidate, so none refutes
// one.
func (a *Analyzer) RecordReasoningTo(store *reasoning.Store) { a.reasoning = store }

// refute files why an import did not become a slopsquat candidate.
func (a *Analyzer) refute(path string, line int, reason string) {
	a.reasoning.Refute(reasoning.Candidate("SLOP-001", path, line, 1),
		evidence.KindStatic, "nox-scan", "slop", reason)
}

// Option configures an Analyzer.
type Option func(*Analyzer)

// WithFeedKey records which key the attached feed verified under.
func WithFeedKey(source string) Option { return func(a *Analyzer) { a.feedKey = source } }

// WithFeed attaches a verified predictive slopsquat blocklist. Passing a nil
// feed is a no-op, so callers can wire it unconditionally.
func WithFeed(f *slopfeed.Loaded) Option {
	return func(a *Analyzer) {
		if f != nil {
			a.feed = f
		}
	}
}

// NewAnalyzer returns a slop analyzer. With no options it is the reactive
// SLOP-001 analyzer; WithFeed adds the predictive SLOP-002 dimension.
func NewAnalyzer(opts ...Option) *Analyzer {
	a := &Analyzer{}
	for _, opt := range opts {
		opt(a)
	}
	return a
}

// Rules returns the rule set for the slopsquatting analyzer.
func (a *Analyzer) Rules() *rules.RuleSet {
	rs := rules.NewRuleSet()
	rs.Add(&rules.Rule{
		ID:          "SLOP-001",
		Version:     "1.0",
		Description: "Imported package is not declared in any dependency manifest (possible hallucinated / slopsquatted package)",
		Severity:    findings.SeverityMedium,
		Confidence:  findings.ConfidenceLow,
		Tags:        []string{"dependency", "supply-chain", "slopsquatting", "ai", "owasp-asi04", "owasp-llm03"},
		Remediation: "This source file imports a package that is not declared in any dependency manifest, is not a standard-library module, and is not a local module. AI code generators frequently hallucinate plausible-but-nonexistent package names; attackers pre-register those names (\"slopsquatting\"). Before installing it, verify the package exists on its registry and is the one you intend. If it is a real dependency, declare it in your manifest; if it is a local module, adjust your import path.",
		References: []string{
			"https://cwe.mitre.org/data/definitions/1357.html",
			"https://genai.owasp.org/llmrisk/llm03-supply-chain/",
		},
		Metadata: map[string]string{"cwe": "CWE-1357"},
	})
	rs.Add(&rules.Rule{
		ID:          "SLOP-002",
		Version:     "1.0",
		Description: "Imported package matches a known high-risk slopsquat target from the predictive blocklist feed",
		Severity:    findings.SeverityHigh,
		Confidence:  findings.ConfidenceMedium,
		Tags:        []string{"dependency", "supply-chain", "slopsquatting", "ai", "predictive", "owasp-asi04", "owasp-llm03"},
		Remediation: "This source file imports a package name that appears on a predictive slopsquat blocklist: a name an LLM is likely to hallucinate that was verified UNREGISTERED (squattable) when the feed was generated. Either the name is a phantom import (a hallucinated dependency you should remove) or — if the package is now installed — it may be a squat an attacker registered after the feed date. Do not install or run it until you confirm, on the official registry, that the package exists, is the one you intend, and is published by a trusted maintainer. Prefer the real upstream package the name imitates.",
		References: []string{
			"https://cwe.mitre.org/data/definitions/1357.html",
			"https://genai.owasp.org/llmrisk/llm03-supply-chain/",
		},
		Metadata: map[string]string{"cwe": "CWE-1357"},
	})
	return rs
}

// predictiveSeverity maps a feed risk tier to a SLOP-002 finding severity. The
// mapping is deliberately one notch below the tier's face value: SLOP-002 is a
// predictive heuristic ("this name is a known squat target"), not proof of
// compromise, so a critical-tier target is reported High, not Critical.
func predictiveSeverity(tier string) findings.Severity {
	switch tier {
	case slopfeed.TierCritical:
		return findings.SeverityHigh
	case slopfeed.TierHigh:
		return findings.SeverityMedium
	default: // medium and anything unexpected
		return findings.SeverityLow
	}
}

// manifestBasenames are the dependency manifests slop reads to learn which
// packages a project declares. Matched case-insensitively against the basename.
func isManifest(base string) bool {
	base = strings.ToLower(base)
	switch base {
	case "package.json", "package-lock.json", "pyproject.toml", "pipfile", "setup.py", "setup.cfg":
		return true
	// Lockfiles carry the transitive closure. They must be listed HERE as well
	// as handled in collectDeclared: this predicate decides which files are
	// read at all, so a parser added there and not here is never reached.
	//
	// That is exactly what happened. The parsers were written, unit-tested
	// against collectDeclared directly, and passed -- while the corpus showed
	// SLOP-001 unchanged at 219 on crewAI with `typing-extensions` sitting in
	// its uv.lock. Two lists that have to agree, and a test that called one of
	// them. TestEveryLockfileParserIsReachable exists so the next one cannot
	// drift the same way.
	case "poetry.lock", "uv.lock", "pdm.lock", "pipfile.lock",
		"pnpm-lock.yaml", "pnpm-lock.yml", "yarn.lock":
		return true
	}
	return base == "requirements.txt" ||
		(strings.HasPrefix(base, "requirements") && strings.HasSuffix(base, ".txt"))
}

// ScanArtifacts detects phantom imports across the discovered source files.
func (a *Analyzer) ScanArtifacts(ctx context.Context, artifacts []discovery.Artifact) (*findings.FindingSet, error) {
	return a.ScanArtifactsInContext(ctx, artifacts, artifacts)
}

// ScanArtifactsInContext reports on the imports of artifacts, judged against
// what the project declares in tree: the manifests, path aliases and
// first-party modules found anywhere in it. The two differ in a scoped scan
// (--changed-since): the diff decides which files are reported on, but the
// manifest declaring an import is usually a file the diff did not touch, and
// reading declarations from the diff alone reported every such import as
// undeclared (PR #1082: flask, beside the requirements.txt naming it).
func (a *Analyzer) ScanArtifactsInContext(ctx context.Context, artifacts, tree []discovery.Artifact) (*findings.FindingSet, error) {
	fs := findings.NewFindingSet()

	// Gather declared packages from manifests and first-party module roots from
	// the source tree before evaluating any import.
	declared := newDeclaredSet()
	aliases := newAliasSet()
	local := make(map[string]struct{})
	pkgDirs := make(map[string]struct{})
	for i := range tree {
		art := tree[i]
		base := filepath.Base(art.Path)
		if isManifest(base) {
			if content, err := os.ReadFile(art.AbsPath); err == nil {
				addDeclared(declared, art.Path, content)
			}
		}
		if !declared.vaadin && isJVMBuild(base) {
			if content, err := os.ReadFile(art.AbsPath); err == nil && declaresVaadin(content) {
				declared.vaadin = true
			}
		}
		if isPathAliasConfig(base) {
			if content, err := os.ReadFile(art.AbsPath); err == nil {
				aliases.add(content)
			}
		}
		if art.Type == discovery.Source {
			for root := range localModuleRoots(art.Path) {
				local[root] = struct{}{}
			}
			if module, ok := strings.CutSuffix(filepath.ToSlash(art.Path), ".py"); ok {
				local[module] = struct{}{}
				local[strings.TrimSuffix(module, "/__init__")] = struct{}{}
			}
			if base == "__init__.py" {
				pkgDirs[filepath.ToSlash(filepath.Dir(art.Path))] = struct{}{}
			}
		}
	}
	for root := range topLevelPackages(pkgDirs) {
		local[root] = struct{}{}
	}

	var files srcfile.Reader
	defer files.Close()
	for i := range artifacts {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		art := artifacts[i]
		if art.Type != discovery.Source || isVendoredPath(art.Path) || (declared.vaadin && isVaadinGenerated(art.Path)) {
			continue
		}
		eco := ecosystemForExt(filepath.Ext(art.Path))
		if eco == "" {
			continue
		}
		content, err := files.Next(art.AbsPath)
		if err != nil {
			continue
		}
		a.scanFile(fs, eco, art.Path, content, declared, local, aliases)
	}
	return fs, nil
}

// scanFile evaluates one source file's imports and adds a SLOP-001 finding for
// each undeclared external package (deduplicated per package within the file).
func (a *Analyzer) scanFile(fs *findings.FindingSet, eco ecosystem, path string, content []byte, declared *declaredSet, local map[string]struct{}, aliases *aliasSet) {
	seen := make(map[string]struct{})
	seenPred := make(map[string]struct{})
	fixture := isTransformFixture(path)
	for _, imp := range extractImports(eco, content) {
		if eco == ecoNPM && aliases.matches(imp.spec) {
			// The project's own tsconfig/jsconfig maps this specifier onto its
			// source tree, so it names first-party code and no registry package
			// is involved.
			a.refute(path, imp.line, "\""+imp.spec+"\" is a path alias declared in this "+
				"project's tsconfig/jsconfig, so it resolves to first-party source, "+
				"not a registry package")
			continue
		}
		pkg, ok := packageName(eco, imp.spec)
		if !ok {
			continue // relative/local specifier
		}
		if fixture {
			a.refute(path, imp.line, "\""+pkg+"\" is imported by a file under __testfixtures__, "+
				"which a codemod test reads as text and runs a transform over; nothing "+
				"resolves or installs its imports")
			continue
		}
		// Some have no other name: `test` alone is a package (#1615).
		if eco == ecoNPM && strings.HasPrefix(strings.TrimSpace(imp.spec), "node:") {
			a.refute(path, imp.line, "\""+imp.spec+"\" asks for a module of Node itself, "+
				"and node: never names a package of a registry")
			continue
		}
		if isStdlib(eco, pkg) {
			a.refute(path, imp.line, "\""+pkg+"\" is in the "+string(eco)+
				" standard library, so it resolves without a registry package")
			continue
		}
		if eco == ecoPyPI {
			if _, isLocal := local[pkg]; isLocal || importsNeighbour(path, pkg, content, local) {
				a.refute(path, imp.line, "\""+pkg+"\" is a first-party module in this "+
					"repository, not a package anybody could squat")
				continue
			}
			// PEP 508 requires a distribution name to start with a letter or
			// digit, so an underscore-led import (_ssl, _typeshed, _pytest,
			// _manylinux) can never resolve to a registry package. It is a
			// private module of CPython or of an installed package, and there
			// is nothing here for a squatter to register.
			if strings.HasPrefix(pkg, "_") {
				a.refute(path, imp.line, "\""+pkg+"\" starts with an underscore, and PEP 508 "+
					"requires a distribution name to start with a letter or digit — no "+
					"registry package can carry this name")
				continue
			}
		}

		// Predictive dimension (additive, opt-in): when a feed is loaded and the
		// imported name matches a high-risk squattable target, raise a distinct
		// SLOP-002 finding. This runs BEFORE the declared-manifest check because
		// a name that is already declared/installed and on the blocklist is the
		// dangerous "you may have installed the squat" case that SLOP-001, which
		// only fires on unresolved imports, cannot catch. With no feed loaded
		// this block is skipped entirely — zero behavior change.
		a.emitPredictive(fs, eco, path, pkg, imp, seenPred)

		if declaredHas(declared, eco, pkg) {
			a.refute(path, imp.line, "\""+pkg+"\" is declared in a dependency manifest, so "+
				"the import resolves to a package this project already depends on")
			continue
		}
		if _, dup := seen[pkg]; dup {
			// Deduplication, not evidence: the second import of the same
			// unresolved package is the same finding. Withheld weighs nothing,
			// which is the only honest weight — the candidate was not wrong.
			a.reasoning.Withheld(reasoning.Candidate("SLOP-001", path, imp.line, 1),
				"nox-scan", "slop",
				"already reported for \""+pkg+"\" elsewhere in this file")
			continue
		}
		seen[pkg] = struct{}{}
		fs.Add(findings.Finding{
			RuleID:     "SLOP-001",
			Severity:   findings.SeverityMedium,
			Confidence: findings.ConfidenceLow,
			Location:   findings.Location{FilePath: path, StartLine: imp.line, EndLine: imp.line},
			Message:    "Imported package \"" + pkg + "\" is not declared in any dependency manifest, standard library, or local module — verify it exists before installing (slopsquatting risk).",
			Metadata: map[string]string{
				"package":   pkg,
				"ecosystem": string(eco),
				"import":    imp.spec,
			},
		})
	}
}

// scriptGuard marks a Python file that is run directly.
var scriptGuard = regexp.MustCompile(`(?m)^if\s+__name__\s*==\s*['"]__main__['"]`)

// importsNeighbour reports whether pkg is a Python module beside the importing
// file, by the paths held in local. Python searches the directory of the script
// it runs first. In a package (a directory with an __init__.py) that holds only
// for a file that is run directly: imported as part of the package, a bare
// import means the installed one. The file itself is no neighbour:
// contrib/socks.py imports the real socks.
func importsNeighbour(path, pkg string, content []byte, local map[string]struct{}) bool {
	dir := filepath.ToSlash(filepath.Dir(path))
	if _, ok := local[dir+"/"+pkg]; !ok || filepath.Base(path) == pkg+".py" {
		return false
	}
	_, inPackage := local[dir+"/__init__"]
	return !inPackage || scriptGuard.Match(content)
}

// emitPredictive raises a SLOP-002 finding when a loaded feed classifies pkg as
// a high-risk slopsquat target. It is a no-op when no feed is loaded, so the
// analyzer's baseline (SLOP-001) output is identical with or without a feed.
// Findings are deduplicated per package within a file.
func (a *Analyzer) emitPredictive(fs *findings.FindingSet, eco ecosystem, path, pkg string, imp importRef, seen map[string]struct{}) {
	if a.feed == nil {
		return
	}
	entry, ok := a.feed.Lookup(string(eco), pkg)
	if !ok {
		return
	}
	if _, dup := seen[pkg]; dup {
		return
	}
	seen[pkg] = struct{}{}
	meta := map[string]string{
		"package":      pkg,
		"ecosystem":    string(eco),
		"import":       imp.spec,
		"tier":         entry.Tier,
		"pattern":      entry.Pattern,
		"neighbor_of":  entry.NeighborOf,
		"verified_at":  entry.VerifiedAt,
		"feed_version": a.feed.Version(),
		"feed_digest":  a.feed.Digest(),
		"cwe":          "CWE-1357",
	}
	if a.feedKey != "" {
		meta["feed_key"] = a.feedKey
	}
	fs.Add(findings.Finding{
		RuleID:     "SLOP-002",
		Severity:   predictiveSeverity(entry.Tier),
		Confidence: findings.ConfidenceMedium,
		Location:   findings.Location{FilePath: path, StartLine: imp.line, EndLine: imp.line},
		Message: "Imported package \"" + pkg + "\" is a known high-risk slopsquat target (" + entry.Tier +
			" tier): a name an LLM is likely to hallucinate that was verified unregistered on " + entry.VerifiedAt +
			". Verify it on the official registry before installing or running it.",
		Metadata: meta,
	})
}

func declaredHas(d *declaredSet, eco ecosystem, pkg string) bool {
	switch eco {
	case ecoNPM:
		return d.hasNPM(pkg) || (d.vaadin && vaadinProvided(pkg))
	case ecoPyPI:
		return d.hasPyPI(pkg)
	}
	return false
}

// localModuleRoots returns the candidate first-party module roots implied by a
// source file's path: the top-level directory segment, a src/-stripped segment,
// and the stem of a top-level file. Python imports whose root matches one of
// these are treated as first-party rather than external.
func localModuleRoots(path string) map[string]struct{} {
	roots := make(map[string]struct{})
	path = filepath.ToSlash(path)
	segs := strings.Split(path, "/")
	if len(segs) == 0 {
		return roots
	}
	first := segs[0]
	if len(segs) == 1 { // top-level file: foo.py → module "foo"
		roots[strings.TrimSuffix(first, filepath.Ext(first))] = struct{}{}
		return roots
	}
	// A directory at the tree root is an importable package root.
	roots[first] = struct{}{}
	// "src layout": src/<pkg>/... → <pkg> is the package root. A monorepo
	// nests one per subproject (certbot-ci/src/certbot_integration_tests), so
	// the src segment may sit at any depth.
	for i := 0; i+1 < len(segs)-1; i++ {
		if segs[i] == "src" || segs[i] == "lib" {
			roots[segs[i+1]] = struct{}{}
		}
	}
	return roots
}

// topLevelPackages returns the names of the Python packages whose directory
// holds an __init__.py and whose parent does not: the importable roots. A
// nested subpackage (myapp/plugins) is reachable only through its parent, so
// admitting it would let `import plugins` pass as first-party.
func topLevelPackages(pkgDirs map[string]struct{}) map[string]struct{} {
	roots := make(map[string]struct{})
	for dir := range pkgDirs {
		if dir == "." || dir == "" {
			continue
		}
		parent := filepath.ToSlash(filepath.Dir(dir))
		if _, nested := pkgDirs[parent]; nested {
			continue
		}
		roots[filepath.Base(dir)] = struct{}{}
	}
	return roots
}

// vendoredSegments are the directory names under which a project carries a
// copy of someone else's code. SLOP-001 asks whether the PROJECT imports a
// package it never declared; the imports inside a vendored library are that
// library's, resolved against its own manifest, which is not here. pipenv
// alone carries pip, urllib3, requests and rich under vendor/ and patched/,
// and every optional import inside them (keyring, socks, OpenSSL) fired.
var vendoredSegments = map[string]struct{}{
	"vendor": {}, "_vendor": {}, "vendored": {}, "patched": {},
	"node_modules": {}, "third_party": {}, "thirdparty": {}, "3rdparty": {},
}

// isTransformFixture reports whether path sits under a __testfixtures__
// directory: jscodeshift's convention for the input/output pairs a codemod test
// reads as text and runs its transform over.
//
// SLOP-001 asks whether the project depends on a package it never declared. A
// fixture's imports are the transform's subject matter, not a dependency, and
// they name fictional packages on purpose — vercel/ai's fixtures import
// `other-pkg` and `not-ai` to prove the codemod leaves foreign imports alone,
// and those were all 33 of its SLOP-001 findings. Only the directory counts: a
// file or directory that merely contains the word is ordinary source.
func isTransformFixture(path string) bool {
	segs := strings.Split(filepath.ToSlash(path), "/")
	for _, seg := range segs[:len(segs)-1] {
		if seg == "__testfixtures__" {
			return true
		}
	}
	return false
}

// isVendoredPath reports whether any directory segment of path names a
// vendored tree.
func isVendoredPath(path string) bool {
	segs := strings.Split(filepath.ToSlash(path), "/")
	for _, seg := range segs[:len(segs)-1] {
		if _, ok := vendoredSegments[strings.ToLower(seg)]; ok {
			return true
		}
	}
	return false
}
