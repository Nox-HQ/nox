// Package deps implements dependency manifest scanning and OSV lookup.
//
// The analyzer parses lockfiles from multiple ecosystems (Go, npm, PyPI,
// RubyGems, Cargo, Maven, Gradle, NuGet), builds a PackageInventory, and
// produces a FindingSet for any known vulnerabilities. Lockfile format
// detection is driven by the filename so callers can feed arbitrary paths
// without configuration.
package deps

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/nox-hq/nox-core/degrade"
	"github.com/nox-hq/nox-core/vulnsource"
	osvsource "github.com/nox-hq/nox-core/vulnsource/osv"
	"github.com/nox-hq/nox/core/applicability"
	"github.com/nox-hq/nox/core/callgraph"
	"github.com/nox-hq/nox/core/capability"
	"github.com/nox-hq/nox/core/discovery"
	"github.com/nox-hq/nox/core/findings"
	"github.com/nox-hq/nox/core/fix"
	"github.com/nox-hq/nox/core/image"
	"github.com/nox-hq/nox/core/pypipin"
	"github.com/nox-hq/nox/core/reach"
	"github.com/nox-hq/nox/core/rules"
)

// redundantLockfiles names files that carry no dependency information nox
// cannot already get from a file it does parse. Only these are exempt from
// degradation reporting when they go unparsed.
//
// go.sum is the sole member: it hashes the whole module graph, while go.mod
// carries the versions Minimal Version Selection actually chose, so parsing
// go.mod loses nothing. Do not add a lockfile here merely because nox lacks a
// parser for it — that is exactly the blind spot this list exists to avoid
// hiding.
var redundantLockfiles = map[string]bool{
	"go.sum": true,
}

// knownUnparsed names lockfiles nox classifies but cannot yet parse.
//
// Empty, and meant to stay that way: every lockfile discovery classifies now
// has a parser. Unlike redundantLockfiles, an entry here is a real blind spot —
// a project using that ecosystem gets no dependency inventory and no
// vulnerability matching. Entries are permitted only so the gap is a recorded,
// testable decision rather than an accident, and each still produces a
// degradation at scan time so operators are told. Writing a parser and removing
// the entry is the fix; the entry is not the fix. The coverage invariant is
// enforced by the deps package tests.
var knownUnparsed = map[string]string{}

// isRedundantLockfile reports whether an unparsed lockfile is safe to ignore
// silently. Only genuine redundancy qualifies — a missing parser does not,
// because the operator needs to know their dependencies went unscanned.
func isRedundantLockfile(path string) bool {
	return redundantLockfiles[filepath.Base(path)]
}

// ErrUnsupportedLockfile marks a file whose name matches no known lockfile
// parser. It is deliberately distinguishable from a parse failure: the former
// means nox never intended to read the file, the latter means it tried and
// failed, which leaves a real blind spot worth reporting.
var ErrUnsupportedLockfile = errors.New("unsupported lockfile type")

// Package represents a single dependency extracted from a lockfile.
type Package struct {
	Name      string
	Version   string
	Ecosystem string // "npm", "go", "pypi", "rubygems", "cargo", "maven", "gradle", "nuget"
	License   string // SPDX identifier (e.g., "MIT", "Apache-2.0", "GPL-3.0")
	// Spec is the declared version range when Version is its lower bound rather
	// than a resolved or pinned version. Empty for lockfile entries and exact
	// pins. A finding against such a package says so.
	Spec string
	// Origin says where the package was read from when that changes what can
	// be said about it. Empty for manifests and lockfiles; OriginGoBinary for a
	// module embedded in a compiled Go executable, whose link set is not the
	// source tree's.
	Origin string
}

// OriginGoBinary marks a package read from a Go executable's build info.
const OriginGoBinary = "go-binary"

// OriginImage marks software read from inside a container base image
// (core/image). Like a binary's modules, it is not what this source tree
// links, so the tree's link set and call graph do not judge it.
const OriginImage = "image"

// fromArtifact reports whether a package was read from a built artifact (a
// binary or an image) rather than from this tree's manifests.
func fromArtifact(p Package) bool { return p.Origin == OriginGoBinary || p.Origin == OriginImage }

// ImageReader reads what a digest-pinned container image has installed.
// *image.Client is the implementation.
type ImageReader interface {
	Contents(ctx context.Context, name, digest string) (image.Contents, error)
}

// WithImages turns on reading digest-pinned base images named in
// Dockerfiles. Off by default: it fetches image layers.
func WithImages(r ImageReader) AnalyzerOption {
	return func(a *Analyzer) { a.images = r }
}

// Vulnerability describes a known security issue for a package.
type Vulnerability struct {
	ID               string
	Summary          string
	Severity         findings.Severity
	AffectedVersions string
	Aliases          []string
	Details          string
}

// PackageInventory is a thread-safe, ordered collection of discovered packages.
type PackageInventory struct {
	mu    sync.Mutex
	pkgs  []Package
	vulns map[int][]Vulnerability
	// facts holds what is known about whether a package ships and is used;
	// see facts.go.
	facts map[int]PackageFacts
	// pomsRequested counts the Maven parent and BOM coordinates sent to the
	// POM source, so the scan can say what left the machine.
	pomsRequested int
	// goFetchedVia is where the go command was allowed to fetch modules from
	// to enumerate the build; imageHosts is every host asked for a base
	// image. Both are empty when the caches answered.
	goFetchedVia []string
	imageHosts   []string
}

// GoModulesFetchedVia is where the go command was allowed to fetch modules
// from when it enumerated the packages the build links: each GOPROXY entry as
// scheme and host, and "direct" for the modules' own source hosts. Empty when
// the module cache answered, and on a scan that makes no lookups.
func (pi *PackageInventory) GoModulesFetchedVia() []string {
	pi.mu.Lock()
	defer pi.mu.Unlock()
	return append([]string(nil), pi.goFetchedVia...)
}

// ImageHostsContacted is every host the scan asked for a base image's
// manifest, layers or pull token, sorted. Empty when every blob came from the
// cache, and on a scan that makes no lookups.
func (pi *PackageInventory) ImageHostsContacted() []string {
	pi.mu.Lock()
	defer pi.mu.Unlock()
	return append([]string(nil), pi.imageHosts...)
}

// MavenPOMsRequested is how many published Maven POM coordinates the scan asked
// its POM source for. Zero on an offline scan.
func (pi *PackageInventory) MavenPOMsRequested() int {
	pi.mu.Lock()
	defer pi.mu.Unlock()
	return pi.pomsRequested
}

// Add appends a package to the inventory.
func (pi *PackageInventory) Add(p Package) {
	pi.mu.Lock()
	defer pi.mu.Unlock()
	pi.pkgs = append(pi.pkgs, p)
}

// Packages returns all packages in the inventory. The caller must not modify
// the returned slice.
func (pi *PackageInventory) Packages() []Package {
	pi.mu.Lock()
	defer pi.mu.Unlock()
	out := make([]Package, len(pi.pkgs))
	copy(out, pi.pkgs)
	return out
}

// ByEcosystem returns only the packages matching the given ecosystem string.
func (pi *PackageInventory) ByEcosystem(eco string) []Package {
	pi.mu.Lock()
	defer pi.mu.Unlock()
	var result []Package
	for _, p := range pi.pkgs {
		if p.Ecosystem == eco {
			result = append(result, p)
		}
	}
	return result
}

// SetLicense updates the license for the package at the given index.
func (pi *PackageInventory) SetLicense(pkgIdx int, license string) {
	pi.mu.Lock()
	defer pi.mu.Unlock()
	if pkgIdx >= 0 && pkgIdx < len(pi.pkgs) && pi.pkgs[pkgIdx].License == "" {
		pi.pkgs[pkgIdx].License = license
	}
}

// SetVulnerabilities stores vulnerability data for the package at the given index.
func (pi *PackageInventory) SetVulnerabilities(pkgIdx int, vulns []Vulnerability) {
	pi.mu.Lock()
	defer pi.mu.Unlock()
	if pi.vulns == nil {
		pi.vulns = make(map[int][]Vulnerability)
	}
	pi.vulns[pkgIdx] = vulns
}

// Vulnerabilities returns the vulnerability data for the package at the given index.
func (pi *PackageInventory) Vulnerabilities(pkgIdx int) []Vulnerability {
	pi.mu.Lock()
	defer pi.mu.Unlock()
	if pi.vulns == nil {
		return nil
	}
	return pi.vulns[pkgIdx]
}

// AllVulnerabilities returns vulnerability data for all packages, keyed by index.
func (pi *PackageInventory) AllVulnerabilities() map[int][]Vulnerability {
	pi.mu.Lock()
	defer pi.mu.Unlock()
	if pi.vulns == nil {
		return nil
	}
	out := make(map[int][]Vulnerability, len(pi.vulns))
	for k, v := range pi.vulns {
		out[k] = v
	}
	return out
}

// LicensePolicy defines which dependency licenses are allowed or denied.
type LicensePolicy struct {
	Deny  []string
	Allow []string
}

// AnalyzerOption configures the dependency Analyzer.
type AnalyzerOption func(*Analyzer)

// WithOSVDisabled disables OSV.dev vulnerability lookups. Use this for
// offline scans or deterministic testing.
func WithOSVDisabled() AnalyzerOption {
	return func(a *Analyzer) { a.osvEnabled = false }
}

// WithHTTPClient sets a custom HTTP client for OSV API requests.
func WithHTTPClient(c *http.Client) AnalyzerOption {
	return func(a *Analyzer) { a.httpClient = c }
}

// WithOSVBaseURL overrides the default OSV API base URL. It has no effect when
// WithSource supplies an explicit source, which brings its own endpoint.
func WithOSVBaseURL(url string) AnalyzerOption {
	return func(a *Analyzer) { a.OSVBaseURL = url }
}

// WithAdvisoryCache gives the default OSV source a cache for advisory
// documents. It has no effect when WithSource supplies an explicit source,
// which brings its own caching arrangement.
//
// It lives here rather than being wired at the call site so the cache is
// applied to whatever endpoint OSVBaseURL names at scan time, instead of a
// second construction site having to remember to read that field.
func WithAdvisoryCache(c osvsource.AdvisoryCache) AnalyzerOption {
	return func(a *Analyzer) { a.advisoryCache = c }
}

// WithSource replaces the vulnerability source the analyzer queries. Without
// one the analyzer builds an OSV.dev source from OSVBaseURL and the configured
// HTTP client, which is the behaviour every existing caller gets.
//
// This is the seam a richer source plugs into. Anything it returns still passes
// through the same severity mapping, fix selection, and reachability scoping as
// an OSV record, so a source cannot quietly acquire different treatment by
// being a different source.
func WithSource(s vulnsource.Source) AnalyzerOption {
	return func(a *Analyzer) { a.source = s }
}

// WithLicensePolicy sets the license compliance policy for the analyzer.
// When set, the analyzer will detect licenses from manifest files and
// evaluate them against the policy, producing findings for violations.
func WithLicensePolicy(policy LicensePolicy) AnalyzerOption {
	return func(a *Analyzer) { a.licensePolicy = &policy }
}

// Analyzer scans lockfile artifacts, extracts dependency information, and
// queries the OSV database for known vulnerabilities.
type Analyzer struct {
	// OSVBaseURL is the base URL for the OSV vulnerability database API. It is
	// used to build the default source; an explicit source set by WithSource
	// ignores it.
	OSVBaseURL    string
	httpClient    *http.Client
	osvEnabled    bool
	licensePolicy *LicensePolicy

	// source resolves packages to known vulnerabilities. Nil means "build the
	// default OSV source at scan time" — deferred rather than built in
	// NewAnalyzer because OSVBaseURL is exported and callers set it directly.
	source vulnsource.Source

	// advisoryCache is applied to the default OSV source when one is built.
	advisoryCache osvsource.AdvisoryCache

	// pomSource fetches Maven parents and BOMs the repository does not
	// contain (maven_remote.go). Nil on an offline scan.
	pomSource POMSource

	// degradations collects the checks this analyzer could not complete. It is
	// optional: a nil collector discards records, so library callers that do
	// not supply one behave exactly as before.
	degradations *degrade.Degradations

	// images reads base images' installed software; nil leaves them unread.
	images ImageReader
}

// WithDegradations gives the analyzer a collector to report incomplete checks
// to. Without one, a failed OSV lookup or an unparseable lockfile is
// indistinguishable from a clean result.
func WithDegradations(d *degrade.Degradations) AnalyzerOption {
	return func(a *Analyzer) { a.degradations = d }
}

// NewAnalyzer returns an Analyzer with the default OSV API endpoint.
func NewAnalyzer(opts ...AnalyzerOption) *Analyzer {
	a := &Analyzer{
		OSVBaseURL: "https://api.osv.dev",
		httpClient: &http.Client{Timeout: 30 * time.Second},
		osvEnabled: true,
	}
	for _, opt := range opts {
		opt(a)
	}
	return a
}

// vulnSource returns the configured source, or an OSV.dev source built from the
// analyzer's current endpoint and HTTP client.
func (a *Analyzer) vulnSource() vulnsource.Source {
	if a.source != nil {
		return a.source
	}
	return osvsource.New(a.OSVBaseURL, a.httpClient, a.degradations).
		WithCache(a.advisoryCache)
}

// Rules returns the rule set for the dependency vulnerability analyzer.
func (a *Analyzer) Rules() *rules.RuleSet {
	rs := rules.NewRuleSet()
	rs.Add(&rules.Rule{
		ID:          "VULN-001",
		Version:     "1.0",
		Description: "Known vulnerability in dependency",
		Severity:    findings.SeverityHigh,
		Confidence:  findings.ConfidenceHigh,
		Tags:        []string{"dependency", "vulnerability", "sca"},
		Remediation: "Check the advisory for the minimum fixed version. Update the dependency in your package manager (Go: go get -u <module>@<fixed-version>, npm: npm install <package>@<fixed-version>, pip: pip install <package>>=<fixed-version>). Run your test suite to verify compatibility. If a major version bump is required, review the changelog for breaking changes. Update lockfiles (go mod tidy / npm install / pip freeze).",
		References:  []string{"https://osv.dev"},
		Metadata:    map[string]string{"cwe": "CWE-1395"},
	})
	rs.Add(&rules.Rule{
		ID:          "VULN-002",
		Version:     "1.0",
		Description: "Typosquatting: package name suspiciously similar to popular package",
		Severity:    findings.SeverityMedium,
		Confidence:  findings.ConfidenceLow,
		Tags:        []string{"dependency", "typosquatting", "supply-chain"},
		Remediation: "Verify the package name is correct. The name is suspiciously similar to a popular package, which may indicate a typosquatting attack.",
		References:  []string{"https://snyk.io/blog/typosquatting-attacks/"},
		Metadata:    map[string]string{"cwe": "CWE-1357"},
	})
	rs.Add(&rules.Rule{
		ID:          "VULN-003",
		Version:     "1.0",
		Description: "Known malicious package detected",
		Severity:    findings.SeverityCritical,
		Confidence:  findings.ConfidenceHigh,
		Tags:        []string{"dependency", "malicious", "supply-chain"},
		Remediation: "Remove this package immediately. It has been identified as malicious and may contain backdoors, data exfiltration, or other harmful code.",
		References:  []string{"https://osv.dev"},
		Metadata:    map[string]string{"cwe": "CWE-506"},
	})
	rs.Add(&rules.Rule{
		ID:          "LIC-001",
		Version:     "1.0",
		Description: "Dependency uses a restricted license",
		Severity:    findings.SeverityHigh,
		Confidence:  findings.ConfidenceHigh,
		Tags:        []string{"dependency", "license", "compliance"},
		Remediation: "Identify the exact license restriction (copyleft, non-commercial, etc.). Search for alternative packages with permissive licenses (MIT, Apache-2.0, BSD-2-Clause, BSD-3-Clause, ISC). If no alternative exists, consult legal counsel for compliance. Document the decision in your project's NOTICE or LICENSE-THIRD-PARTY file. Use license-checker or go-licenses to audit transitive dependencies.",
		References:  []string{"https://spdx.org/licenses/"},
		Metadata:    map[string]string{"cwe": "CWE-1357"},
	})
	rs.Add(&rules.Rule{
		ID:          "CONT-001",
		Version:     "1.0",
		Description: "Container base image pinned to a mutable tag, not a digest",
		Severity:    findings.SeverityMedium,
		Confidence:  findings.ConfidenceHigh,
		Tags:        []string{"container", "supply-chain", "pinning"},
		Remediation: "Pin the base image to a specific digest (e.g., FROM ubuntu@sha256:abc123) to ensure reproducible builds.",
		References:  []string{"https://docs.docker.com/develop/develop-images/dockerfile_best-practices/"},
		Metadata:    map[string]string{"cwe": "CWE-829"},
	})
	rs.Add(&rules.Rule{
		ID:          "CONT-002",
		Version:     "1.1",
		Description: "Container base image uses 'latest' tag or no tag",
		Severity:    findings.SeverityHigh,
		Confidence:  findings.ConfidenceHigh,
		Tags:        []string{"container", "supply-chain", "pinning"},
		Remediation: "Specify an explicit version tag for the base image instead of relying on 'latest' (e.g., FROM node:18-alpine).",
		References:  []string{"https://docs.docker.com/develop/develop-images/dockerfile_best-practices/"},
		Metadata:    map[string]string{"cwe": "CWE-829"},
		// IAC-002 ("Dockerfile uses unpinned base image (latest or no tag)")
		// reported this condition from the IaC analyzer, by matching the FROM
		// line with a regex. Container base-image semantics belong here: this
		// analyzer PARSES the Dockerfile, which is what lets it know that
		// `scratch` is not an image, that `FROM certbot` may name a build stage
		// rather than a registry reference, and what the SBOM component is.
		//
		// Measured before the retirement, on identical file scopes — isDockerfile
		// covers exactly IAC-002's {Dockerfile, Dockerfile.*, *.dockerfile} — the
		// two agreed on 6 findings and each had ONE false positive the other did
		// not, both since fixed (#649).
		//
		// The frozen pattern is IAC-002's as it stood at retirement, so a waiver
		// written against that ID reproduces its fingerprint and keeps matching.
		// Attaching that alias to a finding this analyzer BUILDS rather than
		// matches is what core.attachRetiredIdentities exists for; before it,
		// this retirement would have silently un-waived every accepted IAC-002.
		Retires: []rules.RetiredRule{
			{ID: "IAC-002", Pattern: `(?im)^[ \t]*FROM\s+(?:--platform=\S+\s+)?(?:[a-zA-Z0-9._/-]+\s*$|\S+:latest\b)`},
		},
	})
	return rs
}

// isInstalledDependencyPath reports whether path sits inside an installed
// dependency tree: a node_modules directory below the scan root.
//
// A lockfile there (combined-stream publishes a yarn.lock) is that package's
// own development pin, not a statement of what this project resolved; the
// project's own lockfile already names every installed package. Reading it as a
// project manifest attributed a dependency's advisories to the user, and made
// them appear whenever a package manager had just populated the directory. Only
// manifests are exempt: the directory is still scanned for secrets and code.
func pathDir(p string) string { return filepath.ToSlash(filepath.Dir(p)) }

func isInstalledDependencyPath(path string) bool {
	for _, seg := range strings.Split(filepath.ToSlash(path), "/") {
		if seg == "node_modules" {
			return true
		}
	}
	return false
}

// supportedLockfiles maps well-known lockfile basenames to their parser
// functions.
var supportedLockfiles = map[string]func([]byte) ([]Package, error){
	// Go resolves from go.mod, deliberately NOT go.sum: go.sum hashes the
	// entire module graph, so it yields versions the build never selects
	// (~99% false positives in practice). See parseGoMod.
	"go.mod":             parseGoMod,
	"package-lock.json":  parsePackageLockJSON,
	"requirements.txt":   parseRequirementsTxt,
	"Gemfile.lock":       parseGemfileLock,
	"Cargo.lock":         parseCargoLock,
	"pom.xml":            parsePomXML,
	"build.gradle":       parseBuildGradle,
	"build.gradle.kts":   parseBuildGradle,
	"yarn.lock":          parseYarnLock,
	"pnpm-lock.yaml":     parsePnpmLock,
	"poetry.lock":        parsePoetryLock,
	"Pipfile.lock":       parsePipfileLock,
	"uv.lock":            parseUvLock,
	"pubspec.lock":       parsePubspecLock,
	"packages.lock.json": parseNuGetPackagesLock,
	"composer.lock":      parseComposerLock,
	"bom.json":           parseCycloneDXContent,
	"sbom.json":          parseSPDXContent,
	"Package.resolved":   parsePackageResolved,
	"mix.lock":           parseMixLock,
	"gradle.lockfile":    parseGradleLockfile,
	"Podfile.lock":       parsePodfileLock,
	"conan.lock":         parseConanLock,
}

// ParseLockfile detects the lockfile format from its filename and delegates
// to the appropriate parser. It returns an error if the filename is not
// recognised as a supported lockfile type.
func (a *Analyzer) ParseLockfile(path string, content []byte) ([]Package, error) {
	base := filepath.Base(path)
	parser, ok := supportedLockfiles[base]
	if !ok {
		return nil, fmt.Errorf("%w: %s", ErrUnsupportedLockfile, base)
	}
	return parser(content)
}

// ScanArtifacts processes the provided artifacts, filters for Lockfile types,
// parses each one, queries OSV for known vulnerabilities, and returns a
// PackageInventory plus a FindingSet with vulnerability findings.
func (a *Analyzer) ScanArtifacts(ctx context.Context, artifacts []discovery.Artifact) (*PackageInventory, *findings.FindingSet, error) {
	inventory := &PackageInventory{}
	fs := findings.NewFindingSet()

	// Track which lockfile each package came from for finding locations.
	type pkgSource struct {
		lockfilePath string
		// line and image locate software read from a base image at the FROM
		// line that names it; image is "name@digest".
		line  int
		image string
		// buildStage names the Dockerfile stage the image belongs to when that
		// stage does not reach the final image (buildOnlyStages); "" otherwise.
		buildStage string
		// pin is the Dockerfile's pinned install that set an image
		// package's version, and changedBy the later steps that can change
		// it unseen (nox-hq/nox#1305). floor is the `apk add` version
		// constraint that sets the lowest version the stage can hold
		// (nox-hq/nox#1477).
		pin       *imagePin
		floor     *apkFloor
		changedBy []aptBlind
		// absDir is the lockfile's directory on disk, where the manifest
		// beside it is read. Empty for sources without one.
		absDir string
	}
	var npmProj npmProjects
	var sources []pkgSource

	// Module root of the Go module under scan, used to enumerate the packages
	// the build actually links so advisories can be scoped by import path.
	var goModDir string
	// What decides whether an unimported package is still used (usedby.go),
	// and the Go link set, enumerated only when advisories are looked up.
	var (
		use           useEvidence
		goMods        int
		linkedGoPkgs  map[string]struct{}
		linkedGoKnown bool
	)

	// Source files whose imports can answer applicability for the ecosystems
	// the toolchain cannot. Paths only: nothing is read unless a finding asks.
	srcImports := &sourceImports{}
	for _, art := range artifacts {
		if art.Type == discovery.Source {
			srcImports.add(art.AbsPath, art.Path)
		}
	}

	locks := newManifestDedupe()

	// Every pom.xml is indexed before any is read, so a module's versions can
	// come from a parent or BOM elsewhere in the repository. See maven.go.
	poms := newMavenIndex()
	for _, art := range artifacts {
		if art.Type == discovery.Lockfile && filepath.Base(art.Path) == "pom.xml" && !isInstalledDependencyPath(art.Path) {
			if content, err := os.ReadFile(art.AbsPath); err == nil {
				poms.add(filepath.ToSlash(art.Path), content)
			}
		}
	}
	mavenFetched := poms.fetchRemote(ctx, a.pomSource)
	inventory.pomsRequested = mavenFetched.requested
	var mavenUnresolved []unresolvedMaven

	// A gradle.lockfile pins every version its project resolves, so a
	// versionless declaration in a build file it governs is not a gap.
	var gradleLockDirs []string
	for _, art := range artifacts {
		if art.Type == discovery.Lockfile && filepath.Base(art.Path) == "gradle.lockfile" {
			gradleLockDirs = append(gradleLockDirs, pathDir(art.Path))
		}
	}
	var gradleUnresolved []unresolvedGradle

	for _, art := range artifacts {
		if art.Type != discovery.Lockfile || isInstalledDependencyPath(art.Path) {
			continue
		}

		content, err := os.ReadFile(art.AbsPath)
		if err != nil {
			return nil, nil, fmt.Errorf("reading lockfile %s: %w", art.Path, err)
		}
		lockEco := lockfileEcosystems[filepath.Base(art.Path)]
		if lockEco != "" {
			// Recorded before parsing so a lockfile that fails to parse still
			// counts as present; see manifestDedupe.record.
			locks.record(lockEco, pathDir(art.Path), nil)
		}

		var pkgs []Package
		switch filepath.Base(art.AbsPath) {
		case "go.mod":
			goModDir = filepath.Dir(art.AbsPath)
			// Go needs both files: go.mod for the selected versions, go.sum to
			// recover transitives that module graph pruning left unnamed. A
			// missing or unreadable go.sum is fine — go.mod alone still resolves.
			goSum, _ := os.ReadFile(filepath.Join(filepath.Dir(art.AbsPath), "go.sum"))
			pkgs, err = resolveGoPackages(content, goSum)
			goMods++
			if use.goIndirect == nil {
				use.goIndirect = map[string]bool{}
			}
			for _, m := range goModIndirect(content) {
				use.goIndirect[m] = true
			}
			// The standard library at the release go.mod builds with (#1270).
			// Added here, located at its directive, rather than by
			// resolveGoPackages, whose result is the module graph.
			if std, line, ok := goModStdlib(content); ok && err == nil &&
				(std.Origin != OriginGoDirective || buildsProgram(filepath.Dir(art.AbsPath), artifacts, goModDirs(artifacts))) {
				inventory.Add(std)
				sources = append(sources, pkgSource{lockfilePath: art.Path, absDir: filepath.Dir(art.AbsPath), line: line})
			}
		case "pom.xml":
			var unresolved []unresolvedMaven
			pkgs, unresolved, err = poms.packages(filepath.ToSlash(art.Path))
			mavenUnresolved = append(mavenUnresolved, unresolved...)
		case "build.gradle", "build.gradle.kts":
			var props map[string]string
			if b, perr := os.ReadFile(filepath.Join(filepath.Dir(art.AbsPath), "gradle.properties")); perr == nil {
				props = parseGradleProperties(b)
			}
			var b gradleBuild
			b, err = parseGradleBuild(content, props)
			pkgs = b.pkgs
			if len(b.unresolved) > 0 && !governedBy(gradleLockDirs, pathDir(art.Path)) {
				gradleUnresolved = append(gradleUnresolved,
					unresolvedGradle{path: filepath.ToSlash(art.Path), names: b.unresolved, springBoot: b.springBoot})
			}
		default:
			pkgs, err = a.ParseLockfile(art.AbsPath, content)
			if filepath.Base(art.AbsPath) == "requirements.txt" {
				// A requirements file is what the project asks for, not a
				// resolved graph: its names are declared.
				for _, p := range pkgs {
					use.declare("pypi", p.Name)
				}
			}
		}
		if err != nil {
			// Two different situations reach here, and conflating them is how
			// yarn, pnpm, poetry and gradle projects came to get a silently
			// empty dependency scan.
			//
			// A file whose contents are redundant with one we DO parse (go.sum
			// against go.mod) is genuinely nothing to report; saying so on every
			// Go repository would train operators to ignore this channel.
			//
			// Anything else — a lockfile nox recognises well enough to classify
			// but has no parser for, or one that failed to parse — is a real
			// blind spot. Every dependency it declares is absent from
			// vulnerability matching, and the operator has no way to know.
			if !isRedundantLockfile(art.Path) {
				a.degradations.Add(degrade.Lockfile,
					fmt.Sprintf("%s was not parsed: %v", art.Path, err),
					"dependencies declared in this file were NOT scanned for vulnerabilities")
			}
			continue
		}

		if lockEco != "" {
			locks.record(lockEco, pathDir(art.Path), pkgs)
		}
		for _, p := range pkgs {
			inventory.Add(p)
			sources = append(sources, pkgSource{lockfilePath: art.Path, absDir: filepath.Dir(art.AbsPath)})
		}
	}

	// Compiled Go executables, read from the build info they embed. Only
	// files nothing else claimed are probed; see gobinary.go.
	for _, art := range artifacts {
		if art.Type != discovery.Unknown {
			continue
		}
		bin, err := readGoBinary(art.AbsPath, art.Size)
		if err != nil {
			continue
		}
		for _, p := range bin.packages {
			inventory.Add(p)
			sources = append(sources, pkgSource{lockfilePath: art.Path})
		}
		if len(bin.localReplaces) > 0 {
			a.degradations.Add(degrade.Lockfile,
				fmt.Sprintf("%s links modules replaced by a local directory: %s", art.Path, strings.Join(bin.localReplaces, ", ")),
				"the binary records no version for them, so they were NOT checked for vulnerabilities")
		}
	}

	if len(gradleUnresolved) > 0 {
		detail, impact := gradleDegradation(gradleUnresolved)
		a.degradations.Add(degrade.Lockfile, detail, impact)
	}
	if len(mavenUnresolved) > 0 {
		detail, impact := mavenDegradation(mavenUnresolved, mavenFetched)
		a.degradations.Add(degrade.Lockfile, detail, impact)
	}

	// A manifest declares dependencies even when no lockfile resolves them, which
	// is the usual shape of a project an AI assistant just generated. Reading
	// only lockfiles reported such a project as having none. See readManifests.
	for _, m := range a.readManifests(artifacts, locks, &use) {
		for _, p := range m.Pkgs {
			inventory.Add(p)
			sources = append(sources, pkgSource{lockfilePath: m.Path})
		}
	}

	// Scan Dockerfiles for base image references and container findings.
	for _, art := range artifacts {
		if art.Type != discovery.Container && !isDockerfile(art.Path) {
			continue
		}
		if !isDockerfile(art.Path) {
			continue
		}

		// Same class of blind spot as an unparsed lockfile: without the base
		// image nox has no container inventory and no base-image findings for
		// this file, and reported success either way.
		content, err := readDockerfile(art.AbsPath)
		if err != nil {
			a.degradations.Add(degrade.Lockfile,
				fmt.Sprintf("%s could not be read: %v", art.Path, err),
				"base images declared in this Dockerfile were NOT inventoried or scanned")
			continue
		}

		images, err := ParseDockerfile(content)
		if err != nil {
			a.degradations.Add(degrade.Lockfile,
				fmt.Sprintf("%s could not be parsed: %v", art.Path, err),
				"base images declared in this Dockerfile were NOT inventoried or scanned")
			continue
		}

		// A heredoc that never ends is read as instructions, not swallowed:
		// what the Dockerfile builds after it is a guess either way.
		if _, open := readDockerfileInstructions(content); len(open) > 0 {
			h := open[0]
			a.degradations.Add(degrade.Lockfile,
				fmt.Sprintf("%s: the heredoc opened at line %d (<<%s) has no %s line", art.Path, h.line, h.delimiter, h.delimiter),
				"the lines after it were read as instructions; if they are its body, its images and RUN steps may be misread")
		}

		// Determine line numbers for each FROM instruction for precise locations.
		fromLines := dockerfileFromLines(content)
		buildOnly := buildOnlyStages(content)
		steps := packageSteps(content, filepath.Dir(art.AbsPath))

		for i, img := range images {
			line := 1
			if i < len(fromLines) {
				line = fromLines[i]
			}
			var inside []imagePkg
			if a.images != nil {
				var read bool
				var st stageSteps
				if i < len(steps) {
					st = steps[i]
				}
				inside, read = a.readImage(ctx, art.Path, img, st)
				if read {
					// Checked through what it holds: not an unqueryable
					// "docker" package any more.
					img.Origin = OriginImage
				}
			}
			inventory.Add(img)
			sources = append(sources, pkgSource{lockfilePath: art.Path})
			for _, p := range inside {
				inventory.Add(p.Package)
				stage := stageAt(buildOnly, i)
				at := line
				if p.pin != nil {
					// The version is the pin's, so the finding is where the
					// pin is written: that is the line to change.
					at = p.pin.line
				}
				sources = append(sources, pkgSource{lockfilePath: art.Path, line: at, image: img.Name + "@" + img.Version, buildStage: stage,
					pin: p.pin, floor: p.floor, changedBy: p.changedBy})
				if stage != "" {
					inventory.SetFacts(len(sources)-1, PackageFacts{BuildStage: stage})
				}
			}

			// CONT-002: image uses "latest" tag (explicit or implicit).
			if imageUsesLatestTag(img.Version) {
				fs.Add(findings.Finding{
					RuleID:     "CONT-002",
					Severity:   findings.SeverityHigh,
					Confidence: findings.ConfidenceHigh,
					Location: findings.Location{
						FilePath:  art.Path,
						StartLine: line,
					},
					Message: fmt.Sprintf("Container base image %s uses 'latest' tag or no tag", img.Name),
					Metadata: map[string]string{
						"image":     img.Name,
						"version":   img.Version,
						"ecosystem": "docker",
					},
				})
			}

			// CONT-001: image pinned to a TAG but not to a digest.
			//
			// The `latest` exclusion is what makes this a distinct proposition
			// rather than a superset of CONT-002. Both are real and they are not
			// the same advice:
			//
			//	FROM ubuntu              no version at all      CONT-002
			//	FROM ubuntu:22.04        a version, but mutable CONT-001
			//	FROM ubuntu@sha256:…     immutable              neither
			//
			// Without the exclusion every CONT-002 finding was also a CONT-001
			// finding, so `FROM ubuntu` reported one line twice and the second
			// report added nothing an operator could act on that the first did
			// not already say more urgently.
			if !imageIsPinnedToDigest(img.Version) && !imageUsesLatestTag(img.Version) {
				fs.Add(findings.Finding{
					RuleID:     "CONT-001",
					Severity:   findings.SeverityMedium,
					Confidence: findings.ConfidenceHigh,
					Location: findings.Location{
						FilePath:  art.Path,
						StartLine: line,
					},
					Message: fmt.Sprintf("Container base image %s:%s is pinned to a tag, which is mutable; a digest is not", img.Name, img.Version),
					Metadata: map[string]string{
						"image":     img.Name,
						"version":   img.Version,
						"ecosystem": "docker",
					},
				})
			}
		}
	}

	// Detect licenses from manifest files alongside lockfiles.
	// This is best-effort: failures are silently ignored.
	for _, art := range artifacts {
		if art.Type != discovery.Lockfile || isInstalledDependencyPath(art.Path) {
			continue
		}
		basePath := filepath.Dir(art.AbsPath)
		DetectLicenses(basePath, inventory)
	}

	// Evaluate license policy if configured.
	if a.licensePolicy != nil {
		licFindings := CheckLicenses(inventory, a.licensePolicy.Deny, a.licensePolicy.Allow)
		for i := range licFindings {
			fs.Add(licFindings[i])
		}
	}

	// Malicious package detection: check for known malicious packages and
	// typosquatting before making any network calls. This runs entirely
	// offline using embedded data.
	{
		pkgs := inventory.Packages()
		// Report any embedded dataset that failed to load. Both checks below
		// silently return "not malicious" / "not a typosquat" when their data
		// is missing, so without this a supply-chain scan that never loaded its
		// attack data is indistinguishable from one that found nothing.
		for _, failure := range dataLoadFailures() {
			a.degradations.Add(degrade.VulnData, failure,
				"malicious-package and typosquatting detection did not run against this dataset")
		}

		for i, pkg := range pkgs {
			lockfilePath := ""
			if i < len(sources) {
				lockfilePath = sources[i].lockfilePath
			}

			// VULN-003: known malicious package.
			if IsKnownMalicious(pkg.Name, pkg.Ecosystem) {
				fs.Add(findings.Finding{
					RuleID:     "VULN-003",
					Severity:   findings.SeverityCritical,
					Confidence: findings.ConfidenceHigh,
					Location: findings.Location{
						FilePath:  lockfilePath,
						StartLine: 1,
					},
					Message: fmt.Sprintf("Known malicious package detected: %s@%s (%s)", pkg.Name, pkg.Version, pkg.Ecosystem),
					Metadata: map[string]string{
						"package":   pkg.Name,
						"version":   pkg.Version,
						"ecosystem": pkg.Ecosystem,
					},
				})
			}

			// VULN-002: typosquatting detection. A distance-1 (single-character)
			// match is the high-precision signal; distance 2 collides with too
			// many legitimate packages that merely resemble a popular name
			// (regex/redux, parse5/parcel, h3/d3, …). This is a heuristic
			// SUSPICION — not a confirmed malicious package (that is VULN-003) —
			// so it is medium severity / low confidence, not a CI-blocking
			// critical.
			if popularName, typosquat := DetectTyposquatting(pkg.Name, pkg.Ecosystem, 1); typosquat {
				fs.Add(findings.Finding{
					RuleID:     "VULN-002",
					Severity:   findings.SeverityMedium,
					Confidence: findings.ConfidenceLow,
					Location: findings.Location{
						FilePath:  lockfilePath,
						StartLine: 1,
					},
					Message: fmt.Sprintf("Possible typosquatting: %s is suspiciously similar to popular package %s", pkg.Name, popularName),
					Metadata: map[string]string{
						"package":         pkg.Name,
						"version":         pkg.Version,
						"ecosystem":       pkg.Ecosystem,
						"similar_package": popularName,
					},
				})
			}
		}
	}

	if contacted, ok := a.images.(interface{ Contacted() []string }); ok {
		inventory.imageHosts = contacted.Contacted()
	}

	// Query OSV for vulnerabilities if enabled.
	if a.osvEnabled {
		pkgs := inventory.Packages()
		if len(pkgs) > 0 {
			ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
			defer cancel()

			a.reportUnqueryableEcosystems(uncheckedImageRefs(pkgs))

			src := a.vulnSource()
			vulnMap, err := lookupDistinct(ctx, src, pkgs)
			if err != nil {
				return nil, nil, fmt.Errorf("querying %s: %w", src.Name(), err)
			}

			// Enumerate the packages this build links, once, so Go advisories
			// can be scoped to the import paths they actually affect. Best
			// effort: when it cannot be determined, every finding is reported
			// exactly as before.
			if goModDir != "" {
				linkedGoPkgs, linkedGoKnown, inventory.goFetchedVia = goImportedPackages(ctx, goModDir)
			}
			// Built once per scan and only when there is a Go module to build
			// it over, so a repository with no go.mod pays nothing. It answers
			// applicability.CallReachable — see goCallReachable.
			var goGraph *callgraph.Graph
			if goModDir != "" && linkedGoKnown {
				goGraph = callgraph.BuildGo(goModDir)
			}

			for pkgIdx, osvVulns := range vulnMap {
				pkg := pkgs[pkgIdx]
				osvVulns, absorbed := collapseSameAs(osvVulns)
				var domainVulns []Vulnerability
				var floor *apkFloor
				if pkgIdx < len(sources) {
					floor = sources[pkgIdx].floor
				}

				// emit builds the finding for one record. It is also run for
				// the records a survivor absorbed, into a scratch set, to learn
				// the fingerprint each one's finding had before the merge: the
				// survivor answers to those too (AliasFingerprints), so a
				// baseline written when the duplicates were separate findings
				// still matches. Exactly the old finding, not a guess from ids:
				// a different advisory or version has a different message and
				// so a different fingerprint.
				emit := func(ov osvVuln, into *findings.FindingSet, aliasFPs []string) {
					// An apk floor (`apk add 'busybox>=1.38.0-r13'`) is the lowest
					// version the stage can install: apk takes that version or
					// fails the build. An advisory whose fixed version is at or
					// below the floor is not one the built image can have
					// (nox-hq/nox#1477). A floor nox cannot order, or a package
					// with no fix, is left reported.
					if floor != nil {
						if fixVer := fixedVersion(&ov, pkg.Name, pkg.Ecosystem, pkg.Version); fixVer != "" {
							if c, ok := apkVersionCompare(fixVer, floor.version); ok && c <= 0 {
								return
							}
						}
					}
					sev := mapOSVSeverity(ov.Severity, ov.DatabaseSpecific)
					if into == fs {
						domainVulns = append(domainVulns, Vulnerability{
							ID:       ov.ID,
							Summary:  ov.Summary,
							Severity: sev,
							Aliases:  ov.Aliases,
							Details:  ov.Details,
						})
					}

					lockfilePath, lockDir := "", ""
					startLine, imageRef, buildStage := 1, "", ""
					var pin *imagePin
					var changedBy []aptBlind
					if pkgIdx < len(sources) {
						pin, changedBy = sources[pkgIdx].pin, sources[pkgIdx].changedBy
						lockfilePath, lockDir = sources[pkgIdx].lockfilePath, sources[pkgIdx].absDir
						if sources[pkgIdx].line > 0 {
							startLine = sources[pkgIdx].line
						}
						imageRef = sources[pkgIdx].image
						buildStage = sources[pkgIdx].buildStage
					}

					aliases := strings.Join(ov.Aliases, ",")
					meta := map[string]string{
						"vuln_id":   ov.ID,
						"package":   pkg.Name,
						"version":   pkg.Version,
						"ecosystem": pkg.Ecosystem,
						"aliases":   aliases,
					}
					// Epistemic status travels with the finding. A published
					// advisory and an undisclosed candidate are not the same
					// claim, and rendering them identically is how a projection
					// gets read as an observation.
					status := ov.Status()
					meta["vuln_status"] = string(status)
					if intel := ov.Intelligence; intel != nil {
						if intel.SourceName != "" {
							meta["intel_source"] = intel.SourceName
						}
						if intel.Corroboration > 0 {
							// Distinct reporters, never observation count.
							meta["intel_corroboration"] = strconv.Itoa(intel.Corroboration)
						}
						if intel.Evidence != nil {
							meta["intel_confidence"] = string(intel.Evidence.Confidence())
						}
					}
					addProvenanceMetadata(meta, &ov)
					addPriorityMetadata(meta, &ov)
					if fixVer := fixedVersion(&ov, pkg.Name, pkg.Ecosystem, pkg.Version); fixVer != "" {
						meta["fixed_in"] = fixVer
						meta["remediation_action"] = "upgrade"
						meta["remediation_command"] = fix.UpgradeCommand(pkg.Ecosystem, pkg.Name, fixVer)
						if pkg.Ecosystem == "npm" && lockDir != "" {
							addNPMRemediation(meta, npmProj.open(lockDir).AdviceAt(pkg.Name, pkg.Version, fixVer), pkg.Name, fixVer)
						}
						if pkg.Ecosystem == "pypi" && lockDir != "" {
							addPyPIRemediation(meta, pypipin.AdviceFor(filepath.Join(lockDir, filepath.Base(lockfilePath)), pkg.Name, pkg.Version, fixVer))
						}
						if pkg.Origin == OriginImage {
							addImageRemediation(meta, imageRef, pkg.Name, fixVer, pin)
						} else if isStdlib(pkg) {
							addStdlibRemediation(meta, pkg, fixVer)
						}
					}
					if pkg.Origin == OriginImage {
						meta["image"] = imageRef
						if pin != nil {
							meta["version_source"] = "dockerfile_pin"
							meta["pinned_package"] = pin.binary + "=" + pin.version
							meta["base_image_version"] = pin.baseVersion
						}
						if floor != nil {
							meta["apk_floor"] = floor.spec
							meta["apk_floor_line"] = strconv.Itoa(floor.line)
						}
					}
					// OSV scopes Go advisories to import paths. When the affected
					// packages are provably not linked, the finding is recorded
					// but demoted out of gating severity rather than dropped: a
					// silent disappearance is indistinguishable from a scanner
					// that simply missed it.
					text := vulnText{
						shown:    headline("Known vulnerability "+ov.ID, pkg.Name, pkg.Version, ov.Summary),
						identity: fmt.Sprintf("Known vulnerability %s in %s@%s: %s", ov.ID, pkg.Name, pkg.Version, ov.Summary),
					}
					if isStdlib(pkg) {
						text.add(stdlibNote(meta, pkg))
					}
					if pkg.Spec != "" {
						// The version is a range's lower bound, not an install.
						meta["declared_spec"] = pkg.Spec
						meta["version_source"] = "manifest_range_lower_bound"
						text.add(fmt.Sprintf(" [declared range %s, no lockfile: checked at its lower bound %s]", pkg.Spec, pkg.Version))
					}

					// A record with no published advisory is a projection, and
					// says so wherever it is rendered. It is also demoted out of
					// gating severity: an uncorroborated candidate that fails a
					// build the way a CVE does burns the feature on its first
					// false positive, and an operator who starts ignoring
					// candidate findings is worse off than one who never saw
					// them. Demoted, not dropped — a silent disappearance is
					// indistinguishable from a scanner that missed it. This is
					// the same treatment an unreachable Go advisory gets below.
					if !status.Gating() {
						sev = findings.SeverityInfo
						text = vulnText{
							shown: headline("THEORETICAL "+strings.ToLower(string(status)),
								pkg.Name, pkg.Version, ov.Summary),
							identity: fmt.Sprintf("THEORETICAL %s in %s@%s: %s",
								strings.ToLower(string(status)), pkg.Name, pkg.Version, ov.Summary),
						}
						if ov.Theoretical() {
							meta["theoretical"] = "true"
						}
					}
					// Both return the message they were given with a note on
					// the end, or unchanged. Given nothing, they return the note.
					var note string
					sev, note = applyDistroUrgency(meta, &ov, pkg, sev, "")
					text.add(note)
					sev, note = gateOnlyFixable(meta, pkg, sev, "")
					text.add(note)
					sev, note = demoteBuildStageOnly(meta, buildStage, sev)
					text.add(note)
					// What the Dockerfile's RUN steps say about the version
					// (nox-hq/nox#1305). Shown, not part of the identity: a
					// fingerprint a baseline or VEX statement names must not
					// move because a note about the build was added.
					if pin != nil {
						text.show(fmt.Sprintf(" [version set by the Dockerfile's %s=%s at line %d; the base image has %s]",
							pin.binary, pin.version, pin.line, pin.baseVersion))
					}
					if pkg.Origin == OriginImage {
						if floor != nil {
							text.show(fmt.Sprintf(" [the Dockerfile floors %s at %s (line %d): the built image has %s or newer, and this advisory is fixed only above the floor]",
								pkg.Name, floor.spec, floor.line, floor.version))
						}
						text.show(blindNote(meta, imageRef, changedBy))
					}
					if pkg.Origin == OriginGoDirective {
						// A bare go line is a minimum no toolchain pins: shown, not gating.
						sev = findings.SeverityInfo
					}
					// Applicability: how far the argument from "this advisory
					// exists" to "an attacker can use it here" actually got, and
					// why it stopped. Recorded on every dependency finding,
					// including — especially — the ones where it got nowhere,
					// because "we could not tell" and "we did not look" are the
					// answers a reader most needs and least often gets.
					verdict := applicabilityFor(pkg, &ov, linkedGoPkgs, linkedGoKnown, srcImports, goGraph, goModDir)
					// The source tree's link set and call graph describe what
					// this repository builds. A module read from a compiled
					// binary is judged by neither: the binary may have been
					// built from other code, so a refutation borrowed from the
					// tree would downgrade an advisory for code that shipped.
					goFromSource := pkg.Ecosystem == "go" && !fromArtifact(pkg)
					switch {
					case goFromSource:
						verdict = raiseOnListedSymbol(verdict, meta, goGraph, &ov, pkg.Name)
						if !isStdlib(pkg) {
							// The standard library is not a module an import names.
							addImportedMetadata(meta, srcImports, pkg.Name)
						}
					case pkg.Ecosystem == "go":
						meta["package_origin"] = pkg.Origin
					case pkg.Origin == OriginImage:
						meta["package_origin"] = OriginImage
					default:
						verdict = raiseOnSourceListedSymbol(verdict, meta, srcImports, &ov, pkg)
						if names := pyImportNames(&ov, pkg.Name); len(names) > 0 {
							meta["import_names"] = strings.Join(names, ",")
						}
					}
					meta["applicability"] = string(verdict.Outcome)
					meta["applicability_reached"] = string(verdict.Reached)
					if verdict.StoppedAt != "" {
						meta["applicability_stopped_at"] = string(verdict.StoppedAt)
						meta["applicability_because"] = string(verdict.Because)
					}

					if pkg.Ecosystem == "go" {
						affected := goAffectedImports(&ov, pkg.Name)
						// The result is recorded whatever it concluded, and the
						// second return value is deliberately ignored.
						//
						// It used to gate this whole block, and goSymbolReferenced
						// returns false for EVERY undetermined outcome — an
						// advisory with no import metadata, a toolchain that could
						// not enumerate the build. Those findings then carried no
						// reach annotation at all, so the capability matrix read
						// them as never-evaluated and the Undetermined arm of the
						// switch that maps them was unreachable. "Asked and could
						// not tell" arrived looking exactly like "nobody asked",
						// which is the one distinction this vocabulary exists to
						// preserve.
						linked, linkedKnown := linkedGoPkgs, linkedGoKnown
						if !goFromSource {
							// Asked, and not answerable from this tree.
							linked, linkedKnown = nil, false
						}
						r, _ := goSymbolReferenced(affected, linked, linkedKnown)
						if len(affected) > 0 {
							meta["affected_imports"] = strings.Join(affected, ",")
						}
						applyReachMetadata(meta, r)
						if r.Outcome == reach.Refuted {
							// Refuted at symbol_referenced only: the build links
							// no affected package. Severity drops because there
							// is nothing here to call, not because the
							// application was shown to be unaffected.
							sev = findings.SeverityInfo
						}
					}

					// The message says what was established rather than only
					// what was not. "not reachable" alone invites the reader to
					// supply the more comfortable reading; the ladder says how
					// far nox got and where it stopped.
					if meta["affected_symbol_evidence"] == "source_reference" {
						// Describe speaks of calls from an entry point, which a
						// source reference is not. Say what was established.
						text.shown += " — " + sourceReferenceSentence(meta)
						text.identity += " — " + sourceReferenceIdentity(meta)
					} else {
						text.shown += " — " + verdict.Describe()
						text.identity += " — " + verdict.FingerprintText()
					}

					// A range's lower bound is what the manifest permits, not
					// what was installed, so the match is weaker than a lock entry.
					confidence := findings.ConfidenceHigh
					if pkg.Spec != "" || pkg.Origin == OriginGoDirective || pkg.Origin == OriginGoToolchain {
						confidence = findings.ConfidenceMedium
					}
					loc := findings.Location{FilePath: lockfilePath, StartLine: startLine}
					into.Add(findings.Finding{
						RuleID:            "VULN-001",
						Severity:          sev,
						Confidence:        confidence,
						Location:          loc,
						Message:           text.shown,
						Fingerprint:       findings.ComputeFingerprint("VULN-001", loc, text.identity),
						Metadata:          meta,
						AliasFingerprints: aliasFPs,
					})
				}
				for _, ov := range osvVulns {
					var fps []string
					for _, ab := range absorbed[ov.ID] {
						scratch := findings.NewFindingSet()
						emit(ab, scratch, nil)
						for _, f := range scratch.Findings() {
							fps = append(fps, f.Fingerprint)
						}
					}
					emit(ov, fs, dedupStrings(fps))
				}

				inventory.SetVulnerabilities(pkgIdx, domainVulns)
			}
		}
	}

	use.goLinked, use.goLinkedKnown = linkedGoPkgs, linkedGoKnown && goMods == 1
	recordImportedFacts(inventory, srcImports, &use)
	return inventory, fs, nil
}

// recordImportedFacts sets PackageFacts.Imported for every package, from the
// project's non-test source.
func recordImportedFacts(inv *PackageInventory, src *sourceImports, ev *useEvidence) {
	ix := src.prodIndex()
	for i, p := range inv.Packages() {
		imported := importedFact(ix, ev, p)
		if imported == "" {
			continue
		}
		f := inv.Facts(i)
		f.Imported = imported
		inv.SetFacts(i, f)
	}
}

// applicabilityFor climbs the applicability ladder as far as the evidence
// actually supports, and records where it stopped.
//
// CallReachable is reachable for Go since core/callgraph existed: the advisory
// names an import path, `go list -deps` says the build links it, and the graph
// says which of this module's functions reach for it and whether execution can
// get to them. Above that, AttackerReachable stays out of reach — nothing here
// knows which entry points an attacker controls.
//
// A rung that cannot be climbed says so rather than staying silent. A scanner
// that stops and says nothing leaves the reader to assume it stopped because
// there was nothing above.
func applicabilityFor(pkg Package, ov *osvVuln, linked map[string]struct{}, linkedKnown bool,
	src *sourceImports, graph *callgraph.Graph, root string) applicability.Verdict {
	// Present and AffectedVersion are established by the fact of the finding:
	// the package is in the lockfile, and OSV matched its version.
	const reached = applicability.AffectedVersion

	if pkg.Ecosystem != "go" {
		// Go is answered by the toolchain, which sees the transitive link set.
		// Everything else is answered by this project's own imports, which can
		// only ever CLIMB — see importApplicability for why absence there
		// refutes nothing.
		if v, ok := importApplicability(pkg, reached, src, ov); ok {
			return v
		}
		// Not unreachable: unexamined, or examined and not directly imported,
		// which are the same answer because nothing here can see through a
		// dependency.
		return applicability.Undeterminable(reached, applicability.SymbolUsed, capability.Unsupported)
	}

	if fromArtifact(pkg) {
		// Build info names modules, not the packages the binary linked, and
		// the source tree's link set is not this binary's. A limit of what nox
		// reads today, not an answer.
		return applicability.Undeterminable(reached, applicability.SymbolUsed, capability.Unsupported)
	}
	affected := goAffectedImports(ov, pkg.Name)
	reachable, determined := goVulnReachable(affected, linked, linkedKnown)
	if !determined {
		// The advisory named no import paths, or the linked set is unknown.
		// Either way nothing was established, and the rung stays unclimbed.
		return applicability.Undeterminable(reached, applicability.SymbolUsed, capability.Unknown)
	}
	if !reachable {
		return applicability.Refuted(reached, applicability.SymbolUsed, capability.Negative,
			[]string{"the build links no package under " + strings.Join(affected, ", ")})
	}

	// The affected package IS linked. That is SymbolUsed established. The next
	// rung — does anything in this build actually reach for it, from somewhere
	// that runs — is one core/callgraph can now answer for Go.
	if path, ok := goCallReachable(graph, root, affected); ok {
		return applicability.Established(applicability.CallReachable, path)
	}
	// Two different answers, kept apart.
	//
	// No graph means the analysis could not run here — no module, or a linked
	// set the toolchain could not enumerate — which is UNSUPPORTED: a limit,
	// and one an operator cannot act on by scanning differently.
	//
	// A graph that ran and found no path is UNKNOWN. It is not "nothing calls
	// it": a syntactic call graph cannot see interface dispatch, function
	// values or reflection, so the search came up empty rather than establishing
	// a negative. Collapsing the two would tell an operator to install
	// something that is already installed.
	if graph == nil {
		return applicability.Undeterminable(applicability.SymbolUsed,
			applicability.CallReachable, capability.Unsupported)
	}
	return applicability.Undeterminable(applicability.SymbolUsed,
		applicability.CallReachable, capability.Unknown)
}

// lookupDistinct asks src about each distinct (ecosystem, name, version) once
// and returns the answer keyed by every index in pkgs that names it.
//
// The inventory holds one entry per lockfile occurrence, and a monorepo pins
// the same package in hundreds of lockfiles. Querying per occurrence sent
// llama_index's lookups as sequential batches of 1000 that ran past the
// lookup's time budget; the batches after the deadline were never sent, so
// whole lockfiles reported no advisories. Asking once per package keeps the
// request count proportional to what is actually distinct.
func lookupDistinct(ctx context.Context, src vulnsource.Source, pkgs []Package) (map[int][]vulnsource.Record, error) {
	type pkgKey struct{ eco, name, version string }
	first := make(map[pkgKey]int, len(pkgs))
	owners := make([]int, len(pkgs)) // pkgs index -> queries index
	var queries []vulnsource.Query
	for i, p := range pkgs {
		k := pkgKey{p.Ecosystem, p.Name, p.Version}
		qi, seen := first[k]
		if !seen {
			qi = len(queries)
			first[k] = qi
			queries = append(queries, vulnsource.Query{Ecosystem: p.Ecosystem, Name: p.Name, Version: p.Version})
		}
		owners[i] = qi
	}

	answers, err := src.Lookup(ctx, queries)
	if err != nil {
		return nil, err
	}
	out := make(map[int][]vulnsource.Record, len(answers))
	for i, qi := range owners {
		if recs, ok := answers[qi]; ok {
			out[i] = recs
		}
	}
	return out, nil
}

// reportUnqueryableEcosystems records, once per ecosystem, packages that were
// inventoried but that the advisory pipeline has no OSV ecosystem for. The
// lookup drops them without a word, so without this a Podfile.lock project
// reads as checked and clean.
func (a *Analyzer) reportUnqueryableEcosystems(pkgs []Package) {
	counts := map[string]int{}
	for _, p := range pkgs {
		if _, ok := osvEcosystem(p.Ecosystem); !ok {
			counts[p.Ecosystem]++
		}
	}
	ecosystems := make([]string, 0, len(counts))
	for eco := range counts {
		ecosystems = append(ecosystems, eco)
	}
	sort.Strings(ecosystems)
	for _, eco := range ecosystems {
		a.degradations.AddAdvisory(degrade.Lockfile,
			fmt.Sprintf("%d %s packages are in the inventory but the advisory pipeline has no OSV ecosystem for %s", counts[eco], eco, eco),
			"these packages were NOT checked for known vulnerabilities; their licenses and the SBOM are unaffected")
	}
}
