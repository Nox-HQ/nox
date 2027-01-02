// Package taint provides the deterministic, offline foundation for Nox's
// intraprocedural static taint analysis: the typed data model (sources, sinks,
// sanitizers), an embedded per-language catalog, and a pluggable engine
// interface into which the AST/structural dataflow implementation plugs.
//
// WHY a foundation package separate from the dataflow implementation: the full
// source-to-sink propagation depends on an AST/structural substrate that is
// built separately. Freezing the catalog and the lookup contract first lets the
// substrate work land against a stable, tested surface, and lets the catalog be
// reviewed for coverage independently of engine mechanics.
//
// This package is deterministic and offline by construction: the catalog is
// embedded at build time via go:embed, so lookups never touch the network or an
// LLM. The rule IDs and CWEs deliberately mirror the existing
// nox-plugin-taint-analysis (TAINT-001..006, TAINT-AI-001..003) so that findings
// emitted by a future core engine, baselines, and reporters stay consistent with
// the cross-file AI taint plugin already shipping in Nox.
package taint

import (
	"embed"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"
)

//go:embed data/catalog.json
var catalogFS embed.FS

// VulnClass is the vulnerability class a sink belongs to. It is the join key
// between a sink and the sanitizers that neutralize it: a sanitizer declares
// which VulnClasses it defuses, and a flow is only reported when a tainted value
// reaches a sink whose VulnClass has not been neutralized on the path.
type VulnClass string

// Vulnerability classes recognized by the taint model. Each maps to a primary
// CWE on the sink definitions and to the vocabulary used by the existing
// taint-analysis plugin.
const (
	VulnCommandInjection      VulnClass = "command_injection"      // CWE-78
	VulnSQLInjection          VulnClass = "sql_injection"          // CWE-89
	VulnCodeInjection         VulnClass = "code_injection"         // CWE-95
	VulnXSS                   VulnClass = "xss"                    // CWE-79
	VulnSSTI                  VulnClass = "ssti"                   // CWE-1336
	VulnPathTraversal         VulnClass = "path_traversal"         // CWE-22; CWE-73 on sinks that create or overwrite the file
	VulnSSRF                  VulnClass = "ssrf"                   // CWE-918
	VulnUnsafeDeserialization VulnClass = "unsafe_deserialization" // CWE-502
	VulnPromptInjection       VulnClass = "prompt_injection"       // CWE-77 / CWE-200
	VulnOpenRedirect          VulnClass = "open_redirect"          // CWE-601
	VulnXPathInjection        VulnClass = "xpath_injection"        // CWE-643
	VulnLDAPInjection         VulnClass = "ldap_injection"         // CWE-90
	VulnXXE                   VulnClass = "xxe"                    // CWE-611
	VulnTrustBoundary         VulnClass = "trust_boundary"         // CWE-501
	// VulnArgumentInjection is a tainted value passed as one argument of an
	// argv-vector exec (no shell): at worst it is read as an option, not as
	// a command line. Reported below command injection, which a shell
	// program as the executable still is.
	VulnArgumentInjection VulnClass = "argument_injection" // CWE-88
	// VulnLogInjection is a tainted value written to an application log,
	// where CR/LF in it can forge or split entries.
	VulnLogInjection VulnClass = "log_injection" // CWE-117
	// VulnMassAssignment is the whole request object written onto a stored
	// record, so the client sets fields the application never offered.
	VulnMassAssignment VulnClass = "mass_assignment" // CWE-915
	// VulnNoSQLInjection is a client-built object reaching a document
	// database's query filter, where its keys are read as query operators.
	VulnNoSQLInjection VulnClass = "nosql_injection" // CWE-943
	// VulnCallerFilter is an object the client sends used as a database
	// filter, so the client chooses which records it selects.
	VulnCallerFilter VulnClass = "caller_filter" // CWE-639
)

// vulnClasses is every class above, in a fixed order. It is the one list: a
// sanitizer is honoured for a class only if the engine asks about that class,
// and two hand-kept copies of this list elsewhere once stopped at
// prompt_injection, so open_redirect -- and any class added after it -- could
// be declared neutralized in the catalog and never be.
var vulnClasses = []VulnClass{
	VulnCommandInjection, VulnSQLInjection, VulnCodeInjection, VulnXSS,
	VulnSSTI, VulnPathTraversal, VulnSSRF, VulnUnsafeDeserialization,
	VulnPromptInjection, VulnOpenRedirect, VulnXPathInjection, VulnLDAPInjection,
	VulnXXE,
	VulnTrustBoundary, VulnArgumentInjection, VulnLogInjection, VulnMassAssignment,
	VulnNoSQLInjection, VulnCallerFilter,
}

// AllVulnClasses returns every vulnerability class, in a fixed order.
func AllVulnClasses() []VulnClass { return slices.Clone(vulnClasses) }

// knownVulnClass reports whether class is one of the classes above, so a
// catalog entry naming a class that nothing reports fails to load instead of
// silently excluding nothing.
func knownVulnClass(class VulnClass) bool {
	return slices.Contains(vulnClasses, class)
}

// SourceKind describes the provenance of untrusted input. It is informational
// (it enriches findings and helps triage) rather than part of the taint join;
// any tainted value can in principle reach any sink.
type SourceKind string

// Source provenance kinds. These generalize the kinds already used by
// nox-plugin-taint-analysis (http_query/http_body/http_header/argv/env/stdin)
// with the additional classes called for by the design (file, network,
// deserialized).
const (
	SourceHTTPQuery    SourceKind = "http_query"
	SourceHTTPBody     SourceKind = "http_body"
	SourceHTTPHeader   SourceKind = "http_header"
	SourceArgv         SourceKind = "argv"
	SourceEnv          SourceKind = "env"
	SourceStdin        SourceKind = "stdin"
	SourceFile         SourceKind = "file"
	SourceNetwork      SourceKind = "network"
	SourceDeserialized SourceKind = "deserialized"
)

// Source is a callable (or attribute access) that introduces untrusted data.
type Source struct {
	// Call is the normalized, flattened call/attribute chain, e.g. "os.getenv"
	// or "request.args.get". The engine matches its own normalized call chain
	// against this value.
	Call string `json:"call"`
	// Kind records the provenance for triage and reporting.
	Kind SourceKind `json:"kind"`
	// NotFor lists the vulnerability classes this source can never reach — a
	// property of what the VALUE is, not of where it came from. A Ring request
	// `:body` is an InputStream, so `slurp` on it reads the request; it never
	// opens a path, and reporting it as path traversal is a false positive on
	// every occurrence. A flow from the source to a sink of a listed class is
	// not reported. Every other class is untouched: the same body, once read
	// into a string, still reaches a SQL or command sink.
	NotFor []VulnClass `json:"not_for,omitempty"`
}

// Excludes reports whether class is one the source's value can never reach.
func (s Source) Excludes(class VulnClass) bool {
	for _, c := range s.NotFor {
		if c == class {
			return true
		}
	}
	return false
}

// Sink is a callable that is dangerous when it receives tainted data. The
// VulnClass drives sanitizer matching; the CWE and RuleID feed finding output.
type Sink struct {
	Call      string    `json:"call"`
	VulnClass VulnClass `json:"vuln_class"`
	CWE       string    `json:"cwe"`
	// RuleID mirrors the existing taint-analysis plugin rule IDs so a core
	// engine's findings coexist with the plugin's under a single ID space.
	RuleID string `json:"rule_id"`
	// Note documents WHY/when the sink is dangerous (e.g. "shell=True"), guiding
	// the future argument-aware refinement in the engine.
	Note string `json:"note,omitempty"`
	// OptIn marks a sink whose flows are reported only when its rule is named
	// in scan.rules.enable: correct by definition, but common enough in
	// ordinary code that reporting it by default would be noise. See
	// trust_boundary, and the debug and trace levels of log_injection.
	OptIn bool `json:"opt_in,omitempty"`
}

// Sanitizer is a callable that neutralizes taint for one or more VulnClasses.
// A sanitizer is class-specific on purpose: html.escape defuses XSS but does
// nothing for command injection, so neutralization is never global.
type Sanitizer struct {
	Call string `json:"call"`
	// Neutralizes lists the VulnClasses this sanitizer defuses. Membership is
	// the join used by IsSanitizer.
	Neutralizes []VulnClass `json:"neutralizes"`
	// RequiresGuard marks a PARTIAL sanitizer: one that only neutralizes its
	// classes when the value it produced is then checked. filepath.Clean is the
	// case in point: Clean("../../etc/passwd") is still "../../etc/passwd", and
	// realpath resolves a traversal rather than refusing it. Such a sanitizer
	// clears taint only when one of the language's Checks reads its result.
	RequiresGuard bool   `json:"requires_guard,omitempty"`
	Note          string `json:"note,omitempty"`
}

// Check is a call that, in a branch condition, completes a partial sanitizer
// for the listed classes: strings.HasPrefix on a canonicalized path is the
// allow-base check filepath.Clean needs.
type Check struct {
	Call     string      `json:"call"`
	Complete []VulnClass `json:"completes"`
	Note     string      `json:"note,omitempty"`
}

// languageCatalog is the per-language slice of the catalog as stored in JSON.
type languageCatalog struct {
	Sources    []Source    `json:"sources"`
	Sinks      []Sink      `json:"sinks"`
	Sanitizers []Sanitizer `json:"sanitizers"`
	Checks     []Check     `json:"checks,omitempty"`
}

// rawCatalog mirrors the on-disk JSON structure for decoding.
type rawCatalog struct {
	SchemaVersion int                        `json:"schema_version"`
	Languages     map[string]languageCatalog `json:"languages"`
}

// Catalog is the loaded, indexed taint catalog. It is safe for concurrent reads
// after construction; all maps are built once and never mutated.
type Catalog struct {
	schemaVersion int
	// Per-language O(1) lookup indexes keyed by normalized call chain.
	sources    map[string]map[string]Source    // lang -> call -> Source
	sinks      map[string]map[string]Sink      // lang -> call -> Sink
	sanitizers map[string]map[string]Sanitizer // lang -> call -> Sanitizer
	checks     map[string]map[string]Check     // lang -> call -> Check
	// sourceStarts are the first names of the sources' calls.
	sourceStarts map[string]map[string]bool // lang -> name
}

var (
	defaultOnce    sync.Once
	defaultCatalog *Catalog
	defaultErr     error
)

// Default returns the process-wide catalog loaded from the embedded JSON. It is
// lazy-loaded exactly once via sync.Once so repeated callers share the parsed,
// indexed structure without re-reading or re-parsing the embedded file.
func Default() (*Catalog, error) {
	defaultOnce.Do(func() {
		defaultCatalog, defaultErr = load(catalogFS)
	})
	return defaultCatalog, defaultErr
}

// MustDefault is Default without error handling, for callers (and package-level
// initializers) that treat a corrupt embedded catalog as a programming error.
func MustDefault() *Catalog {
	c, err := Default()
	if err != nil {
		panic(fmt.Sprintf("taint: loading embedded catalog: %v", err))
	}
	return c
}

// load parses and indexes the embedded catalog. It is separated from Default so
// tests can exercise parsing/indexing deterministically without the sync.Once.
func load(fsys embed.FS) (*Catalog, error) {
	data, err := fsys.ReadFile("data/catalog.json")
	if err != nil {
		return nil, fmt.Errorf("taint: reading embedded catalog: %w", err)
	}
	return parse(data)
}

// MaxCallNames is the most dotted names a call in the catalog has. A longer one is
// refused, so a lookup of more names than this cannot hit, and whoever looks up the
// endings of a long chain can leave those out without missing anything.
const MaxCallNames = 8

func checkCallNames(lang string, lc *languageCatalog) error {
	var calls []string
	for i := range lc.Sources {
		calls = append(calls, lc.Sources[i].Call)
	}
	for i := range lc.Sinks {
		calls = append(calls, lc.Sinks[i].Call)
	}
	for i := range lc.Sanitizers {
		calls = append(calls, lc.Sanitizers[i].Call)
	}
	for i := range lc.Checks {
		calls = append(calls, lc.Checks[i].Call)
	}
	for _, call := range calls {
		if n := strings.Count(call, ".") + 1; n > MaxCallNames {
			return fmt.Errorf("taint: %s: %q has %d names, at most %d are looked up", lang, call, n, MaxCallNames)
		}
	}
	return nil
}

// parse decodes, validates and indexes catalog JSON.
func parse(data []byte) (*Catalog, error) {
	var raw rawCatalog
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, fmt.Errorf("taint: parsing embedded catalog: %w", err)
	}
	if len(raw.Languages) == 0 {
		return nil, fmt.Errorf("taint: embedded catalog has no languages")
	}

	c := &Catalog{
		schemaVersion: raw.SchemaVersion,
		sources:       make(map[string]map[string]Source, len(raw.Languages)),
		sinks:         make(map[string]map[string]Sink, len(raw.Languages)),
		sanitizers:    make(map[string]map[string]Sanitizer, len(raw.Languages)),
		checks:        make(map[string]map[string]Check, len(raw.Languages)),
		sourceStarts:  make(map[string]map[string]bool, len(raw.Languages)),
	}
	for lang, lc := range raw.Languages {
		if err := checkCallNames(lang, &lc); err != nil {
			return nil, err
		}
		srcIdx := make(map[string]Source, len(lc.Sources))
		for _, s := range lc.Sources {
			if s.Call == "" {
				return nil, fmt.Errorf("taint: %s: source with empty call", lang)
			}
			for _, class := range s.NotFor {
				if !knownVulnClass(class) {
					return nil, fmt.Errorf("taint: %s: source %q excludes unknown vuln class %q", lang, s.Call, class)
				}
			}
			srcIdx[s.Call] = s
		}
		sinkIdx := make(map[string]Sink, len(lc.Sinks))
		for _, s := range lc.Sinks {
			if s.Call == "" {
				return nil, fmt.Errorf("taint: %s: sink with empty call", lang)
			}
			if s.VulnClass == "" {
				return nil, fmt.Errorf("taint: %s: sink %q has no vuln_class", lang, s.Call)
			}
			// A later duplicate call for the same language would silently shadow
			// an earlier one; the first definition wins so the catalog is
			// order-stable, matching the plugin's first-match semantics.
			if _, exists := sinkIdx[s.Call]; !exists {
				sinkIdx[s.Call] = s
			}
		}
		sanIdx := make(map[string]Sanitizer, len(lc.Sanitizers))
		for _, s := range lc.Sanitizers {
			if s.Call == "" {
				return nil, fmt.Errorf("taint: %s: sanitizer with empty call", lang)
			}
			sanIdx[s.Call] = s
		}
		checkIdx := make(map[string]Check, len(lc.Checks))
		for _, k := range lc.Checks {
			if k.Call == "" {
				return nil, fmt.Errorf("taint: %s: check with empty call", lang)
			}
			for _, class := range k.Complete {
				if !knownVulnClass(class) {
					return nil, fmt.Errorf("taint: %s: check %q completes unknown vuln class %q", lang, k.Call, class)
				}
			}
			checkIdx[k.Call] = k
		}
		// A partial sanitizer with no check able to complete it could never
		// clear anything: that is a catalog mistake, not a policy, so refuse it.
		for _, s := range lc.Sanitizers {
			if !s.RequiresGuard {
				continue
			}
			for _, class := range s.Neutralizes {
				if !completesClass(checkIdx, class) {
					return nil, fmt.Errorf("taint: %s: partial sanitizer %q has no check completing %q", lang, s.Call, class)
				}
			}
		}
		c.sourceStarts[lang] = make(map[string]bool, len(srcIdx))
		for call := range srcIdx {
			first, _, _ := strings.Cut(call, ".")
			c.sourceStarts[lang][first] = true
		}
		c.sources[lang] = srcIdx
		c.sinks[lang] = sinkIdx
		c.sanitizers[lang] = sanIdx
		c.checks[lang] = checkIdx
	}
	return c, nil
}

// normalizeLang maps language aliases to their catalog key. TypeScript shares
// the JavaScript catalog because the dangerous call surface is identical.
func normalizeLang(lang string) string {
	switch lang {
	case "ts", "typescript", "tsx", "jsx":
		return "javascript"
	case "js":
		return "javascript"
	case "py":
		return "python"
	case "rb":
		return "ruby"
	default:
		return lang
	}
}

// SchemaVersion reports the catalog schema version, for forward-compatibility
// checks by consumers.
func (c *Catalog) SchemaVersion() int { return c.schemaVersion }

// Languages returns the catalog's canonical language keys (aliases excluded),
// sorted.
//
// Every listing here is sorted because the catalog is held in maps and Go
// randomizes map iteration: a caller that keeps the first entry it sees would
// otherwise get a different one per run. The taintflow rule catalog did, and
// TAINT-005's SARIF description changed between identical scans.
func (c *Catalog) Languages() []string {
	return slices.Sorted(maps.Keys(c.sinks))
}

// valuesByCall returns idx's values in the order of their keys, which are the
// normalized call chains.
func valuesByCall[T any](idx map[string]T) []T {
	out := make([]T, 0, len(idx))
	for _, call := range slices.Sorted(maps.Keys(idx)) {
		out = append(out, idx[call])
	}
	return out
}

// SourceStarts returns the first names of lang's source calls. The map is shared and
// not to be changed.
func (c *Catalog) SourceStarts(lang string) map[string]bool {
	return c.sourceStarts[normalizeLang(lang)]
}

// IsSource reports whether call is a known taint source for lang.
func (c *Catalog) IsSource(lang, call string) bool {
	idx, ok := c.sources[normalizeLang(lang)]
	if !ok {
		return false
	}
	_, ok = idx[call]
	return ok
}

// Source returns the Source definition for a call, if any.
func (c *Catalog) Source(lang, call string) (Source, bool) {
	idx, ok := c.sources[normalizeLang(lang)]
	if !ok {
		return Source{}, false
	}
	s, ok := idx[call]
	return s, ok
}

// IsSink reports whether call is a known sink for lang and returns its Sink
// definition (vuln class, CWE, rule ID) when it is.
func (c *Catalog) IsSink(lang, call string) (Sink, bool) {
	idx, ok := c.sinks[normalizeLang(lang)]
	if !ok {
		return Sink{}, false
	}
	s, ok := idx[call]
	return s, ok
}

// IsSanitizer reports whether call neutralizes the given VulnClass for lang.
// Neutralization is class-specific: a sanitizer that defuses XSS returns false
// for command_injection. This is the guard the engine uses to decide whether a
// value that passed through call is still dangerous for a given sink.
func (c *Catalog) IsSanitizer(lang, call string, class VulnClass) bool {
	idx, ok := c.sanitizers[normalizeLang(lang)]
	if !ok {
		return false
	}
	s, ok := idx[call]
	if !ok {
		return false
	}
	for _, vc := range s.Neutralizes {
		if vc == class {
			return true
		}
	}
	return false
}

// IsPartialSanitizer reports whether call neutralizes class for lang only when
// its result is then checked (Sanitizer.RequiresGuard).
func (c *Catalog) IsPartialSanitizer(lang, call string, class VulnClass) bool {
	s, ok := c.sanitizers[normalizeLang(lang)][call]
	return ok && s.RequiresGuard && containsClass(s.Neutralizes, class)
}

// IsCheck reports whether call, in a branch condition, completes a partial
// sanitizer of class for lang.
func (c *Catalog) IsCheck(lang, call string, class VulnClass) bool {
	k, ok := c.checks[normalizeLang(lang)][call]
	return ok && containsClass(k.Complete, class)
}

func completesClass(idx map[string]Check, class VulnClass) bool {
	for _, k := range idx {
		if containsClass(k.Complete, class) {
			return true
		}
	}
	return false
}

func containsClass(classes []VulnClass, class VulnClass) bool {
	for _, c := range classes {
		if c == class {
			return true
		}
	}
	return false
}

// Sinks returns all sink definitions for lang, sorted by call. The slice is
// freshly built and may be freely retained by the caller.
func (c *Catalog) Sinks(lang string) []Sink {
	return valuesByCall(c.sinks[normalizeLang(lang)])
}

// Sources returns all source definitions for lang, sorted by call.
func (c *Catalog) Sources(lang string) []Source {
	return valuesByCall(c.sources[normalizeLang(lang)])
}

// Sanitizers returns all sanitizer definitions for lang, sorted by call.
func (c *Catalog) Sanitizers(lang string) []Sanitizer {
	return valuesByCall(c.sanitizers[normalizeLang(lang)])
}
