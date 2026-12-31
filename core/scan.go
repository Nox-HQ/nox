// Package core provides the shared scan pipeline for nox.
package core

import (
	"bytes"
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/sync/errgroup"

	"github.com/nox-hq/nox-core/degrade"
	"github.com/nox-hq/nox-core/evidence"
	"github.com/nox-hq/nox-core/slopfeed"
	"github.com/nox-hq/nox-core/vulnsource"
	osvsource "github.com/nox-hq/nox-core/vulnsource/osv"
	"github.com/nox-hq/nox/core/adjudicate"
	"github.com/nox-hq/nox/core/analyzers/agentflow"
	"github.com/nox-hq/nox/core/analyzers/ai"
	"github.com/nox-hq/nox/core/analyzers/appconfig"
	"github.com/nox-hq/nox/core/analyzers/archiveextract"
	"github.com/nox-hq/nox/core/analyzers/audittrail"
	"github.com/nox-hq/nox/core/analyzers/authz"
	"github.com/nox-hq/nox/core/analyzers/codeeval"
	"github.com/nox-hq/nox/core/analyzers/credstore"
	"github.com/nox-hq/nox/core/analyzers/csvinject"
	"github.com/nox-hq/nox/core/analyzers/data"
	"github.com/nox-hq/nox/core/analyzers/deps"
	"github.com/nox-hq/nox/core/analyzers/deserial"
	"github.com/nox-hq/nox/core/analyzers/errleak"
	"github.com/nox-hq/nox/core/analyzers/filectl"
	"github.com/nox-hq/nox/core/analyzers/fileperms"
	"github.com/nox-hq/nox/core/analyzers/flowunits"
	"github.com/nox-hq/nox/core/analyzers/hardening"
	"github.com/nox-hq/nox/core/analyzers/iac"
	"github.com/nox-hq/nox/core/analyzers/logleak"
	"github.com/nox-hq/nox/core/analyzers/loopbound"
	"github.com/nox-hq/nox/core/analyzers/memsafe"
	"github.com/nox-hq/nox/core/analyzers/outbound"
	"github.com/nox-hq/nox/core/analyzers/pathjoin"
	"github.com/nox-hq/nox/core/analyzers/protopollution"
	"github.com/nox-hq/nox/core/analyzers/provenance"
	"github.com/nox-hq/nox/core/analyzers/respleak"
	"github.com/nox-hq/nox/core/analyzers/secrets"
	"github.com/nox-hq/nox/core/analyzers/shellcmd"
	"github.com/nox-hq/nox/core/analyzers/slop"
	"github.com/nox-hq/nox/core/analyzers/slop/feed"
	"github.com/nox-hq/nox/core/analyzers/sqltext"
	"github.com/nox-hq/nox/core/analyzers/taintflow"
	"github.com/nox-hq/nox/core/analyzers/templates"
	"github.com/nox-hq/nox/core/analyzers/unboundedread"
	"github.com/nox-hq/nox/core/analyzers/upload"
	"github.com/nox-hq/nox/core/analyzers/variants"
	"github.com/nox-hq/nox/core/analyzers/weakcrypto"
	"github.com/nox-hq/nox/core/analyzers/xmlentity"
	"github.com/nox-hq/nox/core/baseline"
	"github.com/nox-hq/nox/core/callgraph"
	"github.com/nox-hq/nox/core/capability"
	"github.com/nox-hq/nox/core/consteval"
	"github.com/nox-hq/nox/core/discovery"
	"github.com/nox-hq/nox/core/findings"
	"github.com/nox-hq/nox/core/git"
	"github.com/nox-hq/nox/core/graph"
	"github.com/nox-hq/nox/core/infra"
	"github.com/nox-hq/nox/core/intel"
	"github.com/nox-hq/nox/core/lexctx"
	"github.com/nox-hq/nox/core/policy"
	"github.com/nox-hq/nox/core/reach"
	"github.com/nox-hq/nox/core/reasoning"
	"github.com/nox-hq/nox/core/replay"
	"github.com/nox-hq/nox/core/report"
	"github.com/nox-hq/nox/core/rules"
	"github.com/nox-hq/nox/core/suppress"
	"github.com/nox-hq/nox/core/taint"
	taintengine "github.com/nox-hq/nox/core/taint/engine"
	"github.com/nox-hq/nox/core/vex"
)

func filterArtifactsByType(artifacts []discovery.Artifact, excludeTypes []string) []discovery.Artifact {
	if len(excludeTypes) == 0 {
		return artifacts
	}

	typeSet := make(map[discovery.ArtifactType]bool)
	for _, t := range excludeTypes {
		typeSet[discovery.ArtifactType(t)] = true
	}

	var filtered []discovery.Artifact
	for _, a := range artifacts {
		if !typeSet[a.Type] {
			filtered = append(filtered, a)
		}
	}
	return filtered
}

// ScanResult holds the complete output of a scan pipeline run.
type ScanResult struct {
	// FileOmissions records the files and folders left out during discovery.
	FileOmissions report.FileOmissions
	// DepsIncomplete is set when the dependency analyzer stopped on a file (see
	// Stopped): Inventory then lacks what that file declares.
	DepsIncomplete bool
	Findings       *findings.FindingSet
	Inventory      *deps.PackageInventory
	AIInventory    *ai.Inventory
	// Infrastructure is the deployment resources read from infrastructure as
	// code, hardened ones included. Nil when the scan read none (or did not run
	// the IaC checks). It is context for `nox model` and for change-over-time,
	// never a finding.
	Infrastructure *infra.Inventory
	PolicyResult   *policy.Result
	Rules          *rules.RuleSet
	Graphs         []graph.Graph         // relationship graphs from plugins
	Enrichments    []findings.Enrichment // finding annotations from plugins
	// SASTProfile records the resolved per-language SAST depth applied to this
	// scan (language name → deep|standard|off). It is the auditable answer to
	// "what depth did this scan give each language?" and is copied into the
	// report meta so the decision is visible in the artifact, not just in config.
	SASTProfile      map[string]string
	CommandLineFiles string
	// SourceFiles counts the source files the scan read, by language: the
	// evidence that a clean code check had code to check. See
	// report.Meta.SourceFiles.
	SourceFiles map[string]int
	// Scope is what this scan looked at. A scan without a scope has no
	// findings for it because it did not look, not because there are none;
	// every output states it (see scope.go).
	Scope ScopeSet

	// Degradations lists the parts of the scan that could not run. An empty
	// slice means every configured check completed; a non-empty one means the
	// findings are incomplete and "no findings" must not be read as "clean".
	Degradations []Degradation

	// AdvisoryLookupSkipped is true when this scan did not look its
	// dependencies up in a vulnerability source (offline, --no-osv, osv.disabled
	// or no dependency scope). Its advisories are then absent because it did not
	// ask, and a comparison with a scan that did must not read that as a change.
	AdvisoryLookupSkipped bool

	// FeedsRequested is the URL of every signed feed this scan asked the
	// network for (the slopsquat feed, the MCP advisory feed), sorted. A feed
	// the local cache answered is not in it; a request that went unanswered
	// is, because it still left the machine. Nil when no request was made.
	FeedsRequested []string

	// PluginEgress names every plugin tool this scan ran that declares network
	// hosts, with the hosts it declares. A declaration is what the tool may
	// contact, not a record of what it did: the host does not sandbox a plugin's
	// sockets. Under Offline no such tool runs, so this is nil.
	PluginEgress []PluginEgress

	// Contributed is what this scan sent to NOX Intelligence because the
	// installation opted in: observations and the outcome report. A request
	// the service refused is counted, because it still left the machine. Zero
	// when nothing was sent.
	Contributed Contribution

	// Capabilities is what this installation can establish at all, and
	// Coverage is what each capability actually concluded about each subject.
	//
	// Both are populated on every scan, including one that did not record
	// reasoning, because "what could nox not tell you?" is answerable without
	// any evidence being collected and is worth answering unconditionally. A
	// capability nothing provides is a limit; one that is provided and said
	// nothing is a gap; and neither is a clearance.
	Capabilities *capability.Registry
	Coverage     *capability.Coverage

	// CompetenceProfiles are the distinct sets of unanswered questions this
	// scan holds, referenced by Finding.CompetenceProfile.
	//
	// Competence is a property of the CLAIM, not of the run. The run-level
	// matrix on Coverage can say that constant evaluation ran; only this can
	// say it ran for the Go findings and could not apply to the YAML ones. A
	// consumer that has only the run-level view has to assume the best case for
	// every finding, and the best case is precisely the reading this model
	// exists to withhold.
	CompetenceProfiles []capability.Profile

	// Reasoning holds the claims for and against each candidate this scan
	// considered: why a finding was reported, and why a dropped one was not.
	//
	// It is nil unless ScanOptions.RecordReasoning was set, and it is held
	// beside the findings rather than on them. Both facts come from
	// docs/benchmarks/2026-Q3/ledger-budget.md: a three-claim ledger carried
	// inline on every Finding projects to 6.62 GiB against 3.48 GiB bare on the
	// largest project nox has scanned, which is past what an ordinary CI runner
	// has. A nil store is free, so a scan that did not ask for reasoning pays
	// nothing for the option existing.
	//
	// A finding's subject is derived from the finding, not stored on it — see
	// SubjectForFinding — so the reference costs zero bytes per finding.
	Reasoning *reasoning.Store

	// Divergences lists the findings whose analyzer-authored confidence
	// disagrees with what their evidence supports. Empty unless the scan
	// recorded reasoning.
	//
	// This is the measurement C5 needs before analyzer-authored confidence can
	// be retired. Retiring it because evidence "should" be better is a bet;
	// retiring it having counted where the two disagree, and in which
	// direction, is a decision.
	Divergences []adjudicate.Divergence

	// Stages accounts for what each rule family produced and what became of it:
	// candidates in, promoted, refuted on evidence, withheld by configuration.
	// Empty unless the scan recorded reasoning, because a refuted candidate
	// never becomes a finding and the ledger is the only place it exists.
	//
	// It is the instrument Phase 6 needs before any family can be reclassified.
	// The first thing it reported was that IaC refuted nothing while three of
	// its filters were removing findings on every scan — they dropped with a
	// bare `continue`, which is the pattern core/reasoning exists to end.
	Stages []StageCount

	// Conflicts lists the findings whose evidence contradicts itself at equal
	// strength. Empty unless the scan recorded reasoning.
	//
	// Reported, never resolved. Picking a winner silently is the behaviour the
	// evidence spine exists to replace, so a disagreement between two producers
	// about one subject is surfaced for a person to look at.
	//
	// Empty on every committed corpus today, and structurally so rather than by
	// luck — see adjudicate.Conflict for why, and for what makes it reachable.
	Conflicts []adjudicate.Conflict

	// Leads are things worth testing that this scan does not report as
	// findings: today, the routes AUTHZ-001 holds when it is not enabled. A
	// lead is not in Findings, so it reaches no machine output, exit code,
	// gate or fingerprint; adapters present it (the CLI's assessment lists it
	// under "Additional verification recommended").
	Leads []Lead
	// LeadChecks names each check that produces leads or opt-in findings and
	// had something to read, in words that do not overclaim:
	// "authorization and authentication (Express, Fastify, Flask, FastAPI, Next.js, NestJS, Django, Spring, JAX-RS, Go (net/http, Gin, Echo, Chi and gorilla/mux), actix-web, ASP.NET Core (controllers, minimal APIs, Razor Pages), Rails and Laravel routes; ...; leads only)".
	// Empty when, for example, the scan saw no such routes: it then says nothing about
	// authorization.
	LeadChecks []string
	// Routes are the HTTP entry points the authorization reader found, with
	// the access-control middleware it could see on each. Descriptive context
	// for a system model; never a finding.
	Routes []report.Route
	// UnreadRoutes are registrations whose path the reader does not know.
	UnreadRoutes []report.Place
}

// Lead is one thing a scan found worth verifying by hand or at runtime,
// carried beside the findings rather than among them. Adapter-neutral: the
// CLI, MCP and LSP read the same values.
type Lead struct {
	// Category is what kind of check the lead calls for: "authorization".
	Category string
	// RuleID is the rule whose proposition the lead meets, which enabling
	// that rule would report as a finding instead.
	RuleID string
	// Route is the HTTP method and path, e.g. "GET /api/invoices/:id".
	Route string
	// FilePath and Line locate the code the lead is about.
	FilePath string
	Line     int
	// Statement says what the scan observed.
	Statement string
	// Test says how to settle it.
	Test string
	// IDSource is where the caller-supplied identifier comes from: "path",
	// "query", "body", or several joined by commas. Empty for leads that are
	// not about an identifier.
	IDSource string
}

// authzLeads converts the authorization analyzer's output into leads and the
// coverage lines that go with them. Object-level authorization leads
// (AUTHZ-001) and missing-authentication leads (AUTHN-001) come from one route
// inventory, so `nox model` and the scan assessment cannot disagree about a
// route.
func authzLeads(a *authz.Analyzer) (leads []Lead, checks []string) {
	if a.RoutesRead() == 0 {
		return nil, nil
	}
	leads = make([]Lead, 0, len(a.Leads()))
	for _, l := range a.Leads() {
		lead := Lead{
			Category:  authz.CategoryAuthorization,
			RuleID:    authz.RuleID,
			Route:     l.Method + " " + l.Path,
			FilePath:  l.FilePath,
			Line:      l.Line,
			Statement: "loads a record by a caller-supplied id with no visible ownership check",
			Test:      "Test it with two user accounts: request user A's record while signed in as user B.",
			IDSource:  l.IDSource,
		}
		if l.Category != "" {
			lead.Category, lead.RuleID, lead.Statement, lead.Test = l.Category, l.RuleID, l.Statement, l.Test
		}
		leads = append(leads, lead)
	}
	return leads, authzChecks(a)
}

// authzChecks names what the route reader covered, per claim: what it is
// enabled to report as findings and what it only holds as leads. Webhook
// signature verification is a finding, never a lead, so it carries no mode.
func authzChecks(a *authz.Analyzer) []string {
	const webhooks = " and webhook signatures (Stripe, GitHub and Slack receivers in those routes)"
	objectLevel := "object-level checks: " + authz.ObjectLevelCoverage + " only, " + authz.ObjectLevelLeadCoverage + " as leads"
	if !a.Enabled() && !a.AuthnEnabled() {
		return []string{"authorization and authentication (" + authz.Coverage + "; " + objectLevel + "; leads only)" + webhooks}
	}
	mode := func(on bool, id string) string {
		if on {
			return id + " enabled, possible issues only"
		}
		return "leads only"
	}
	return []string{"authorization (" + authz.Coverage + "; " + objectLevel + "; " + mode(a.Enabled(), authz.RuleID) +
		") and authentication (" + mode(a.AuthnEnabled(), authz.AuthnRuleID) + ")" + webhooks}
}

// authzRoutes converts the authorization analyzer's route inventory into its
// report form.
func authzRoutes(a *authz.Analyzer) []report.Route {
	rs := a.Routes()
	if len(rs) == 0 {
		return nil
	}
	out := make([]report.Route, 0, len(rs))
	for _, r := range rs {
		out = append(out, report.Route{
			Method: r.Method, Path: r.Path, FilePath: r.FilePath, Line: r.Line,
			Authn: r.Authn, Authz: r.Authz, Reader: r.Reader, AuthnUnseen: r.AuthnUnseen,
			Handler: r.Handler, Loopback: r.Loopback,
		})
	}
	return out
}

// EvidenceArtifact assembles the replayable record of what this scan
// established: input identity, capability state, claims and their provenance,
// relationships, and the adjudicated verdicts.
//
// It is built on request rather than always. A scan that did not ask pays
// nothing, which is the same reasoning that put the ledger out-of-band in the
// first place — see ScanResult.Reasoning.
//
// A scan that did not record reasoning still produces a valid artifact: it has
// capability state and findings, and no evidence. Replay then reports that
// nothing was checked, rather than that everything reproduced.
func (r *ScanResult) EvidenceArtifact(in replay.Inputs) *replay.Artifact {
	if in.FingerprintVersion == 0 {
		in.FingerprintVersion = int(findings.GetFingerprintVersion())
	}
	var fs []findings.Finding
	if r.Findings != nil {
		fs = r.Findings.Findings()
	}
	return replay.Build(in, r.Reasoning, r.Coverage, r.Capabilities, fs, SubjectForFinding)
}

// SubjectForFinding returns the evidence subject a finding's claims are filed
// against.
//
// It is computed rather than stored, which is what keeps the out-of-band ledger
// free at the Finding's expense: no field, no pointer, no allocation. It also
// means a candidate that was REFUTED and one that survived resolve to the same
// subject, so the claims for and against one match land in one ledger instead
// of two that nothing relates.
func SubjectForFinding(f findings.Finding) evidence.Subject {
	return reasoning.Candidate(f.RuleID, f.Location.FilePath,
		f.Location.StartLine, f.Location.StartColumn)
}

// Degradation re-exports degrade.Degradation so callers holding a ScanResult
// need not import the leaf package. It lives in its own package because
// analyzers report degradations too, and they cannot import core.
type Degradation = degrade.Degradation

// ScanOptions holds optional parameters for RunScanWithOptions. The zero
// value means no additional options are applied.
type ScanOptions struct {
	// ContributeObservations permits this scan to send observations to a
	// configured intelligence service.
	//
	// Deriving observations is pure computation; transmitting them is not, and
	// a transmission that happens as a side effect of "run a scan" is one that
	// happens in places nobody intended. It fired from `nox intel preview` —
	// the command whose entire purpose is to show what WOULD be sent without
	// sending it — and would have fired from `nox diff`, which scans a target
	// twice.
	//
	// So the default for every caller is silence, and the one command a user
	// invokes to scan-and-contribute opts in explicitly. The config gate is a
	// second, independent condition: both must be set.
	ContributeObservations bool

	// ToolVersion identifies the build performing the scan. It is recorded on
	// contributed observations so a claim can be traced back to the code that
	// made it. Empty is acceptable — the field is optional on the wire — but an
	// unattributable claim is worth less to whoever has to assess it.
	ToolVersion string

	// CustomRulesPath is a path to a YAML file or directory containing
	// custom security rules. When set, rules are loaded and merged with
	// the built-in analyzer rules. CLI flags take precedence over
	// .nox.yaml config values.
	CustomRulesPath string

	// Scopes narrows the scan to some concerns (see scope.go). The zero value
	// scans everything.
	Scopes ScopeSet

	// DisableOSV disables OSV.dev vulnerability lookups for dependency
	// scanning. When true, the scan runs fully offline with no network
	// calls.
	DisableOSV bool

	// RecordReasoning collects the claims for and against every candidate the
	// scan considers, into ScanResult.Reasoning.
	//
	// It is opt-in because it is not free at scale. What it changes in the
	// output is narrower than it used to be: since milestone 4.1 every scan
	// adjudicates, so Exploitability is present either way, and the only field
	// that depends on this flag is EvidenceConfidence — which genuinely cannot
	// be derived without a ledger.
	//
	// This comment used to claim a scan with it off produces byte-identical
	// results to one with it on. That was already untrue when it was written:
	// both adjudicated fields were gated on the flag. The accurate statement is
	// that no finding appears or disappears because of it.
	//
	// It is also how the refinements that DROP findings become auditable at
	// all, which they were not — every one of them used to discard the finding
	// and the reason for dropping it in the same statement.
	RecordReasoning bool

	// Offline is the umbrella zero-network guarantee. When true, every
	// feature that could make an outbound connection is disabled, including
	// plugin tools that declare network hosts, which the plugin host refuses
	// (WithOfflineScan reaches the plugin hooks through the context). Use this to
	// assert that a scan never sees the network: no API, no token, no
	// telemetry. New network-capable features must honor this flag.
	Offline bool

	// Partial asks for the result also when an analyzer panicked on a file and its
	// findings there are missing. Otherwise that is an error: most callers draw
	// conclusions from what a scan does not find. A baseline is pruned of it, a fix
	// counts as verified, a badge turns green. A caller that sets it has to report
	// ScanResult.Stopped.
	Partial bool

	// VEXPath is a path to an OpenVEX document. When set, VEX statements
	// are applied to VULN-001 findings after baseline matching.
	VEXPath string

	// TerraformPlanPath is a path to a terraform plan JSON file. When set,
	// the plan is scanned for security issues in addition to normal scanning.
	TerraformPlanPath string

	// Sequential forces analyzers to run sequentially instead of in parallel.
	// Useful for debugging analyzer interactions.
	Sequential bool

	// ChangedSince limits the scan to files changed since the given git ref.
	// Only files in the diff between the ref and HEAD are analyzed.
	ChangedSince string

	// NoRespectGitignore disables .gitignore handling. When true, every
	// file under the target is walked regardless of ignore rules.
	NoRespectGitignore bool

	// TrackedOnly restricts the scan to files git tracks (`git ls-files`),
	// excluding untracked working-tree files (scratch files, build output,
	// un-added drafts) and submodule contents. Use it to scan exactly what is
	// committed — the same set a reviewer sees — for reproducible CI gates.
	// Ignored outside a git repository.
	TrackedOnly bool

	// BaselinePath overrides the baseline file location for suppression
	// matching. When empty, the scan uses .nox.yaml's policy.baseline_path,
	// and if that is also empty, auto-discovers .nox/baseline.json under the
	// target. The CLI --baseline flag sets this; an explicit override always
	// takes precedence over the config value.
	BaselinePath string

	// OutputDir is where this scan's report artifacts will be written, when the
	// caller intends to write any. The scan excludes exactly those paths from
	// discovery, because a report of a finding contains the evidence for the
	// finding and would otherwise be read back as source on the next run.
	//
	// Measured on 64bit/async-openai, scanning one clean tree three times with
	// `--output .`: 100 findings, then 141, then 182 — AI-036 ("Using deprecated
	// GPT-3.5 model") going 41 -> 82 -> 123 because the report names the model
	// it is reporting on. It grows without bound, and `--output` defaults to
	// `.`, so the contaminating invocation is the obvious one.
	//
	// Empty means the caller writes nothing and nothing is excluded. Only the
	// exact artifact paths under this directory are skipped by path: a
	// findings.json somewhere else in the tree is skipped only when its content
	// says nox wrote it (see skipGeneratedReports), and is scanned otherwise.
	OutputDir string
}

// RunScan executes the full scan pipeline against the given target path.
// It discovers artifacts, runs all analyzers, deduplicates findings,
// applies inline suppressions, baseline matching, and policy evaluation,
// and returns the combined results. If a .nox.yaml config file is present
// in the target directory, its scan settings are applied.
func RunScan(target string) (*ScanResult, error) {
	return RunScanWithOptions(target, ScanOptions{})
}

// RunScanWithOptions executes the full scan pipeline with the given options
// using a background context. See RunScanContext for cancellation support.
//
//nolint:gocritic // ScanOptions is a public API surface; passing by value keeps callers ergonomic.
func RunScanWithOptions(target string, opts ScanOptions) (*ScanResult, error) {
	return RunScanContext(context.Background(), target, opts)
}

// RunScanContext executes the full scan pipeline with the given options,
// honoring ctx for cancellation and deadlines. The context is propagated to
// every analyzer (including OSV network lookups) and bounds parallel analyzer
// execution.
//
// Analyzers check ctx between artifacts, so cancellation takes effect within
// one file rather than at the end of the walk. Discovery itself is not
// interruptible: a cancelled scan still completes the directory traversal it
// had already begun.
//
//nolint:gocritic // ScanOptions is a public API surface; passing by value keeps callers ergonomic.
func RunScanContext(ctx context.Context, target string, opts ScanOptions) (*ScanResult, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	// Resolved once, here, because discovery is not the only thing that walks
	// the target: the call-graph builder does too, and a linked root made every
	// such walk see nothing (discovery.ResolveRoot has the measurement).
	target, err := discovery.ResolveRoot(target)
	if err != nil {
		return nil, err
	}

	// Load project config (LoadScanConfig resolves a single-file target to its
	// directory, so `nox scan path/file.py` finds the project .nox.yaml).
	cfg, err := LoadScanConfig(target)
	if err != nil {
		return nil, fmt.Errorf("loading config: %w", err)
	}

	// Fail loudly on an invalid SAST depth (e.g. a typo) instead of silently
	// defaulting — a misconfigured `off` that scanned anyway would be a silent
	// security surprise.
	if err := cfg.Scan.SAST.Validate(); err != nil {
		return nil, fmt.Errorf("loading config: %w", err)
	}

	// Scopes from .nox.yaml apply when the caller set none; an unknown name
	// fails here rather than scanning more or less than was asked.
	if opts.Scopes.Full() && (len(cfg.Scan.Scopes) > 0 || len(cfg.Scan.SkipScopes) > 0) {
		set, err := ResolveScopes(cfg.Scan.Scopes, cfg.Scan.SkipScopes)
		if err != nil {
			return nil, fmt.Errorf("loading config: scan.scopes: %w", err)
		}
		opts.Scopes = set
	}

	// Fail loudly on an invalid policy gate keyword. An unrecognized fail_on
	// silently disables the gate — a capitalized "High" or a typo turns CI
	// green on critical findings — so reject it at load rather than at exit.
	if err := policyConfigFrom(cfg).Validate(); err != nil {
		return nil, fmt.Errorf("loading config: %w", err)
	}

	// Reject an unrecognized severity in a severity override, for the same
	// reason an unrecognized fail_on is rejected above — and one sharper.
	//
	// An override is cast straight to a findings.Severity. A capitalized
	// "Critical" therefore does not RAISE the rule; it stamps the finding with a
	// severity nothing can rank, and a finding nox cannot rank used to satisfy
	// no gate at all. Evaluate now fails closed on that, but the override still
	// silently fails to do what the operator asked, so reject it at load where
	// the typo is visible.
	for ruleID, sev := range cfg.Scan.Rules.SeverityOverride {
		if !findings.Severity(sev).IsValid() {
			return nil, fmt.Errorf("loading config: scan.rules.severity_override[%s]: %q is not a severity "+
				"(want critical, high, medium, low, or info)", ruleID, sev)
		}
	}
	for i, cs := range cfg.Scan.ConditionalSeverity {
		if !findings.Severity(cs.Severity).IsValid() {
			return nil, fmt.Errorf("loading config: scan.conditional_severity[%d]: %q is not a severity "+
				"(want critical, high, medium, low, or info)", i, cs.Severity)
		}
	}

	// degradations collects checks that could not complete. Analyzers write to
	// it concurrently; it is surfaced on ScanResult so "no findings" can be
	// distinguished from "did not look". Created before discovery, which
	// records the files it deliberately did not read.
	degradations := &degrade.Degradations{}
	feedsRequested := &feedRequests{}

	// Stage 1: Discover artifacts.
	var omitted []discovery.Omission
	artifacts, err := discoverArtifacts(target, cfg, opts, degradations, &omitted)
	if err != nil {
		return nil, err
	}

	// Apply the per-language SAST profile: source files of a language set to
	// "off" are dropped here, before any analyzer sees them, so they contribute
	// no findings. Non-source artifacts always pass through. This runs on the
	// discovered set (deterministic, input order preserved).
	artifacts = FilterArtifactsByLanguageProfile(artifacts, cfg.Scan.SAST)

	// tree is what the project contains, as opposed to what this scan reports
	// on. They differ only under --changed-since: the diff names the files to
	// report on, but what a project declares (its manifests, its first-party
	// modules) is read from the whole tree, or every import whose manifest the
	// diff left alone is reported as undeclared.
	tree := artifacts
	if opts.ChangedSince != "" && len(artifacts) > 0 {
		treeOpts := opts
		treeOpts.ChangedSince = ""
		all, err := discoverArtifacts(target, cfg, treeOpts, &degrade.Degradations{}, nil)
		if err != nil {
			return nil, fmt.Errorf("reading the tree around the changed files: %w", err)
		}
		tree = FilterArtifactsByLanguageProfile(all, cfg.Scan.SAST)
	}

	if err := ctx.Err(); err != nil {
		return nil, err
	}

	// Phase 2: Run analyzers.
	//
	// The reasoning store is created before them so refiners inside the
	// analyzers can file refutations as they drop candidates. It stays nil
	// unless asked for, and every recording call is nil-safe, so nothing below
	// branches on whether it exists.
	var reasons *reasoning.Store
	if opts.RecordReasoning {
		reasons = reasoning.New()
	}
	notes := newAnalyzerNotes(reasons, degradations)

	// The capability registry is built unconditionally. It costs one small map
	// and it answers a question every scan should be able to answer — what this
	// installation cannot tell you — whether or not anybody asked for evidence.
	capabilities := capability.DefaultRegistry()
	coverage := capability.NewCoverage(capabilities)

	// Initialize analyzers.
	secretsAnalyzer := secrets.NewAnalyzer()
	notes.reasonsOf("secrets", secretsAnalyzer.RecordReasoningTo)
	secretsAnalyzer.EnableOptIn(cfg.Scan.Rules.Enable)
	if ec := cfg.Scan.Entropy; ec.Threshold > 0 || ec.HexThreshold > 0 || ec.Base64Threshold > 0 || ec.RequireContext != nil {
		secretsAnalyzer.ApplyEntropyOverrides(secrets.EntropyOverrides{
			Threshold:       ec.Threshold,
			HexThreshold:    ec.HexThreshold,
			Base64Threshold: ec.Base64Threshold,
			RequireContext:  ec.RequireContext,
		})
	}
	dataAnalyzer := data.NewAnalyzer()
	iacAnalyzer := iac.NewAnalyzer()
	notes.reasonsOf("iac", iacAnalyzer.RecordReasoningTo)
	// Config nox parses but does not act on is a coverage question, so it rides
	// the same channel as every other "did not look" signal. Reported here in
	// core rather than printed by one adapter: an agent scanning over MCP has no
	// other way to learn that the policy it configured is not in force.
	recordConfigDegradations(degradations, target)
	// The AI analyzer surfaces MCP/agent config parse failures hit while building
	// the tool permission matrix, so a broken config is a visible degradation
	// rather than a silently-empty (or all-tools-defaulted) matrix.
	aiAnalyzer := ai.NewAnalyzer(ai.WithDegradations(notes.degradationsOf("ai")))
	notes.reasonsOf("ai", aiAnalyzer.RecordReasoningTo)

	// Whether dependency scanning may reach the network at all. Named once and
	// used by both the disable switch and the intelligence wiring below, so the
	// two cannot drift into disagreeing about what "offline" means.
	// A scan without the deps scope makes no lookups at all.
	vulnLookupEnabled := !opts.Offline && !opts.DisableOSV && !cfg.Scan.OSV.Disabled &&
		opts.Scopes.Has(ScopeDeps)

	depsOpts := []deps.AnalyzerOption{
		deps.WithDegradations(notes.degradationsOf("deps")),
		deps.WithOSVBaseURL(cfg.Scan.OSV.ReferenceBaseURL()),
	}
	if !vulnLookupEnabled {
		depsOpts = append(depsOpts, deps.WithOSVDisabled())
	}
	if r := imageReader(cfg.Scan.Images, opts, vulnLookupEnabled); r != nil {
		depsOpts = append(depsOpts, deps.WithImages(r))
	}

	// The advisory cache holds hydrated advisory documents between scans, keyed
	// on the publisher's own `modified` stamp. It is a pure speed win with no
	// staleness window: the batch query stays live, so a newly published CVE is
	// never hidden, and a revised advisory misses its cache entry the moment
	// upstream changes it.
	// One store on disk, and in it a space for each source asked.
	var advisoryStore, advisoryCache osvsource.AdvisoryCache
	if vulnLookupEnabled && !cfg.Scan.OSV.CacheDisabled {
		advisoryStore = osvsource.NewFileCache(cfg.Scan.OSV.CacheDir)
		advisoryCache = sourceCache(advisoryStore, cfg.Scan.OSV.ReferenceBaseURL())
		depsOpts = append(depsOpts, deps.WithAdvisoryCache(advisoryCache))
	}
	// Wire the project's license policy through. Without this, license.deny /
	// license.allow in .nox.yaml parsed cleanly and then produced no LIC-*
	// findings at all — configured policy that silently did nothing.
	if len(cfg.License.Deny) > 0 || len(cfg.License.Allow) > 0 {
		depsOpts = append(depsOpts, deps.WithLicensePolicy(deps.LicensePolicy{
			Deny:  cfg.License.Deny,
			Allow: cfg.License.Allow,
		}))
	}
	// The intelligence service is the source dependency scanning asks, by
	// default; `scan.intelligence.disabled` asks OSV.dev directly instead.
	//
	// When verification is on (the default), the intelligence source is checked
	// against OSV on every lookup and any record it withheld is restored from
	// OSV and reported as a degradation. That is what keeps "superset" a
	// property rather than a promise: a source that starts dropping advisories
	// costs its operator trust, immediately and visibly, but never costs the
	// scan a finding. It is also what makes a compiled-in default defensible:
	// an unreachable service degrades to exactly the OSV scan nox ran before.
	if endpoint := cfg.Scan.Intelligence.ResolvedEndpoint(); endpoint != "" && vulnLookupEnabled {
		verify := cfg.Scan.Intelligence.VerificationEnabled()
		newIntel := func(deg *degrade.Degradations) vulnsource.Source {
			// Only this source asks for the mirror fallback, never the OSV.dev
			// reference: it is what lets a scan keep working through an OSV
			// outage. The answer comes back marked degraded, which the source
			// records as a blocking intel_incomplete degradation, so the scan
			// is honest about it rather than failing over to nothing.
			//
			// Its client retries, splits out the kernel, re-asks what the
			// service answered incompletely and does not re-fetch advisories
			// the batch already carried (intel.NewLookupClient). The reference
			// below keeps a plain client: it is the check, not the answer.
			intelSrc := osvsource.NewNamed("nox-intelligence", endpoint, intel.NewLookupClient(), deg).
				WithAcceptDegraded().
				WithCache(sourceCache(advisoryStore, endpoint))
			// mirror-lag lets the service answer from its synced OSV corpus
			// instead of live OSV. That is only safe when the VerifyingSource
			// applies the lag rule: it restores a record newer than the sync and
			// still calls an older missing one a suppression. Without the
			// verifier nothing would separate lag from withholding, so an
			// unverified scan declares nothing and is answered live as before.
			// Never sent to the OSV.dev reference, which does not know it.
			if verify {
				intelSrc = intelSrc.WithCapabilities(osvsource.CapabilityMirrorLag)
			}
			return intelSrc
		}

		var src vulnsource.Source
		if verify {
			// The verifier builds both sources so it owns both degradation
			// collectors: that is what lets it report an unreachable service
			// as unreachable — answered by the reference alone — rather than
			// as a source that withheld every record the reference published.
			var reference *keptAnswer
			verifier := vulnsource.NewVerifying(newIntel, func(refDeg *degrade.Degradations) vulnsource.Source {
				reference = &keptAnswer{Source: osvsource.New(cfg.Scan.OSV.ReferenceBaseURL(), intelHTTPClient(), refDeg).
					WithCache(advisoryCache)}
				return reference
			}, notes.degradationsOf("deps"))
			src = verifier
			if cfg.Scan.OSV.referenceSetByOperator() {
				src = newestVersion{VerifyingSource: verifier, reference: reference, now: time.Now}
			}
		} else {
			src = newIntel(notes.degradationsOf("deps"))
		}
		depsOpts = append(depsOpts, deps.WithSource(src))
		// Maven parents and BOMs the repository does not contain are fetched
		// through the same service, under the same switch: offline, or with
		// intelligence disabled, nothing is asked and those dependencies are
		// reported unresolved.
		depsOpts = append(depsOpts, deps.WithPOMSource(intelPOMSource{intel.NewClient(endpoint, intelHTTPClient())}))
	}

	depsAnalyzer := deps.NewAnalyzer(depsOpts...)
	// The SLOP analyzer gains a predictive dimension from NOX Intelligence's
	// signed feed by default, or from the feed .nox.yaml names. A misconfigured
	// or tampered feed fails closed — the predictive dimension stays off and the
	// failure is recorded as a visible degradation.
	slopOpts := resolveSlopFeed(ctx, target, cfg, opts, degradations, feedsRequested)
	slopAnalyzer := slop.NewAnalyzer(slopOpts...)
	notes.reasonsOf("slop", slopAnalyzer.RecordReasoningTo)
	cryptoAnalyzer := weakcrypto.NewAnalyzer()
	filepermsAnalyzer := fileperms.NewAnalyzer()
	hardeningAnalyzer := hardening.NewAnalyzer()
	templatesAnalyzer := templates.NewAnalyzer()
	appconfigAnalyzer := appconfig.NewAnalyzer()
	memsafeAnalyzer := memsafe.NewAnalyzer()
	protoAnalyzer := protopollution.NewAnalyzer()
	errleakAnalyzer := errleak.NewAnalyzer()
	logleakAnalyzer := logleak.NewAnalyzer()
	respleakAnalyzer := respleak.NewAnalyzer()
	loopboundAnalyzer := loopbound.NewAnalyzer()
	unboundedreadAnalyzer := unboundedread.NewAnalyzer()
	audittrailAnalyzer := audittrail.NewAnalyzer()
	filectlAnalyzer := filectl.NewAnalyzer()
	shellcmdAnalyzer := shellcmd.NewAnalyzer()
	outboundAnalyzer := outbound.NewAnalyzer()
	pathjoinAnalyzer := pathjoin.NewAnalyzer()
	archiveAnalyzer := archiveextract.NewAnalyzer()
	csvinjectAnalyzer := csvinject.NewAnalyzer()
	xmlentityAnalyzer := xmlentity.NewAnalyzer()
	sqltextAnalyzer := sqltext.NewAnalyzer(sqltext.WithDegradations(notes.degradationsOf("sqltext")))
	deserialAnalyzer := deserial.NewAnalyzer()
	codeevalAnalyzer := codeeval.NewAnalyzer()
	credstoreAnalyzer := credstore.NewAnalyzer()
	uploadAnalyzer := upload.NewAnalyzer()
	variantsAnalyzer := variants.NewAnalyzer()
	notes.reasonsOf("variants", variantsAnalyzer.RecordReasoningTo)
	// A signature database that fails to parse leaves every VARIANT-* rule
	// unable to match. The scan would otherwise report zero variant findings
	// and look clean.
	if err := variantsAnalyzer.LoadErr(); err != nil && opts.Scopes.RunsAnalyzer("variants") {
		degradations.Add(degrade.VulnData,
			fmt.Sprintf("CVE-variant signatures could not be loaded: %v", err),
			"no VARIANT-* detection ran; known CVE variants in this codebase would not be reported")
	}
	taintflowAnalyzer := taintflow.NewAnalyzer()
	notes.reasonsOf("taintflow", taintflowAnalyzer.RecordReasoningTo)
	taintflowAnalyzer.EnableOptIn(cfg.Scan.Rules.Enable)
	commandLineFiles := cfg.Scan.CommandLineFiles == "downgrade"
	if _, explicit := cfg.Scan.Rules.SeverityOverride["TAINT-004"]; commandLineFiles && !explicit {
		taintflowAnalyzer.TrackCommandLinePaths()
	}
	agentflowAnalyzer := agentflow.NewAnalyzer()
	authzAnalyzer := authz.NewAnalyzer()
	authzAnalyzer.EnableOptIn(cfg.Scan.Rules.Enable)
	if authz.EnabledByDefault(cfg.Scan.Rules.Disable) {
		authzAnalyzer.EnableOptIn([]string{authz.RuleID})
	}
	notes.reasonsOf("authz", authzAnalyzer.RecordReasoningTo)
	provenanceAnalyzer := provenance.NewAnalyzer()

	// Per-analyzer result collectors.
	var (
		mu              sync.Mutex
		analyzerResults [][]findings.Finding
		aiInventory     *ai.Inventory
		inventory       *deps.PackageInventory
	)

	addFindings := func(fs *findings.FindingSet) {
		items := fs.Findings()
		if len(items) == 0 {
			return
		}
		mu.Lock()
		analyzerResults = append(analyzerResults, items)
		mu.Unlock()
	}

	// Each analyzer is wrapped as a uniform task so sequential and parallel
	// execution share one code path. The ai/deps tasks also capture their
	// inventories into the shared collectors.
	// Both flow analyzers read the same files' taint units, and extracting
	// them is most of what either costs, so a scan running both extracts once.
	flowsTogether := opts.Scopes.RunsAnalyzer("taintflow") && opts.Scopes.RunsAnalyzer("agentflow")
	// The call graph for every language but Go is built from the units the
	// flow analyzers extract, during the same walk (see buildSourceGraph).
	sourceUnits := callgraph.NewSourceBuilder()
	all := []struct {
		analyzer string
		run      analyzerRun
	}{
		{"secrets", func(c context.Context, artifacts []discovery.Artifact, addFindings func(*findings.FindingSet)) error {
			fs, err := secretsAnalyzer.ScanArtifacts(c, artifacts)
			if err != nil {
				return err
			}
			addFindings(fs)
			return nil
		}},
		{"data", func(c context.Context, artifacts []discovery.Artifact, addFindings func(*findings.FindingSet)) error {
			fs, err := dataAnalyzer.ScanArtifacts(c, artifacts)
			if err != nil {
				return err
			}
			addFindings(fs)
			return nil
		}},
		{"iac", func(c context.Context, artifacts []discovery.Artifact, addFindings func(*findings.FindingSet)) error {
			fs, err := iacAnalyzer.ScanArtifacts(c, artifacts)
			if err != nil {
				return err
			}
			addFindings(fs)
			return nil
		}},
		{"ai", func(c context.Context, artifacts []discovery.Artifact, addFindings func(*findings.FindingSet)) error {
			fs, inv, err := aiAnalyzer.ScanArtifacts(c, artifacts)
			if err != nil {
				return err
			}
			addFindings(fs)
			mu.Lock()
			aiInventory = inv
			mu.Unlock()
			return nil
		}},
		{"deps", func(c context.Context, artifacts []discovery.Artifact, addFindings func(*findings.FindingSet)) error {
			inv, fs, err := depsAnalyzer.ScanArtifacts(c, artifacts)
			if err != nil {
				return err
			}
			addFindings(fs)
			mu.Lock()
			inventory = inv
			mu.Unlock()
			return nil
		}},
		{"weakcrypto", func(c context.Context, artifacts []discovery.Artifact, addFindings func(*findings.FindingSet)) error {
			fs, err := cryptoAnalyzer.ScanArtifacts(c, artifacts)
			if err != nil {
				return err
			}
			addFindings(fs)
			return nil
		}},
		{"fileperms", func(c context.Context, artifacts []discovery.Artifact, addFindings func(*findings.FindingSet)) error {
			fs, err := filepermsAnalyzer.ScanArtifacts(c, artifacts)
			if err != nil {
				return err
			}
			addFindings(fs)
			return nil
		}},
		{"hardening", func(c context.Context, artifacts []discovery.Artifact, addFindings func(*findings.FindingSet)) error {
			fs, err := hardeningAnalyzer.ScanArtifacts(c, artifacts)
			if err != nil {
				return err
			}
			addFindings(fs)
			return nil
		}},
		{"templates", func(c context.Context, artifacts []discovery.Artifact, addFindings func(*findings.FindingSet)) error {
			fs, err := templatesAnalyzer.ScanArtifacts(c, artifacts)
			if err != nil {
				return err
			}
			addFindings(fs)
			return nil
		}},
		{"appconfig", func(c context.Context, artifacts []discovery.Artifact, addFindings func(*findings.FindingSet)) error {
			fs, err := appconfigAnalyzer.ScanArtifacts(c, artifacts)
			if err != nil {
				return err
			}
			addFindings(fs)
			return nil
		}},
		{"memsafe", func(c context.Context, artifacts []discovery.Artifact, addFindings func(*findings.FindingSet)) error {
			fs, err := memsafeAnalyzer.ScanArtifacts(c, artifacts)
			if err != nil {
				return err
			}
			addFindings(fs)
			return nil
		}},
		{"protopollution", func(c context.Context, artifacts []discovery.Artifact, addFindings func(*findings.FindingSet)) error {
			fs, err := protoAnalyzer.ScanArtifacts(c, artifacts)
			if err != nil {
				return err
			}
			addFindings(fs)
			return nil
		}},
		{"errleak", func(c context.Context, artifacts []discovery.Artifact, addFindings func(*findings.FindingSet)) error {
			fs, err := errleakAnalyzer.ScanArtifacts(c, artifacts)
			if err != nil {
				return err
			}
			addFindings(fs)
			return nil
		}},
		{"respleak", func(c context.Context, artifacts []discovery.Artifact, addFindings func(*findings.FindingSet)) error {
			fs, err := respleakAnalyzer.ScanArtifacts(c, artifacts)
			if err != nil {
				return err
			}
			addFindings(fs)
			return nil
		}},
		{"loopbound", func(c context.Context, artifacts []discovery.Artifact, addFindings func(*findings.FindingSet)) error {
			fs, err := loopboundAnalyzer.ScanArtifacts(c, artifacts)
			if err != nil {
				return err
			}
			addFindings(fs)
			return nil
		}},
		{"unboundedread", func(c context.Context, artifacts []discovery.Artifact, addFindings func(*findings.FindingSet)) error {
			fs, err := unboundedreadAnalyzer.ScanArtifacts(c, artifacts)
			if err != nil {
				return err
			}
			addFindings(fs)
			return nil
		}},
		{"audittrail", func(c context.Context, artifacts []discovery.Artifact, addFindings func(*findings.FindingSet)) error {
			fs, err := audittrailAnalyzer.ScanArtifacts(c, artifacts)
			if err != nil {
				return err
			}
			addFindings(fs)
			return nil
		}},
		{"filectl", func(c context.Context, artifacts []discovery.Artifact, addFindings func(*findings.FindingSet)) error {
			fs, err := filectlAnalyzer.ScanArtifacts(c, artifacts)
			if err != nil {
				return err
			}
			addFindings(fs)
			return nil
		}},
		{"shellcmd", func(c context.Context, artifacts []discovery.Artifact, addFindings func(*findings.FindingSet)) error {
			fs, err := shellcmdAnalyzer.ScanArtifacts(c, artifacts)
			if err != nil {
				return err
			}
			addFindings(fs)
			return nil
		}},
		{"outbound", func(c context.Context, artifacts []discovery.Artifact, addFindings func(*findings.FindingSet)) error {
			fs, err := outboundAnalyzer.ScanArtifacts(c, artifacts)
			if err != nil {
				return err
			}
			addFindings(fs)
			return nil
		}},
		{"pathjoin", func(c context.Context, artifacts []discovery.Artifact, addFindings func(*findings.FindingSet)) error {
			fs, err := pathjoinAnalyzer.ScanArtifacts(c, artifacts)
			if err != nil {
				return err
			}
			addFindings(fs)
			return nil
		}},
		{"archiveextract", func(c context.Context, artifacts []discovery.Artifact, addFindings func(*findings.FindingSet)) error {
			fs, err := archiveAnalyzer.ScanArtifactsInContext(c, artifacts, tree)
			if err != nil {
				return err
			}
			addFindings(fs)
			return nil
		}},
		{"csvinject", func(c context.Context, artifacts []discovery.Artifact, addFindings func(*findings.FindingSet)) error {
			fs, err := csvinjectAnalyzer.ScanArtifacts(c, artifacts)
			if err != nil {
				return err
			}
			addFindings(fs)
			return nil
		}},
		{"xmlentity", func(c context.Context, artifacts []discovery.Artifact, addFindings func(*findings.FindingSet)) error {
			fs, err := xmlentityAnalyzer.ScanArtifacts(c, artifacts)
			if err != nil {
				return err
			}
			addFindings(fs)
			return nil
		}},
		{"sqltext", func(c context.Context, artifacts []discovery.Artifact, addFindings func(*findings.FindingSet)) error {
			fs, err := sqltextAnalyzer.ScanArtifacts(c, artifacts)
			if err != nil {
				return err
			}
			addFindings(fs)
			return nil
		}},
		{"deserial", func(c context.Context, artifacts []discovery.Artifact, addFindings func(*findings.FindingSet)) error {
			fs, err := deserialAnalyzer.ScanArtifacts(c, artifacts)
			if err != nil {
				return err
			}
			addFindings(fs)
			return nil
		}},
		{"codeeval", func(c context.Context, artifacts []discovery.Artifact, addFindings func(*findings.FindingSet)) error {
			fs, err := codeevalAnalyzer.ScanArtifacts(c, artifacts)
			if err != nil {
				return err
			}
			addFindings(fs)
			return nil
		}},
		{"credstore", func(c context.Context, artifacts []discovery.Artifact, addFindings func(*findings.FindingSet)) error {
			fs, err := credstoreAnalyzer.ScanArtifacts(c, artifacts)
			if err != nil {
				return err
			}
			addFindings(fs)
			return nil
		}},
		{"logleak", func(c context.Context, artifacts []discovery.Artifact, addFindings func(*findings.FindingSet)) error {
			fs, err := logleakAnalyzer.ScanArtifacts(c, artifacts)
			if err != nil {
				return err
			}
			addFindings(fs)
			return nil
		}},
		{"upload", func(c context.Context, artifacts []discovery.Artifact, addFindings func(*findings.FindingSet)) error {
			fs, err := uploadAnalyzer.ScanArtifacts(c, artifacts)
			if err != nil {
				return err
			}
			addFindings(fs)
			return nil
		}},
		{"slop", func(c context.Context, artifacts []discovery.Artifact, addFindings func(*findings.FindingSet)) error {
			fs, err := slopAnalyzer.ScanArtifactsInContext(c, artifacts, tree)
			if err != nil {
				return err
			}
			addFindings(fs)
			return nil
		}},
		{"variants", func(c context.Context, artifacts []discovery.Artifact, addFindings func(*findings.FindingSet)) error {
			fs, err := variantsAnalyzer.ScanArtifacts(c, artifacts)
			if err != nil {
				return err
			}
			addFindings(fs)
			return nil
		}},
		{"taintflow", func(c context.Context, artifacts []discovery.Artifact, addFindings func(*findings.FindingSet)) error {
			*sourceUnits = *callgraph.NewSourceBuilder() // a second run starts afresh
			return scanFlowsTogether(c, artifacts, taintflowAnalyzer, nil, addFindings, sourceUnits)
		}},
		{"agentflow", func(c context.Context, artifacts []discovery.Artifact, addFindings func(*findings.FindingSet)) error {
			fs, err := agentflowAnalyzer.ScanArtifacts(c, artifacts)
			if err != nil {
				return err
			}
			addFindings(fs)
			return nil
		}},
		{"authz", func(c context.Context, artifacts []discovery.Artifact, addFindings func(*findings.FindingSet)) error {
			fs, err := authzAnalyzer.ScanArtifacts(c, artifacts)
			if err != nil {
				return err
			}
			addFindings(fs)
			return nil
		}},
		{"provenance", func(c context.Context, artifacts []discovery.Artifact, addFindings func(*findings.FindingSet)) error {
			fs, err := provenanceAnalyzer.ScanArtifacts(c, artifacts)
			if err != nil {
				return err
			}
			addFindings(fs)
			return nil
		}},
	}
	// Only the analyzers of the scan's scopes run (see scope.go).
	var tasks []analyzerTask
	var panics analyzerPanics
	var flows []analyzerTask
	for _, t := range all {
		if !opts.Scopes.RunsAnalyzer(t.analyzer) {
			continue
		}
		task := panics.guard(t.analyzer, artifacts, addFindings, notes.afresh(t.run, t.analyzer))
		if flowsTogether && (t.analyzer == "taintflow" || t.analyzer == "agentflow") {
			flows = append(flows, task)
			continue
		}
		tasks = append(tasks, task)
	}
	if flowsTogether {
		tasks = append(tasks, panics.together(artifacts, addFindings, notes.afresh(func(c context.Context, artifacts []discovery.Artifact, addFindings func(*findings.FindingSet)) error {
			return scanFlowsTogether(c, artifacts, taintflowAnalyzer, agentflowAnalyzer, addFindings, sourceUnits)
		}, "taintflow", "agentflow"), flows...))
	}
	extractPanicsBefore := taintengine.ExtractPanics()
	if err := runAnalyzerTasks(ctx, tasks, opts.Sequential); err != nil {
		return nil, err
	}
	if err := panics.settle(opts.Partial, degradations); err != nil {
		return nil, err
	}
	notes.settle()
	// A file whose taint extraction panicked was skipped rather than taking
	// the scan down (taintengine.ExtractUnits); its absence is recorded, not
	// silent. The counter is process-wide, so concurrent scans in one
	// process (the MCP server) may each see the other's.
	if n := taintengine.ExtractPanicsSince(extractPanicsBefore); n > 0 {
		degradations.Add(degradeTaintExtraction,
			fmt.Sprintf("taint extraction failed on %d file(s) and was skipped for them", n),
			"taint-flow and agent-flow findings for those files are absent from this scan")
	}

	// Phase 2c: Apply GitHub Actions context-aware downgrades across all
	// analyzer outputs. Findings on .github/workflows/*.yml that match
	// well-known false-positive patterns (ephemeral test DB credentials,
	// permissions paired with a justifying consumer action) get downgraded
	// before merging.
	ghaWorkflowContent := loadGHAWorkflowContent(artifacts)
	for i, batch := range analyzerResults {
		analyzerResults[i] = iac.ApplyGHAContext(batch, ghaWorkflowContent)
	}

	// Merge per-analyzer findings into a single FindingSet.
	allFindings := findings.NewFindingSet()
	for _, batch := range analyzerResults {
		for i := range batch {
			allFindings.Add(batch[i])
		}
	}

	// The source call graph, from the units the flow analyzers extracted.
	// Built here, before refinement, because cross-file taint reads it.
	var graphRoutes []callgraph.Route
	if opts.Scopes.RunsAnalyzer("authz") {
		graphRoutes = callgraphRoutes(authzAnalyzer)
	}
	sourceGraph := buildSourceGraph(ctx, sourceUnits, artifacts, graphRoutes, scanRootDir(target))
	// Cross-file taint (ADR 0007): flows from a source in one file to a sink
	// in another through calls the graph bound by the files' imports.
	if opts.Scopes.RunsAnalyzer("taintflow") {
		_, supersede := taintflow.MergeCrossFile(allFindings, taintflowAnalyzer.ScanCrossFile(sourceUnits.Files(), sourceGraph))
		recordWithheld(reasons, allFindings, "parameter SQL finding superseded by a cross-file flow from a source", supersede)
	}

	if commandLineFiles {
		taintflow.DowngradeCommandLinePaths(allFindings)
	}
	if aiInventory == nil {
		aiInventory = &ai.Inventory{}
	}
	aiInventory.Incomplete = strings.Join(panics.of("ai"), "; ")
	if inventory == nil {
		inventory = &deps.PackageInventory{}
	}

	// Merge the rule sets of the analyzers that ran, for SARIF reporting: a
	// scoped scan lists only the rules it could have reported.
	allRules := rules.NewRuleSet()
	for _, rs := range []struct {
		analyzer string
		rules    *rules.RuleSet
	}{
		{"secrets", secretsAnalyzer.Rules()},
		{"data", dataAnalyzer.Rules()},
		{"iac", iacAnalyzer.Rules()},
		{"ai", aiAnalyzer.Rules()},
		{"deps", depsAnalyzer.Rules()},
		{"weakcrypto", cryptoAnalyzer.Rules()},
		{"fileperms", filepermsAnalyzer.Rules()},
		{"hardening", hardeningAnalyzer.Rules()},
		{"templates", templatesAnalyzer.Rules()},
		{"appconfig", appconfigAnalyzer.Rules()},
		{"memsafe", memsafeAnalyzer.Rules()},
		{"protopollution", protoAnalyzer.Rules()},
		{"errleak", errleakAnalyzer.Rules()},
		{"logleak", logleakAnalyzer.Rules()},
		{"respleak", respleakAnalyzer.Rules()},
		{"loopbound", loopboundAnalyzer.Rules()},
		{"unboundedread", unboundedreadAnalyzer.Rules()},
		{"audittrail", audittrailAnalyzer.Rules()},
		{"filectl", filectlAnalyzer.Rules()},
		{"shellcmd", shellcmdAnalyzer.Rules()},
		{"outbound", outboundAnalyzer.Rules()},
		{"pathjoin", pathjoinAnalyzer.Rules()},
		{"archiveextract", archiveAnalyzer.Rules()},
		{"csvinject", csvinjectAnalyzer.Rules()},
		{"xmlentity", xmlentityAnalyzer.Rules()},
		{"sqltext", sqltextAnalyzer.Rules()},
		{"deserial", deserialAnalyzer.Rules()},
		{"codeeval", codeevalAnalyzer.Rules()},
		{"credstore", credstoreAnalyzer.Rules()},
		{"upload", uploadAnalyzer.Rules()},
		{"slop", slopAnalyzer.Rules()},
		{"variants", variantsAnalyzer.Rules()},
		{"taintflow", taintflowAnalyzer.Rules()},
		{"agentflow", agentflowAnalyzer.Rules()},
		{"authz", authzAnalyzer.Rules()},
		{"provenance", provenanceAnalyzer.Rules()},
	} {
		if !opts.Scopes.RunsAnalyzer(rs.analyzer) {
			continue
		}
		for _, r := range rs.rules.Rules() {
			// AUTHZ-001 and AUTHN-001 not enabled produce leads, never
			// findings, so they list no rule in the scan's outputs either:
			// SARIF's rule catalogue stays what it was before they existed.
			if rs.analyzer == "authz" && (r.ID == authz.RuleID && !authzAnalyzer.Enabled() || r.ID == authz.AuthnRuleID && !authzAnalyzer.AuthnEnabled()) {
				continue
			}
			allRules.Add(r)
		}
	}

	// Phase 2b: Load and merge custom rules (CLI flag > config > none).
	customPath := opts.CustomRulesPath
	if customPath == "" {
		customPath = cfg.Scan.RulesDir
	}
	if customPath != "" {
		if !filepath.IsAbs(customPath) {
			customPath = filepath.Join(ConfigRoot(target), customPath)
		}
		customRules, err := loadCustomRules(customPath)
		if err != nil {
			return nil, fmt.Errorf("loading custom rules: %w", err)
		}
		// Check for duplicates before merging.
		for _, cr := range customRules.Rules() {
			if allRules.HasID(cr.ID) {
				return nil, fmt.Errorf("custom rule ID %q conflicts with a built-in rule", cr.ID)
			}
		}
		// Run custom rules against artifacts.
		customEngine := rules.NewEngine(customRules)
		for _, artifact := range artifacts {
			content, readErr := os.ReadFile(artifact.AbsPath)
			if readErr != nil {
				return nil, fmt.Errorf("reading artifact %s for custom rules: %w", artifact.Path, readErr)
			}
			customFindings, scanErr := customEngine.ScanFile(artifact.Path, content)
			if scanErr != nil {
				return nil, fmt.Errorf("scanning %s with custom rules: %w", artifact.Path, scanErr)
			}
			for i := range customFindings {
				allFindings.Add(customFindings[i])
			}
		}
		// Add custom rules to the rule set for SARIF reporting.
		for _, cr := range customRules.Rules() {
			allRules.Add(cr)
		}
	}

	// Finding identity belongs to core, not to whichever analyzer emitted the
	// finding. Every finding that answers to a retired rule ID gets that
	// identity here, once, whether the rules engine matched it or an analyzer
	// built it by hand. See aliases.go.
	attachRetiredIdentities(allFindings, allRules, artifacts)

	// Phase 2c: Run installed analysis plugins (taint, SAST, …) and merge their
	// findings in BEFORE refinement,
	// so plugin findings are fingerprinted and baseline-matched like any other.
	// The hook is nil unless the CLI registered it (avoids a core→plugin import
	// cycle). Plugin failures are non-fatal — the built-in scan still completes.
	var pluginEnrichments []findings.Enrichment
	var pluginGraphs []graph.Graph
	var pluginEgress []PluginEgress
	// The hooks read the offline guarantee from the context: a plugin tool that
	// declares network hosts must not run under it.
	hookCtx := ctx
	if opts.Offline {
		hookCtx = WithOfflineScan(ctx)
	}
	// Plugins declare no scope, so a scoped scan cannot tell which of its
	// scopes a plugin serves; they run in full scans only, and the result
	// records that they did not run (ScanResult.Scope).
	if ScanPluginHook != nil && opts.Scopes.Full() {
		out, hookErr := ScanPluginHook(hookCtx, target, cfg.Plugins.Required)
		if hookErr != nil {
			slog.WarnContext(ctx, "analysis plugins failed; continuing with built-in findings only", "error", hookErr)
			// A required detector that fails silently is the worst outcome for
			// a security scanner: the build stays green precisely because the
			// check that would have failed it never ran.
			degradations.Add(degrade.Plugin,
				fmt.Sprintf("required analysis plugins %v did not run: %v", cfg.Plugins.Required, hookErr),
				"findings these plugins would have produced are missing from this scan")
		}
		if out != nil {
			kept, dropped := filterPluginFindingsByScope(out.Findings, target, cfg.Scan.Exclude, cfg.Scan.Include)
			kept, ignored := dropIgnoredPluginFindings(kept, target, opts)
			dropped += ignored
			for i := range kept {
				allFindings.Add(kept[i])
			}
			if dropped > 0 {
				slog.DebugContext(ctx, "plugin findings dropped by scan.exclude, scan.include or ignore files",
					"dropped", dropped, "kept", len(kept))
			}
			pluginEnrichments = out.Enrichments
			pluginGraphs = out.Graphs
			pluginEgress = append(pluginEgress, out.Egress...)
			for _, d := range out.Degradations {
				// Re-adding through the collector drops any field the three
				// positional arguments do not carry — which is how Advisory
				// was lost between the hook that set it and the artifact,
				// silently, because a dropped bool defaults to the blocking
				// side and a blocking degradation is what the old behaviour
				// was anyway.
				if d.Advisory {
					degradations.AddAdvisory(d.Kind, d.Detail, d.Impact)
					continue
				}
				degradations.Add(d.Kind, d.Detail, d.Impact)
			}
		}
	}

	// Post-scan (context) plugins — e.g. reachability — need the findings the
	// scan just produced, so they run here, after the built-in analyzers and
	// the scan-tool plugins but before refinement, so their findings and
	// enrichments are deduped, suppressed, and policy-gated like any other.
	if PostScanPluginHook != nil && opts.Scopes.Full() {
		postResult := &ScanResult{Findings: allFindings, Inventory: inventory, AIInventory: aiInventory}
		if hookErr := PostScanPluginHook(hookCtx, postResult, target, cfg.Plugins.Required); hookErr != nil {
			slog.WarnContext(ctx, "post-scan plugins failed; continuing with findings so far", "error", hookErr)
			// Post-scan plugins annotate rather than detect — reachability
			// classification, most importantly. Their failure leaves findings
			// present but stripped of the signal operators triage on, which
			// looks like a normal scan.
			degradations.Add(degrade.Plugin,
				fmt.Sprintf("post-scan plugins %v did not run: %v", cfg.Plugins.Required, hookErr),
				"findings are missing enrichment such as reachability classification; triage priority is unreliable")
		}
		pluginEnrichments = append(pluginEnrichments, postResult.Enrichments...)
		pluginEgress = append(pluginEgress, postResult.PluginEgress...)
		// The hook records a post-scan tool that was refused or failed in
		// postResult.Degradations. Only the enrichments used to be read back,
		// so such a failure printed one stderr line and never reached
		// [degraded], findings.json or --fail-on-degraded.
		for _, d := range postResult.Degradations {
			if d.Advisory {
				degradations.AddAdvisory(d.Kind, d.Detail, d.Impact)
				continue
			}
			degradations.Add(d.Kind, d.Detail, d.Impact)
		}
	}

	// Relational MCP pass: server/tool shadowing (MCP-023/024) and rug-pull
	// drift (MCP-015) require the full multi-config set, so they run outside the
	// per-file regex engine — like the agentflow and plugin passes — and merge
	// in before refinement, so their findings are deduped, suppressed, and
	// policy-gated like any other. Non-fatal per file.
	if opts.Scopes.Has(ScopeAI) {
		runMCPRelationalPass(ctx, target, artifacts, allFindings, degradations)
		// Advisories for the registry packages those servers launch, from the
		// signed MCP feed, when it can be checked (docs/mcp-advisory-feed.md).
		runMCPFeedPass(ctx, target, cfg, opts, artifacts, allFindings, degradations, feedsRequested)
	}

	// Stage 3: Refine findings — apply rule config, generated/noise filters,
	// conditional severity, dedup, inline suppressions, terraform plan,
	// baseline matching, and VEX.
	// Every file the scan looked at, so waivers in files that produced no
	// finding are still checked for deadness.
	scannedPaths := make([]string, 0, len(artifacts))
	for i := range artifacts {
		scannedPaths = append(scannedPaths, artifacts[i].Path)
	}
	if err := refineFindings(allFindings, cfg, opts, target, degradations, scannedPaths, reasons); err != nil {
		return nil, err
	}

	// Stage 3c: adjudicate. Shadow mode — the verdict is written onto the
	// finding and into ScanResult, and nothing reads it. SARIF, the policy
	// gate and the exit code are untouched, so a build cannot pass or fail
	// differently because of anything here.
	//
	// Stage 3b: record the supporting claim behind every finding that survived.
	//
	// It runs after refinement, over the findings the scan will actually
	// report, so the ledger describes the output rather than an intermediate
	// state. That leaves a known gap: refinement's own drops — suppression,
	// baseline matching, VEX, dedup — are still silent, and each is a
	// refutation that ought to be recorded the way the analyzers' are. They are
	// a larger change than this one and are left to the E track.
	recordObservations(reasons, allFindings)
	recordCapabilityCoverage(coverage, allFindings)
	recordCallGraphCoverage(coverage, allFindings, target, sourceGraph, graphRoutes)
	raiseRouteReachableParameterFlows(allFindings)
	raiseDependencyReachability(allFindings, sourceGraph)
	competenceProfiles := assignCompetenceProfiles(coverage, allFindings)
	recordAnalysisLimitations(allFindings, target, reasons)
	divergences, conflicts := adjudicateFindings(reasons, allFindings)
	stages := StageAccounting(reasons, allFindings)

	// Stage 4: Evaluate policy gates.
	policyResult := evaluatePolicy(cfg, allFindings, capabilities, coverage)

	// Stage 5: Contribute observations, if this installation opted in. Runs
	// last, over the refined findings, so what is shared is what the scan
	// actually concluded rather than an intermediate state.
	contributed := Contribution{Endpoint: cfg.Scan.Intelligence.ResolvedEndpoint()}
	contributed.Observations = contributeObservations(ctx, cfg, opts, allFindings.Findings(), degradations)
	contributed.OutcomeReport, contributed.OutcomeFindings = contributeOutcomes(ctx, cfg, opts, target, allFindings.Findings(), degradations)

	var leads []Lead
	var leadChecks []string
	var routes []report.Route
	var unreadRoutes []report.Place
	if opts.Scopes.RunsAnalyzer("authz") {
		leads, leadChecks = authzLeads(authzAnalyzer)
		routes = authzRoutes(authzAnalyzer)
		for _, r := range authzAnalyzer.UnreadRoutes() {
			unreadRoutes = append(unreadRoutes, report.Place{FilePath: r.FilePath, Line: r.Line})
		}
	}

	var infrastructure *infra.Inventory
	if opts.Scopes.RunsAnalyzer("iac") {
		if inv := iacAnalyzer.Inventory(); !inv.Empty() {
			infrastructure = &inv
		}
	}

	res := &ScanResult{
		FileOmissions:      report.FileOmissionsFrom(omitted),
		Infrastructure:     infrastructure,
		Leads:              leads,
		LeadChecks:         leadChecks,
		Routes:             routes,
		UnreadRoutes:       unreadRoutes,
		Capabilities:       capabilities,
		Coverage:           coverage,
		CompetenceProfiles: competenceProfiles,
		Reasoning:          reasons,
		Divergences:        divergences,
		Conflicts:          conflicts,
		Stages:             stages,
		Findings:           allFindings,
		Enrichments:        findings.SortEnrichments(pluginEnrichments),
		Graphs:             pluginGraphs,
		Inventory:          inventory,
		AIInventory:        aiInventory,
		DepsIncomplete:     len(panics.of("deps")) > 0,
		Scope:              opts.Scopes,
		PolicyResult:       policyResult,
		Rules:              allRules,
		Degradations:       degradations.Items(),
		SASTProfile:        cfg.Scan.SAST.ResolvedProfile(),
		SourceFiles:        sourceFilesByLanguage(artifacts),
	}
	if commandLineFiles {
		res.CommandLineFiles = cfg.Scan.CommandLineFiles
	}
	res.AdvisoryLookupSkipped = !vulnLookupEnabled
	res.FeedsRequested = feedsRequested.list()
	res.PluginEgress = pluginEgress
	if contributed.Observations > 0 || contributed.OutcomeReport {
		res.Contributed = contributed
	}
	return res, nil
}

// loadSlopFeed resolves and verifies the predictive slopsquat feed named in the
// config. The value selects the source:
//   - "bundled"         — the feed embedded in the binary
//   - an http(s):// URL — a remotely published feed, fetched over the network,
//     verified (digest + signature), and cached locally so later scans are
//     offline and deterministic
//   - any other value   — a file path resolved relative to the scan root
//
// Verification fails closed everywhere: a digest mismatch, decode error, unmet
// signature requirement, fetch failure with no usable cache, or (offline) a
// missing cache returns an error, and the caller disables the predictive
// dimension and records a degradation rather than trusting the feed. When
// offline is set, a URL feed never touches the network — it is served from the
// verified cache or the load fails closed.
func loadSlopFeed(ctx context.Context, target string, cfg SlopConfig, offline bool, requests *feedRequests) (*slopfeed.Loaded, error) {
	opts := slopfeed.VerifyOptions{RequireSignature: cfg.RequireSignature}
	if cfg.SignatureKeyPath != "" {
		keyPath := cfg.SignatureKeyPath
		if !filepath.IsAbs(keyPath) {
			keyPath = filepath.Join(scanRootDir(target), keyPath)
		}
		pem, err := os.ReadFile(keyPath)
		if err != nil {
			return nil, fmt.Errorf("reading signature key %s: %w", keyPath, err)
		}
		verifier, err := slopfeed.PEMEd25519Verifier(pem)
		if err != nil {
			return nil, fmt.Errorf("parsing signature key: %w", err)
		}
		opts.Verifier = verifier
	}

	if cfg.Feed == "bundled" {
		loaded, err := feed.Bundled()
		if err != nil {
			return nil, err
		}
		// A signature requirement cannot be met by the unsigned bundled feed;
		// surface that clearly rather than silently ignoring the requirement.
		if cfg.RequireSignature {
			return nil, fmt.Errorf("the bundled feed is unsigned but require_signature is set")
		}
		return loaded, nil
	}

	if isRemoteFeed(cfg.Feed) {
		ttl := feed.DefaultRefreshInterval
		if cfg.Refresh != "" {
			parsed, err := parseFeedRefresh(cfg.Refresh)
			if err != nil {
				return nil, fmt.Errorf("parsing slop.refresh %q: %w", cfg.Refresh, err)
			}
			ttl = parsed
		}
		cacheDir := cfg.CacheDir
		if cacheDir != "" && !filepath.IsAbs(cacheDir) {
			cacheDir = filepath.Join(scanRootDir(target), cacheDir)
		}
		return feed.LoadRemote(ctx, feed.RemoteOptions{
			URL:      cfg.Feed,
			CacheDir: cacheDir,
			TTL:      ttl,
			Offline:  offline,
			Verify:   opts,

			OnRequest: requests.note,
		})
	}

	path := cfg.Feed
	if !filepath.IsAbs(path) {
		path = filepath.Join(scanRootDir(target), path)
	}
	return feed.Load(path, opts)
}

// isRemoteFeed reports whether a feed value names a remotely fetched feed rather
// than a local path or the bundled feed.
func isRemoteFeed(v string) bool {
	return strings.HasPrefix(v, "https://") || strings.HasPrefix(v, "http://")
}

// parseFeedRefresh parses a refresh interval: a standard Go duration, or a
// bare "<n>d" days form (which time.ParseDuration does not accept). It matches
// the "7d"/"24h" style used elsewhere in .nox.yaml.
func parseFeedRefresh(s string) (time.Duration, error) {
	s = strings.TrimSpace(s)
	if rest, ok := strings.CutSuffix(s, "d"); ok {
		days, err := strconv.Atoi(strings.TrimSpace(rest))
		if err != nil {
			return 0, fmt.Errorf("invalid days value %q", s)
		}
		if days < 0 {
			return 0, fmt.Errorf("negative refresh interval %q", s)
		}
		return time.Duration(days) * 24 * time.Hour, nil
	}
	return time.ParseDuration(s)
}

// degradeTaintExtraction marks files whose taint extraction was abandoned.
const degradeTaintExtraction = degrade.Kind("taint_extraction")

// recordConfigDegradations reports .nox.yaml keys nox does not act on.
//
// Two kinds, and from where the operator sits they are the same failure: a key
// nox cannot parse, and a key nox parses and then ignores. Either way the
// policy they wrote is not the policy in force. Only the first used to be
// reported, and only by the CLI.
// contributeObservations shares security facts about dependencies with a
// configured intelligence service.
//
// Querying an endpoint and contributing to it are two decisions, and this is
// the second one. A lookup already transmits (ecosystem, package, version) for
// every dependency, so if querying implied contributing then "contribute:
// false" would be a lie for anyone with an endpoint configured. Querying is on
// by default; contributing is off until set, in config AND by the caller.
//
// Failure is recorded, never propagated. A scan that failed because an upload
// did would make opting in actively hostile, and would give operators a reason
// to switch off the thing that makes corroboration possible at all. So it is
// advisory, whatever the reason: no finding is missing, and no gate fails.
func contributeObservations(ctx context.Context, cfg *ScanConfig, opts ScanOptions, fs []findings.Finding, deg *degrade.Degradations) int {
	ic := cfg.Scan.Intelligence
	endpoint := ic.ResolvedEndpoint()
	if !opts.ContributeObservations || !ic.Contribute || endpoint == "" {
		return 0
	}

	// Consent is per installation and explicit. scan.intelligence.contribute is
	// project config and can be committed; it does not speak for whoever runs
	// the scan. Until this machine records acceptance of the current terms,
	// nothing is derived, no salt is created and no request is made - and the
	// scan says so, because a contribution that quietly stopped is the failure
	// this exists to prevent.
	switch status, rec := intel.LoadConsent(ic.ReporterSaltPath); status {
	case intel.ConsentGranted:
	case intel.ConsentStale:
		deg.AddAdvisory(degrade.IntelContribution,
			fmt.Sprintf("contribution is paused: you accepted terms %s and the current terms are %s",
				rec.TermsVersion, intel.TermsVersion),
			"nothing was contributed; read the new terms with `nox intel consent show` "+
				"and accept them with `nox intel consent accept`. The scan's own findings are unaffected")
		return 0
	default:
		deg.AddAdvisory(degrade.IntelContribution,
			"scan.intelligence.contribute is set but this machine has not accepted the contribution terms",
			"nothing was contributed; read the terms with `nox intel consent show` and "+
				"accept them with `nox intel consent accept`. The scan's own findings are unaffected")
		return 0
	}

	reporterID, err := intel.ReporterID(ic.ReporterSaltPath)
	if err != nil {
		// Without a stable identifier the observations would be unattributed
		// and could never corroborate, so sending them anyway would add volume
		// without adding evidence.
		deg.AddAdvisory(degrade.IntelContribution,
			fmt.Sprintf("reporter identity unavailable: %v", err),
			"no observations were contributed; this scan added nothing to the "+
				"intelligence network, and nothing left this environment")
		return 0
	}

	delKey, err := intel.DeletionKey(ic.ReporterSaltPath)
	if err != nil {
		deg.AddAdvisory(degrade.IntelContribution,
			fmt.Sprintf("deletion key unavailable: %v", err),
			"no observations were contributed; they could not have been erased later")
		return 0
	}

	obs := intel.Derive(fs, intel.DeriveOptions{
		ReporterID:       reporterID,
		ObservedAt:       time.Now().UTC().Format(time.RFC3339),
		ToolVersion:      opts.ToolVersion,
		ConsentVersion:   intel.TermsVersion,
		DeletionVerifier: intel.DeletionVerifier(delKey),
	})
	if len(obs) == 0 {
		return 0
	}

	ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()

	client := intel.NewClient(endpoint, intelHTTPClient())
	if ic.Attested {
		token := strings.TrimSpace(os.Getenv("NOX_INTEL_TOKEN"))
		if token == "" {
			deg.AddAdvisory(degrade.IntelContribution,
				"scan.intelligence.attested is set but NOX_INTEL_TOKEN is not",
				"nothing was contributed: an attested contribution needs the organisation token, and an "+
					"anonymous one could not count as an independent source. The scan's own findings are unaffected")
			return 0
		}
		client = client.WithToken(token)
	}
	res := client.Contribute(ctx, obs)
	if res.FirstError != nil {
		deg.AddAdvisory(degrade.IntelContribution,
			fmt.Sprintf("%d of %d observations were not accepted: %v",
				res.Rejected, res.Submitted, res.FirstError),
			"this scan contributed less than it intended; the scan's own findings "+
				"are unaffected")
	}
	// A rejected observation still left the machine.
	return res.Submitted
}

// intelHTTPClient returns the client used for vulnerability lookups. The
// timeout matches the analyzer's own default; a lookup that hangs is a scan
// that hangs.
func intelHTTPClient() *http.Client {
	return &http.Client{Timeout: 30 * time.Second}
}

func recordConfigDegradations(deg *degrade.Degradations, target string) {
	if unknown := UnknownConfigKeys(target); len(unknown) > 0 {
		deg.Add(degrade.Config,
			fmt.Sprintf(".nox.yaml has %d key(s) nox does not recognise: %s",
				len(unknown), strings.Join(unknown, ", ")),
			"they are ignored, so whatever they were meant to configure is not in effect; "+
				"check for a typo against the documented keys")
	}
	for _, k := range IneffectiveConfigKeys(target) {
		deg.Add(degrade.Config,
			fmt.Sprintf(".nox.yaml sets %s, which nox accepts but does not act on", k.Key),
			k.Reason)
	}
}

// scanRootDir returns the directory a relative config path is resolved against:
// the target itself when it is a directory, or its parent when it is a file.
func scanRootDir(target string) string {
	if info, err := os.Stat(target); err == nil && !info.IsDir() {
		return filepath.Dir(target)
	}
	return target
}

// discoverArtifacts walks the target, honoring .gitignore and config excludes,
// optionally restricting to files changed since a git ref, and filtering out
// excluded artifact types. It is stage 1 of the scan pipeline.
//
// Reports nox wrote are removed from the result and recorded on deg, for a
// single-file target too: the LSP scans one file at a time, and an editor that
// opens an old results.sarif should not light up with findings about nox's own
// rule descriptions. See skipGeneratedReports.
func discoverArtifacts(target string, cfg *ScanConfig, opts ScanOptions, deg *degrade.Degradations, omitted *[]discovery.Omission) ([]discovery.Artifact, error) {
	artifacts, err := walkArtifacts(target, cfg, opts, omitted)
	if err != nil {
		return nil, err
	}
	return skipGeneratedReports(artifacts, deg), nil
}

// walkArtifacts is discoverArtifacts before nox's own reports are removed.
func walkArtifacts(target string, cfg *ScanConfig, opts ScanOptions, omitted *[]discovery.Omission) ([]discovery.Artifact, error) {
	// A single-file target scans exactly that file — the walker skips its own
	// root, so pointing it at a file would yield nothing. The user named the
	// file explicitly, so gitignore/scan.exclude do not apply.
	if info, err := os.Stat(target); err == nil && !info.IsDir() {
		return singleFileArtifacts(target, cfg)
	}

	walker := discovery.NewWalker(target)
	// scan.exclude is a HARD exclude (explicit "never scan this"), kept separate
	// from .gitignore so the tracked-file override does not resurrect it — a
	// tracked file the user excluded (e.g. a rule-definition file) stays
	// excluded, including under --changed-since.
	walker.ExcludePatterns = cfg.Scan.Exclude
	// A scan must not read the report it is about to overwrite. See
	// ScanOptions.OutputDir.
	walker.InternalPaths = outputArtifactPaths(target, opts.OutputDir)
	walker.IncludePatterns = cfg.Scan.Include
	applyGitignore(walker, target, opts)

	// --tracked-only: restrict the walk to git-tracked files by seeding the
	// allow-list with `git ls-files`. Untracked working-tree files and
	// submodule contents (gitlinks, not listed) are excluded.
	//
	// A git failure here is a hard error, not a fallback. The previous
	// best-effort skip left the allow-list empty, which the walker treats as
	// "no restriction" — so --tracked-only silently INVERTED to scanning the
	// entire working tree, including the untracked and generated files the flag
	// exists to keep out. An operator using it to bound a CI or pre-commit scan
	// got the opposite of what they asked for, with no signal. As with --vex and
	// --terraform-plan, an explicit request that cannot be honoured must fail.
	if opts.TrackedOnly {
		tracked, err := git.TrackedFiles(target)
		if err != nil {
			return nil, fmt.Errorf("--tracked-only requires a git repository: %w", err)
		}
		walker.IncludePaths = make(map[string]bool, len(tracked))
		for _, f := range tracked {
			walker.IncludePaths[f] = true
		}
	}

	// When --changed-since is set, resolve the diff and wire it into the
	// walker as an allow-list BEFORE walking. Pushing this down avoids walking
	// unchanged subtrees in large monorepos. (Changed files are a subset of
	// tracked files, so this correctly narrows a --tracked-only scan further.)
	if opts.ChangedSince != "" {
		changed, err := git.ChangedFilesSince(target, opts.ChangedSince)
		if err != nil {
			return nil, fmt.Errorf("computing changed files: %w", err)
		}
		if len(changed) == 0 {
			return nil, nil
		}
		walker.IncludePaths = make(map[string]bool, len(changed))
		for _, f := range changed {
			walker.IncludePaths[f] = true
		}
	}

	var artifacts []discovery.Artifact
	var err error
	if omitted == nil {
		artifacts, err = walker.Walk()
	} else {
		artifacts, *omitted, err = walker.WalkWithOmissions()
	}
	if err != nil {
		return nil, err
	}
	return filterArtifactsByType(artifacts, excludeArtifactTypes(cfg)), nil
}

// applyGitignore sets the walker's ignore file handling for a scan of target.
// The core walk and the plugin-finding filter both take it from here, so a
// path is ignored or not by one decision whichever analyzer reports it.
func applyGitignore(walker *discovery.Walker, target string, opts ScanOptions) {
	if opts.NoRespectGitignore {
		walker.RespectGitignore = false
	} else if tracked, err := git.TrackedFiles(target); err == nil {
		// git never ignores a tracked file, so a source committed into an
		// otherwise-ignored directory (e.g. `mobile/` in .gitignore) must still
		// be scanned. Best-effort: outside a git repo this errors and the walker
		// applies ignore rules as before.
		walker.TrackedPaths = make(map[string]bool, len(tracked))
		for _, f := range tracked {
			walker.TrackedPaths[f] = true
		}
	}
}

// dropIgnoredPluginFindings removes plugin findings on paths the core walk
// skips under ignore files. A plugin walks the workspace itself, so without this
// a gitignored directory came back through it: on tokenops, 475 findings from
// an agent worktree under .claude/ (#830). Paths are root-relative here, as
// filterPluginFindingsByScope leaves them; a repository-scoped finding (empty
// path) or one outside the root is kept.
func dropIgnoredPluginFindings(in []findings.Finding, target string, opts ScanOptions) (kept []findings.Finding, dropped int) {
	if len(in) == 0 || opts.NoRespectGitignore {
		return in, 0
	}
	walker := discovery.NewWalker(ConfigRoot(target))
	applyGitignore(walker, target, opts)
	kept = make([]findings.Finding, 0, len(in))
	for i := range in {
		p := in[i].Location.FilePath
		if p != "" && !filepath.IsAbs(p) && !strings.HasPrefix(p, "../") && walker.Ignores(p) {
			dropped++
			continue
		}
		kept = append(kept, in[i])
	}
	return kept, dropped
}

// excludeArtifactTypes flattens the configured artifact-type exclusions.
func excludeArtifactTypes(cfg *ScanConfig) []string {
	var out []string
	for _, et := range cfg.Scan.ExcludeArtifactTypes {
		out = append(out, et.ArtifactTypes...)
	}
	return out
}

// singleFileArtifacts classifies one explicitly-named file into a single
// artifact for `nox scan <file>` (fast pre-commit hooks, editor integrations).
// The user named the file, so gitignore and scan.exclude do not apply; only the
// configured artifact-type exclusions do.
func singleFileArtifacts(path string, cfg *ScanConfig) ([]discovery.Artifact, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	reg := discovery.NewClassifierRegistry()
	reg.Register(&discovery.DefaultClassifier{})
	rel := filepath.Base(path)
	art := discovery.Artifact{
		Path:    filepath.ToSlash(rel),
		AbsPath: abs,
		Type:    reg.Classify(rel, info),
		Size:    info.Size(),
	}
	return filterArtifactsByType([]discovery.Artifact{art}, excludeArtifactTypes(cfg)), nil
}

// refineFindings applies all post-analysis transformations to the merged
// finding set in place: config-driven rule disabling/severity overrides,
// analyzer_rules, generated/noise-directory filtering for content rules,
// conditional severity, dedup + deterministic sort, inline suppressions,
// optional terraform-plan findings, baseline matching, and VEX. It is stage 3
// of the scan pipeline.
func refineFindings(allFindings *findings.FindingSet, cfg *ScanConfig, opts ScanOptions, target string, deg *degrade.Degradations, scanned []string, reasons *reasoning.Store) error {
	// Every config-driven removal below is wrapped so the candidate it deleted
	// leaves a trail. Without it an operator cannot tell "nox found nothing
	// here" from "nox found it and my config removed it", and those are very
	// different states to be in.
	//
	// The wrapper is a no-op on a nil store, so a scan that did not ask for
	// reasoning does not pay for the snapshots.
	withheld := func(reason string, remove func()) {
		recordWithheld(reasons, allFindings, reason, remove)
	}

	// Config rule disabling and severity overrides.
	if len(cfg.Scan.Rules.Disable) > 0 {
		withheld("removed by scan.rules.disable in .nox.yaml", func() {
			allFindings.RemoveByRuleIDs(cfg.Scan.Rules.Disable)
		})
	}
	for ruleID, sev := range cfg.Scan.Rules.SeverityOverride {
		allFindings.OverrideSeverity(ruleID, findings.Severity(sev))
	}

	// analyzer_rules: "disable" removes the listed rules for the matching paths;
	// "skip_analyzer" removes every rule belonging to the named analyzer for the
	// matching paths (all paths when none are given).
	for _, ar := range cfg.Scan.AnalyzerRules {
		switch ar.Action {
		case "disable":
			if len(ar.Rules) > 0 && len(ar.Paths) > 0 {
				withheld("removed by scan.analyzer_rules disable in .nox.yaml", func() {
					allFindings.RemoveByRuleIDsAndPaths(ar.Rules, ar.Paths)
				})
			}
		case "skip_analyzer":
			patterns := analyzerRulePatterns(ar.Analyzer)
			if len(patterns) == 0 {
				continue
			}
			paths := ar.Paths
			if len(paths) == 0 {
				paths = []string{"*"} // all files
			}
			withheld("removed by scan.analyzer_rules skip_analyzer "+ar.Analyzer+" in .nox.yaml", func() {
				allFindings.RemoveByRuleIDsAndPaths(patterns, paths)
			})
		}
	}

	// Drop content-rule findings (AI-*, MCP-*, DATA-001) on generated/vendored
	// files and inside test/fixture/example trees — false-positive sources.
	// Dependency scanning already ran against the same lockfiles, so no real
	// CVE is hidden. DATA-001 is in the same set for the same reason: a
	// lockfile lists its authors' e-mail addresses by design, and 239 DATA-001
	// findings on one composer.lock is not sensitive data in code, it is the
	// lockfile. The other DATA-* rules still fire there: a real one is a leak.
	if genPaths := cfg.Scan.GeneratedPaths.ResolveGeneratedPaths(); len(genPaths) > 0 {
		withheld("content rule dropped on a generated or vendored path", func() {
			allFindings.RemoveByRuleIDsAndPaths(NoiseDirDropRulePatterns(), genPaths)
		})
	}
	if noiseDirs := cfg.Scan.GeneratedPaths.ResolveNoiseDirs(); len(noiseDirs) > 0 {
		withheld("content rule dropped inside a test, fixture or example tree", func() {
			allFindings.RemoveByRuleIDsInDirs(NoiseDirDropRulePatterns(), noiseDirs)
		})
	}

	// Code-pattern findings inside a committed dependency tree describe the
	// dependency's code; secrets and dependency facts are kept (see
	// ThirdPartyDropRulePatterns). RealVuln: 548 such findings across 203
	// repositories, none matching a label.
	if !cfg.Scan.GeneratedPaths.Disabled {
		withheld("code-pattern rule dropped inside a third-party dependency tree", func() {
			allFindings.RemoveByRuleIDsInDirs(ThirdPartyDropRulePatterns(), ThirdPartyDirs())
		})
		// An e-mail address in seed data or a migration is a made-up demo
		// user. RealVuln development split: 758 DATA-001 findings in seed
		// files, none matching a label.
		withheld("e-mail address in seed data or a migration", func() {
			allFindings.RemoveByRuleIDsWhere([]string{"DATA-001"}, IsSeedDataPath)
		})
	}

	// Before the overrides below, which are the project's own word.
	owner, ownerSource := repositoryOwner(target)
	rateOwnWorkflows(allFindings, owner, ownerSource)

	// conditional_severity overrides based on rule + path.
	var supersededReasons []string
	if cfg.Scan.CommandLineFiles == "downgrade" {
		supersededReasons = []string{taintflow.CommandLineSeverityReason}
	}
	for _, cs := range cfg.Scan.ConditionalSeverity {
		if len(cs.Rules) > 0 && len(cs.Paths) > 0 {
			allFindings.OverrideSeverityByRulePatternsAndPaths(cs.Rules, cs.Paths, findings.Severity(cs.Severity), supersededReasons...)
		}
	}

	// Context-gated SAST severity: downgrade code-pattern findings located in
	// non-production trees (tests, examples, docs, vendored/generated/minified
	// code) by one level. Deterministic and based on
	// the path alone — the same finding is far less actionable in throwaway
	// code than in shipping source. Scoped to code-pattern families only (never
	// SEC-*/VULN-*/CONT-*/LIC-, see ContextDowngradeRulePatterns) and gated by
	// scan.context_downgrade (default on). Runs before dedup/sort; it changes
	// only Severity + audit Metadata, never fingerprints or ordering, so byte
	// output stays stable apart from the intended severity change. It also runs
	// AFTER user conditional_severity so an explicit override is the source of
	// truth and is never silently re-downgraded (that override wins).
	if cfg.Scan.ContextDowngradeEnabled() {
		globs := NonProductionPathGlobs()
		allFindings.DowngradeByRulePatternsAndPath(
			ContextDowngradeRulePatterns(),
			func(p string) bool { return MatchesNonProductionPath(p, globs) },
			"non-production",
		)
	}

	// Name the dataflows BEFORE collapsing them, because collapsing is what
	// destroys the evidence that there was ever more than one candidate.
	//
	// Dedup already knows that two findings describe one flow — that knowledge
	// is the whole basis on which it deletes one of them — and then throws it
	// away. Recording the relation first turns "two findings became one" into
	// something a reader can see and check, rather than a count that silently
	// went down.
	recordFlowIdentity(reasons, allFindings)

	// Collapse one dataflow reported from both ends. The built-in taint model
	// anchors a flow at its sink; the taint-analysis plugin anchors the same
	// flow at its source. Neither the fingerprint nor the location matches, so
	// one vulnerability survives as two findings and two baseline entries.
	// Runs before the class suppression below, which is location-keyed and
	// would otherwise be comparing against the wrong end of the flow.
	allFindings.DeduplicateFlows()

	// Drop a taint finding when another analyzer already reports the same vuln
	// class at the same location — e.g. the taint engine's TAINT-003 SSTI sink
	// firing on a render_template_string call that a variants CVE signature
	// (VARIANT-005) already covers. Keeps the more specific signature; reports
	// the vulnerability once instead of twice.
	// CODEINJ-001 (text evaluated as code, CWE-94) yields where a taint flow
	// already reports the line: TAINT-005 names eval CWE-95, a child of
	// CWE-94, which the CWE-equality yields below would not match. Only
	// taint (the same scan scope): yielding to AI-049 would make `--only code`
	// report a finding the full scan withholds.
	withheld("evaluated text already reported as a taint flow on this line", func() {
		allFindings.SuppressCoveredCWEs(codeeval.RuleID, "TAINT-", "CWE-94", "CWE-95")
	})

	allFindings.SuppressDuplicateVulnClass("TAINT-")

	// APPCFG-011 (a default password) yields where another rule already reports
	// a hardcoded credential on the same line: IAC-225 reports every password
	// literal in YAML, APPCFG-007 a secret's fallback. Measured on the
	// RealVuln dev split, 150 of 235 APPCFG-011 findings repeated such a line
	// and none of them added a true positive the other rule missed.
	withheld("default password already reported as a hardcoded credential on this line", func() {
		allFindings.SuppressCoveredCWE(appconfig.RuleDefaultCredential)
	})

	// FILEPATH-001 (a write under a name the function was handed) yields where
	// a taint flow already reports the same write as CWE-73: TAINT-004 traced
	// the request to that sink, which is the stronger claim about one line.
	withheld("file-name write already reported as a taint flow on this line", func() {
		allFindings.SuppressCoveredCWE(filectl.RuleID)
	})

	// CMDI-001 (a shell command built from a non-constant value) yields where
	// a taint flow already reports the same call as CWE-78: TAINT-002 traced
	// the request to that sink, which is the stronger claim about one line.
	withheld("shell command already reported as a taint flow on this line", func() {
		allFindings.SuppressCoveredCWE(shellcmd.RuleID)
	})

	// SSRF-001 (a request to a stored or caller-supplied URL) yields where a
	// taint flow already reports the same request as CWE-918 (TAINT-006).
	withheld("outbound request already reported as a taint flow on this line", func() {
		allFindings.SuppressCoveredCWE(outbound.RuleID)
	})

	// PATH-001 (a read of a joined path) yields where a taint flow already
	// reports the same read as CWE-22 (TAINT-004).
	withheld("joined-path read already reported as a taint flow on this line", func() {
		allFindings.SuppressCoveredCWE(pathjoin.RuleID)
	})

	// ARCHIVE-001 (an archive entry written under its own name) yields where
	// a taint flow already reports the same write as CWE-22 (TAINT-004): the
	// flow traced the archive's origin to that sink, the stronger claim.
	// ARCHIVE-002 (CWE-59) is a different weakness and stays.
	withheld("archive entry write already reported as a taint flow on this line", func() {
		allFindings.SuppressCoveredCWE(archiveextract.RuleNoContainment)
	})

	// XXE-001 (a parser left able to resolve external entities) yields where
	// a taint flow already reports the same parse as CWE-611.
	withheld("XML parser already reported as a taint flow on this line", func() {
		allFindings.SuppressCoveredCWE(xmlentity.RuleID)
	})

	// XSS-002 (HTML built in code from a value) yields where a taint flow
	// already reports the same sink as CWE-79 (TAINT-003).
	withheld("built HTML already reported as a taint flow on this line", func() {
		allFindings.SuppressCoveredCWE(templates.RuleCodeHTML)
	})

	// SQLI-001 (SQL text built from a non-constant value) yields where a
	// taint flow already reports the same query as CWE-89 (TAINT-001).
	withheld("spliced SQL already reported as a taint flow on this line", func() {
		allFindings.SuppressCoveredCWE(sqltext.RuleID)
	})

	// DESER-001 (an unsafe deserializer given non-constant data) yields where
	// a taint flow already reports the same call as CWE-502 (TAINT-005).
	withheld("deserializer already reported as a taint flow on this line", func() {
		allFindings.SuppressCoveredCWE(deserial.RuleID)
	})

	allFindings.Deduplicate()
	allFindings.SortDeterministic()

	applySuppressions(allFindings, target, deg, scanned, opts.Scopes)

	// Scan a terraform plan if provided. A plan path is only ever set because
	// the operator asked for it, so a plan that cannot be read or parsed is an
	// error: silently scanning nothing while reporting success would let a
	// typo'd path masquerade as a clean infrastructure review.
	if opts.TerraformPlanPath != "" {
		tfPlanPath := opts.TerraformPlanPath
		if !filepath.IsAbs(tfPlanPath) {
			tfPlanPath = filepath.Join(ConfigRoot(target), tfPlanPath)
		}
		tfFindings, tfErr := iac.ScanTerraformPlan(tfPlanPath)
		if tfErr != nil {
			return fmt.Errorf("scanning terraform plan %s: %w", opts.TerraformPlanPath, tfErr)
		}
		if tfFindings != nil {
			tfItems := tfFindings.Findings()
			for i := range tfItems {
				allFindings.Add(tfItems[i])
			}
		}
	}

	// Baseline matching. An explicit --baseline override (opts.BaselinePath)
	// wins over .nox.yaml's policy.baseline_path; when neither is set the
	// baseline is auto-discovered at .nox/baseline.json under the target.
	baselinePath := opts.BaselinePath
	if baselinePath == "" {
		baselinePath = cfg.Policy.BaselinePath
	}
	if baselinePath == "" {
		baselinePath = baseline.DefaultPath(ConfigRoot(target))
	} else if !filepath.IsAbs(baselinePath) {
		baselinePath = filepath.Join(ConfigRoot(target), baselinePath)
	}
	applyBaseline(allFindings, baselinePath, deg)

	// VEX document.
	vexPath := opts.VEXPath
	if vexPath == "" {
		vexPath = cfg.Policy.VEXPath
	}
	// As with the terraform plan, the path is explicit — from a flag or from
	// .nox.yaml — so failing to load it is an error rather than a silent no-op
	// that would leave every waiver unapplied.
	if vexPath != "" {
		if !filepath.IsAbs(vexPath) {
			vexPath = filepath.Join(ConfigRoot(target), vexPath)
		}
		vexDoc, vexErr := vex.LoadVEX(vexPath)
		if vexErr != nil {
			return fmt.Errorf("loading VEX document %s: %w", vexPath, vexErr)
		}
		reportWithdrawnVEXStatements(vexDoc, vexPath, deg)
		applyVEX(allFindings, vexDoc, vexPath, target, deg)
	}

	return nil
}

// evaluatePolicy runs the configured fail-on / baseline policy gate over the
// refined findings. It returns nil when no policy is configured. Stage 4.
func evaluatePolicy(cfg *ScanConfig, allFindings *findings.FindingSet, caps *capability.Registry,
	cov *capability.Coverage) *policy.Result {
	// A project that declares a capability requirement has configured a policy,
	// even with no severity threshold set. Leaving it out of this condition
	// would accept the setting and never evaluate it — a gate that looks
	// configured and is not, which is the exact defect Config.Validate exists
	// to prevent for fail_on.
	if cfg.Policy.FailOn == "" && cfg.Policy.BaselineMode == "" &&
		len(cfg.Policy.Budget) == 0 && len(cfg.Policy.RequireCapabilities) == 0 {
		return nil
	}
	policyCfg := policyConfigFrom(cfg)
	result := policy.Evaluate(policyCfg, allFindings.Findings())
	return policy.EvaluateCapabilities(policyCfg, caps, cov, result)
}

// policyBudget converts the string-keyed budget from config into the
// severity-keyed map the policy package expects.
func policyBudget(in map[string]int) map[findings.Severity]int {
	if len(in) == 0 {
		return nil
	}
	out := make(map[findings.Severity]int, len(in))
	for sev, n := range in {
		out[findings.Severity(sev)] = n
	}
	return out
}

// analyzerTask runs one analyzer against the discovered artifacts. Wrapping
// each analyzer as a uniform task lets sequential and parallel execution share
// a single runner.
type analyzerTask func(context.Context) error

// scanFlowsTogether runs taintflow and agentflow over one walk of the source
// files (see flowunits), each into its own FindingSet, so the findings are
// what each would report on its own. Without af it is taintflow on its own.
func scanFlowsTogether(ctx context.Context, artifacts []discovery.Artifact, tf *taintflow.Analyzer, af *agentflow.Analyzer, addFindings func(*findings.FindingSet), unitsOut *callgraph.SourceBuilder) error {
	taintFS, agentFS := findings.NewFindingSet(), findings.NewFindingSet()
	err := flowunits.WalkContent(ctx, artifacts, func(path string, content []byte, units []taint.Unit) {
		tf.ScanUnits(taintFS, path, units)
		if af != nil {
			af.ScanUnits(agentFS, units)
		}
		unitsOut.Add(path, content, units)
	})
	if err != nil {
		return err
	}
	addFindings(taintFS)
	addFindings(agentFS)
	return nil
}

// runAnalyzerTasks executes tasks sequentially (deterministic, for debugging)
// or in parallel via errgroup, returning the first error and canceling
// siblings through the group context.
func runAnalyzerTasks(ctx context.Context, tasks []analyzerTask, sequential bool) error {
	if sequential {
		for _, t := range tasks {
			if err := t(ctx); err != nil {
				return err
			}
		}
		return nil
	}
	g, gctx := errgroup.WithContext(ctx)
	for _, t := range tasks {
		t := t
		g.Go(func() error { return t(gctx) })
	}
	return g.Wait()
}

// loadGHAWorkflowContent reads the contents of every artifact under
// .github/workflows/ so that the GH Actions context-aware downgrade pass
// has the full file body available when evaluating findings.
func loadGHAWorkflowContent(artifacts []discovery.Artifact) map[string][]byte {
	out := map[string][]byte{}
	for _, a := range artifacts {
		if !strings.HasPrefix(a.Path, ".github/workflows/") {
			continue
		}
		b, err := os.ReadFile(a.AbsPath)
		if err != nil {
			continue
		}
		out[a.Path] = b
	}
	return out
}

func loadCustomRules(path string) (*rules.RuleSet, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("custom rules path %s: %w", path, err)
	}
	if info.IsDir() {
		return rules.LoadRulesFromDir(path)
	}
	return rules.LoadRulesFromFile(path)
}

// RunStagedScan executes the scan pipeline against only git-staged files. It
// reads file content from the git index (not the working tree) so that
// pre-commit hooks scan exactly what will be committed. A temporary directory
// is created with the staged content, scanned using the standard pipeline, and
// finding paths are remapped to their original repository-relative locations.
func RunStagedScan(repoRoot string) (*ScanResult, error) {
	return RunStagedScanWithOptions(repoRoot, ScanOptions{})
}

// RunStagedScanWithOptions executes a staged-files scan with the given options.
//
//nolint:gocritic // ScanOptions is a public API surface; passing by value keeps callers ergonomic.
func RunStagedScanWithOptions(repoRoot string, opts ScanOptions) (*ScanResult, error) {
	stagedPaths, err := git.StagedFiles(repoRoot)
	if err != nil {
		return nil, fmt.Errorf("listing staged files: %w", err)
	}

	if len(stagedPaths) == 0 {
		// Nothing staged — return clean result.
		return &ScanResult{
			Findings:    findings.NewFindingSet(),
			Inventory:   &deps.PackageInventory{},
			AIInventory: &ai.Inventory{},
			Rules:       rules.NewRuleSet(),
		}, nil
	}

	// Write staged content to a temp directory so the existing scan pipeline
	// can consume it unchanged.
	tmpDir, err := os.MkdirTemp("", "nox-staged-*")
	if err != nil {
		return nil, fmt.Errorf("creating temp dir: %w", err)
	}
	defer func() {
		if err := os.RemoveAll(tmpDir); err != nil {
			return
		}
	}()

	for _, p := range stagedPaths {
		content, err := git.StagedContent(repoRoot, p)
		if err != nil {
			return nil, fmt.Errorf("reading staged content for %s: %w", p, err)
		}

		dest := filepath.Join(tmpDir, p)
		if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
			return nil, fmt.Errorf("creating dir for %s: %w", p, err)
		}
		if err := os.WriteFile(dest, content, 0o644); err != nil {
			return nil, fmt.Errorf("writing staged file %s: %w", p, err)
		}
	}

	// Copy .nox.yaml config if it exists so exclusion patterns apply.
	if cfgData, err := os.ReadFile(filepath.Join(repoRoot, ".nox.yaml")); err == nil {
		_ = os.WriteFile(filepath.Join(tmpDir, ".nox.yaml"), cfgData, 0o644)
	}

	// Run the standard scan against the temp directory. Paths in findings
	// will be relative to tmpDir, which mirrors the repository-relative
	// structure, so no remapping is needed.
	// opts is threaded through deliberately: this previously called
	// RunScan(tmpDir) and dropped every option, so --rules, --offline, --vex and
	// friends were silently ignored whenever --staged was used.
	//
	// ChangedSince is cleared because the temp directory is not a git
	// repository — a staged scan already IS a changed-files scan, and leaving
	// the ref set would make discovery fail.
	//
	// TrackedOnly is cleared for the same reason, and it costs nothing: the
	// staged set is by definition a subset of the tracked set, so the flag's
	// guarantee already holds. Leaving it set would make --staged --tracked-only
	// fail with "requires a git repository", which is true of the temp directory
	// and false of what the operator asked for.
	stagedOpts := opts
	stagedOpts.ChangedSince = ""
	stagedOpts.TrackedOnly = false

	result, err := RunScanWithOptions(tmpDir, stagedOpts)
	if err != nil {
		return nil, err
	}

	return result, nil
}

// HistoryScanOptions configures git history scanning.
type HistoryScanOptions struct {
	// MaxDepth limits the number of commits to traverse. 0 means unlimited.
	MaxDepth int

	// Branch is the branch to scan. Defaults to HEAD.
	Branch string

	// Since is a bookmark commit SHA. When set, only commits after this
	// SHA are scanned (for incremental history scanning).
	Since string

	// ScanOptions are passed through to the secrets analyzer.
	ScanOptions ScanOptions
}

// RunHistoryScan traverses git history and scans each changed file for
// secrets. It uses the git history walker to enumerate commits and feeds
// file content through the secrets analyzer. Findings include commit
// metadata (SHA, author, date) in their Metadata map.
func RunHistoryScan(repoRoot string, opts *HistoryScanOptions) (*ScanResult, error) {
	allFindings := findings.NewFindingSet()
	allRules := rules.NewRuleSet()

	secretsAnalyzer := secrets.NewAnalyzer()
	scanRules := secretsAnalyzer.Rules()
	for _, r := range scanRules.Rules() {
		allRules.Add(r)
	}

	// Honour --rules here too. HistoryScanOptions carried a ScanOptions field
	// that nothing ever read, so custom rules were silently dropped for
	// --history scans — the flag appeared to work and quietly did nothing.
	if path := opts.ScanOptions.CustomRulesPath; path != "" {
		if !filepath.IsAbs(path) {
			path = filepath.Join(repoRoot, path)
		}
		customRules, err := loadCustomRules(path)
		if err != nil {
			return nil, fmt.Errorf("loading custom rules: %w", err)
		}
		for _, r := range customRules.Rules() {
			if scanRules.HasID(r.ID) {
				return nil, fmt.Errorf("custom rule %s conflicts with a built-in rule ID", r.ID)
			}
			scanRules.Add(r)
			allRules.Add(r)
		}
	}

	engine := rules.NewEngine(scanRules)

	walkOpts := git.WalkHistoryOptions{
		MaxDepth: opts.MaxDepth,
		Branch:   opts.Branch,
		Since:    opts.Since,
	}

	err := git.WalkHistory(repoRoot, walkOpts, func(diff git.HistoryDiff) error {
		matches, scanErr := engine.ScanFile(diff.FilePath, diff.Content)
		if scanErr != nil {
			return nil // skip files that fail to scan
		}

		for i := range matches {
			// Attach commit metadata.
			if matches[i].Metadata == nil {
				matches[i].Metadata = make(map[string]string)
			}
			matches[i].Metadata["commit_sha"] = diff.Commit.SHA
			matches[i].Metadata["commit_author"] = diff.Commit.Author
			matches[i].Metadata["commit_date"] = diff.Commit.Date.Format("2006-01-02T15:04:05Z")
			matches[i].Metadata["commit_message"] = diff.Commit.Message

			allFindings.Add(matches[i])
		}

		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("history scan: %w", err)
	}

	allFindings.Deduplicate()
	allFindings.SortDeterministic()

	return &ScanResult{
		Findings:    allFindings,
		Inventory:   &deps.PackageInventory{},
		AIInventory: &ai.Inventory{},
		Rules:       allRules,
	}, nil
}

// SeverityMeetsThreshold returns true if the given severity is at or above the
// threshold severity. Lower rank = more severe (critical=0, high=1, etc.).
func SeverityMeetsThreshold(severity, threshold findings.Severity) bool {
	rank := map[findings.Severity]int{
		findings.SeverityCritical: 0,
		findings.SeverityHigh:     1,
		findings.SeverityMedium:   2,
		findings.SeverityLow:      3,
		findings.SeverityInfo:     4,
	}
	sr, ok1 := rank[severity]
	tr, ok2 := rank[threshold]
	if !ok1 || !ok2 {
		return false
	}
	return sr <= tr
}

// ConfidenceMeetsThreshold returns true if the given confidence is at or above
// the threshold confidence. Lower rank = more certain (high=0, medium=1, low=2).
// An unknown/empty threshold accepts everything so callers can pass through.
func ConfidenceMeetsThreshold(confidence, threshold findings.Confidence) bool {
	rank := map[findings.Confidence]int{
		findings.ConfidenceHigh:   0,
		findings.ConfidenceMedium: 1,
		findings.ConfidenceLow:    2,
	}
	tr, ok := rank[threshold]
	if !ok {
		return true
	}
	cr, ok := rank[confidence]
	if !ok {
		return false
	}
	return cr <= tr
}

// filterPluginFindingsByScope drops plugin findings outside the scan's
// configured scope, returning the survivors and the drop count.
//
// Scope is `scan.exclude` and `scan.include` together, with exclude winning —
// the same precedence the walker applies to core findings. include was wired
// into the walker alone at first, which made one setting mean two things: an
// operator narrowing a scan to src/** still got plugin findings from vendor/.
//
// A plugin's `scan` tool walks the workspace root itself and is handed only
// workspace_root, so it never sees `scan.exclude`. That made any required
// analysis plugin re-surface exactly the files the operator excluded: on nox's
// own repo, requiring the code-analysis plugins took a clean grade-A self-scan
// (3 findings) to grade F (47), and 38 of those 47 were on excluded paths —
// principally the intentionally-vulnerable fixture corpora
// (testdata/precision-suite, testdata/metamorphic-corpus) that exist to be
// found by the precision and metamorphic harnesses, not by the self-scan.
//
// The boundary is enforced here, host-side, rather than by passing the patterns
// down: a plugin is third-party code and cannot be relied on to honour an
// exclusion it is merely told about. Filtering through the same
// discovery.IsIgnored matcher the walker uses means "excluded" means the same
// thing no matter which analyzer produced the finding.
//
// Paths are made relative to the scan root before matching, since patterns like
// "testdata/" are written relative to the repository while plugins commonly
// report absolute paths. A finding with no path is repository-scoped and is
// never excluded — there is no path for a pattern to match.
func filterPluginFindingsByScope(in []findings.Finding, target string, patterns, include []string) (kept []findings.Finding, dropped int) {
	if len(in) == 0 {
		return in, 0
	}

	// The root must be absolute to be comparable: plugins report absolute
	// paths (they are handed an absolute workspace_root), while the target is
	// commonly ".". filepath.Rel refuses to relate a relative base to an
	// absolute path, so a relative root left every plugin path absolute and no
	// root-relative pattern could ever match it.
	root := ConfigRoot(target)
	if abs, err := filepath.Abs(root); err == nil {
		root = abs
	}
	kept = make([]findings.Finding, 0, len(in))
	for i := range in {
		p := in[i].Location.FilePath
		if p == "" {
			kept = append(kept, in[i])
			continue
		}
		rel := p
		if filepath.IsAbs(rel) {
			if r, err := filepath.Rel(root, rel); err == nil {
				rel = r
			}
		}
		rel = filepath.ToSlash(rel)
		// The finding names the scan root itself: it is repository-scoped, not
		// located in a file (nox/depconfusion's DEPCONF-002, "no private
		// registry config for this ecosystem", is a property of the repo). The
		// empty path is the canonical spelling for that — the suppression pass
		// already reads it as "repository-scoped rather than located" — and it
		// keeps the absolute machine path out of the v2 fingerprint, which
		// otherwise made such a finding unbaselineable anywhere but the machine
		// that produced it.
		if rel == "." {
			f := in[i]
			f.Location.FilePath = ""
			kept = append(kept, f)
			continue
		}
		// A path outside the scan root cannot be described by a root-relative
		// pattern, and is not ours to rewrite; keep it as reported.
		if strings.HasPrefix(rel, "../") {
			kept = append(kept, in[i])
			continue
		}
		if len(patterns) > 0 && discovery.IsIgnored(rel, patterns) {
			dropped++
			continue
		}
		// The include allow-list, applied through the same matcher the walker
		// uses, so "in scope" means one thing regardless of which analyzer
		// produced the finding.
		if len(include) > 0 && !discovery.MatchesInclude(rel, include) {
			dropped++
			continue
		}
		// Record the finding against the same root-relative path convention
		// core findings use. Left absolute, the same physical file appeared
		// under two spellings: the unused-waiver check (which groups by path)
		// then tested every waiver in the file against only one group's
		// findings and reported live waivers as dead, and the v2 fingerprint
		// hashed a machine-specific absolute path so no baseline could match
		// across machines.
		f := in[i]
		f.Location.FilePath = rel
		kept = append(kept, f)
	}
	return kept, dropped
}

// ConfigRoot returns the directory that paths relative to a scan target
// resolve against — the baseline, the VEX document, custom rules, a Terraform
// plan, and the source files findings point at.
//
// A target may be a single file (`nox scan main.go`), and joining a relative
// path onto a file path yields main.go/.nox/baseline.json, which cannot exist.
// Every such lookup then failed: the baseline was reported unloadable, and the
// file could not be re-read to apply its nox:ignore comments — so a single-file
// scan silently reported findings the operator had waived. Resolving against
// the file's directory is both what the operator means and what the rest of the
// scan already assumes: for a file target, finding paths are recorded relative
// to that same directory.
//
// A target that cannot be stat'd is returned unchanged, leaving the caller's
// existing error handling to report it rather than guessing here.
func ConfigRoot(target string) string {
	if fi, err := os.Stat(target); err == nil && !fi.IsDir() {
		return filepath.Dir(target)
	}
	return target
}

// withdrawnWaiverNote explains a waiver that names a withdrawn rule, or returns
// "" when none of its IDs was withdrawn.
//
// Without this an operator who waived a rule nox has since retracted is told
// the finding "may have been fixed" and to "check the rule ID" -- wrong on both
// counts, and it invites them to go looking for a finding that cannot exist.
func withdrawnWaiverNote(ids []string) string {
	var notes []string
	for _, id := range ids {
		w, ok := rules.Withdrawn(id)
		if !ok {
			continue
		}
		notes = append(notes, fmt.Sprintf("%s was withdrawn in %s: %s", w.ID, w.Version, w.Reason))
	}
	if len(notes) == 0 {
		return ""
	}
	return strings.Join(notes, " ") +
		" Nothing reports this condition now, so the waiver can be deleted."
}

// sweepWaiversInCleanFiles reports waivers in files that produced no finding.
//
// The unused-waiver check is driven by findings grouped by path, so it only
// ever examined files that already had one. A waiver in an otherwise-clean
// file was invisible — and that is exactly where a dead waiver is most likely
// to hide, since the usual way one dies is the finding it covered getting
// fixed. The gap surfaced by accident: enabling analysis plugins spread
// findings across many more files and five dead waivers in nox's own source
// appeared at once, purely because those files now had some unrelated finding.
// Whether a waiver is reported must not depend on whether something else in
// the same file happened to fire.
//
// Every waiver found here is by definition unused: the file produced no
// finding for it to suppress. Expired and doc-example directives are excluded
// on the same grounds as the main path.
func sweepWaiversInCleanFiles(byFile map[string][]int, target string, deg *degrade.Degradations, scanned []string, scopes ScopeSet) {
	if len(scanned) == 0 {
		return
	}
	root := ConfigRoot(target)
	for _, rel := range scanned {
		if _, hasFindings := byFile[rel]; hasFindings {
			continue // already evaluated against its own findings
		}
		fullPath := rel
		if !filepath.IsAbs(fullPath) {
			fullPath = filepath.Join(root, fullPath)
		}
		content, err := os.ReadFile(fullPath)
		if err != nil {
			// A file the scan just read that cannot be read now is not worth a
			// degradation of its own: it produced no findings, so no waiver of
			// the operator's is going unapplied.
			continue
		}
		// Cheap reject before parsing: the directive keyword must appear at all.
		if !bytes.Contains(content, []byte("nox:")) {
			continue
		}
		for _, s := range suppress.ScanForSuppressions(content, rel) {
			if s.DocExample || s.InvalidExpiry != "" {
				continue
			}
			if s.Expires != nil && timeNow().After(*s.Expires) {
				continue
			}
			if !scopes.WaiverRulesRan(s.RuleIDs) {
				continue
			}
			reportUnusedWaiver(deg, rel, s.Line, s.RuleIDs,
				"this waiver is not suppressing anything — the finding it covered may have been fixed, "+
					"in which case remove the waiver; otherwise check the rule ID and that a dedicated "+
					"nox:ignore comment sits on the line directly above the code")
		}
	}
}

// suppressionCovers reports whether an inline directive waives a finding,
// under the finding's own rule ID or under a retired ID it inherited.
//
// The retired-ID leg is what keeps `# nox:ignore IAC-310` working after
// IAC-310 was retired into IAC-018: the comment names an ID the scanner no
// longer emits, and without this the waived finding would come back reported
// under the surviving ID. See findings.Finding.RetiredRuleIDs.
func suppressionCovers(s suppress.Suppression, f *findings.Finding) bool {
	now := timeNow()
	if s.MatchesFinding(f.RuleID, f.Location.StartLine, now) {
		return true
	}
	for _, id := range f.RetiredRuleIDs {
		if s.MatchesFinding(id, f.Location.StartLine, now) {
			return true
		}
	}
	return false
}

// applySuppressions reads files that have findings and marks suppressed
// findings. scanned lists every file the scan looked at, so waivers in files
// that produced no finding are still checked — see sweepWaiversInCleanFiles.
func applySuppressions(fs *findings.FindingSet, target string, deg *degrade.Degradations, scanned []string, scopes ScopeSet) {
	// Group findings by file.
	byFile := make(map[string][]int)
	items := fs.Findings()
	for i := range items {
		byFile[items[i].Location.FilePath] = append(byFile[items[i].Location.FilePath], i)
	}

	defer sweepWaiversInCleanFiles(byFile, target, deg, scanned, scopes)

	for filePath, indices := range byFile {
		// A finding with no file path has no file to read suppressions from —
		// dependency and plugin findings are often repository-scoped rather
		// than located. Joining "" to the target yields the target directory,
		// whose read fails, which then reported a degradation on a perfectly
		// healthy scan. Nothing was missed here, so nothing is reported.
		if filePath == "" {
			continue
		}

		fullPath := filePath
		if !filepath.IsAbs(fullPath) {
			fullPath = filepath.Join(ConfigRoot(target), fullPath)
		}

		// The same reasoning as the empty path above, one step further: a
		// repository-scoped finding may name the workspace root itself rather
		// than a file. nox/depconfusion's DEPCONF-002 ("no private registry
		// config for the npm ecosystem") is a property of the repository, not
		// of any one file, so it reports the root — and reading a directory
		// failed, degrading a perfectly healthy scan. A directory holds no
		// nox:ignore comments, so nothing was missed and nothing is reported.
		if fi, statErr := os.Stat(fullPath); statErr == nil && fi.IsDir() {
			continue
		}

		content, err := os.ReadFile(fullPath)
		if err != nil {
			// Fails safe — findings stay reported rather than being wrongly
			// suppressed — but the operator's nox:ignore comments in this file
			// are not being honoured, which is surprising enough to surface.
			deg.Add(degrade.Suppression,
				fmt.Sprintf("%s could not be re-read to apply inline suppressions: %v", filePath, err),
				"nox:ignore comments in this file were not applied; its findings may be reported despite being waived")
			continue
		}

		suppressions := suppress.ScanForSuppressions(content, filePath)

		// A waiver whose expiry date will not parse is not applied — see
		// Suppression.InvalidExpiry. Say so, or the operator sees an
		// unexplained finding they believe they waived.
		for i := range suppressions {
			if suppressions[i].InvalidExpiry == "" {
				continue
			}
			deg.Add(degrade.Suppression,
				fmt.Sprintf("%s:%d has an unparseable expiry date %q (expected YYYY-MM-DD)",
					filePath, suppressions[i].Line, suppressions[i].InvalidExpiry),
				"this waiver was NOT applied and its findings are reported; fix the date to restore it")
		}
		if len(suppressions) == 0 {
			continue
		}

		items := fs.Findings()
		// Every matching suppression is marked used, not just the first: two
		// waivers may legitimately cover the same finding, and breaking early
		// would report the second as unused below.
		used := make([]bool, len(suppressions))
		for _, idx := range indices {
			f := items[idx]
			suppressed := false
			for si := range suppressions {
				if suppressionCovers(suppressions[si], &f) {
					used[si] = true
					suppressed = true
				}
			}
			if suppressed {
				fs.SetStatus(idx, findings.StatusSuppressed)
			}
		}

		// A waiver that suppressed nothing is reported. The operator believes a
		// finding is waived when it is not, and nothing else says otherwise.
		//
		// The common cause is a dedicated directive whose reason wrapped onto a
		// second comment line: the directive applies to the next non-blank line,
		// so it lands on the continuation comment and the code below stays
		// reported. A mistyped rule ID and a waiver left behind after the finding
		// was fixed produce the same silence.
		//
		// An unparseable expiry is already reported above; do not say it twice.
		// A correctly-parsed EXPIRED waiver is also excluded: it is meant to stop
		// applying, so its findings returning is the feature working, not a
		// mistake to warn about.
		for si := range suppressions {
			if used[si] || suppressions[si].InvalidExpiry != "" {
				continue
			}
			if suppressions[si].Expires != nil && timeNow().After(*suppressions[si].Expires) {
				continue
			}
			// A directive inside a fenced code block in markdown is documentation
			// showing the syntax, not a waiver anyone expects to apply — reporting
			// it as unused is pure noise. nox's own README trips this.
			if suppressions[si].DocExample {
				continue
			}
			// A waiver for a rule this scan's scopes did not run matched
			// nothing because nothing was looked for; it is not unused.
			if !scopes.WaiverRulesRan(suppressions[si].RuleIDs) {
				continue
			}
			reportUnusedWaiver(deg, filePath, suppressions[si].Line, suppressions[si].RuleIDs,
				"this waiver is not suppressing anything — check the rule ID, whether the finding moved, "+
					"and that a dedicated nox:ignore comment sits on the line directly above the code (a reason "+
					"wrapped onto a second comment line takes the waiver with it)")
		}
	}
}

// reportUnusedWaiver records a waiver that suppressed nothing.
//
// There are two callers — the sweep over files with no finding and the per-file
// pass over files that have some — and this is the one place either of them
// decides what to say. Until v1.38.1 each built its own message, and only the
// sweep asked the tombstone registry: a waiver naming a withdrawn rule in a file
// with any other finding was told to "check the rule ID", which is wrong in both
// directions. The finding was not fixed and the ID is not a typo; the rule is
// gone, and saying so is the whole reason the registry exists.
//
// generic is the caller's advice for a waiver on a LIVE rule, which does differ
// between the paths: only the per-file pass can know the finding merely moved.
func reportUnusedWaiver(deg *degrade.Degradations, file string, line int, ruleIDs []string, generic string) {
	ids := strings.Join(ruleIDs, ",")
	if why := withdrawnWaiverNote(ruleIDs); why != "" {
		deg.Add(degrade.Suppression, fmt.Sprintf("%s:%d waives %s, which was withdrawn", file, line, ids), why)
		return
	}
	deg.Add(degrade.Suppression, fmt.Sprintf("%s:%d waives %s but matched no finding", file, line, ids), generic)
}

// reportWithdrawnVEXStatements explains VEX statements whose rule was withdrawn.
//
// The third place an operator writes a rule ID down, and the quietest of the
// three: VEX reports nothing at all about statements that match no finding, so
// a statement naming a withdrawn rule is invisible twice over.
func reportWithdrawnVEXStatements(doc *vex.Document, path string, deg *degrade.Degradations) {
	if doc == nil {
		return
	}
	seen := map[string]int{}
	for _, st := range doc.Statements {
		id := strings.ToUpper(strings.TrimSpace(st.VulnerabilityID))
		if _, ok := rules.Withdrawn(id); ok {
			seen[id]++
		}
	}
	for id, n := range seen {
		w, _ := rules.Withdrawn(id)
		stmts := "statement"
		if n > 1 {
			stmts = "statements"
		}
		deg.Add(degrade.Suppression,
			fmt.Sprintf("%s holds %d %s for %s, which was withdrawn", path, n, stmts, id),
			fmt.Sprintf("%s was withdrawn in %s: %s Nothing reports this condition now, so these "+
				"statements can be deleted.", w.ID, w.Version, w.Reason))
	}
}

// reportWithdrawnBaselineEntries explains baseline entries whose rule was
// withdrawn.
//
// The waiver sweep does this for `nox:ignore` comments. A baseline is the other
// place an operator writes a rule ID down, and it fails more quietly: a waiver
// at least gets an unused-waiver degradation, while a baseline entry for a
// withdrawn rule produces nothing at all.
func reportWithdrawnBaselineEntries(bl *baseline.Baseline, path string, deg *degrade.Degradations) {
	seen := map[string]int{}
	for _, e := range bl.Entries {
		if _, ok := rules.Withdrawn(e.RuleID); ok {
			seen[e.RuleID]++
		}
	}
	for id, n := range seen {
		w, _ := rules.Withdrawn(id)
		entries := "entry"
		if n > 1 {
			entries = "entries"
		}
		deg.Add(degrade.Baseline,
			fmt.Sprintf("%s holds %d %s for %s, which was withdrawn", path, n, entries, id),
			fmt.Sprintf("%s was withdrawn in %s: %s Nothing reports this condition now, so these "+
				"entries can be deleted.", w.ID, w.Version, w.Reason))
	}
}

// applyBaseline loads a baseline file and marks matched findings.
func applyBaseline(fs *findings.FindingSet, baselinePath string, deg *degrade.Degradations) {
	bl, err := baseline.Load(baselinePath)
	if err != nil {
		// No baseline is the normal state before the first `nox baseline write`,
		// so absence is silent. A baseline that exists but will not load is
		// different: under baseline_mode it changes what the gate enforces, so
		// it must not pass unnoticed.
		if !os.IsNotExist(err) {
			deg.Add(degrade.Baseline,
				fmt.Sprintf("%s could not be loaded: %v", baselinePath, err),
				"findings are not being classified against the baseline; known-vs-new status is unreliable")
		}
		return
	}
	if bl.Len() == 0 {
		return
	}

	// An entry naming a WITHDRAWN rule can never match: nothing emits that ID
	// any more and nothing will. Without this it is simply inert -- the
	// operator sees no finding, no suppression and no explanation, which is
	// the silence tombstones exist to end. It is reported once per rule rather
	// than once per entry, because a baseline commonly holds many entries for
	// one rule and repeating the reason for each helps nobody.
	reportWithdrawnBaselineEntries(bl, baselinePath, deg)

	// A consuming matcher, not bl.Match. One entry accepts one finding, so a
	// baseline written when a file had two continue-on-error steps does not
	// silently accept the third somebody adds later — see baseline.Matcher.
	m := bl.NewMatcher()
	items := fs.Findings()
	for i := range items {
		f := items[i]
		if f.Status != "" && f.Status != findings.StatusNew {
			continue // already suppressed
		}
		if e, via := m.MatchHow(&f); e != nil {
			fs.SetStatus(i, findings.StatusBaselined)
			if via == baseline.ViaAliasFingerprint {
				// Say it, because it is not the usual path: the entry was
				// written against a finding this one replaced (a retired rule,
				// or a vulnerability merged with its duplicate id).
				if items[i].Metadata == nil {
					items[i].Metadata = map[string]string{}
				}
				items[i].Metadata["baseline_match"] = via
				items[i].Metadata["baseline_entry"] = e.Fingerprint
			}
		}
	}
}

// timeNow returns the current time. It is a variable so tests can override it.
var timeNow = time.Now

// recordObservations files one supporting claim per reported finding, so every
// finding the scan emits has a recorded reason for existing and not only the
// refuted ones have a recorded reason for not.
//
// This is the shadow half of Track C: the claims are written and nothing reads
// them. Analyzers keep authoring Confidence exactly as before and it keeps
// driving everything it drove — the synthesised claim carries that label as an
// attribute rather than acting on it, which is what lets a later stage compare
// the two and find where an analyzer's own confidence and the evidence disagree.
// Folding the label into the claim's kind now would destroy that comparison
// before it could be made.
func recordObservations(store *reasoning.Store, fs *findings.FindingSet) {
	if store == nil || fs == nil {
		return
	}
	all := fs.Findings()
	for i := range all {
		store.Observed(SubjectForFinding(all[i]), all[i].RuleID,
			string(all[i].Confidence), "scan")
	}
}

// adjudicateFindings derives a verdict for every reported finding from its
// evidence, writes the state onto the finding, and returns the cases where the
// analyzer's own confidence disagreed with what the evidence supports.
//
// Every scan adjudicates. That is milestone 4.1, and what it changes is which
// findings carry a state rather than what any state means.
//
// Exploitability was previously written only when the scan recorded reasoning,
// so an ordinary `nox scan` produced findings with the field absent — and
// absent reads as nothing at all. It is now on every finding, which is
// affordable because for a static scan the value is not derived from the
// evidence: evidence.DeriveExploitabilityAbout reaches POTENTIAL from the empty
// RunOutcome, before it consults the ledger. "nox executed nothing and
// constructed no attack path" is true of every scan whether or not anybody
// asked for a ledger, so stating it costs nothing and withholding it was the
// silence that reads as a stronger claim.
//
// EvidenceConfidence is the opposite case and stays conditional. It IS derived
// from the ledger, and an empty ledger aggregates to LOW — which would assert
// that nox weighed the evidence and found it weak, when nox recorded none. So
// a scan without reasoning leaves it empty, and empty keeps meaning "no
// evidence was recorded" rather than "the evidence was poor".
//
// The policy gate still reads Severity and analyzer Confidence, so no build
// changes colour because of this. Divergences are still reported rather than
// resolved — see the C5 note in core/adjudicate.
func adjudicateFindings(store *reasoning.Store, fs *findings.FindingSet) ([]adjudicate.Divergence, []adjudicate.Conflict) {
	if fs == nil {
		return nil, nil
	}
	all := fs.Findings()
	var out []adjudicate.Divergence
	var conflicts []adjudicate.Conflict
	for i := range all {
		subject := SubjectForFinding(all[i])
		ledger := store.About(subject)
		verdict := adjudicate.Adjudicate(ledger, subject)
		fs.SetExploitability(i, string(verdict.Exploitability))
		if store == nil {
			// No ledger, so nothing to say about evidence — and nothing below
			// this point has anything to compare against either.
			continue
		}
		fs.SetEvidenceConfidence(i, string(verdict.Confidence))

		// Verdict.Conflicted used to be computed here and dropped on the floor.
		// It costs nothing today because nothing conflicts, which is exactly
		// the condition under which a discarded value is impossible to notice.
		if verdict.Conflicted {
			if c, ok := adjudicate.ConflictFor(ledger, subject); ok {
				c.Fingerprint = all[i].Fingerprint
				c.RuleID = all[i].RuleID
				conflicts = append(conflicts, c)
			}
		}

		diverged, overclaimed := adjudicate.Diverged(string(all[i].Confidence), verdict.Confidence)
		if !diverged {
			continue
		}
		out = append(out, adjudicate.Divergence{
			Fingerprint: all[i].Fingerprint,
			RuleID:      all[i].RuleID,
			Analyzer:    adjudicate.ConfidenceFrom(string(all[i].Confidence)),
			Adjudicated: verdict.Confidence,
			Overclaimed: overclaimed,
		})
	}
	return out, conflicts
}

// recordCallGraphCoverage answers, per finding, whether a call path reaches it
// and whether one starts where execution actually begins.
//
// Two capabilities that nothing provided until core/callgraph existed, so every
// finding used to carry "nothing on this installation can answer it" for both.
//
// The states are chosen to make a wrong answer impossible in the direction that
// matters. Positive when a path was found — existential, and the witness is a
// real chain of call expressions. NEVER Negative: a syntactic graph cannot see
// dynamic dispatch, function values or reflection, so "no path found" is
// Unknown, and Unknown cannot suppress a finding.
//
// Go findings are answered by the go/ast graph, built only when the target
// holds a Go module. Every other language the taint extractor reads is
// answered by the source graph (see buildSourceGraph). A finding in a file
// neither graph read — a manifest, a config, a language with no extractor —
// is Unsupported, because there the question genuinely cannot be put and
// NotEvaluated would read as a gap somebody could close.
func recordCallGraphCoverage(cov *capability.Coverage, fs *findings.FindingSet, target string, source *callgraph.Graph, routes []callgraph.Route) {
	if cov == nil || fs == nil {
		return
	}
	items := fs.Findings()
	unsupported := func(subject evidence.Subject) {
		cov.Record(subject, capability.CallGraph, capability.Unsupported)
		cov.Record(subject, capability.EntryPoint, capability.Unsupported)
	}

	var goGraph *callgraph.Graph
	root := scanRootDir(target)
	for i := range items {
		f := items[i]
		subject := SubjectForFinding(f)
		var g *callgraph.Graph
		key, ok := "", false
		switch {
		case strings.HasSuffix(f.Location.FilePath, ".go"):
			if _, err := os.Stat(filepath.Join(root, "go.mod")); err != nil {
				// Go files with no module: the import paths cannot be
				// resolved, so a graph would be mostly disconnected.
				unsupported(subject)
				continue
			}
			if goGraph == nil {
				// Built once per scan, and only when a Go finding asks: on
				// nox's own tree ~0.2s for 7,600 functions.
				goGraph = callgraph.BuildGo(root)
				goGraph.MarkGoRoutes(root, routes)
			}
			g = goGraph
			key, ok = g.FuncAt(filepath.Join(root, f.Location.FilePath), f.Location.StartLine)
		case source.Covers(f.Location.FilePath):
			g = source
			key, ok = g.FuncAt(f.Location.FilePath, f.Location.StartLine)
		default:
			unsupported(subject)
			continue
		}
		if !ok {
			// The line is outside any function — a package-level declaration,
			// an import. There is no call path to a var.
			cov.Record(subject, capability.CallGraph, capability.Unknown)
			cov.Record(subject, capability.EntryPoint, capability.Unknown)
			continue
		}
		recordPath(cov, fs, i, subject, g, key)
	}
}

// recordPath records what the graph established about one finding's function.
func recordPath(cov *capability.Coverage, fs *findings.FindingSet, i int, subject evidence.Subject, g *callgraph.Graph, key string) {
	path, reached := g.PathToFunc(key)
	// A path of one is the function itself, reached from nothing — unless the
	// function is itself where execution begins (a route handler, module
	// code), in which case the entry question is answered and the call-path
	// question is not: reach.CallPathExists is "a call path reaches the
	// symbol FROM somewhere", and recording Positive for a path of one would
	// turn "we found no caller" into "we found a route".
	if len(path) > 1 {
		cov.Record(subject, capability.CallGraph, capability.Positive)
		fs.SetMetadata(i, "call_path", strings.Join(path, " -> "))
	} else {
		cov.Record(subject, capability.CallGraph, capability.Unknown)
	}
	// EntryPoint is the stronger question and gets the stricter answer.
	// Reaching an exported function establishes that an outside caller COULD
	// arrive, not that execution begins anywhere — so only a route, concrete
	// or test entry counts as answered.
	switch reached {
	case callgraph.EntryRoute, callgraph.EntryConcrete, callgraph.EntryTest:
		cov.Record(subject, capability.EntryPoint, capability.Positive)
		fs.SetMetadata(i, "entry_kind", reached.String())
		if fn, ok := g.Func(path[0]); ok && reached == callgraph.EntryRoute {
			fs.SetMetadata(i, "entry_reason", fn.EntryReason)
		}
	default:
		cov.Record(subject, capability.EntryPoint, capability.Unknown)
	}
}

// buildSourceGraph builds the call graph for every non-Go language from the
// units the flow analyzers extracted. When they did not run together (one of
// them scoped out) nothing was collected, and the files are walked here.
func buildSourceGraph(ctx context.Context, units *callgraph.SourceBuilder, artifacts []discovery.Artifact, routes []callgraph.Route, root string) *callgraph.Graph {
	if units.Len() == 0 {
		_ = flowunits.WalkContent(ctx, artifacts, func(path string, content []byte, us []taint.Unit) {
			units.Add(path, content, us)
		})
	}
	units.AddLoaded("RubyGems", bundlerRequiredGems(root))
	return units.Build(routes)
}

// callgraphRoutes hands the route reader's registrations to the call graph,
// which marks their handlers as entry points a request reaches.
func callgraphRoutes(a *authz.Analyzer) []callgraph.Route {
	rs := a.Routes()
	out := make([]callgraph.Route, 0, len(rs))
	for _, r := range rs {
		out = append(out, callgraph.Route{Method: r.Method, Path: r.Path, File: r.FilePath, Line: r.Line, Reader: r.Reader,
			HandlerFile: r.HandlerFile, HandlerFunc: r.HandlerFunc})
	}
	return out
}

// assignCompetenceProfiles groups findings by what was NOT answered about them
// and stamps each finding with its profile's ID.
//
// This is where per-claim competence becomes readable. The run-level matrix can
// say constant evaluation ran; only this can say it ran for the Go findings and
// could not apply to the YAML ones — and a consumer holding only the run-level
// view has to assume the best case for every finding, which is exactly the
// reading the capability model exists to withhold.
//
// Grouping rather than inlining is a measurement, not a preference: 53 findings
// on the precision suite resolve to 4 distinct profiles and 62 on nox's own
// tree to 3, because competence varies by (language × analyses) class. Writing
// the same five-entry gap list onto every finding would spend the artifact on
// repetition, which is the shape ledger-budget.md already ruled out once.
func assignCompetenceProfiles(cov *capability.Coverage, fs *findings.FindingSet) []capability.Profile {
	if cov == nil || fs == nil {
		return nil
	}
	items := fs.Findings()
	subjects := make([]evidence.Subject, 0, len(items))
	for _, f := range items {
		subjects = append(subjects, SubjectForFinding(f))
	}
	profiles, assignment := capability.Profiles(cov, subjects)
	if len(profiles) == 0 {
		return nil
	}
	for i, f := range items {
		if id, ok := assignment[SubjectForFinding(f)]; ok {
			fs.SetCompetenceProfile(i, id)
		}
	}
	return profiles
}

// recordCapabilityCoverage records, per reported finding, what the analyses
// that ran actually concluded about it.
//
// It records only what is TRUE of a scan, which is a much shorter list than it
// looks. A finding exists because a rule matched, so lexical context was
// consulted wherever a lexer exists for the language — that is Positive. Taint
// concluded about a finding the taint engine produced, and about nothing else.
// Everything not recorded here resolves through the registry: provided but
// silent is NotEvaluated, unprovided is Unsupported.
//
// Dynamic verification is the case worth being explicit about. `nox scan`
// executes nothing, ever, so it is never conclusive here — which is exactly why
// every scan finding adjudicates to POTENTIAL, and why an operator reading a
// clean scan should be able to see that nox did not try.
func recordCapabilityCoverage(cov *capability.Coverage, fs *findings.FindingSet) {
	if cov == nil || fs == nil {
		return
	}
	for _, f := range fs.Findings() {
		subject := SubjectForFinding(f)

		// A rule fired on this location, so the lexer either classified the
		// file or could not. LangUnknown means no lexer exists for it, which is
		// a limit rather than a gap.
		if lexctx.LangFromPath(f.Location.FilePath) == lexctx.LangUnknown {
			cov.Record(subject, capability.LexicalContext, capability.Unsupported)
		} else {
			cov.Record(subject, capability.LexicalContext, capability.Positive)
		}

		// Constant evaluation is answerable wherever a binding form can be read
		// — Go through go/ast, fourteen more through their `const`/`final`/`val`
		// forms, Python and Ruby by single binding under their naming
		// convention. A format with no binding form at all (YAML, a Dockerfile)
		// is not a file where evaluation failed, it is one where nox has no
		// evaluator, and Unsupported says that where NotEvaluated would leave a
		// reader guessing which it was.
		if consteval.Supported(lexctx.LangFromPath(f.Location.FilePath)) {
			cov.Record(subject, capability.ConstantEvaluation, capability.Positive)
		} else {
			cov.Record(subject, capability.ConstantEvaluation, capability.Unsupported)
		}

		// The taint engine concluded about the findings it produced, and said
		// nothing about the rest — which stays NotEvaluated rather than being
		// asserted as anything.
		if strings.HasPrefix(f.RuleID, "TAINT-") {
			cov.Record(subject, capability.Taint, capability.Positive)
			cov.Record(subject, capability.SymbolResolution, capability.Positive)
		}

		// The dependency analyzer answers at the level it can, and coverage is
		// recorded against THAT level's capability rather than a stronger one.
		//
		// This used to read meta["reachable"] and record capability.Reachability.
		// What `go list -deps` establishes is that an affected import is in the
		// linked set — reach.SymbolReferenced — so a project asking whether
		// REACHABILITY had been answered was told yes on the strength of a
		// weaker question. Evidence for an earlier proposition establishing a
		// later one is the invariant core/reach exists to hold, and this was
		// the place it was broken.
		//
		// Reachability stays unrecorded here on purpose. Nothing in nox builds
		// a call graph, so call_path_exists is unevaluated for every finding,
		// and saying nothing is what makes `nox why` and the capability gate
		// report it as unevaluated rather than as answered.
		// The mapping lives on reach.Outcome so this switch and the
		// reachability suite's own expectations cannot drift apart. It used to
		// be written out here, and its Undetermined arm was unreachable for as
		// long as the deps analyzer wrote no metadata for an undetermined
		// result — a dead branch that looked live.
		cov.Record(subject, capability.SymbolResolution,
			reach.Outcome(f.Metadata["reach_outcome"]).CapabilityState())
	}
}

// recordAnalysisLimitations annotates findings whose file contains a construct
// that defeats static analysis, so "nothing else was found here" reads as what
// it is.
//
// This is Milestone C's second half. The first gave nox a vocabulary for
// incompleteness; this is the first thing that speaks it. It does not know
// WHICH flow a reflective call defeated — that needs the taint engine to know
// it was defeated, and the engine has no such notion — but it can say the file
// contains a call whose target is a string at runtime, which is enough for a
// reader to know that silence about the rest of the file is a statement about
// what was visible.
//
// Only findings are annotated, which is a real limit and worth naming: a file
// with no finding at all gets no annotation, so the four-of-five silence on the
// hard corpus is only partly addressed. Attaching limitations to files rather
// than findings would need a per-file record the scan result does not have, and
// that is a larger change than this one.
func recordAnalysisLimitations(fs *findings.FindingSet, target string, store *reasoning.Store) {
	if fs == nil {
		return
	}
	byFile := map[string][]int{}
	items := fs.Findings()
	for i := range items {
		if p := items[i].Location.FilePath; p != "" {
			byFile[p] = append(byFile[p], i)
		}
	}

	for filePath, idx := range byFile {
		// The markers are source constructs, and the limitation they record is
		// on following code. A lockfile or manifest is not code: on one,
		// `ctypes` or `importlib-metadata` is a dependency's name, not a call,
		// and llama_index's 609 vulnerable lockfiles (580 MB) were read in full
		// to label 749 VULN findings with limitations no analysis had.
		if LanguageForExtension(filePath) == "" {
			continue
		}
		full := filePath
		if !filepath.IsAbs(full) {
			full = filepath.Join(ConfigRoot(target), full)
		}
		if fi, err := os.Stat(full); err != nil || fi.IsDir() {
			continue
		}
		content, err := os.ReadFile(full)
		if err != nil {
			continue
		}
		limits := reach.Detect(content)
		if len(limits) == 0 {
			continue
		}
		names := make([]string, 0, len(limits))
		for _, l := range limits {
			names = append(names, string(l))
		}
		joined := strings.Join(names, ",")
		for _, i := range idx {
			fs.SetMetadata(i, "analysis_limitations", joined)
		}
		// Withheld, not refuting: a construct the analysis cannot follow is not
		// an argument against any finding. It is a statement that the search
		// behind any negative here was incomplete.
		for _, i := range idx {
			store.Withheld(SubjectForFinding(items[i]), "nox-scan", "scan",
				"the analysis of this file is incomplete: "+limits[0].Describe())
		}
	}
}

// recordWithheld runs a removal and records which candidates it deleted.
//
// The removal functions on FindingSet do not report what they took, and giving
// each of them a reporting variant would be a wide change to a much-used API
// for one caller's benefit. Diffing around the call gets the same answer at the
// one place that needs it.
//
// It is a no-op on a nil store, and that guard is what keeps the cost honest:
// the snapshot is O(findings) per removal step, which is not something to pay
// on a six-million-finding scan that never asked for the trail.
func recordWithheld(store *reasoning.Store, fs *findings.FindingSet, reason string, remove func()) {
	if store == nil {
		remove()
		return
	}

	before := make(map[evidence.Subject]findings.Finding, len(fs.Findings()))
	for _, f := range fs.Findings() {
		before[SubjectForFinding(f)] = f
	}

	remove()

	for _, f := range fs.Findings() {
		delete(before, SubjectForFinding(f))
	}
	for subject, f := range before {
		store.Withheld(subject, "nox-scan", "config",
			fmt.Sprintf("%s (%s at %s:%d)", reason, f.RuleID,
				f.Location.FilePath, f.Location.StartLine))
	}
}

// policyConfigFrom builds the policy configuration from .nox.yaml.
//
// It exists because there are two callers — the loader, which validates, and
// the gate, which evaluates — and they were separate literals. Adding a field
// to one and not the other produced exactly the defect the validation is FOR:
// `uncertainty: Fail` was accepted and silently resolved to the permissive
// default, because the value never reached the function that would have
// rejected it. A validator that cannot see a field validates nothing about it,
// and nothing about the shape of two literals made that visible.
//
// One constructor, so the two cannot drift again.
func policyConfigFrom(cfg *ScanConfig) policy.Config {
	return policy.Config{
		FailOn:              findings.Severity(cfg.Policy.FailOn),
		WarnOn:              findings.Severity(cfg.Policy.WarnOn),
		BaselineMode:        policy.BaselineMode(cfg.Policy.BaselineMode),
		Budget:              policyBudget(cfg.Policy.Budget),
		Uncertainty:         policy.Uncertainty(cfg.Policy.Uncertainty),
		RequireCapabilities: cfg.Policy.RequireCapabilities,
	}
}

// recordFlowIdentity relates every candidate that describes a dataflow to the
// flow itself.
//
// It runs before dedup, and that ordering is the point. Afterwards the
// duplicates are gone and nothing is left to relate — the merge would be
// invisible in exactly the way this whole programme exists to prevent, and
// invisible in the direction that looks like progress, because the finding
// count went down.
//
// A relation is an assertion and carries its own evidence, so the edge is not
// asserted on nox's authority alone: the claim names the source variable, the
// line its value came from, and the sink it reached, which is what a reader
// needs to check the merge rather than take it.
func recordFlowIdentity(store *reasoning.Store, fs *findings.FindingSet) {
	if store == nil || fs == nil {
		return
	}
	for _, f := range fs.Findings() {
		id, ok := findings.FlowID(&f)
		if !ok {
			continue
		}
		candidate := SubjectForFinding(f)
		flow := reasoning.Flow(id)

		var ledger evidence.Ledger
		ledger.Add(evidence.Claim{
			Kind: evidence.KindStatic,
			Statement: fmt.Sprintf("%s reports %s reaching a sink from line %s",
				f.RuleID, f.Metadata["source_var"], f.Metadata["source_line"]),
			Subject:    flow,
			Provenance: evidence.Provenance{Source: "nox-scan", Tool: "taint"},
		})

		store.Relate(evidence.Relation{
			From: candidate, Kind: evidence.RelConcerns, To: flow, Ledger: ledger,
		})
	}
}

// outputArtifactNames are the report files a scan writes. They are listed in
// core rather than in the CLI so every adapter that runs a scan — CLI, MCP,
// LSP — excludes the same set; a list maintained per adapter is a list that
// drifts, and the one that forgets an entry reintroduces the amplification for
// whichever rule matches that format.
// It lists only what a scan WRITES. `vex.json` and `mcp.json` were in an
// earlier draft of this list and are not here: both are INPUTS a project
// supplies, and excluding them would skip real files to suppress artifacts nox
// never created — trading a false positive for a false negative, which is the
// worse of the two.
var outputArtifactNames = []string{
	"findings.json",
	"results.sarif",
	"results.full.sarif",
	"sbom.cdx.json",
	"sbom.spdx.json",
	"ai.inventory.json",
	"report.html",
}

// OutputArtifactNames returns the report files a scan writes.
func OutputArtifactNames() []string {
	out := make([]string, len(outputArtifactNames))
	copy(out, outputArtifactNames)
	return out
}

// outputArtifactPaths returns exact walker exclusions for this scan's own
// report artifacts, relative to the scan target.
//
// It excludes PATHS, not basenames. A project that ships its own findings.json
// under fixtures/ is shipping a real file, and skipping it because of its name
// would be a false negative introduced to fix a false positive.
//
// An output directory outside the target contributes nothing: the walker never
// reaches it, so there is nothing to exclude.
func outputArtifactPaths(target, outputDir string) map[string]bool {
	if outputDir == "" {
		return nil
	}
	absTarget, err := filepath.Abs(target)
	if err != nil {
		return nil
	}
	absOut, err := filepath.Abs(outputDir)
	if err != nil {
		return nil
	}
	rel, err := filepath.Rel(absTarget, absOut)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return nil
	}
	out := make(map[string]bool, len(outputArtifactNames))
	for _, name := range outputArtifactNames {
		out[filepath.ToSlash(filepath.Join(rel, name))] = true
	}
	return out
}
