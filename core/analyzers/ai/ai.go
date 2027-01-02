// Package ai implements AI security scanning and inventory extraction. It wraps
// the core/rules engine with built-in rules that detect common AI/LLM security
// risks such as prompt injection boundaries, unsafe MCP tool exposure, insecure
// prompt/response logging, and unpinned models. It also extracts an inventory
// of AI components discovered in the workspace.
package ai

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"
	"sync"

	"github.com/nox-hq/nox/core/parallel"
	"github.com/nox-hq/nox/core/source"

	"github.com/nox-hq/nox-core/degrade"
	"github.com/nox-hq/nox-core/evidence"
	"github.com/nox-hq/nox/core/consteval"
	"github.com/nox-hq/nox/core/discovery"
	"github.com/nox-hq/nox/core/findings"
	"github.com/nox-hq/nox/core/lexctx"
	"github.com/nox-hq/nox/core/mcpconfig"
	"github.com/nox-hq/nox/core/reasoning"
	"github.com/nox-hq/nox/core/rules"
	"github.com/nox-hq/nox/core/srcfile"
)

// Component represents a single AI component discovered in the workspace.
type Component struct {
	// Name is a human-readable identifier for the component.
	Name string `json:"name"`
	// Type classifies the component (e.g., "prompt", "agent", "mcp_config", "model_reference").
	Type string `json:"type"`
	// Path is the file path relative to the workspace root.
	Path string `json:"path"`
	// Details holds additional metadata extracted from the component.
	Details map[string]string `json:"details,omitempty"`
}

// Inventory is the collection of AI components discovered during scanning.
// It is serialised to ai.inventory.json.
type Inventory struct {
	// SchemaVersion identifies the inventory format.
	SchemaVersion string `json:"schema_version"`
	// Components is the list of discovered AI components.
	Components []Component `json:"components"`
	// ConnectionGraph maps connections between AI components.
	ConnectionGraph []Connection `json:"connection_graph,omitempty"`
	// ModelProvenance lists ML model references found in the codebase.
	ModelProvenance []ModelReference `json:"model_provenance,omitempty"`
	// PromptTemplates lists prompt templates discovered in the codebase.
	PromptTemplates []PromptTemplate `json:"prompt_templates,omitempty"`
	// ToolMatrix lists tool permission sets for agents and MCP servers.
	ToolMatrix []ToolPermissionSet `json:"tool_permission_matrix,omitempty"`
	// Checks names the AI checks that ran. Empty means the AI analyzer did
	// not run, so empty Components then means "did not look", not "found
	// nothing".
	Checks []string `json:"checks"`
	// Incomplete says why something may be missing: the analyzer stopped on a file.
	Incomplete string `json:"incomplete,omitempty"`
	// ToolGrants says, for each server of a checked-in .mcp.json, what the file
	// declares about its tools and how far that could be read. It adds to
	// ToolMatrix and changes nothing in it. See tool_grant_evidence.go.
	ToolGrants []ToolGrantEvidence `json:"tool_grant_evidence,omitempty"`
}

// NewInventory returns an empty inventory with the current schema version.
func NewInventory() *Inventory {
	return &Inventory{
		SchemaVersion: schemaVersion,
		Components:    []Component{},
	}
}

// Add appends a component to the inventory.
func (inv *Inventory) Add(c Component) {
	inv.Components = append(inv.Components, c)
}

// AddModels merges model references into the inventory, combining any that
// describe the same model in the same file.
//
// Two extractors reach the same call site by different routes:
// extractModelReferences matches `model="gpt-4o"` as a config assignment, and
// extractSDKInvocations matches it as an SDK invocation. Appending both listed
// gpt-4o twice for one call — once carrying the license and registry, once
// carrying the line and auth env var, neither complete — so a consumer counting
// models over-counted, and neither row was the full answer. Merging produces the
// one row with both halves.
//
// The key is (path, name) rather than (path, name, line) because that is already
// the granularity the inventory reports at: extractModelReferences collapses
// repeat names within a file before it returns. Two calls to the same model in
// one file are one model reference from that file.
func (inv *Inventory) AddModels(refs []ModelReference) {
	for _, ref := range refs {
		if i := indexOfModel(inv.ModelProvenance, ref.Path, ref.Name); i >= 0 {
			mergeModel(&inv.ModelProvenance[i], ref)
			continue
		}
		inv.ModelProvenance = append(inv.ModelProvenance, ref)
	}
}

func indexOfModel(refs []ModelReference, path, name string) int {
	for i := range refs {
		if refs[i].Path == path && refs[i].Name == name {
			return i
		}
	}
	return -1
}

// mergeModel folds src into dst, keeping whichever extractor supplied a field.
// Both are describing the same reference, so a value one of them found is a
// value the merged row should carry; first writer wins on a genuine conflict.
func mergeModel(dst *ModelReference, src ModelReference) {
	for _, f := range []struct {
		dst *string
		src string
	}{
		{&dst.Version, src.Version},
		{&dst.License, src.License},
		{&dst.Registry, src.Registry},
		{&dst.Hash, src.Hash},
		{&dst.AuthEnvVar, src.AuthEnvVar},
		{&dst.Endpoint, src.Endpoint},
	} {
		if *f.dst == "" {
			*f.dst = f.src
		}
	}
	if dst.Line == 0 {
		dst.Line = src.Line
	}
	// Pinned is evidence that some reference fixes an immutable revision. One
	// extractor seeing the pin is enough; the other simply does not look.
	dst.Pinned = dst.Pinned || src.Pinned
}

// JSON returns the inventory as pretty-printed JSON bytes.
func (inv *Inventory) JSON() ([]byte, error) {
	out := inv.normalized()
	return json.MarshalIndent(&out, "", "  ")
}

// WriteFile writes the inventory to the given file path.
func (inv *Inventory) WriteFile(path string) error {
	data, err := inv.JSON()
	if err != nil {
		return fmt.Errorf("marshalling inventory: %w", err)
	}
	return os.WriteFile(path, data, 0o644)
}

// Analyzer wraps a rules.Engine pre-loaded with AI security rules and also
// extracts an inventory of AI components.
type Analyzer struct {
	engine *rules.Engine
	// logCalls holds AI-006 and AI-007 for calls over several lines.
	logCalls *rules.Engine
	// deg collects visible degradations for MCP/agent config parse failures
	// hit while building the tool permission matrix. A nil collector silently
	// discards them (see degrade.Degradations), so tests and library callers
	// that pass no option are unaffected.
	deg *degrade.Degradations
	// reasoning receives a refuting claim for every candidate this analyzer
	// drops. Nil by default and nil for every existing caller; reasoning.Store
	// is nil-safe, so the call sites are unconditional and there is no second
	// code path to drift from the first.
	reasoning *reasoning.Store
	// folders are the Go files of one ScanArtifacts; see log_go.go. Nil for a single file.
	folders *goFolders
}

// RecordReasoningTo directs this analyzer's refutations at store.
func (a *Analyzer) RecordReasoningTo(store *reasoning.Store) { a.reasoning = store }

// refute records why a candidate was dropped, writing the provenance once so
// six call sites cannot spell the producer three different ways.
func (a *Analyzer) refute(subject evidence.Subject, kind evidence.Kind, statement string) {
	a.reasoning.Refute(subject, kind, "nox-scan", "ai", statement)
}

// corroborate records what the analyzer VERIFIED about a candidate it is about
// to report, the positive counterpart of the refiners above.
//
// It exists because of the same gap the secrets analyzer had before E3: every
// drop recorded why it dropped, and every SURVIVOR recorded nothing — so a
// reported AI finding's ledger said only "the rule fired", never what nox
// checked before believing it. A survivor of these refiners has been checked:
// it is in real code, not a comment or blob; an AI-002 interpolation has prompt
// context near it; an AI-006 logging call logs a real value. Recording that is
// what lets `nox why` answer "what supports it" with an inspection rather than
// a tautology.
//
// Every claim here is a heuristic and deliberately so — a proximity check is
// not a proof, and E3 measured that recording these does not move confidence,
// only explanation. Aggregation takes the strongest supporting claim, and three
// heuristics are still a heuristic. What it buys is a ledger that says what was
// examined, not one that would have said only what would have stopped it.
func (a *Analyzer) corroborate(subject evidence.Subject, statement string) {
	a.reasoning.Support(subject, evidence.KindHeuristic, "nox-scan", "ai", statement, nil)
}

// Option configures an Analyzer.
type Option func(*Analyzer)

// WithDegradations wires a degradation collector so config parse failures during
// tool-matrix extraction are surfaced instead of silently defaulting a server to
// "all tools". Without it those failures are invisible.
func WithDegradations(d *degrade.Degradations) Option {
	return func(a *Analyzer) { a.deg = d }
}

// NewAnalyzer creates an Analyzer with built-in AI security rules.
func NewAnalyzer(opts ...Option) *Analyzer {
	rs := rules.NewRuleSet()
	aiRules := builtinAIRules()
	for _, r := range aiRules {
		rs.Add(r)
	}
	a := &Analyzer{
		engine:   rules.NewEngine(rs),
		logCalls: newLogCallEngine(aiRules),
	}
	for _, o := range opts {
		o(a)
	}
	return a
}

// Rules returns the analyzer's RuleSet for catalog aggregation.
func (a *Analyzer) Rules() *rules.RuleSet { return a.engine.Rules() }

// ScanFile delegates to the underlying rules engine to scan the given file
// content and returns any AI security findings.
func (a *Analyzer) ScanFile(path string, content []byte) ([]findings.Finding, error) {
	fs, err := a.engine.ScanFile(path, content)
	if err != nil {
		return nil, err
	}
	// MCP-027's pattern finds the directive anywhere; it is a finding only
	// inside a tool description (mcp_tool_description.go).
	return a.refineToolDescriptions(path, content, fs), nil
}

// toolMetadataRules are the rules whose claim is "MCP tool metadata contains
// ...". A payload in tool metadata is a docstring or description literal, which
// is long by nature and so looks like a data blob to suppressNonCode.
var toolMetadataRules = map[string]bool{"MCP-009": true, "MCP-010": true, "MCP-011": true}

// isToolMetadataMatch reports whether the finding is one of toolMetadataRules
// and lies inside the description of a tool in an MCP server file: the one
// long string these rules exist to read. A long string in any other role, and
// a comment, remain noise. Structure comes from mcpToolDescriptionAt, shared
// with MCP-027.
func isToolMetadataMatch(path string, content []byte, f *findings.Finding) bool {
	if !toolMetadataRules[f.RuleID] {
		return false
	}
	_, ok := mcpToolDescriptionAt(path, content, f)
	return ok
}

// suppressNonCode reports whether an AI/MCP pattern finding sits in a comment
// or a data-blob string in lexable source — noise, since such a match is not
// executing code. Returns false for unknown languages (never over-suppress).
func suppressNonCode(lang lexctx.Lang, content []byte, f *findings.Finding) bool {
	if lang == lexctx.LangUnknown {
		return false
	}
	start := lexctx.LineColToOffset(content, f.Location.StartLine, f.Location.StartColumn)
	end := lexctx.LineColToOffset(content, f.Location.EndLine, f.Location.EndColumn)
	if end <= start {
		end = start + 1
	}
	return lexctx.SuppressNonCode(lang, content, start, end)
}

// ScanArtifacts reads each artifact file from disk, scans it for AI security
// issues, and collects findings. It also builds an AI component inventory from
// artifacts classified as AIComponent.
func (a *Analyzer) ScanArtifacts(ctx context.Context, artifacts []discovery.Artifact) (*findings.FindingSet, *Inventory, error) {
	fs := findings.NewFindingSet()
	inv := NewInventory()
	inv.Checks = append([]string(nil), inventoryChecks...)

	// Files are scanned on every core (see core/parallel, which also honours
	// cancellation between artifacts). Each file's findings and inventory
	// contributions are then merged in artifact order, exactly as the
	// sequential loop merged them: the inventory's model merge depends on it.
	scan := *a
	scan.folders = newGoFolders()
	for i := range artifacts {
		scan.folders.add(artifacts[i].Path, artifacts[i].AbsPath)
	}
	perFile, err := parallel.Map(ctx, len(artifacts), func(i int) (*fileScan, error) {
		return scan.scanArtifact(artifacts[i])
	})
	if err != nil {
		return nil, nil, err
	}
	for _, out := range perFile {
		if out == nil {
			continue
		}
		for i := range out.findings {
			fs.Add(out.findings[i])
		}
		inv.ToolGrants = append(inv.ToolGrants, out.grants...)
		if !out.inventory {
			continue
		}
		for _, c := range out.components {
			inv.Add(c)
		}
		inv.AddModels(out.models)
		inv.PromptTemplates = append(inv.PromptTemplates, out.prompts...)
		inv.ToolMatrix = append(inv.ToolMatrix, out.tools...)
		inv.AddModels(out.sdkModels)
		for _, comp := range out.frameworks {
			inv.Add(comp)
		}
	}

	// Build connection graph from discovered components and tool permissions.
	inv.ConnectionGraph = extractConnections(inv.Components, inv.ToolMatrix)

	fs.Deduplicate()
	return fs, inv, nil
}

// fileScan is one file's contribution to the AI scan: its findings, and what it
// adds to the inventory when it is an AI component or AI-bearing source.
type fileScan struct {
	findings   []findings.Finding
	grants     []ToolGrantEvidence
	inventory  bool
	components []Component
	models     []ModelReference
	prompts    []PromptTemplate
	tools      []ToolPermissionSet
	sdkModels  []ModelReference
	frameworks []Component
}

// scanArtifact scans one file. For a file the content rules skip, only the tool
// grants are read.
func (a *Analyzer) scanArtifact(artifact discovery.Artifact) (*fileScan, error) {
	return a.scanArtifactWithKeyMentionCheck(artifact, true)
}

func (a *Analyzer) scanArtifactWithKeyMentionCheck(artifact discovery.Artifact, checkKeyMention bool) (*fileScan, error) {
	var files srcfile.Reader
	defer files.Close()
	out := &fileScan{}
	content, err := files.Next(artifact.AbsPath)
	if err != nil {
		return nil, fmt.Errorf("reading artifact %s: %w", artifact.Path, err)
	}

	// Before the skip below: a configuration written on one long line is still
	// the one the client reads, and leaving it out would look like no servers.
	out.grants = extractToolGrantEvidence(artifact.Path, content)

	// Skip machine-generated / minified blobs: a `.ts` file whose body is
	// a 1.4 MB minified bundle (e.g. vite build output embedded as a string
	// export) is not human-authored AI code, and the path-glob filter can't
	// catch it by name. Content rules (AI-*, MCP-*) only produce noise here;
	// dependency/secrets analyzers run separately and are unaffected.
	if source.IsGenerated(content) {
		return &fileScan{grants: out.grants}, nil
	}

	defer lexctx.Pin(content)()
	// Scan for AI security rule violations.
	results, err := a.ScanFile(artifact.Path, content)
	if err != nil {
		return nil, fmt.Errorf("scanning artifact %s: %w", artifact.Path, err)
	}
	// Drop matches that land in a comment or a data-blob string in lexable
	// source: an AI/MCP code pattern quoted in a comment or embedded in a
	// base64 blob is not executing code, so it's noise (this is the AI-012
	// -on-changelog-prose false-positive class). Unlike the secrets analyzer,
	// comments are dropped here because a code pattern in a comment is never a
	// real code path.
	lang := lexctx.LangFromPath(artifact.Path)
	overLines, err := a.logCallsOverLines(artifact.Path, lang, content)
	if err != nil {
		return nil, fmt.Errorf("scanning artifact %s: %w", artifact.Path, err)
	}
	onOneLine := len(results) // the calls over lines behind them are known to be code
	results = append(results, overLines...)
	// Read once for a file, and only when a finding asks.
	regions := sync.OnceValue(func() []lexctx.Region { return lexctx.Classify(lang, content) })
	goCalls := sync.OnceValue(func() *goLines { return readGoLines(content) })
	modelless := sync.OnceValue(func() noModel { return readNoModel(artifact.Path, content) })
	namesAgent := sync.OnceValue(func() bool { return fileNamesAgent(artifact.Path, content) })
	for i := range results {
		// Each drop below records WHY before it drops, exactly as the
		// secrets refiners do. The kinds differ and the difference is the
		// point: a lexer region is deterministic, a proximity check is not,
		// and a ledger that called them both the same thing would be
		// asserting more than either established.
		candidate := reasoning.Candidate(results[i].RuleID, artifact.Path,
			results[i].Location.StartLine, results[i].Location.StartColumn)

		// MCP-027 reports text inside a string, and the string is long by
		// nature: a payload is a docstring or a description literal, which is
		// the shape suppressNonCode drops as a data blob. ScanFile has already
		// decided it, by structure, so the lexical drop does not apply.
		if results[i].RuleID == "MCP-027" {
			a.corroborate(candidate, "the match was inspected and lies in a tool description, not in a comment or an embedded blob")
			out.findings = append(out.findings, results[i])
			continue
		}
		if i < onOneLine && suppressNonCode(lang, content, &results[i]) && !isToolMetadataMatch(artifact.Path, content, &results[i]) {
			a.refute(candidate, evidence.KindStatic,
				"the match lies outside code — in a comment, a string literal or an embedded blob")
			continue
		}
		// MCP-009/010 report tool metadata. A phrase that is the value of
		// an agent's input is a test of an injection defence, not metadata;
		// see isAgentInputValue for why this is structural, not proximate.
		if (results[i].RuleID == "MCP-009" || results[i].RuleID == "MCP-010") &&
			isAgentInputValue(content, &results[i]) {
			a.refute(candidate, evidence.KindStatic,
				"the phrase is the value of an agent's input, not tool metadata")
			continue
		}
		// MCP-011 reports tool metadata. In a UI component that defines no
		// tool, the matched prose is text for the person using the form; see
		// mcp_ui_component.go.
		if results[i].RuleID == "MCP-011" && isUIComponentWithoutTools(artifact.Path, content) {
			a.refute(candidate, evidence.KindHeuristic,
				"the phrase is in a UI component that defines no agent tool, so it is text shown to a user, not tool metadata")
			continue
		}
		// MCP-018 reports a metadata endpoint as an SSRF target. An address
		// that is one entry of a collection of nothing but addresses is the
		// list a guard refuses, not a target; see isAddressCatalogue.
		if results[i].RuleID == "MCP-018" && isAddressCatalogue(lang, content, &results[i]) {
			// Heuristic: the collection's shape is read deterministically, but
			// that such a collection is a deny-list rather than a probe list
			// is an inference from how code is written.
			a.refute(candidate, evidence.KindHeuristic,
				"the address is one entry of a literal collection of network addresses, the shape of a deny-list rather than a fetch target")
			continue
		}
		// AI-017 is about a model call. A variable that a document sets is a
		// setting someone is told about; see doc_assignment.go.
		if results[i].RuleID == "AI-017" && isDocument(artifact.Path) && setsVariable(content, &results[i]) {
			a.refute(candidate, evidence.KindHeuristic,
				"the line of a document sets a variable and calls no model")
			continue
		}
		// AI-031 is about an agent's tools; see tool_list.go.
		if results[i].RuleID == "AI-031" {
			if why := notAShellToolList(regions, content, &results[i], namesAgent); why != "" {
				a.refute(candidate, evidence.KindHeuristic, why)
				continue
			}
		}
		// AI-002 (prompt string concatenation of user input) fires on any
		// interpolated-format-string-plus-user-variable shape, but that shape
		// is just as common in a parameterised SQL call as in a real prompt.
		// Require an actual prompt/LLM context near the match so a
		// parameterised SQL execute call isn't reported as prompt injection.
		if results[i].RuleID == "AI-002" && !hasPromptContext(content, &results[i]) {
			// Heuristic, not static: this is a proximity check over
			// surrounding text, and calling it deterministic would claim
			// the analysis established something it only estimated.
			a.refute(candidate, evidence.KindHeuristic,
				"no prompt or LLM context near the match, so the interpolation is not a prompt")
			continue
		}
		// AI-006 asserts that a prompt or LLM response reaches a log
		// (CWE-532). A call whose arguments are all constant text logs no
		// value at all, so the word "prompt" in its message is a sentence,
		// not a leak — see logsOnlyConstantText.
		if (results[i].RuleID == "AI-006" || results[i].RuleID == "AI-007") && logsOnlyConstantText(regions(), content, &results[i]) {
			a.refute(candidate, evidence.KindStatic,
				"every argument to the logging call is constant text, so the call logs no value and there is no prompt to leak")
			continue
		}
		if results[i].RuleID == "AI-006" && staysInMemory(lang, content, &results[i]) {
			a.refute(candidate, evidence.KindStatic,
				"the call puts a text together in memory and writes it nowhere")
			continue
		}
		// A terminal prompts a person, and every HTTP client has a response; see log_no_model.go.
		if results[i].RuleID == "AI-006" {
			if why := logsNoModel(modelless(), content, &results[i]); why != "" {
				a.refute(candidate, evidence.KindHeuristic, why)
				continue
			}
		}
		// AI-045 is about an agent, and AI-049 about code: a file that instructs an agent
		// holds both, as the agent runs its code blocks. In any other document the words
		// are a sentence (#1469).
		if id := results[i].RuleID; (id == "AI-045" || id == "AI-049") && isDocument(artifact.Path) && !instructsAnAgent(artifact.Path) {
			a.refute(candidate, evidence.KindHeuristic,
				"the words are a sentence in a document that instructs no agent")
			continue
		}
		// The lexical check above sees text, not meaning: an argument that
		// is a NAME is code, so `fmt.Print(bashCompletion)` reads as a value
		// being logged even when that name is bound by `const`. Resolving
		// the name answers what lexing cannot — a compile-time constant is
		// fixed before the program runs, so it cannot hold a runtime prompt
		// or a model response.
		//
		// Only a DETERMINED constant refutes. An unresolved name, a var, a
		// language with no evaluator: all stay reported, because refuting
		// drops a finding and "I could not tell" is not "there is nothing
		// here".
		if results[i].RuleID == "AI-006" {
			offset := lexctx.LineColToOffset(content, results[i].Location.StartLine, results[i].Location.StartColumn)
			if r := consteval.CallArgumentsAreConstant(artifact.Path, content, offset); r.Determined && r.Constant {
				// The evidence kind follows the BASIS, because the two are
				// not the same fact. A language keyword (`const`, `final`,
				// `val`) makes immutability a property of the program and
				// the claim static. Python and Ruby have no such keyword,
				// so the answer rests on the name being bound once under a
				// naming convention — real, checkable, and weaker. Filing
				// the second as static would put a keyword's certainty
				// behind a convention.
				kind, why := evidence.KindStatic,
					"every argument to the logging call is declared immutable, so the call cannot carry a runtime prompt or model response"
				if r.Basis == consteval.BasisSingleBinding {
					kind, why = evidence.KindHeuristic,
						"every argument to the logging call is bound once in this file, to a literal, under the language's constant naming convention, so the call carries no runtime prompt or model response"
				}
				a.refute(candidate, kind, why)
				continue
			}
		}
		// A count, or a question the program itself puts, is no prompt; see log_go.go.
		if results[i].RuleID == "AI-006" && a.folders != nil && lang == lexctx.LangGo &&
			goCalls().logsNoPrompt(func() *goFolder { return a.folders.of(artifact.Path) }, results[i].Location.StartLine, results[i].Location.EndLine) {
			a.refute(candidate, evidence.KindStatic,
				"the one call on the line prints a question that every caller writes out, or a count under a number verb")
			continue
		}
		// AI-049 asserts an eval/code-execution sink (CWE-95). A call
		// executing a SQL statement is a database sink, and the AI token
		// the rule gated on is a column name inside the query text — see
		// isSQLStatementExec.
		if results[i].RuleID == "AI-049" && isSQLStatementExec(content, &results[i]) {
			a.refute(candidate, evidence.KindHeuristic,
				"the call executes a SQL statement, so the AI token the rule gated on is a column name inside the query text")
			continue
		}
		if checkKeyMention && results[i].RuleID == "AI-007" && keyMentionInConcatenation(lang, regions(), content, &results[i]) {
			a.refute(candidate, evidence.KindHeuristic, "the key name occurs in the message text and the concatenated names do not indicate credentials")
			continue
		}
		// Survived every refiner above. Record what that means: the match
		// was inspected and is in real code, and for the rules with a
		// context requirement, that the context nox required was present.
		a.corroborate(candidate, "the match was inspected and lies in code, not in a comment, string literal or embedded blob")
		switch results[i].RuleID {
		case "AI-002":
			a.corroborate(candidate, "a prompt or LLM context was found near the interpolation, so it is a prompt rather than an unrelated formatted string")
		case "AI-006":
			a.corroborate(candidate, "the logging call carries a non-constant argument, so it logs a value that could be a prompt or response")
		case "AI-049":
			a.corroborate(candidate, "the call is a code-execution sink rather than a SQL statement whose AI token is a column name")
		}
		out.findings = append(out.findings, results[i])
	}

	// Agent tool-use lattice (OWASP LLM06 Excessive Agency): detect dangerous tool
	// combinations registered in the same source file.
	out.findings = append(out.findings, scanAgentLattice(artifact.Path, content)...)

	// Extract inventory entries. AIComponent artifacts (prompts/, agents/,
	// mcp.json, *.prompt) get full extraction. Non-AIComponent source
	// files participate too when their content contains an AI SDK
	// marker — this catches the common case of LLM/embedding calls
	// scattered throughout a polyglot service codebase.
	isAIComp := artifact.Type == discovery.AIComponent
	if isAIComp || (isSourceFile(artifact.Path) && isLikelyAIContent(content)) {
		out.inventory = true
		if isAIComp {
			out.components = extractComponents(artifact.Path, content)
		}

		// A source file reaches here on a marker as weak as the word
		// "openai" in a comment, so its config-style `model: "X"` matches
		// count only when X is a recognised model family; otherwise an ORM's
		// `model: "Invoice"` became an ML model in the AI-BOM.
		//
		// Both model extractors read the file with its comments blanked: a
		// call quoted in a doc comment is documentation, not a model the
		// application calls. Offsets and lines are unchanged.
		code := commentsBlanked(lang, content)
		out.models = extractModelReferencesIn(artifact.Path, code, !isAIComp)
		out.prompts = extractPromptTemplates(artifact.Path, content)
		out.tools = extractToolPermissions(artifact.Path, content, a.deg)

		// Polyglot SDK invocation discovery — captures `client.chat.
		// completions.create(model="gpt-4o")` style call sites that
		// extractModelReferences misses. The two overlap more often than
		// "misses" suggests: `model="gpt-4o"` satisfies the config pattern
		// here and the invocation pattern there, so these merge into the
		// existing entry rather than appending a second one.
		out.sdkModels = extractSDKInvocations(artifact.Path, code)
		out.frameworks = extractFrameworkComponents(artifact.Path, content)
	}
	return out, nil
}

// extractComponents inspects the content of an AI component artifact and
// returns inventory entries. It dispatches based on file name and content
// structure.
func extractComponents(path string, content []byte) []Component {
	name := baseName(path)

	switch {
	case isMCPConfigPath(path):
		return extractMCPComponents(path, content)
	case hasSuffix(name, ".prompt") || hasSuffix(name, ".prompt.md"):
		return []Component{{
			Name: name,
			Type: "prompt",
			Path: path,
		}}
	default:
		// Generic AI component (under /agents/ or /prompts/ directory).
		return []Component{{
			Name: name,
			Type: classifyByPath(path),
			Path: path,
		}}
	}
}

// isMCPConfigName reports whether a file name is an MCP client configuration:
// mcp.json, or a dotted variant such as the project-scoped .mcp.json that
// Claude Code and other clients read from the repository root. Matching only
// the bare name left that file listed as one opaque component with no servers
// and no tool matrix.
func isMCPConfigName(name string) bool {
	return name == "mcp.json" || hasSuffix(name, ".mcp.json")
}

// isMCPConfigPath is isMCPConfigName plus the location-keyed configs whose file
// name is generic: Zed keeps its servers in .zed/settings.json.
func isMCPConfigPath(path string) bool {
	return isMCPConfigName(baseName(path)) || mcpconfig.ServersKey(path) == "context_servers"
}

// extractMCPComponents parses an mcp.json file and extracts one inventory
// entry per configured MCP server.
func extractMCPComponents(path string, content []byte) []Component {
	// The servers key depends on the client that owns the path: mcpServers for
	// most, servers for .vscode/mcp.json, context_servers for .zed/settings.json.
	servers, err := mcpconfig.ParseServersAt(path, content)
	generic := []Component{{Name: "mcp.json", Type: "mcp_config", Path: path}}
	if mcpconfig.ServersKey(path) == "context_servers" {
		// An editor settings file with no server table is not an MCP config; it
		// must not be inventoried as one.
		generic = nil
	}
	if err != nil || len(servers) == 0 {
		// If unparseable or empty, return a single generic entry.
		return generic
	}
	config := struct{ MCPServers map[string]json.RawMessage }{servers}

	// Sort so the inventory is byte-identical run to run. Map iteration order is
	// randomized, and ai.inventory.json is a reproducible artifact — leaving the
	// order to the map violated the project's determinism guarantee.
	names := make([]string, 0, len(config.MCPServers))
	for serverName := range config.MCPServers {
		names = append(names, serverName)
	}
	sort.Strings(names)

	var components []Component
	for _, serverName := range names {
		components = append(components, Component{
			Name:    serverName,
			Type:    "mcp_server",
			Path:    path,
			Details: mcpServerDetails(serverName, config.MCPServers[serverName]),
		})
	}
	return components
}

// mcpServerDetails records what the configuration says about how a server is
// launched: its command and arguments, which are what a reader needs to know
// what the server is and what it is pointed at. Credentials stand in both the
// environment block, which is not copied, and the arguments, which are copied
// only as far as they are recognised as harmless (Launch.Shown). A definition
// that does not decode keeps only its name.
func mcpServerDetails(name string, raw json.RawMessage) map[string]string {
	details := map[string]string{"server": name}
	def, err := mcpconfig.ParseLaunch(raw)
	if err != nil {
		return details
	}
	def = def.Shown()
	if def.Command != "" {
		details["command"] = def.Command
	}
	if len(def.Args) > 0 {
		details["args"] = strings.Join(def.Args, " ")
	}
	if def.URL != "" {
		details["transport"] = "remote"
	}
	return details
}

// classifyByPath returns a component type based on path segments.
func classifyByPath(path string) string {
	if containsSegment(path, "agents") {
		return "agent"
	}
	if containsSegment(path, "prompts") {
		return "prompt"
	}
	return "ai_component"
}

// containsSegment reports whether path contains the given directory segment.
func containsSegment(path, segment string) bool {
	parts := splitPath(path)
	for _, p := range parts {
		if p == segment {
			return true
		}
	}
	return false
}

// splitPath splits a slash-separated path into segments.
func splitPath(path string) []string {
	var parts []string
	for _, p := range split(path, '/') {
		if p != "" {
			parts = append(parts, p)
		}
	}
	return parts
}

// split splits s by sep and returns the parts.
func split(s string, sep byte) []string {
	var parts []string
	start := 0
	for i := 0; i < len(s); i++ {
		if s[i] == sep {
			parts = append(parts, s[start:i])
			start = i + 1
		}
	}
	parts = append(parts, s[start:])
	return parts
}

// baseName returns the last segment of a slash-separated path.
func baseName(path string) string {
	for i := len(path) - 1; i >= 0; i-- {
		if path[i] == '/' {
			return path[i+1:]
		}
	}
	return path
}

// hasSuffix reports whether s ends with suffix.
func hasSuffix(s, suffix string) bool {
	return len(s) >= len(suffix) && s[len(s)-len(suffix):] == suffix
}
