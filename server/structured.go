package server

import (
	"context"
	"encoding/json"
	"strings"

	"github.com/nox-hq/nox/core/catalog"
	"github.com/nox-hq/nox/core/findings"
	mcp "go.klarlabs.de/mcp"
	"go.klarlabs.de/mcp/schema"
)

// structured renders a typed output value as an MCP StructuredResult: the same
// value is emitted both as indented JSON text (so text-only clients are
// unchanged) and as structuredContent matching the tool's advertised
// outputSchema. Structured clients get typed data they can consume without
// parsing free text. Marshalling errors degrade to an isError result rather
// than a transport error, matching the tools' existing fail-soft convention.
func structured(v any) (mcp.StructuredResult, error) {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return toolError("marshalling result: " + err.Error()), nil
	}
	var sc map[string]any
	if err := json.Unmarshal(data, &sc); err != nil {
		return toolError("structuring result: " + err.Error()), nil
	}
	return mcp.StructuredResult{
		Content:           []mcp.Content{mcp.NewTextContent(string(data))},
		StructuredContent: sc,
	}, nil
}

// toolError renders a tool-level error as an isError StructuredResult, keeping
// the human-readable "Error: ..." text visible to the model while signalling
// isError to structured clients. The text mirrors the string the handlers
// previously returned, so existing text-based callers are unaffected.
func toolError(msg string) mcp.StructuredResult {
	return mcp.StructuredResult{
		Content: []mcp.Content{mcp.NewTextContent("Error: " + msg)},
		IsError: true,
	}
}

// errorPrefix is how a text handler spells a refusal.
const errorPrefix = "Error: "

// textTool registers a handler that answers in prose. Such a handler reports a
// refusal as the string "Error: ...", and the library sends a bare string as a
// successful text result, so a client branching on isError read every refusal
// as success. textTool keeps the text and sets isError on it; anything else is
// passed through as plain text content.
func textTool[I any](h func(context.Context, I) (string, error)) func(context.Context, I) (mcp.StructuredResult, error) {
	return func(ctx context.Context, in I) (mcp.StructuredResult, error) {
		out, err := h(ctx, in)
		if err != nil {
			return mcp.StructuredResult{}, err
		}
		if msg, ok := strings.CutPrefix(out, errorPrefix); ok {
			return toolError(msg), nil
		}
		return mcp.StructuredResult{Content: []mcp.Content{mcp.NewTextContent(out)}}, nil
	}
}

// The output types below are the single source of truth for both a handler's
// result value and the outputSchema advertised for its tool — build the struct,
// hand it to structured(), and pass a zero value to OutputSchema().

// summaryOutput is the aggregate overview returned by the "summary" tool.
type summaryOutput struct {
	ActiveFindings int            `json:"active_findings"`
	TotalFindings  int            `json:"total_findings"`
	Suppressed     int            `json:"suppressed"`
	BySeverity     map[string]int `json:"by_severity"`
	ByConfidence   map[string]int `json:"by_confidence"`
	ByFamily       map[string]int `json:"by_family"`
	Dependencies   int            `json:"dependencies"`
	AIComponents   int            `json:"ai_components"`
}

// enrichedFinding is a scan finding joined with its rule catalog metadata.
type enrichedFinding struct {
	findings.Finding
	Rule *catalog.RuleMeta `json:"rule,omitempty"`
}

// flattenFindingSchema mirrors the JSON fields promoted from the embedded
// findings.Finding. The MCP schema generator models it as a named property.
func flattenFindingSchema(parent *schema.Schema) {
	embedded := parent.Properties["Finding"]
	if embedded == nil {
		return // The generator already flattened it.
	}
	delete(parent.Properties, "Finding")
	for name, field := range embedded.Properties {
		parent.Properties[name] = field
	}
	parent.Required = append(parent.Required, embedded.Required...)
}

// listFindingsOutput is the paginated envelope returned by "list_findings": it
// reports the total match count and whether more pages remain, so a caller
// paging through results is never handed a silently truncated slice.
type listFindingsOutput struct {
	Total    int               `json:"total"`
	Offset   int               `json:"offset"`
	Limit    int               `json:"limit"`
	Returned int               `json:"returned"`
	HasMore  bool              `json:"has_more"`
	Findings []enrichedFinding `json:"findings"`
}

// baselineStatusOutput is the baseline overview returned by "baseline_status".
type baselineStatusOutput struct {
	Total      int            `json:"total"`
	Expired    int            `json:"expired"`
	BySeverity map[string]int `json:"by_severity"`
	Path       string         `json:"path"`
}

// fingerprintLookupOutput is the single-finding status lookup returned by
// "get_finding_by_fingerprint". Found is always emitted (so a caller can
// distinguish a miss from a hit); the remaining fields are populated only on a
// match, keeping the not-found response to {found:false, fingerprint}.
type fingerprintLookupOutput struct {
	Found       bool                `json:"found"`
	ID          string              `json:"id,omitempty"`
	Fingerprint string              `json:"fingerprint,omitempty"`
	RuleID      string              `json:"rule_id,omitempty"`
	Severity    findings.Severity   `json:"severity,omitempty"`
	Confidence  findings.Confidence `json:"confidence,omitempty"`
	Status      findings.Status     `json:"status,omitempty"`
	Message     string              `json:"message,omitempty"`
	Location    *findings.Location  `json:"location,omitempty"`
	// Matches is how many findings the fingerprint names, and Open how many of them
	// nothing accepts. A rule with a fixed message gives all its findings in a file one.
	Matches int `json:"matches,omitempty"`
	Open    int `json:"open,omitempty"`
}

// rulesOutput is the rule-catalog listing returned by "rules". The catalog is
// keyed by rule ID internally; the tool exposes it as a stable, ID-sorted slice
// inside an envelope so structured clients get an array they can iterate plus a
// total, rather than an unordered object.
type rulesOutput struct {
	Total int                `json:"total"`
	Rules []catalog.RuleMeta `json:"rules"`
}

// vexStatusOutput is the VEX document summary returned by "vex_status": the
// statement count, a per-status breakdown, and a human-readable summary line.
type vexStatusOutput struct {
	Path       string         `json:"path"`
	Statements int            `json:"statements"`
	ByStatus   map[string]int `json:"by_status"`
	Summary    string         `json:"summary"`
}

// versionOutput is the server version returned by "version".
type versionOutput struct {
	Version string `json:"version"`
}
