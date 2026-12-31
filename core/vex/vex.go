// Package vex implements OpenVEX document parsing and application to findings.
//
// VEX (Vulnerability Exploitability eXchange) allows projects to communicate
// the status of vulnerabilities in their products. When a VEX document marks
// a CVE as "not_affected", the corresponding finding's status is updated so
// it no longer counts toward policy failures.
package vex

import (
	"cmp"
	"encoding/json"
	"fmt"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/nox-hq/nox/core/findings"
)

// Status represents the VEX status of a vulnerability.
type Status string

// VEX status values per the OpenVEX specification.
const (
	StatusNotAffected        Status = "not_affected"
	StatusAffected           Status = "affected"
	StatusFixed              Status = "fixed"
	StatusUnderInvestigation Status = "under_investigation"
)

// statusOrder is the canonical order for rendering a status breakdown, so the
// summary line is deterministic.
var statusOrder = []Status{StatusAffected, StatusNotAffected, StatusUnderInvestigation, StatusFixed}

// Statement is a single VEX statement declaring the status of a vulnerability
// for a specific product.
type Statement struct {
	VulnerabilityID string   `json:"vulnerability"`
	Status          Status   `json:"status"`
	Justification   string   `json:"justification,omitempty"`
	ImpactStatement string   `json:"impact_statement,omitempty"`
	ActionStatement string   `json:"action_statement,omitempty"`
	Products        []string `json:"products,omitempty"`
	// Subcomponents narrow the statement to these packages in its products.
	Subcomponents []string `json:"subcomponents,omitempty"`
	// Timestamp is when the statement was made; without it, the document's counts.
	Timestamp string `json:"timestamp,omitempty"`
	// NoxLocations is a non-OpenVEX auxiliary field listing finding locations.
	// With NoxFingerprint, the statement accepts as many findings as it names
	// places here (see overCount). Consumers that don't
	// know about it can ignore it; OpenVEX validators will treat it as an
	// unknown extension key.
	NoxLocations   []string `json:"_nox_locations,omitempty"`
	NoxFingerprint string   `json:"_nox_fingerprint,omitempty"`

	// read are the products as the document has them, with their own subcomponents.
	read []product
}

// products are the statement's products, also of one that was not read from a file.
func (s *Statement) products() []product {
	if s.read != nil {
		return s.read
	}
	out := make([]product, len(s.Products))
	for i, id := range s.Products {
		out[i].id = id
	}
	return out
}

// UnmarshalJSON accepts both OpenVEX shapes for `vulnerability` and `products`.
//
// The spec changed them from plain strings to objects in v0.2.0:
//
//	v0.0.1 / v0.1.0    "vulnerability": "CVE-2024-1234"
//	v0.2.0             "vulnerability": {"@id": "CVE-2024-1234", "name": "..."}
//
//	v0.0.1 / v0.1.0    "products": ["pkg:golang/example"]
//	v0.2.0             "products": [{"@id": "pkg:golang/example"}]
//
// Reading only the older shape made nox reject documents that declare the
// current spec version, and it failed at LOAD time — before any scanning — so
// a repo that adopted v0.2.0 got no scan at all rather than a scan with
// unapplied waivers. Accepting both is the whole fix; nox keeps WRITING the
// string form, which every reader still understands.
func (s *Statement) UnmarshalJSON(data []byte) error {
	// The alias sheds the method set, so the embedded decode does not recurse.
	type alias Statement
	aux := struct {
		Vulnerability json.RawMessage `json:"vulnerability"`
		Products      json.RawMessage `json:"products"`
		Subcomponents json.RawMessage `json:"subcomponents"`
		*alias
	}{alias: (*alias)(s)}
	if err := json.Unmarshal(data, &aux); err != nil {
		return err
	}
	id, err := scalarOrObjectID(aux.Vulnerability)
	if err != nil {
		return fmt.Errorf("vulnerability: %w", err)
	}
	s.VulnerabilityID = id
	if s.Products, err = scalarOrObjectIDs(aux.Products); err != nil {
		return fmt.Errorf("products: %w", err)
	}
	if s.Subcomponents, err = componentIDs(aux.Subcomponents); err != nil {
		return fmt.Errorf("subcomponents: %w", err)
	}
	return s.readProducts(aux.Products)
}

// readProducts keeps each product with its subcomponents.
func (s *Statement) readProducts(raw json.RawMessage) error {
	items, err := components(raw)
	if err != nil {
		return fmt.Errorf("products: %w", err)
	}
	for _, item := range items {
		subs, err := componentIDs(item.Subcomponents)
		if err != nil {
			return fmt.Errorf("subcomponents: %w", err)
		}
		s.read = append(s.read, product{id: item.id, subcomponents: subs})
	}
	return nil
}

// component is a product or a subcomponent as a document has it.
type component struct {
	id            string
	Identifiers   map[string]string `json:"identifiers"`
	Subcomponents json.RawMessage   `json:"subcomponents"`
}

// components reads a list of products or subcomponents. One that nox can't identify
// stays in the list, with an empty id: dropped, the statement would seem to name
// nothing and count for everything.
func components(raw json.RawMessage) ([]component, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	var items []json.RawMessage
	if err := json.Unmarshal(raw, &items); err != nil {
		return nil, fmt.Errorf("expected an array: %w", err)
	}
	out := make([]component, len(items))
	for i, item := range items {
		_ = json.Unmarshal(item, &out[i]) // a string has none of the fields
		id, err := scalarOrObjectID(item)
		if err != nil {
			return nil, err
		}
		out[i].id = cmp.Or(id, out[i].Identifiers["purl"])
	}
	return out, nil
}

func componentIDs(raw json.RawMessage) ([]string, error) {
	items, err := components(raw)
	if err != nil {
		return nil, err
	}
	var ids []string
	for _, item := range items {
		ids = append(ids, item.id)
	}
	return ids, nil
}

// scalarOrObjectID reads an identifier written either as a bare string or as an
// object carrying "@id" / "name". "@id" wins because it is the spec's identity
// field; "name" is the human-facing label and is only a fallback.
func scalarOrObjectID(raw json.RawMessage) (string, error) {
	if len(raw) == 0 || string(raw) == "null" {
		return "", nil
	}
	var str string
	if err := json.Unmarshal(raw, &str); err == nil {
		return str, nil
	}
	var obj struct {
		ID   string `json:"@id"`
		Name string `json:"name"`
	}
	if err := json.Unmarshal(raw, &obj); err != nil {
		return "", fmt.Errorf("expected a string or an object with @id/name: %w", err)
	}
	if obj.ID != "" {
		return obj.ID, nil
	}
	return obj.Name, nil
}

// scalarOrObjectIDs is scalarOrObjectID over a list, tolerating a mixed array.
func scalarOrObjectIDs(raw json.RawMessage) ([]string, error) {
	if len(raw) == 0 || string(raw) == "null" {
		return nil, nil
	}
	var items []json.RawMessage
	if err := json.Unmarshal(raw, &items); err != nil {
		return nil, fmt.Errorf("expected an array: %w", err)
	}
	out := make([]string, 0, len(items))
	for _, item := range items {
		id, err := scalarOrObjectID(item)
		if err != nil {
			return nil, err
		}
		if id != "" {
			out = append(out, id)
		}
	}
	return out, nil
}

// Document is a simplified OpenVEX document.
type Document struct {
	Context    string      `json:"@context,omitempty"`
	ID         string      `json:"@id,omitempty"`
	Author     string      `json:"author,omitempty"`
	Timestamp  string      `json:"timestamp,omitempty"`
	Statements []Statement `json:"statements"`
}

// LoadVEX reads and parses a VEX document from the given path.
func LoadVEX(path string) (*Document, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("reading VEX document %s: %w", path, err)
	}

	var doc Document
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("parsing VEX document %s: %w", path, err)
	}

	return &doc, nil
}

// ApplyVEX sets the status of the findings that a statement of doc is about, and
// returns how many. A statement fits a finding
//
//   - by the fingerprint it is pinned to, and then for no other finding (#1516) and for
//     as many as it names (see overCount);
//   - by the rule ID, or a retired one the finding inherited
//     (findings.Finding.RetiredRuleIDs);
//   - for VULN-001, by the CVE or GHSA identifiers of the advisory.
//
// Its products and subcomponents have to fit too (#1478, see placer). Of the
// statements that fit, one that hides the finding counts only if none that says it
// matters is newer or narrower (see decide).
func ApplyVEX(fs *findings.FindingSet, doc *Document, project *Project) (int, []Note) {
	if doc == nil || len(doc.Statements) == 0 {
		return 0, nil
	}
	if project == nil {
		project = &Project{}
	}
	items := fs.Findings()
	p := &placer{project: project, items: items}
	byID := map[string][]candidate{}
	pinned := map[string][]candidate{}
	for i := range doc.Statements {
		s := &doc.Statements[i]
		c := candidate{Statement: s, at: i, time: when(s.Timestamp, doc.Timestamp)}
		if s.NoxFingerprint != "" {
			c.scope = byFingerprint
			pinned[s.NoxFingerprint] = append(pinned[s.NoxFingerprint], c)
			continue
		}
		id := strings.ToUpper(s.VulnerabilityID)
		byID[id] = append(byID[id], c)
	}

	applied := 0
	shared := overCount(items, pinned)
	open := map[int]bool{}       // findings no statement hides
	visible := map[string]bool{} // rules with a finding no statement hides
	there := map[string]bool{}   // fingerprints
	for i := range items {
		f := &items[i]
		var fit []candidate
		for _, fp := range append([]string{f.Fingerprint}, f.AliasFingerprints...) {
			there[fp] = true
			for _, c := range pinned[fp] {
				if !shared[fp].over[i] || !c.hides() {
					fit = append(fit, c)
				}
			}
		}
		ids := append([]string{f.RuleID}, f.RetiredRuleIDs...)
		if f.RuleID == "VULN-001" {
			ids = append(ids, collectVulnIDs(f)...)
		}
		for k, id := range ids {
			if slices.ContainsFunc(ids[:k], func(e string) bool { return strings.EqualFold(e, id) }) {
				continue
			}
			for _, c := range byID[strings.ToUpper(id)] {
				if c.scope = p.scope(c.Statement, f); c.scope != notHere {
					fit = append(fit, c)
				}
			}
		}
		for _, c := range fit {
			if !c.hides() && c.Status != StatusAffected {
				p.notes.add(c.Statement, noteStatus, string(c.Status))
			}
		}
		h := decide(fit)
		if h == nil {
			visible[strings.ToUpper(f.RuleID)] = true
			open[i] = f.Status.IsActive()
			continue
		}
		if h.scope == byNoProduct && len(h.products()) == 0 {
			p.notes.add(h.Statement, noteNoProduct, "")
		}
		if h.scope == byPackage {
			if what := fixedLater(h.Statement, f); what != "" {
				p.notes.add(h.Statement, noteFixed, what)
			}
		}
		fs.SetStatus(i, hidden[h.Status])
		applied++
	}
	for fp, cs := range pinned {
		for _, c := range cs {
			if id := strings.ToUpper(c.VulnerabilityID); !there[fp] && visible[id] {
				p.notes.add(c.Statement, notePinned, id)
			}
		}
	}
	return applied, append(p.notes.list(), overNotes(items, shared, open, pinned)...)
}

var hidden = map[Status]findings.Status{
	StatusNotAffected:        findings.StatusVEXNotAffected,
	StatusUnderInvestigation: findings.StatusVEXUnderInvestigation,
	StatusFixed:              findings.StatusVEXFixed,
}

// when is the first of the times that can be read, or zero.
func when(times ...string) time.Time {
	for _, t := range times {
		if at, err := time.Parse(time.RFC3339, t); err == nil {
			return at
		}
	}
	return time.Time{}
}

// StatusCounts tallies a VEX document's statements by status. It is the one
// histogram both Summary and the MCP vex_status tool project from, rather than
// each looping the statements separately.
func StatusCounts(doc *Document) map[Status]int {
	counts := make(map[Status]int)
	if doc == nil {
		return counts
	}
	for i := range doc.Statements {
		counts[doc.Statements[i].Status]++
	}
	return counts
}

// Summary returns a human-readable, deterministic summary of the VEX document.
func Summary(doc *Document) string {
	if doc == nil {
		return "no VEX document"
	}
	counts := StatusCounts(doc)
	// Emit in a stable status order — the old map iteration made this line
	// non-deterministic, which for a security artifact's summary is a defect.
	parts := make([]string, 0, len(counts))
	for _, status := range statusOrder {
		if n := counts[status]; n > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", n, status))
		}
	}
	return fmt.Sprintf("VEX: %d statements (%s)", len(doc.Statements), strings.Join(parts, ", "))
}

// BuildStub generates a stub OpenVEX document containing one
// `under_investigation` statement per (RuleID, Fingerprint) pair found in the
// inputs. Operators triage by changing each statement's Status, adding a
// Justification / ImpactStatement, and committing the file. Subsequent scans
// can then diff against the document to detect new vs known findings.
//
// product is the SBOM-style identifier for the project (typically the Go
// module path or package name); when empty, statements omit the products
// field and operators must fill it in.
func BuildStub(items []findings.Finding, product string) *Document {
	type key struct {
		ruleID string
		fp     string
	}
	seen := map[key]int{} // pointer into doc.Statements
	doc := &Document{
		Context:    "https://openvex.dev/ns/v0.2.0",
		ID:         "nox-vex-init",
		Author:     "nox",
		Statements: []Statement{},
	}
	for i := range items {
		f := &items[i]
		k := key{ruleID: f.RuleID, fp: f.Fingerprint}
		if idx, ok := seen[k]; ok {
			doc.Statements[idx].NoxLocations = append(doc.Statements[idx].NoxLocations, locationLine(f))
			continue
		}
		stmt := Statement{
			VulnerabilityID: f.RuleID,
			Status:          StatusUnderInvestigation,
			NoxFingerprint:  f.Fingerprint,
			NoxLocations:    []string{locationLine(f)},
		}
		if product != "" {
			stmt.Products = []string{product}
		}
		seen[k] = len(doc.Statements)
		doc.Statements = append(doc.Statements, stmt)
	}
	return doc
}

func locationLine(f *findings.Finding) string {
	if f.Location.StartLine > 0 {
		return fmt.Sprintf("%s:%d", f.Location.FilePath, f.Location.StartLine)
	}
	return f.Location.FilePath
}

// collectVulnIDs extracts all vulnerability identifiers from a finding's metadata.
func collectVulnIDs(f *findings.Finding) []string {
	var ids []string
	if f.Metadata == nil {
		return ids
	}
	if vulnID := f.Metadata["vuln_id"]; vulnID != "" {
		ids = append(ids, vulnID)
	}
	if aliases := f.Metadata["aliases"]; aliases != "" {
		for _, a := range strings.Split(aliases, ",") {
			a = strings.TrimSpace(a)
			if a != "" {
				ids = append(ids, a)
			}
		}
	}
	return ids
}
