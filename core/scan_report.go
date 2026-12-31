package core

import (
	"github.com/nox-hq/nox-core/degrade"
	"github.com/nox-hq/nox/core/report"
	htmlreport "github.com/nox-hq/nox/core/report/html"
	"github.com/nox-hq/nox/core/report/sarif"
)

// JSONReporter returns a findings.json reporter carrying everything this scan
// must state about itself.
//
// It exists because the alternative had already failed. Every field below is
// one a surface previously set by hand after calling report.NewJSONReporter,
// and each new one multiplied the ways a surface could quietly omit it: the MCP
// server shipped three reporter sites that never set Degradations, so an agent
// — the consumer with no stderr to fall back on — asked for the findings report
// and got one that said nothing about the checks that had not run. Adding
// capability coverage as a fifth field to remember would have re-run that
// experiment with a worse payload, because an omitted capability matrix does
// not read as missing information. It reads as a scan that asked everything.
//
// So the knowledge lives here, once, next to the ScanResult it is derived from.
// The caller still sets what the caller alone knows — Offline, Prioritize —
// because those are invocation choices rather than properties of the result.
func (r *ScanResult) JSONReporter(version string) *report.JSONReporter {
	rep := report.NewJSONReporter(version)
	if r == nil {
		return rep
	}
	rep.FileOmissions = r.FileOmissions
	rep.DependenciesUnverified = r.DependenciesUnverified()
	rep.SASTLanguages = r.SASTProfile
	rep.CommandLineFiles = r.CommandLineFiles
	rep.SourceFiles = r.SourceFiles
	rep.Scope = r.Scope.report()
	rep.Degradations = report.DegradationsFrom(r.Degradations)
	switch {
	case r.AdvisoryLookupSkipped:
		rep.AdvisoryLookup = report.AdvisoryLookupSkipped
	case r.advisoryLookupIncomplete():
		rep.AdvisoryLookup = report.AdvisoryLookupIncomplete
	}
	rep.Enrichments = r.Enrichments
	rep.Capabilities = report.CapabilitiesFrom(r.Capabilities, r.Coverage)
	rep.CompetenceProfiles = r.CompetenceProfiles
	rep.StageAccounting = stageAccountingFor(r)
	rep.Leads = r.ReportLeads()
	rep.LeadChecks = r.LeadChecks
	rep.Routes = r.ReportRoutes()
	if r != nil {
		rep.UnreadRoutes = r.UnreadRoutes
	}
	rep.Infrastructure = r.Infrastructure
	return rep
}

// ReportLeads converts the scan's leads into their findings.json form. It is
// the one conversion, so the artifact, the change summary and the MCP tools
// describe a lead identically. Nil when the scan produced none.
func (r *ScanResult) ReportLeads() []report.Lead {
	if r == nil || len(r.Leads) == 0 {
		return nil
	}
	out := make([]report.Lead, 0, len(r.Leads))
	for _, l := range r.Leads {
		out = append(out, report.Lead{
			Category: l.Category, RuleID: l.RuleID, Route: l.Route,
			FilePath: l.FilePath, Line: l.Line, Statement: l.Statement, Test: l.Test,
			IDSource: l.IDSource,
		})
	}
	return out
}

// stageAccountingFor converts the scan's stage counts into their report form.
// Nil when the scan recorded no reasoning, which keeps an absent block meaning
// "no ledger" rather than "every family refuted nothing".
func stageAccountingFor(r *ScanResult) []report.StageCount {
	if len(r.Stages) == 0 {
		return nil
	}
	out := make([]report.StageCount, 0, len(r.Stages))
	for _, s := range r.Stages {
		out = append(out, report.StageCount{
			Family: s.Family, Candidates: s.Candidates, Promoted: s.Promoted,
			Refuted: s.Refuted, Withheld: s.Withheld, Unresolved: s.Unresolved,
		})
	}
	return out
}

// SARIFReporter returns a results.sarif reporter carrying this scan's
// capability matrix, derived once by core/report so the two artifacts state the
// same thing.
//
// It deliberately does NOT set Rules. A full rule catalog is 1,500+ descriptors
// (about 2 MB) that no reader looks at without a result pointing at one, so
// every surface — the MCP response and the CLI's results.sarif alike — lists
// only the descriptors its results use. Capability coverage
// is not: it is a property of the result, it is small, and a surface that omits
// it publishes a scan that looks like it asked every question.
func (r *ScanResult) SARIFReporter(version string) *sarif.Reporter {
	rep := sarif.NewReporter(version, nil)
	if r == nil {
		return rep
	}
	rep.Capabilities = report.CapabilitiesFrom(r.Capabilities, r.Coverage)
	rep.CompetenceProfiles = r.CompetenceProfiles
	// Not embedded, but consulted: which descriptor a finding is reported under
	// depends on its rule's declared severity.
	rep.Declared = r.Rules
	rep.Stopped = r.Stopped()
	rep.FileOmissions = r.FileOmissions
	rep.DependenciesUnverified = r.DependenciesUnverified()
	if sc := r.Scope.report(); sc != nil {
		rep.NotScanned = sc.NotScanned
	}
	return rep
}

// HTMLReporter returns a report.html reporter that names the scopes a scoped
// scan left out, as the JSON and SARIF reporters do.
func (r *ScanResult) HTMLReporter(version string) *htmlreport.Reporter {
	rep := htmlreport.NewReporter(version)
	if r == nil {
		return rep
	}
	rep.Stopped = r.Stopped()
	rep.FileOmissions = r.FileOmissions
	rep.DependenciesUnverified = r.DependenciesUnverified()
	if sc := r.Scope.report(); sc != nil {
		rep.NotScanned = sc.NotScanned
	}
	return rep
}

// ReportRoutes converts the routes the authorization reader found into their
// findings.json form. Nil when the scan read none.
func (r *ScanResult) ReportRoutes() []report.Route {
	if r == nil || len(r.Routes) == 0 {
		return nil
	}
	return r.Routes
}

// advisoryLookupIncomplete reports whether the vulnerability source said it
// answered some package only in part. It is derived from the degradations, the
// one place that statement is recorded, so the artifact and the change summary
// cannot disagree about it.
func (r *ScanResult) advisoryLookupIncomplete() bool {
	for _, d := range r.Degradations {
		if d.Kind == degrade.IntelIncomplete {
			return true
		}
	}
	return false
}

// DependenciesUnverified reports whether a dependency input could not be
// turned into checked packages. This is separate from skipping advisory lookup.
func (r *ScanResult) DependenciesUnverified() bool {
	return HasUnverifiedDependencies(r.Scope, r.Degradations)
}

// HasUnverifiedDependencies is also used to build assessments from saved data.
func HasUnverifiedDependencies(scope ScopeSet, degradations []Degradation) bool {
	if !scope.Has(ScopeDeps) {
		return false
	}
	for _, d := range degradations {
		if d.Kind == "lockfile_parse" {
			return true
		}
	}
	return false
}
