package threatmodel

import (
	"strings"
	"testing"

	"github.com/nox-hq/nox/core/report"
)

// #1261: rollops registers ALL / on three routers. Two show no
// authentication, one an inline check. The element kept the last
// registration's middleware while its Spoofing cell was a lead: the table and
// the STRIDE cell disagreed. The attribute now accounts for every
// registration, and the two cannot disagree.
func routeModel(routes ...report.Route) Model {
	in := fixture()
	in.Report.Routes = routes
	in.Report.Leads = nil
	return Build(in)
}

func routeElement(m Model, id string) (Element, Cell, bool) {
	var el Element
	found := false
	for _, e := range m.Elements {
		if e.ID == id {
			el, found = e, true
		}
	}
	for _, row := range m.STRIDE {
		if row.Element != id {
			continue
		}
		for _, c := range row.Cells {
			if c.Category == Spoofing {
				return el, c, found
			}
		}
	}
	return el, Cell{}, found
}

func TestRouteRegistrationsOnSeveralRouters(t *testing.T) {
	const inline = "an inline check on the caller's identity"
	reg := func(file string, line int, authn string) report.Route {
		return report.Route{Method: "ALL", Path: "/", FilePath: file, Line: line, Authn: authn, Reader: "Go (net/http)"}
	}
	cases := []struct {
		name   string
		routes []report.Route
		attr   string
		status Status
	}{
		{"rollops: two of three bare, last one checked",
			[]report.Route{reg("internal/api/catalog/http.go", 213, ""), reg("internal/api/server.go", 63, ""), reg("cmd/rollopsd/main.go", 211, inline)},
			"2 of 3 registrations: none visible; 1 of 3: " + inline, LeadsToVerify},
		{"bare one last",
			[]report.Route{reg("cmd/rollopsd/main.go", 211, inline), reg("internal/api/server.go", 63, "")},
			"1 of 2 registrations: none visible; 1 of 2: " + inline, LeadsToVerify},
		{"all checked, two middlewares",
			[]report.Route{reg("a.go", 1, "requireAuth"), reg("b.go", 2, inline)},
			"2 of 2 registrations checked: " + inline + "; requireAuth", LimitedEvidence},
		{"all checked by the same middleware",
			[]report.Route{reg("a.go", 1, "requireAuth"), reg("b.go", 2, "requireAuth")},
			"requireAuth", LimitedEvidence},
		{"one registration", []report.Route{reg("a.go", 1, "")}, "none visible", LeadsToVerify},
		{"the same registration read twice", []report.Route{reg("a.go", 1, inline), reg("a.go", 1, inline)}, inline, LimitedEvidence},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			el, cell, ok := routeElement(routeModel(c.routes...), "route:ALL /")
			if !ok {
				t.Fatal("no route:ALL / element")
			}
			if got := el.Attributes["authentication_middleware"]; got != c.attr {
				t.Errorf("authentication_middleware = %q, want %q", got, c.attr)
			}
			if cell.Status != c.status {
				t.Errorf("Spoofing cell %s, want %s", cell.Status, c.status)
			}
			// The invariant: the attribute names "none visible" exactly when
			// the cell is a lead.
			if strings.Contains(el.Attributes["authentication_middleware"], "none visible") != (cell.Status == LeadsToVerify) {
				t.Errorf("attribute %q disagrees with the cell %s", el.Attributes["authentication_middleware"], cell.Status)
			}
		})
	}
}
