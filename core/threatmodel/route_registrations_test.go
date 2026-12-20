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

// Review of #1329: the route's question and its request-flow label read the
// attribute as exactly "none visible", so a route bare on one registration
// and checked on another lost its question and its flow said it had
// middleware. Both orders.
func TestPartlyBareRouteKeepsItsQuestionAndFlowLabel(t *testing.T) {
	reg := func(file string, line int, authn string) report.Route {
		return report.Route{Method: "ALL", Path: "/", FilePath: file, Line: line, Authn: authn, Reader: "Go (net/http)"}
	}
	orders := map[string][]report.Route{
		"requireAuth first": {reg("a.go", 1, "requireAuth"), reg("b.go", 2, "")},
		"bare first":        {reg("b.go", 2, ""), reg("a.go", 1, "requireAuth")},
	}
	for name, routes := range orders {
		t.Run(name, func(t *testing.T) {
			m := routeModel(routes...)
			asked := false
			for _, q := range m.Questions {
				if q.Element == "route:ALL /" && strings.Contains(q.Question, "no authentication middleware visible") {
					asked = true
					if !strings.Contains(q.Question, "1 of 2 registrations") {
						t.Errorf("question should say which registrations are bare: %q", q.Question)
					}
				}
			}
			if !asked {
				t.Errorf("no route-auth question for a partly bare route: %+v", m.Questions)
			}
			for _, f := range m.Flows {
				if f.To != "route:ALL /" {
					continue
				}
				if !strings.Contains(f.Label, "no authentication middleware visible on 1 of 2 registrations") {
					t.Errorf("flow label %q should say a registration is bare", f.Label)
				}
				if strings.Contains(f.Label, "(authentication middleware:") {
					t.Errorf("flow label %q says the route has middleware", f.Label)
				}
			}
		})
	}
}

// One registration read twice with differing middleware merges the same way
// in either order: the bare reading wins, as it does in the Spoofing cell.
func TestDuplicateRegistrationMergeIsOrderIndependent(t *testing.T) {
	a := report.Route{Method: "GET", Path: "/x", FilePath: "a.go", Line: 3, Authn: "requireAuth", Authz: "loadOrg", Reader: "Go (net/http)"}
	b := a
	b.Authn, b.Authz = "", ""
	c := a
	c.Authn, c.Authz = "mtls", "ownerCheck"
	for _, pair := range [][2]report.Route{{a, b}, {b, a}} {
		el, _, _ := routeElement(routeModel(pair[0], pair[1]), "route:GET /x")
		if got := el.Attributes["authentication_middleware"]; got != "none visible" {
			t.Errorf("order %q,%q: authentication_middleware %q, want none visible", pair[0].Authn, pair[1].Authn, got)
		}
		if got := el.Attributes["authorization_middleware"]; got != "" {
			t.Errorf("order %q,%q: authorization_middleware %q, want none", pair[0].Authz, pair[1].Authz, got)
		}
	}
	x, _, _ := routeElement(routeModel(a, c), "route:GET /x")
	y, _, _ := routeElement(routeModel(c, a), "route:GET /x")
	if x.Attributes["authentication_middleware"] != y.Attributes["authentication_middleware"] ||
		x.Attributes["authorization_middleware"] != y.Attributes["authorization_middleware"] {
		t.Errorf("merge depends on order: %v vs %v", x.Attributes, y.Attributes)
	}
}

// authorization_middleware counts registrations like authentication does.
func TestRouteRegistrationsAuthorizationAttribute(t *testing.T) {
	reg := func(file string, line int, authz string) report.Route {
		return report.Route{Method: "GET", Path: "/r", FilePath: file, Line: line, Authn: "requireAuth", Authz: authz, Reader: "Go (net/http)"}
	}
	cases := []struct {
		name   string
		routes []report.Route
		want   string
	}{
		{"none", []report.Route{reg("a.go", 1, ""), reg("b.go", 2, "")}, ""},
		{"all alike", []report.Route{reg("a.go", 1, "loadOrg"), reg("b.go", 2, "loadOrg")}, "loadOrg"},
		{"one of two", []report.Route{reg("a.go", 1, ""), reg("b.go", 2, "loadOrg")}, "1 of 2 registrations: none visible; 1 of 2: loadOrg"},
		{"two different", []report.Route{reg("a.go", 1, "ownerCheck"), reg("b.go", 2, "loadOrg")}, "2 of 2 registrations checked: loadOrg; ownerCheck"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			el, _, _ := routeElement(routeModel(c.routes...), "route:GET /r")
			if got := el.Attributes["authorization_middleware"]; got != c.want {
				t.Errorf("authorization_middleware = %q, want %q", got, c.want)
			}
		})
	}
}

// #1250 (unseen) meets #1261 (per-registration summary): a registration nox
// could not trace is neither bare nor checked. Alone it reads as main has it;
// beside others it is counted, it never makes the cell a lead or asks the
// route-auth question, and a duplicate reading merges in either order.
func TestRouteRegistrationsWithAnUntracedRouter(t *testing.T) {
	reg := func(file string, line int, authn string, unseen bool) report.Route {
		return report.Route{Method: "ALL", Path: "/", FilePath: file, Line: line, Authn: authn, AuthnUnseen: unseen, Reader: "Go (net/http)"}
	}
	cases := []struct {
		name   string
		routes []report.Route
		attr   string
		status Status
		asked  bool
	}{
		{"untraced alone", []report.Route{reg("a.go", 1, "", true)}, "not visible to nox", LimitedEvidence, false},
		{"untraced and bare", []report.Route{reg("a.go", 1, "", true), reg("b.go", 2, "", false)},
			"1 of 2 registrations: none visible; 1 of 2: not visible to nox", LeadsToVerify, true},
		{"untraced and checked", []report.Route{reg("a.go", 1, "requireAuth", false), reg("b.go", 2, "", true)},
			"1 of 2: not visible to nox; 1 of 2: requireAuth", LimitedEvidence, false},
		{"the same registration read untraced and checked", []report.Route{reg("a.go", 1, "requireAuth", false), reg("a.go", 1, "", true)},
			"not visible to nox", LimitedEvidence, false},
		{"the same registration read bare and untraced", []report.Route{reg("a.go", 1, "", false), reg("a.go", 1, "", true)},
			"none visible", LeadsToVerify, true},
		{"the same registration read untraced and bare", []report.Route{reg("a.go", 1, "", true), reg("a.go", 1, "", false)},
			"none visible", LeadsToVerify, true},
		{"the same registration read checked and untraced", []report.Route{reg("a.go", 1, "", true), reg("a.go", 1, "requireAuth", false)},
			"not visible to nox", LimitedEvidence, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			m := routeModel(c.routes...)
			el, cell, ok := routeElement(m, "route:ALL /")
			if !ok {
				t.Fatal("no route:ALL / element")
			}
			if got := el.Attributes["authentication_middleware"]; got != c.attr {
				t.Errorf("authentication_middleware = %q, want %q", got, c.attr)
			}
			if cell.Status != c.status {
				t.Errorf("Spoofing cell %s, want %s", cell.Status, c.status)
			}
			asked := false
			for _, q := range m.Questions {
				asked = asked || q.Element == "route:ALL /" && strings.Contains(q.Question, "no authentication middleware visible")
			}
			if asked != c.asked {
				t.Errorf("route-auth question asked=%v, want %v", asked, c.asked)
			}
		})
	}
}

// The route-auth question cites the bare registration, not whichever
// registration the element's location happens to name (#1329 review).
func TestRouteQuestionCitesTheBareRegistration(t *testing.T) {
	reg := func(file string, line int, authn string) report.Route {
		return report.Route{Method: "ALL", Path: "/", FilePath: file, Line: line, Authn: authn, Reader: "Go (net/http)"}
	}
	for name, routes := range map[string][]report.Route{
		"checked first": {reg("a.go", 1, "requireAuth"), reg("b.go", 2, "")},
		"bare first":    {reg("b.go", 2, ""), reg("a.go", 1, "requireAuth")},
	} {
		t.Run(name, func(t *testing.T) {
			m := routeModel(routes...)
			found := false
			for _, q := range m.Questions {
				if q.Element != "route:ALL /" || !strings.Contains(q.Question, "no authentication middleware visible") {
					continue
				}
				found = true
				if !strings.Contains(q.Question, "(b.go:2)") || strings.Contains(q.Question, "a.go:1") {
					t.Errorf("question should cite the bare registration b.go:2 only: %q", q.Question)
				}
				if q.Basis.Ref != "b.go:2" {
					t.Errorf("basis %q, want the bare registration b.go:2", q.Basis.Ref)
				}
			}
			if !found {
				t.Fatal("no route-auth question")
			}
		})
	}
	// Several bare registrations, read in reverse order, are cited in file
	// and line order.
	m := routeModel(reg("e.go", 5, ""), reg("d.go", 4, ""), reg("a.go", 1, "requireAuth"), reg("c.go", 3, ""), reg("b.go", 2, ""))
	for _, q := range m.Questions {
		if q.Element == "route:ALL /" && strings.Contains(q.Question, "no authentication middleware visible") {
			if !strings.Contains(q.Question, "(b.go:2, c.go:3, d.go:4, e.go:5)") {
				t.Errorf("bare registrations should be cited in order: %q", q.Question)
			}
			if q.Basis.Ref != "b.go:2" {
				t.Errorf("basis %q, want the first bare registration b.go:2", q.Basis.Ref)
			}
		}
	}
}
