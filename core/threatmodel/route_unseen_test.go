package threatmodel

import (
	"strings"
	"testing"

	"github.com/nox-hq/nox/core/report"
)

// #1250: a route whose router the reader could not trace to where it is served
// has no visible authentication either way. It is listed, and it is not a
// Spoofing lead or a question for the team.
func TestUnseenAuthenticationIsALimitNotALead(t *testing.T) {
	in := fixture()
	in.Report.Routes = []report.Route{
		{Method: "POST", Path: "/ui/api/promote", FilePath: "internal/ui/ui.go", Line: 11, AuthnUnseen: true},
		{Method: "DELETE", Path: "/open/{id}", FilePath: "cmd/server/main.go", Line: 9},
	}
	m := Build(in)
	unseen := elementByID(t, m, "route:POST /ui/api/promote")
	if got := unseen.Attributes["authentication_middleware"]; got != "not visible to nox" {
		t.Errorf("authentication_middleware = %q", got)
	}
	if c := cell(t, m, unseen.ID, Spoofing); c.Status == LeadsToVerify {
		t.Errorf("an unseen route is a Spoofing lead: %+v", c)
	}
	if c := cell(t, m, "route:DELETE /open/{id}", Spoofing); c.Status != LeadsToVerify {
		t.Errorf("a route with none visible is no longer a lead: %+v", c)
	}
	for _, q := range m.Questions {
		if strings.Contains(q.Question, "/ui/api/promote") {
			t.Errorf("question raised about an unseen route: %q", q.Question)
		}
	}
}
