package threatmodel

import (
	"strings"
	"testing"
)

// The package an MCP server is launched from is its first argument that is not
// an option. An argument the report shows as <hidden> cannot be read, and the
// argument after it is no safer a guess: the run of options makes the rest of
// the line unreadable, so the search stops at the hidden argument and the model
// says nothing about the package (#1483).
func TestHiddenArgumentStopsThePackageSearch(t *testing.T) {
	cases := []struct {
		name string
		args string
		// wantPkg is the package the unpinned-launch sentence must name, empty
		// when the model must make no statement about the package at all.
		wantPkg string
	}{
		{"hidden package name", "-y <hidden> /srv/data", ""},
		{"option with a hidden value", "-y --api-key <hidden> <hidden> /srv/data", ""},
		{"unpinned package then a path", "-y some-server /srv/data", "some-server"},
		{"pinned package then a path", "-y some-server@1.2.3 /srv/data", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			in := fixture()
			in.Inventory.Components[0].Details["args"] = tc.args
			got := unpinnedLaunchStatement(t, Build(in))
			switch {
			case tc.wantPkg == "" && got != "":
				t.Errorf("args %q: want no statement about the package, got %q", tc.args, got)
			case tc.wantPkg != "" && !strings.Contains(got, "`"+tc.wantPkg+"`"):
				t.Errorf("args %q: want the package `%s` named, got %q", tc.args, tc.wantPkg, got)
			}
			if strings.Contains(got, "<hidden>") {
				t.Errorf("args %q: the statement must not show a hidden value: %q", tc.args, got)
			}
		})
	}
}

// unpinnedLaunchStatement returns the tampering statement about an unpinned
// package, or "" when the model makes none.
func unpinnedLaunchStatement(t *testing.T, m Model) string {
	t.Helper()
	for _, ev := range cell(t, m, "mcp:shell@.mcp.json", Tampering).Evidence {
		if strings.Contains(ev.Statement, "no version pinned") {
			return ev.Statement
		}
	}
	return ""
}
