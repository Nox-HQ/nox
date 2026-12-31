package threatmodel

import (
	"strings"
	"testing"
)

// The package is the first argument that is no option. If that one is hidden,
// the next one is something else, such as a path the server gets (#1483).
func TestLaunchedPackageIsNotGuessed(t *testing.T) {
	for args, want := range map[string]string{
		"-y <hidden> /srv/data":                    "",
		"-y --api-key <hidden> <hidden> /srv/data": "",
		"-y some-server /srv/data":                 "`some-server`",
		"-y some-server <hidden>":                  "`some-server`",
		"-y --key=<hidden> some-server /srv/data":  "`some-server`",
		"-y some-server@1.2.3 /srv/data":           "",
	} {
		in := fixture()
		in.Inventory.Components[0].Details["args"] = args
		got := ""
		for _, ev := range cell(t, Build(in), "mcp:shell@.mcp.json", Tampering).Evidence {
			if strings.Contains(ev.Statement, "no version pinned") {
				got = ev.Statement
			}
		}
		if (want == "") != (got == "") || !strings.Contains(got, want) {
			t.Errorf("%s: %q, want %q", args, got, want)
		}
	}
}
