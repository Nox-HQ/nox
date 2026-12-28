package cli

import (
	"os"
	"strings"
	"testing"
)

// The version input of nox's own action goes with its pin; that of another one is named
// (#1573).
func TestRunActionsFix_VersionInput(t *testing.T) {
	const (
		older = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
		newer = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	)
	res := fakeResolver{"nox-hq/nox": {"v1.75.2", newer}, "o/tool": {"v2.4.0", newer}, "o/setup-tool": {"v2.4.0", newer}}
	step := func(action, sha, tag, input string) string {
		return "jobs:\n  a:\n    steps:\n      - name: Größe\n        uses: " + action + "@" + sha + " # " + tag + "\n        with:\n          path: .\n          " + input + "\n      - run: echo\n"
	}
	for name, tc := range map[string]struct {
		body, want, says string // want is "" for: as it was
		applied          int
	}{
		"both together":        {step("nox-hq/nox", older, "v1.70.0", "version: '1.70.0'"), step("nox-hq/nox", newer, "v1.75.2", "version: '1.75.2'"), "plan: nox-hq/nox version: 1.70.0 -> 1.75.2", 1},
		"with a v":             {step("nox-hq/nox", older, "v1.70.0", "version: v1.70.0 # pinned"), step("nox-hq/nox", newer, "v1.75.2", "version: v1.75.2 # pinned"), "", 1},
		"in one line":          {"steps:\n  - uses: nox-hq/nox@" + older + " # v1.70.0\n    with: {path: ü, version: \"1.70.0\"}\n", "steps:\n  - uses: nox-hq/nox@" + newer + " # v1.75.2\n    with: {path: ü, version: \"1.75.2\"}\n", "", 1},
		"before the pin":       {"steps:\n  - with:\n      version: 1.70.0\n    uses: nox-hq/nox@" + older + " # v1.70.0\n", "steps:\n  - with:\n      version: 1.75.2\n    uses: nox-hq/nox@" + newer + " # v1.75.2\n", "", 1},
		"the remediation":      {step("nox-hq/nox/actions/remediate", older, "v1.70.0", "version: 1.70.0"), step("nox-hq/nox/actions/remediate", newer, "v1.75.2", "version: 1.75.2"), "", 1},
		"left behind before":   {step("nox-hq/nox", newer, "v1.75.2", "version: '1.70.0'"), step("nox-hq/nox", newer, "v1.75.2", "version: '1.75.2'"), "plan: nox-hq/nox version: 1.70.0 -> 1.75.2", 1},
		"the latest":           {step("nox-hq/nox", older, "v1.70.0", "version: latest"), step("nox-hq/nox", newer, "v1.75.2", "version: latest"), "", 1},
		"an expression":        {step("nox-hq/nox", older, "v1.70.0", "version: ${{ env.NOX }}"), step("nox-hq/nox", newer, "v1.75.2", "version: ${{ env.NOX }}"), "", 1},
		"a newer one":          {step("nox-hq/nox", newer, "v1.75.2", "version: 1.76.0"), "", "", 0},
		"the same":             {step("nox-hq/nox", newer, "v1.75.2", "version: 1.75.2"), "", "", 0},
		"another one's":        {step("o/tool", older, "v2.3.0", "tool-version: v2.3.0"), step("o/tool", newer, "v2.4.0", "tool-version: v2.3.0"), "note: o/tool goes to v2.4.0, but its input tool-version stays at v2.3.0", 1},
		"another one, current": {step("o/tool", newer, "v2.4.0", "version: v2.3.0"), "", "", 0},
		"what a setup is for":  {step("o/setup-tool", older, "v2.3.0", "tool-version: 1.27.3"), step("o/setup-tool", newer, "v2.4.0", "tool-version: 1.27.3"), "", 1},
		"another step's":       {"steps:\n  - uses: nox-hq/nox@" + older + " # v1.70.0\n  - uses: x/y@main\n    with:\n      version: 1.70.0\n", "steps:\n  - uses: nox-hq/nox@" + newer + " # v1.75.2\n  - uses: x/y@main\n    with:\n      version: 1.70.0\n", "", 1},
	} {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			p := writeWFPin(t, root, "ci.yml", tc.body)
			var dry, applied, failed int
			said := captureStdout(t, func() { dry, _, _ = runActionsFix(root, true, false, res) })
			if got, _ := os.ReadFile(p); string(got) != tc.body {
				t.Fatalf("a dry run changed the file:\n%s", got)
			}
			captureStdout(t, func() { applied, _, failed = runActionsFix(root, false, false, res) })
			want := tc.want
			if want == "" {
				want = tc.body
			}
			if got, _ := os.ReadFile(p); string(got) != want {
				t.Errorf("got:\n%s\nwant:\n%s", got, want)
			}
			if applied != tc.applied || dry != tc.applied || failed != 0 {
				t.Errorf("applied %d, in the dry run %d, failed %d; want %d", applied, dry, failed, tc.applied)
			}
			if !strings.Contains(said, tc.says) || tc.says == "" && strings.Contains(said, "note:") {
				t.Errorf("want %q in:\n%s", tc.says, said)
			}
		})
	}
}
