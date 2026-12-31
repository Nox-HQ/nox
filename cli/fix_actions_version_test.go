package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nox-hq/nox/internal/testlink"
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
		"both together":         {step("nox-hq/nox", older, "v1.70.0", "version: '1.70.0'"), step("nox-hq/nox", newer, "v1.75.2", "version: '1.75.2'"), "plan: nox-hq/nox version: 1.70.0 -> 1.75.2", 1},
		"with a v":              {step("nox-hq/nox", older, "v1.70.0", "version: v1.70.0 # pinned"), step("nox-hq/nox", newer, "v1.75.2", "version: v1.75.2 # pinned"), "", 1},
		"in one line":           {"steps:\n  - uses: nox-hq/nox@" + older + " # v1.70.0\n    with: {path: ü, version: \"1.70.0\"}\n", "steps:\n  - uses: nox-hq/nox@" + newer + " # v1.75.2\n    with: {path: ü, version: \"1.75.2\"}\n", "", 1},
		"before the pin":        {"steps:\n  - with:\n      version: 1.70.0\n    uses: nox-hq/nox@" + older + " # v1.70.0\n", "steps:\n  - with:\n      version: 1.75.2\n    uses: nox-hq/nox@" + newer + " # v1.75.2\n", "", 1},
		"the remediation":       {step("nox-hq/nox/actions/remediate", older, "v1.70.0", "version: 1.70.0"), step("nox-hq/nox/actions/remediate", newer, "v1.75.2", "version: 1.75.2"), "", 1},
		"left behind before":    {step("nox-hq/nox", newer, "v1.75.2", "version: '1.70.0'"), step("nox-hq/nox", newer, "v1.75.2", "version: '1.75.2'"), "plan: nox-hq/nox version: 1.70.0 -> 1.75.2", 1},
		"behind another commit": {step("nox-hq/nox", older, "v9.0.0", "version: 1.70.0"), "", "", 0},
		"with an anchor":        {step("nox-hq/nox", older, "v1.70.0", "version: &nox 1.70.0"), step("nox-hq/nox", newer, "v1.75.2", "version: &nox 1.70.0"), "note: nox-hq/nox goes to v1.75.2, but its input version stays at 1.70.0", 1},
		"with a type":           {step("nox-hq/nox", older, "v1.70.0", "version: !!str 1.70.0"), step("nox-hq/nox", newer, "v1.75.2", "version: !!str 1.70.0"), "note:", 1},
		"the latest":            {step("nox-hq/nox", older, "v1.70.0", "version: latest"), step("nox-hq/nox", newer, "v1.75.2", "version: latest"), "", 1},
		"an expression":         {step("nox-hq/nox", older, "v1.70.0", "version: ${{ env.NOX }}"), step("nox-hq/nox", newer, "v1.75.2", "version: ${{ env.NOX }}"), "", 1},
		"a newer one":           {step("nox-hq/nox", newer, "v1.75.2", "version: 1.76.0"), "", "", 0},
		"another major":         {step("nox-hq/nox", newer, "v1.75.2", "version: 0.9.0"), "", "", 0},
		"behind an old comment": {step("nox-hq/nox", newer, "v1.70.0", "version: 1.70.0"), step("nox-hq/nox", newer, "v1.70.0", "version: 1.75.2"), "", 1},
		"no name of an input":   {step("o/tool", older, "v2.3.0", `"a\n::notice::x-version": v2.3.0`), step("o/tool", newer, "v2.4.0", `"a\n::notice::x-version": v2.3.0`), "", 1},
		"the same":              {step("nox-hq/nox", newer, "v1.75.2", "version: 1.75.2"), "", "", 0},
		"another one's":         {step("o/tool", older, "v2.3.0", "tool-version: v2.3.0"), step("o/tool", newer, "v2.4.0", "tool-version: v2.3.0"), "note: o/tool goes to v2.4.0, but its input tool-version stays at v2.3.0", 1},
		"another one, current":  {step("o/tool", newer, "v2.4.0", "version: v2.3.0"), "", "", 0},
		"what a setup is for":   {step("o/setup-tool", older, "v2.3.0", "tool-version: 1.27.3"), step("o/setup-tool", newer, "v2.4.0", "tool-version: 1.27.3"), "", 1},
		"another step's":        {"steps:\n  - uses: nox-hq/nox@" + older + " # v1.70.0\n  - uses: x/y@main\n    with:\n      version: 1.70.0\n", "steps:\n  - uses: nox-hq/nox@" + newer + " # v1.75.2\n  - uses: x/y@main\n    with:\n      version: 1.70.0\n", "", 1},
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

// What a link leads to outside the repository is not part of it.
func TestRunActionsFix_LinkedFiles(t *testing.T) {
	const pinned = "steps:\n  - uses: nox-hq/nox@v1.70.0\n    with:\n      version: 1.70.0\n"
	res := fakeResolver{"nox-hq/nox": {"v1.75.2", strings.Repeat("b", 40)}}
	root, outside := t.TempDir(), t.TempDir()
	writeWFPin(t, root, "own.yml", pinned)
	other := filepath.Join(outside, "other.yml")
	if err := os.WriteFile(other, []byte(pinned), 0o600); err != nil {
		t.Fatal(err)
	}
	testlink.Symlink(t, other, filepath.Join(root, ".github", "workflows", "linked.yml"))
	testlink.Symlink(t, outside, filepath.Join(root, ".github", "actions"))
	captureStdout(t, func() {
		if applied, _, failed := runActionsFix(root, false, false, res); applied != 1 || failed != 0 {
			t.Errorf("applied %d, failed %d; want its own one", applied, failed)
		}
	})
	if got, _ := os.ReadFile(other); string(got) != pinned {
		t.Errorf("a file outside was changed:\n%s", got)
	}
}

// A link inside the repository is followed, also from a relative path and to an absolute one.
func TestRunActionsFix_LinkInside(t *testing.T) {
	root := t.TempDir()
	writeWFPin(t, root, "own.txt", "steps:\n  - uses: nox-hq/nox@v1.70.0\n")
	own := filepath.Join(root, ".github", "workflows", "own.txt")
	testlink.Symlink(t, own, filepath.Join(root, ".github", "workflows", "linked.yml"))
	t.Chdir(root)
	captureStdout(t, func() {
		if applied, _, failed := runActionsFix(".", false, false, fakeResolver{"nox-hq/nox": {"v1.75.2", strings.Repeat("b", 40)}}); applied != 1 || failed != 0 {
			t.Errorf("applied %d, failed %d; want the linked one", applied, failed)
		}
	})
	if got, _ := os.ReadFile(own); !strings.Contains(string(got), "v1.75.2") {
		t.Errorf("not changed:\n%s", got)
	}
}

// Behind a link, .. leads to the directory above its target, not above the link.
func TestRunActionsFix_LinkThenUp(t *testing.T) {
	const pinned = "steps:\n  - uses: nox-hq/nox@v1.70.0\n"
	work, other := t.TempDir(), t.TempDir()
	wrong := writeWFPin(t, filepath.Join(work, "repo"), "ci.yml", pinned)
	right := writeWFPin(t, filepath.Join(other, "repo"), "ci.yml", pinned)
	if err := os.Mkdir(filepath.Join(other, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	testlink.Symlink(t, filepath.Join(other, "sub"), filepath.Join(work, "link"))
	root := strings.Join([]string{work, "link", "..", "repo"}, string(filepath.Separator))
	if info, err := os.Stat(root); err != nil || !info.IsDir() {
		t.Skip("the system goes up from the link itself")
	}
	resolved, err := realPath(root)
	if err != nil {
		t.Fatal(err)
	}
	captureStdout(t, func() {
		runActionsFix(root, false, false, fakeResolver{"nox-hq/nox": {"v1.75.2", strings.Repeat("b", 40)}})
	})
	for file, want := range map[string]bool{wrong: resolved == filepath.Dir(filepath.Dir(filepath.Dir(wrong))), right: strings.HasSuffix(resolved, filepath.Join(filepath.Base(other), "repo"))} {
		if got, _ := os.ReadFile(file); (string(got) != pinned) != want {
			t.Errorf("%s changed: %v, want %v", file, string(got) != pinned, want)
		}
	}
}

// A workflow with two names is one file.
func TestRunActionsFix_TwoNames(t *testing.T) {
	root := t.TempDir()
	const pinned = "steps:\n  - uses: nox-hq/nox@v1.70.0\n    with:\n      version: 1.70.0\n"
	own := writeWFPin(t, root, "own.yml", pinned)
	testlink.Symlink(t, own, filepath.Join(filepath.Dir(own), "linked.yml"))
	res := fakeResolver{"nox-hq/nox": {"v1.75.2", strings.Repeat("b", 40)}}
	var dry, applied, failed int
	captureStdout(t, func() {
		dry, _, _ = runActionsFix(root, true, false, res)
		applied, _, failed = runActionsFix(root, false, false, res)
	})
	if got, _ := os.ReadFile(own); dry != 1 || applied != 1 || failed != 0 || !strings.Contains(string(got), "version: 1.75.2") {
		t.Errorf("in the dry run %d, applied %d, failed %d\n%s", dry, applied, failed, got)
	}
}

// A working directory that a link leads to is the directory itself: .. is the one above it.
func TestRealPathBehindALink(t *testing.T) {
	top, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	inside := filepath.Join(top, "repo", "sub")
	if err := os.MkdirAll(inside, 0o750); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(top, "link")
	if err := os.Symlink(inside, link); err != nil {
		t.Skip(err)
	}
	t.Chdir(link)
	for path, want := range map[string]string{"..": filepath.Join(top, "repo"), ".": inside, link: inside, filepath.Join(top, "repo"): filepath.Join(top, "repo")} {
		if got, err := realPath(path); err != nil || got != want {
			t.Errorf("%s: %s, %v, want %s", path, got, err, want)
		}
	}
}
