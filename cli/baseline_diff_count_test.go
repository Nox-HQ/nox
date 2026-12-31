package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nox-hq/nox/core/baseline"
)

// `baseline diff` counts as `baseline add` does.
func TestBaselineDiffCountsFindingsOfOneFingerprint(t *testing.T) {
	dir := t.TempDir()
	pod := filepath.Join(dir, "d.yaml")
	diff := func(containers ...string) string {
		t.Helper()
		if err := os.WriteFile(pod, []byte(podHead+strings.Join(containers, "")), 0o644); err != nil {
			t.Fatal(err)
		}
		return captureStdout(t, func() {
			if code := run([]string{"baseline", "diff", dir}); code != 0 {
				t.Errorf("baseline diff exited %d", code)
			}
		})
	}
	a, b := privilegedContainer("a"), privilegedContainer("b")
	if err := os.WriteFile(pod, []byte(podHead+a), 0o644); err != nil {
		t.Fatal(err)
	}
	captureStdout(t, func() { run([]string{"baseline", "write", dir}) })
	if said := diff(a); !strings.Contains(said, "+0 would be added") || !strings.Contains(said, "-0 would be pruned") {
		t.Errorf("nothing changed, but:\n%s", said)
	}
	if said := diff(a, b); !strings.Contains(said, "+ IAC-007 d.yaml:14") || strings.Contains(said, "+ IAC-007 d.yaml:10") {
		t.Errorf("the second container is missing, or the first one is there:\n%s", said)
	}
	captureStdout(t, func() { run([]string{"baseline", "update", dir}) })
	if said := diff(a, b); !strings.Contains(said, "+0 would be added") || !strings.Contains(said, "-0 would be pruned") {
		t.Errorf("after an update nothing is left, but:\n%s", said)
	}
	if said := diff(a); !strings.Contains(said, "- IAC-007 d.yaml") {
		t.Errorf("the spare entry is missing:\n%s", said)
	}
	bl, err := baseline.Load(baseline.DefaultPath(dir))
	if err != nil || bl.Len() == 0 {
		t.Errorf("diff must not write the baseline: %v, %d entries", err, bl.Len())
	}
}
