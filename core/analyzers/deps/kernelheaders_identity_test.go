package deps

import (
	"strings"
	"testing"
)

// A baseline or VEX statement names a fingerprint, and notes about severity are
// part of what it is computed over: the kernel rule must not change which of
// them a report gets (nox-hq/nox#1649).
func TestKernelRuleMovesNoFingerprint(t *testing.T) {
	c := debImage("debian:12", deb("linux-libc-dev", "linux"))
	for name, rest := range map[string]string{
		"one stage":             "",
		"build stage":           "RUN make\nFROM scratch\nCOPY --from=base /out/app /app\n",
		"upgraded":              "RUN apt-get upgrade -y\n",
		"build stage, upgraded": "RUN apt-get upgrade -y\nFROM scratch\nCOPY --from=base /out/app /app\n",
	} {
		for _, fixed := range []string{"99.0-1", ""} {
			t.Run(name+" fixed="+fixed, func(t *testing.T) {
				before := c
				before.Debs = nil
				was := kernelFinding(t, before, "linux", fixed, rest)
				// Without the binaries the note about changed packages still
				// applies, so only the kernel rule differs.
				f := kernelFinding(t, c, "linux", fixed, rest)
				if f.Fingerprint != was.Fingerprint {
					t.Errorf("fingerprint moved from %s to %s\nwas: %s\nis:  %s", was.Fingerprint, f.Fingerprint, was.Message, f.Message)
				}
				if f.Severity != "info" {
					t.Errorf("severity %s", f.Severity)
				}
				// An advisory without a fix is info before the stage is
				// asked, and has never carried its note.
				if strings.HasPrefix(name, "build stage") && fixed != "" && !strings.Contains(f.Message, `only in build stage "base"`) {
					t.Errorf("the build stage note is gone: %s", f.Message)
				}
			})
		}
	}
}
