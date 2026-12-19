package deps

import (
	"strings"
	"testing"
)

// nox-hq/nox#1324: a pin whose own failure fails the step can still be skipped
// by what runs before it. `exit 0;` ends the step successfully, the pin never
// runs, and the image keeps deb12u5. Every earlier command that can end the
// step or hand it to something else (exit, exec, eval, trap, return, source,
// kill), at any depth, makes the pins after it untrusted.
func TestPinAfterAnEarlyExitIsNotTrusted(t *testing.T) {
	cases := map[string]string{
		"exit 0 before":       "RUN exit 0; " + expatPin + "\n",
		"arch branch exits":   "RUN if [ \"$TARGETARCH\" = arm64 ]; then exit 0; fi; " + expatPin + "\n",
		"exec before":         "RUN exec true; " + expatPin + "\n",
		"eval exit, set -e":   "RUN set -e; eval 'exit 0'; " + expatPin + "\n",
		"trap exit":           "RUN trap 'exit 0' EXIT; " + expatPin + "\n",
		"trap exit, set -e":   "RUN set -e; trap 'exit 0' EXIT; " + expatPin + "\n",
		"exit in && chain":    "RUN test -f /skip && exit 0; " + expatPin + "\n",
		"heredoc early exit":  "RUN <<EOF\nset -e\n[ -f /skip ] && exit 0\n" + expatPin + "\nEOF\n",
		"source a script":     "RUN . /etc/skip.sh; " + expatPin + "\n",
		"builtin exit":        "RUN builtin exit 0; " + expatPin + "\n",
		"exit in a function":  "RUN f() { exit 0; }; f; " + expatPin + "\n",
		"exit inside && list": "RUN true && exit 0 && " + expatPin + "\n",
	}
	for name, run := range cases {
		t.Run(name, func(t *testing.T) {
			r := scanPinned(t, []byte(golangFrom+run), golangBookwormStatus)
			f, ok := r.vulns["DEBIAN-CVE-2026-113351"]
			if !ok || f.Metadata["version"] != "2.5.0-1+deb12u5" {
				t.Fatalf("the pin was trusted: DEBIAN-CVE-2026-113351 reported=%v version=%q", ok, f.Metadata["version"])
			}
			if !strings.Contains(f.Message, "libexpat1 pinned, after") || !degradationMentions(r.deg, "libexpat1 pinned, after") {
				t.Errorf("the finding and the scan should say what may skip the pin: %s / %v", f.Message, r.deg.Items())
			}
		})
	}
}

// What ends the step only after the pin, or does not end it, leaves the pin
// trusted.
func TestPinBeforeAnExitIsTrusted(t *testing.T) {
	cases := map[string]string{
		"exit after":          "RUN " + expatPin + " && exit 0\n",
		"trap after, set -e":  "RUN set -e; " + expatPin + "; trap 'rm -f /tmp/x' EXIT; true\n",
		"exit in earlier RUN": "RUN exit 0\nRUN " + expatPin + "\n",
		"word exit as arg":    "RUN echo exit && " + expatPin + "\n",
	}
	for name, run := range cases {
		t.Run(name, func(t *testing.T) {
			r := scanPinned(t, []byte(golangFrom+run), golangBookwormStatus)
			if f, ok := r.vulns["DEBIAN-CVE-2026-113351"]; ok {
				t.Errorf("nothing can skip the pin; still reported: %s", f.Message)
			}
		})
	}
}

// SHELL belongs to its stage: errexit set in one stage does not make a pin
// trusted in a later stage built FROM an image (mutant M9 in #1324).
func TestShellErrexitDoesNotCrossIntoTheNextStage(t *testing.T) {
	df := golangFrom + "SHELL [\"/bin/sh\", \"-ec\"]\nRUN true\n" +
		golangFrom + "RUN " + expatPin + "; true\n"
	r := scanPinned(t, []byte(df), golangBookwormStatus)
	found := false
	for _, f := range r.all {
		if f.Metadata["vuln_id"] == "DEBIAN-CVE-2026-113351" && f.Metadata["version"] == "2.5.0-1+deb12u5" && f.Location.StartLine == 4 {
			found = true
		}
	}
	if !found {
		t.Error("the second stage has no errexit: its `pin; true` must not clear deb12u5")
	}
}

// Review of #1325, over-reach: a subshell's exit, exec, trap, eval, return
// or source ends the subshell, not the RUN step, and sourcing a release file
// only sets variables. These pins hold.
func TestSubshellsAndReleaseFilesDoNotSkipAPin(t *testing.T) {
	cases := map[string]string{
		"exit in a command substitution": "RUN echo $(exit 0); " + expatPin + "\n",
		"exit in backticks":              "RUN echo `exit 0`; " + expatPin + "\n",
		"exit in a subshell":             "RUN (exit 0); " + expatPin + "\n",
		"apt-sources idiom": "RUN echo \"deb http://deb.debian.org/debian $(. /etc/os-release && echo \"$VERSION_CODENAME\")-backports main\" > /etc/apt/sources.list.d/bp.list \\\n" +
			" && apt-get update && " + expatPin + "\n",
		"source os-release":     "RUN . /etc/os-release && " + expatPin + "\n",
		"source lsb-release":    "RUN source /etc/lsb-release; " + expatPin + "\n",
		"assignment from subst": "RUN CODENAME=$(. /etc/os-release; echo $VERSION_CODENAME); " + expatPin + "\n",
	}
	for name, run := range cases {
		t.Run(name, func(t *testing.T) {
			r := scanPinned(t, []byte(golangFrom+run), golangBookwormStatus)
			if f, ok := r.vulns["DEBIAN-CVE-2026-113351"]; ok {
				t.Errorf("nothing can skip the pin; still reported: %s", f.Message)
			}
		})
	}
}

// Review of #1325, still clearing: a function body that exits, a command
// whose name is computed, a kill of the shell from a substitution, and a
// function or alias that shadows the package manager.
func TestUnknownOrShadowedCommandsSkipAPin(t *testing.T) {
	cases := map[string]string{
		"function keyword body exits":   "SHELL [\"/bin/bash\", \"-c\"]\nRUN function f { exit 0; }; f; " + expatPin + "\n",
		"variable command name":         "RUN x=exit; $x 0; " + expatPin + "\n",
		"substituted command name":      "RUN $(echo exit) 0; " + expatPin + "\n",
		"braced variable name":          "RUN ${CMD} 0; " + expatPin + "\n",
		"quoted variable name":          "RUN \"$CMD\" 0; " + expatPin + "\n",
		"kill from a substitution":      "RUN echo $(kill $$); " + expatPin + "\n",
		"kill in a subshell":            "RUN (kill -9 $$); " + expatPin + "\n",
		"kill in a quoted substitution": "RUN echo \"$(kill $$)\"; " + expatPin + "\n",
		"kill in quoted backticks":      "RUN echo \"`kill $$`\"; " + expatPin + "\n",
		"apt-get function":              "RUN apt-get() { :; }; " + expatPin + "\n",
		"apt-get function keyword":      "SHELL [\"/bin/bash\", \"-c\"]\nRUN function apt-get { :; }; " + expatPin + "\n",
		"apt-get alias":                 "RUN alias apt-get=true; " + expatPin + "\n",
		"dpkg function":                 "RUN dpkg() { :; }; " + expatPin + "\n",
		"source another file":           "RUN . /tmp/skip.sh; " + expatPin + "\n",
	}
	for name, run := range cases {
		t.Run(name, func(t *testing.T) {
			r := scanPinned(t, []byte(golangFrom+run), golangBookwormStatus)
			f, ok := r.vulns["DEBIAN-CVE-2026-113351"]
			if !ok || f.Metadata["version"] != "2.5.0-1+deb12u5" {
				t.Fatalf("the pin was trusted: reported=%v version=%q", ok, f.Metadata["version"])
			}
			if !degradationMentions(r.deg, "libexpat1 pinned, after") {
				t.Errorf("the scan should say what may skip the pin: %v", r.deg.Items())
			}
		})
	}
}
