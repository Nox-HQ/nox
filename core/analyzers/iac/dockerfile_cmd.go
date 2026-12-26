package iac

import (
	"path/filepath"
	"strings"

	"github.com/nox-hq/nox/core/findings"
)

// A HEALTHCHECK instruction can carry its own CMD on a `\` continuation line:
//
//	HEALTHCHECK --interval=30s --timeout=3s \
//	  CMD /usr/local/bin/app health || exit 1
//
// IAC-125's anchor `^[ \t]*CMD\s+\S` matches that line because it begins with
// CMD, and reports the health check's shell-form command as the image's own CMD
// (#1489). The CMD the rule asks about begins a Dockerfile instruction, so a
// finding is dropped unless its line starts a logical instruction. A real CMD
// continued over several lines is anchored on its first line, which is a
// logical instruction start, and stays checked.
func dropContinuedDockerfileCMD(path string, in []findings.Finding, content []byte, drop refuteFunc) []findings.Finding {
	if len(in) == 0 || !isDockerfilePath(strings.ToLower(filepath.Base(path))) {
		return in
	}
	starts := map[int]bool{}
	for _, l := range logicalLines(string(content)) {
		starts[l.line] = true
	}
	kept := in[:0]
	for _, f := range in {
		if f.RuleID == "IAC-125" && !starts[f.Location.StartLine] {
			drop(f, "the CMD is on a continuation line of a previous instruction, not the image's own CMD")
			continue
		}
		kept = append(kept, f)
	}
	return kept
}
