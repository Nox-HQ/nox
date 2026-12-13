package iac

import (
	"fmt"
	"path/filepath"
	"strings"

	"github.com/nox-hq/nox/core/findings"
	"github.com/nox-hq/nox/core/infra"
	"github.com/nox-hq/nox/core/rules"
)

// A multi-stage Dockerfile ships only its final stage, and the stages that
// stage is built FROM. Everything else is a builder: its files reach the image
// only through an explicit COPY --from, and its user, packages and ownership do
// not (#1259).
//
// refineDockerfileStages does two things with that:
//
//   - A finding inside a stage that does not ship is marked
//     dockerfile_stage=<name> and in_final_image=false, so the threat model
//     does not attach it to the image element. It stays a finding: a builder
//     still runs, and its base image still decides what is compiled.
//   - IAC-123 (COPY without --chown) is decided by what ownership can do. In a
//     builder there is no runtime user. In an image that runs as a non-root
//     USER, root-owned copies are read-only to the process, which is the
//     hardened state that --chown would undo. It stays a finding only for a
//     shipping stage of an image that runs as root or as a user nox cannot read.
//
// A file-scoped absence finding (no HEALTHCHECK, no LABEL) is about the image
// as a whole and is anchored at the first FROM only because it needs a line; it
// is never marked.
func refineDockerfileStages(path string, in []findings.Finding, content []byte, set *rules.RuleSet, drop refuteFunc) []findings.Finding {
	if len(in) == 0 || !isDockerfilePath(strings.ToLower(filepath.Base(path))) {
		return in
	}
	stages := parseDockerStages(logicalLines(string(content)))
	if len(stages) == 0 {
		return in
	}
	final := stages[len(stages)-1]
	ships := shippingStages(stages)
	user := dockerUser(stages, final)
	nonRoot := user != "root" && user != "root (no USER)" && user != infra.Dynamic

	out := in[:0]
	for _, f := range in {
		idx := stageAt(stages, f.Location.StartLine)
		if idx < 0 || fileScoped(set, f.RuleID) {
			out = append(out, f)
			continue
		}
		if !ships[idx] {
			if f.RuleID == "IAC-123" {
				drop(f, "the COPY is in stage "+stageName(stages, idx)+", which does not reach the final image; "+
					"only what COPY --from takes from it ships, with the ownership that COPY gives it")
				continue
			}
			if f.Metadata == nil {
				f.Metadata = map[string]string{}
			}
			f.Metadata["dockerfile_stage"] = stageName(stages, idx)
			f.Metadata["in_final_image"] = "false"
		} else if f.RuleID == "IAC-123" && nonRoot {
			drop(f, "the image runs as "+user+", so files the COPY leaves owned by root are read-only to the process; "+
				"--chown would make them writable by it")
			continue
		}
		out = append(out, f)
	}
	return out
}

// shippingStages marks the final stage and every stage it is built FROM.
func shippingStages(stages []*dockerStage) map[int]bool {
	ships := map[int]bool{}
	for i := len(stages) - 1; i >= 0; {
		ships[i] = true
		next := -1
		for j := i - 1; j >= 0; j-- {
			if stages[j].alias != "" && strings.EqualFold(stages[j].alias, stages[i].base) {
				next = j
				break
			}
		}
		i = next
	}
	return ships
}

// stageAt returns the index of the stage holding line, or -1 above the first
// FROM (a global ARG, which every stage sees).
func stageAt(stages []*dockerStage, line int) int {
	at := -1
	for i, s := range stages {
		if s.line <= line {
			at = i
		}
	}
	return at
}

func stageName(stages []*dockerStage, i int) string {
	if a := stages[i].alias; a != "" {
		return a
	}
	return fmt.Sprintf("%d", i)
}

// fileScoped reports whether a rule's finding is about the whole file.
func fileScoped(set *rules.RuleSet, id string) bool {
	if set == nil {
		return false
	}
	r, ok := set.ByID(id)
	return ok && r.AbsenceSpan == "file"
}
