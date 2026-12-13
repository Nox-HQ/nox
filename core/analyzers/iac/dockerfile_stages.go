package iac

import (
	"fmt"
	"path/filepath"
	"slices"
	"strings"

	"github.com/nox-hq/nox/core/findings"
	"github.com/nox-hq/nox/core/infra"
	"github.com/nox-hq/nox/core/rules"
)

// A multi-stage Dockerfile ships the stage it is built for, and the stages that
// stage is built FROM. Which stage that is depends on `docker build --target`,
// which the file does not say, so every stage nothing else builds FROM or
// copies from is a possible target, not only the last (#1274 review). A stage
// that is only a COPY --from source or a base of builders is a builder: its
// files reach the image only through an explicit COPY --from, and its user,
// packages and ownership do not (#1259).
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
	targets := targetStages(stages)
	ships := map[int]bool{}
	// rootIn: a stage some possible target that includes it runs as root (or
	// as a user nox cannot read).
	rootIn := map[int]bool{}
	// usersIn: the users of the possible targets that include a stage.
	usersIn := map[int][]string{}
	for _, t := range targets {
		user := dockerUser(stages[:t+1], stages[t])
		root := user == "root" || user == "root (no USER)" || user == infra.Dynamic
		for _, i := range baseChain(stages, t) {
			ships[i] = true
			rootIn[i] = rootIn[i] || root
			if !slices.Contains(usersIn[i], user) {
				usersIn[i] = append(usersIn[i], user)
			}
		}
	}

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
		} else if f.RuleID == "IAC-123" && !rootIn[idx] {
			drop(f, "every image this stage can ship in runs as a non-root user ("+strings.Join(usersIn[idx], ", ")+
				"), so files the COPY leaves owned by root are read-only to the process; --chown would make them writable by it")
			continue
		}
		out = append(out, f)
	}
	return out
}

// targetStages returns the stages that can be the image a build produces:
// every stage no other stage builds FROM or copies from. The last stage is
// always one.
func targetStages(stages []*dockerStage) []int {
	used := map[int]bool{}
	for i, s := range stages {
		refs := append([]string{s.base}, s.copyFrom...)
		for _, ref := range refs {
			if j := stageRef(stages[:i], ref); j >= 0 {
				used[j] = true
			}
		}
	}
	var out []int
	for i := range stages {
		if !used[i] || i == len(stages)-1 {
			out = append(out, i)
		}
	}
	return out
}

// baseChain is stage t and every stage it is built FROM.
func baseChain(stages []*dockerStage, t int) []int {
	out := []int{t}
	for i := t; ; {
		j := stageRef(stages[:i], stages[i].base)
		if j < 0 {
			return out
		}
		out = append(out, j)
		i = j
	}
}

// stageRef finds the earlier stage a FROM or --from names, by alias or index.
func stageRef(earlier []*dockerStage, ref string) int {
	for j := len(earlier) - 1; j >= 0; j-- {
		if earlier[j].alias != "" && strings.EqualFold(earlier[j].alias, ref) {
			return j
		}
	}
	var n int
	if _, err := fmt.Sscanf(ref, "%d", &n); err == nil && fmt.Sprint(n) == ref && n < len(earlier) {
		return n
	}
	return -1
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
