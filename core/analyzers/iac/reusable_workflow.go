package iac

import (
	"regexp"
	"strings"

	"github.com/nox-hq/nox/core/findings"
)

// commitSHARe is a full commit SHA, the only ref a repository owner cannot move.
var commitSHARe = regexp.MustCompile(`^[0-9a-fA-F]{40}$`)

// decideSecretsInherit settles IAC-508 from the job the secrets line is in.
// `secrets: inherit` alone is not a finding: it matters when the called
// workflow is someone else's code at a ref that can be moved. A local call
// (./.github/workflows/x.yml) runs this commit's file, and a SHA-pinned call
// runs fixed code; both are dropped with the reason.
func decideSecretsInherit(in []findings.Finding, content []byte, drop refuteFunc) []findings.Finding {
	if !hasAnyRule(in, "IAC-508") {
		return in
	}
	lines := strings.Split(string(content), "\n")
	jobs := workflowJobs(lines)
	out := in[:0]
	for _, f := range in {
		if f.RuleID != "IAC-508" {
			out = append(out, f)
			continue
		}
		job := jobAt(jobs, f.Location.StartLine)
		if job == nil {
			drop(f, "the secrets line is not inside a job")
			continue
		}
		uses := jobUses(lines, job)
		if why := pinnedOrLocal(uses); why != "" {
			drop(f, why)
			continue
		}
		f.Metadata = withMeta(f.Metadata, CalledWorkflowKey, uses)
		out = append(out, f)
	}
	return out
}

// jobUses returns the job-level uses: value (a reusable workflow call), or ""
// when the job has none.
func jobUses(lines []string, job *workflowJob) string {
	for i := job.start; i < job.end && i < len(lines); i++ {
		t := strings.TrimSpace(lines[i])
		if !strings.HasPrefix(t, "uses:") || !isJobKey(lines, i, job.start) {
			continue
		}
		v := strings.TrimSpace(strings.TrimPrefix(t, "uses:"))
		if c := strings.Index(v, " #"); c >= 0 {
			v = strings.TrimSpace(v[:c])
		}
		return strings.Trim(v, `"'`)
	}
	return ""
}

// pinnedOrLocal returns why a reusable-workflow reference cannot be moved by
// someone else, or "" when it can.
func pinnedOrLocal(uses string) string {
	switch {
	case uses == "":
		return "the job calls no reusable workflow, so inherit passes secrets to nothing"
	case strings.HasPrefix(uses, "./"):
		return "the called workflow is local: it is this commit's own file"
	}
	_, ref, ok := strings.Cut(uses, "@")
	if !ok {
		return ""
	}
	if commitSHARe.MatchString(ref) {
		return "the called workflow is pinned to a commit"
	}
	return ""
}

// withMeta returns m with key set, allocating m when it is nil.
func withMeta(m map[string]string, key, value string) map[string]string {
	if m == nil {
		m = map[string]string{}
	}
	m[key] = value
	return m
}

// slsaBuilderRe is a builder or generator of slsa-github-generator at a release
// tag. Those must be called by tag: the builder reads its own identity from the
// ref, so a SHA pin fails provenance generation (slsa-github-generator's README,
// slsa-framework/slsa-verifier#12). Its branches, and the organisation's other
// repositories, are like anybody else's (#1281).
var slsaBuilderRe = regexp.MustCompile(`(?i)^slsa-framework/slsa-github-generator/\.github/workflows/(?:builder|generator)_[\w-]+\.ya?ml@v\d+\.\d+\.\d+(?:-[\w.]+)?$`)

// reusableRefRe is another repository's workflow: a file, as a job calls it. The
// `uses:` of a step is an action, wherever it lies.
var reusableRefRe = regexp.MustCompile(`(?i)^[\w.-]+/[\w.-]+/\.github/workflows/[^\s"'#/]+\.ya?ml@\S+$`)

// calledWorkflow is the workflow that the `uses:` at at in line calls, or "". It is the
// whole value as YAML reads it: one in quotes ends at the quote, and only in a mapping
// written with braces does another one end at a comma or a brace.
// open says that such a mapping began on a line before.
func calledWorkflow(line string, at int, open bool) string {
	_, value, _ := strings.Cut(line[at:], ":")
	value = strings.TrimSpace(value)
	switch {
	case value == "":
		return ""
	case value[0] == '"' || value[0] == '\'':
		quote := value[:1]
		var rest string
		value, rest, _ = strings.Cut(value[1:], quote)
		if strings.HasPrefix(rest, quote) {
			return "" // a quote inside the value; no release tag has one
		}
	default:
		ends := " \t"
		if strings.ContainsAny(line[:at], "{[") {
			ends += ",{}[]"
		}
		if end := strings.IndexAny(value, ends); end >= 0 {
			value = value[:end]
		}
		if open { // read from the line before, so only what can't be part of a tag goes
			value = strings.TrimRight(value, ",{}[]")
		}
	}
	if !reusableRefRe.MatchString(value) {
		return ""
	}
	return value
}

// flowGoesOn reports whether a mapping with braces is open after lines: the last one
// that is not blank ends with a brace or, in one, with a comma.
func flowGoesOn(lines []string) bool {
	const maxLines = 50 // of one job on many lines
	for i := len(lines) - 1; i >= max(0, len(lines)-maxLines); i-- {
		line := strings.TrimSpace(lines[i])
		if line == "" || line[0] == '#' {
			continue
		}
		if before, _, found := strings.Cut(line, " #"); found {
			line = strings.TrimSpace(before)
		}
		switch line[len(line)-1] {
		case '{', '[':
			return true
		case ',':
			continue
		}
		return false
	}
	return false
}

// refineReusableCalls drops an IAC-013 on a SLSA builder at its release tag, and
// names the called workflow on the others, for the scan to compare its owner with
// the repository's (core/own_workflows.go).
func refineReusableCalls(in []findings.Finding, content []byte, drop refuteFunc) []findings.Finding {
	if !hasAnyRule(in, "IAC-013") {
		return in
	}
	lines := strings.Split(string(content), "\n")
	out := in[:0]
	for _, f := range in {
		// The finding begins at its own `uses:`; a line can hold several.
		if n, col := f.Location.StartLine, f.Location.StartColumn; f.RuleID == "IAC-013" && n >= 1 && n <= len(lines) && col >= 1 && col <= len(lines[n-1]) {
			if called := calledWorkflow(lines[n-1], col-1, flowGoesOn(lines[:n-1])); called != "" {
				if slsaBuilderRe.MatchString(called) {
					drop(f, "a SLSA builder has to be called by its release tag: it reads its own identity from it, and a pinned commit fails")
					continue
				}
				f.Metadata = withMeta(f.Metadata, CalledWorkflowKey, called)
			}
		}
		out = append(out, f)
	}
	return out
}

// CalledWorkflowKey is the metadata that names a reusable workflow called at a ref
// its owner can move.
const CalledWorkflowKey = "called_workflow"
