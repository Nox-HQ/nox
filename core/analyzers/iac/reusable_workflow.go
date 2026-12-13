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
		f.Metadata = withMeta(f.Metadata, "called_workflow", uses)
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
