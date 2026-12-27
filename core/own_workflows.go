package core

import (
	"strings"

	"github.com/nox-hq/nox/core/analyzers/iac"
	"github.com/nox-hq/nox/core/findings"
	"github.com/nox-hq/nox/core/git"
)

// repositoryOwner is the organisation or user on GitHub the scanned repository
// belongs to, by its remote "origin", or "".
func repositoryOwner(target string) string {
	dir := ConfigRoot(target)
	if _, err := git.RepoRoot(dir); err != nil {
		return ""
	}
	parts := strings.Split(remoteName(git.RemoteURL(dir)), "/")
	if len(parts) != 3 || !strings.EqualFold(parts[0], "github.com") {
		return ""
	}
	return parts[1]
}

// rateOwnWorkflows rates IAC-013 medium for a reusable workflow of the
// repository's own organisation (#1281). Whoever can move that branch or tag is
// already trusted with the organisation's code, so a stranger gains nothing by
// it; what is left is that one compromised repository reaches the others. A
// workflow of anyone else, and an action, keep the rule's rating, and so does
// everything where the owner is not known.
func rateOwnWorkflows(fs *findings.FindingSet, owner string) {
	if owner == "" {
		return
	}
	for i, f := range fs.Findings() {
		called := f.Metadata[iac.CalledWorkflowKey]
		of, _, _ := strings.Cut(called, "/")
		if f.RuleID != "IAC-013" || !strings.EqualFold(of, owner) || findings.SeverityRank(f.Severity) >= findings.SeverityRank(findings.SeverityMedium) {
			continue
		}
		fs.SetMetadata(i, findings.MetaRuleSeverity, string(f.Severity))
		fs.SetMetadata(i, "same_owner", "true")
		fs.SetSeverity(i, findings.SeverityMedium)
		fs.SetMessage(i, "Reusable workflow of the same organisation called at a branch or tag that can move ("+called+"). "+
			"Medium, not high: only people the organisation already trusts can move it. Pin it to a commit so that one compromised repository doesn't reach the others.")
	}
}
