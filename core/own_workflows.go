package core

import (
	"os"
	"strings"

	"github.com/nox-hq/nox/core/analyzers/iac"
	"github.com/nox-hq/nox/core/findings"
	"github.com/nox-hq/nox/core/git"
)

// repositoryOwner is the organisation or user on GitHub the scanned repository
// belongs to, and what says so; "" when nothing does.
//
// The remote "origin" says it. That is written in the scanned folder, so whoever hands
// one over can name any organisation there, as they can waive the finding or switch the
// rule off in it. In GitHub Actions, the owner that Actions reports counts where the two
// differ; without a remote on GitHub it isn't asked, for the folder may be anyone's.
func repositoryOwner(target string) (owner, source string) {
	dir := ConfigRoot(target)
	if _, err := git.RepoRoot(dir); err != nil {
		return "", ""
	}
	parts := strings.Split(remoteName(git.RemoteURL(dir)), "/")
	if len(parts) != 3 || !strings.EqualFold(parts[0], "github.com") {
		return "", ""
	}
	owner = parts[1]
	if reported := os.Getenv("GITHUB_REPOSITORY_OWNER"); os.Getenv("GITHUB_ACTIONS") == "true" && reported != "" && !strings.EqualFold(reported, owner) {
		return reported, "GitHub Actions"
	}
	return owner, "the git remote origin"
}

// rateOwnWorkflows rates IAC-013 medium for a reusable workflow of the
// repository's own organisation (#1281). Whoever can move that branch or tag is
// already trusted with the organisation's code, so a stranger gains nothing by
// it; what is left is that one compromised repository reaches the others. A
// workflow of anyone else, and an action, keep the rule's rating, and so does
// everything where the owner is not known.
func rateOwnWorkflows(fs *findings.FindingSet, owner, source string) {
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
		fs.SetMetadata(i, "owner_source", source)
		fs.SetSeverity(i, findings.SeverityMedium)
		fs.SetMessage(i, "Reusable workflow of the same organisation called at a branch or tag that can move ("+called+"). "+
			"Medium by default, not high: only people the organisation already trusts can move it. That "+owner+" owns this repository is taken from "+source+". Pin it to a commit so that one compromised repository doesn't reach the others.")
	}
}
