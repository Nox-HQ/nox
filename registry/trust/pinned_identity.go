package trust

import (
	"regexp"
	"strings"
)

// githubActionsIssuer is the OIDC issuer of GitHub Actions workflow tokens,
// the only issuer an official nox plugin release is signed under.
const githubActionsIssuer = "https://token.actions.githubusercontent.com"

// officialReleaseIdentity is the shape the official registry publishes for
// every plugin: the release workflow of a repository in the nox-hq
// organisation. The repository name is the only part an index entry chooses.
var officialReleaseIdentity = regexp.MustCompile(
	`^\(\?i\)https://github\.com/(?i:nox-hq)/([A-Za-z0-9_][A-Za-z0-9._-]*)/\.github/workflows/release\.yml@\.\*$`)

// PinnedReleaseIdentity returns the certificate identity and issuer a keyless
// signature is verified against, given the ones an index entry names.
//
// The index entry is not trusted to choose them: whoever writes an entry
// could otherwise name a workflow of their own, or a pattern that matches any
// certificate, and a passing verification would say nothing about who
// published the artifact. So only an official nox-hq release workflow is
// accepted, and the pattern handed to cosign is rebuilt here, anchored, from
// the repository name alone. ok is false for any other identity or issuer;
// such a signature does not raise an artifact's trust level.
func PinnedReleaseIdentity(identity, issuer string) (pinned, pinnedIssuer string, ok bool) {
	if issuer != "" && issuer != githubActionsIssuer {
		return "", "", false
	}
	m := officialReleaseIdentity.FindStringSubmatch(identity)
	if len(m) < 2 || strings.Contains(m[1], "..") {
		return "", "", false
	}
	pinned = `^(?i)https://github\.com/nox-hq/` + regexp.QuoteMeta(m[1]) + `/\.github/workflows/release\.yml@.+$`
	return pinned, githubActionsIssuer, true
}
