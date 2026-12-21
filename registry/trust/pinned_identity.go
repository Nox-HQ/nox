package trust

import (
	"regexp"
	"strings"
)

// githubActionsIssuer is the OIDC issuer of GitHub Actions workflow tokens,
// the only issuer an official nox plugin release is signed under.
const githubActionsIssuer = "https://token.actions.githubusercontent.com"

// officialPluginName is a plugin in the official namespace, nox/<x>. Its
// short name is held to the characters registry names use (letters, digits,
// '-' and '_'), because it becomes part of the pinned pattern: no path, no
// dot, nothing a regexp reads as syntax.
var officialPluginName = regexp.MustCompile(`^nox/([A-Za-z0-9][A-Za-z0-9_-]*)$`)

// officialReleaseIdentity is the identity the official registry publishes for
// every plugin: the release workflow of a repository in the nox-hq
// organisation.
var officialReleaseIdentity = regexp.MustCompile(
	`^\(\?i\)https://github\.com/(?i:nox-hq)/([A-Za-z0-9_][A-Za-z0-9._-]*)/\.github/workflows/release\.yml@\.\*$`)

// PinnedReleaseIdentity returns the certificate identity and issuer a keyless
// signature is verified against for plugin, given the ones its index entry
// names.
//
// The index entry is not trusted to choose them. Whoever writes an entry could
// otherwise name a workflow of their own, a pattern matching any certificate,
// or the release workflow of a different official plugin, and a passing
// verification would say nothing about who published THIS artifact. So the
// identity is bound to the plugin: nox/<x> is published only by the release
// workflow of nox-hq/nox-plugin-<x>, which is how all of the official
// registry's entries are signed. The entry must name that workflow, and the
// pattern handed to cosign is rebuilt here, anchored, from the plugin name.
// ok is false for any other plugin, identity or issuer; such a signature does
// not raise an artifact's trust level.
func PinnedReleaseIdentity(plugin, identity, issuer string) (pinned, pinnedIssuer string, ok bool) {
	if issuer != "" && issuer != githubActionsIssuer {
		return "", "", false
	}
	name := officialPluginName.FindStringSubmatch(plugin)
	if len(name) < 2 {
		return "", "", false
	}
	repo := "nox-plugin-" + name[1]
	m := officialReleaseIdentity.FindStringSubmatch(identity)
	if len(m) < 2 || !strings.EqualFold(m[1], repo) {
		return "", "", false
	}
	pinned = `^(?i)https://github\.com/nox-hq/` + repo + `/\.github/workflows/release\.yml@.+$`
	return pinned, githubActionsIssuer, true
}
