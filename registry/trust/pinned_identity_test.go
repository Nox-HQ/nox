package trust

import (
	"encoding/json"
	"os"
	"regexp"
	"testing"
)

const ghIssuer = "https://token.actions.githubusercontent.com"

// releaseIdentity is the identity the official registry publishes for repo.
func releaseIdentity(org, repo string) string {
	return "(?i)https://github.com/" + org + "/" + repo + "/.github/workflows/release.yml@.*"
}

// TestPinnedReleaseIdentity: the identity a keyless signature is checked
// against is one nox pins, the release workflow of the plugin's OWN nox-hq
// repository (nox/<x> is built by nox-hq/nox-plugin-<x>), not whatever an
// index entry supplies. An index that could name its own identity could name
// a workflow of its own, a pattern matching every certificate, or the release
// workflow of a different official plugin.
func TestPinnedReleaseIdentity(t *testing.T) {
	official := releaseIdentity("nox-hq", "nox-plugin-taint-analysis")
	tests := []struct {
		name, plugin, identity, issuer string
		ok                             bool
	}{
		{"official release workflow, as the registry publishes it", "nox/taint-analysis", official, ghIssuer, true},
		{"issuer left empty", "nox/taint-analysis", official, "", true},
		{"organisation in another case", "nox/grc", releaseIdentity("Nox-HQ", "nox-plugin-grc"), ghIssuer, true},
		{"another official plugin's workflow", "nox/taint-analysis", releaseIdentity("nox-hq", "nox-plugin-grc"), ghIssuer, false},
		{"a repository named after no plugin", "nox/taint-analysis", releaseIdentity("nox-hq", "nox"), ghIssuer, false},
		{"plugin outside the nox namespace", "acme/taint-analysis", official, ghIssuer, false},
		{"matches every certificate", "nox/taint-analysis", ".*", ghIssuer, false},
		{"another organisation", "nox/taint-analysis", releaseIdentity("acme", "nox-plugin-taint-analysis"), ghIssuer, false},
		{"an alternation that widens it", "nox/taint-analysis", official + "|.*", ghIssuer, false},
		{"another workflow", "nox/taint-analysis", "(?i)https://github.com/nox-hq/nox-plugin-taint-analysis/.github/workflows/build.yml@.*", ghIssuer, false},
		{"another issuer", "nox/taint-analysis", official, "https://issuer.example", false},
		{"empty identity", "nox/taint-analysis", "", ghIssuer, false},
		// The plugin name becomes part of the pattern, so it is held to
		// the characters a registry name uses: no path, no dots, no regexp.
		{"a path in the plugin name", "nox/a/b", releaseIdentity("nox-hq", "nox-plugin-a/b"), ghIssuer, false},
		{"a parent reference in the plugin name", "nox/..", releaseIdentity("nox-hq", "nox-plugin-.."), ghIssuer, false},
		{"a dot in the plugin name", "nox/a.b", releaseIdentity("nox-hq", "nox-plugin-a.b"), ghIssuer, false},
		{"regexp syntax in the plugin name", "nox/a|.*", releaseIdentity("nox-hq", "nox-plugin-a|.*"), ghIssuer, false},
		{"empty plugin name", "nox/", releaseIdentity("nox-hq", "nox-plugin-"), ghIssuer, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			pinned, issuer, ok := PinnedReleaseIdentity(tt.plugin, tt.identity, tt.issuer)
			if ok != tt.ok {
				t.Fatalf("PinnedReleaseIdentity(%q, %q, %q) ok = %v, want %v", tt.plugin, tt.identity, tt.issuer, ok, tt.ok)
			}
			if !ok {
				return
			}
			if issuer != ghIssuer {
				t.Errorf("issuer = %q, want %q", issuer, ghIssuer)
			}
			own := "https://github.com/nox-hq/nox-plugin-" + tt.plugin[len("nox/"):] + "/.github/workflows/release.yml@refs/tags/v1"
			re := regexp.MustCompile(pinned)
			if !re.MatchString(own) {
				t.Errorf("pinned identity %q does not match the plugin's own release workflow %q", pinned, own)
			}
			for _, other := range []string{
				"https://github.com/acme/nox-plugin-taint-analysis/.github/workflows/release.yml@refs/tags/v1",
				"https://github.com/nox-hq/nox-plugin-taint-analysis/.github/workflows/other.yml@refs/tags/v1",
				"https://github.com/nox-hq/nox-plugin-red-team/.github/workflows/release.yml@refs/tags/v1",
				"x " + own,
			} {
				if re.MatchString(other) {
					t.Errorf("pinned identity %q also matches %q", pinned, other)
				}
			}
		})
	}
}

// TestPinnedReleaseIdentityAcceptsTheOfficialIndex: every distinct
// (plugin, identity, issuer) the official registry publishes, across all 420
// of its artifacts, is accepted, and the pinned pattern matches the
// certificate identity of that plugin's own release workflow.
func TestPinnedReleaseIdentityAcceptsTheOfficialIndex(t *testing.T) {
	data, err := os.ReadFile("testdata/official-identities.json")
	if err != nil {
		t.Fatal(err)
	}
	var snapshot struct {
		Entries []struct{ Name, Identity, Issuer string }
	}
	if err := json.Unmarshal(data, &snapshot); err != nil {
		t.Fatal(err)
	}
	if len(snapshot.Entries) < 22 {
		t.Fatalf("snapshot has %d entries, want at least one per official plugin", len(snapshot.Entries))
	}
	for _, e := range snapshot.Entries {
		pinned, _, ok := PinnedReleaseIdentity(e.Name, e.Identity, e.Issuer)
		if !ok {
			t.Errorf("official entry %s (%s) is not accepted", e.Name, e.Identity)
			continue
		}
		cert := "https://github.com/Nox-HQ/nox-plugin-" + e.Name[len("nox/"):] + "/.github/workflows/release.yml@refs/tags/v1.2.3"
		if !regexp.MustCompile(pinned).MatchString(cert) {
			t.Errorf("pinned identity %q does not match %s's release certificate %q", pinned, e.Name, cert)
		}
	}
}
