package trust

import (
	"regexp"
	"testing"
)

// TestPinnedReleaseIdentity: the identity a keyless signature is checked
// against must be one nox pins, an official nox-hq release workflow, not
// whatever pattern an index entry supplies. An index that could name its own
// identity could name the attacker's own workflow, or one that matches every
// certificate.
func TestPinnedReleaseIdentity(t *testing.T) {
	const gh = "https://token.actions.githubusercontent.com"
	official := "(?i)https://github.com/nox-hq/nox-plugin-taint-analysis/.github/workflows/release.yml@.*"
	tests := []struct {
		name, identity, issuer string
		ok                     bool
	}{
		{"official release workflow, as the registry publishes it", official, gh, true},
		{"issuer left empty", official, "", true},
		{"lower-case org", "(?i)https://github.com/Nox-HQ/nox-plugin-grc/.github/workflows/release.yml@.*", gh, true},
		{"matches every certificate", ".*", gh, false},
		{"another organisation", "(?i)https://github.com/acme/nox-plugin-x/.github/workflows/release.yml@.*", gh, false},
		{"an alternation that widens it", official + "|.*", gh, false},
		{"another workflow", "(?i)https://github.com/nox-hq/nox-plugin-x/.github/workflows/build.yml@.*", gh, false},
		{"another issuer", official, "https://issuer.example", false},
		{"a path in the repository name", "(?i)https://github.com/nox-hq/a/b/.github/workflows/release.yml@.*", gh, false},
		{"empty", "", gh, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			pinned, issuer, ok := PinnedReleaseIdentity(tt.identity, tt.issuer)
			if ok != tt.ok {
				t.Fatalf("PinnedReleaseIdentity(%q, %q) ok = %v, want %v", tt.identity, tt.issuer, ok, tt.ok)
			}
			if !ok {
				return
			}
			if issuer != gh {
				t.Errorf("issuer = %q, want %q", issuer, gh)
			}
			re := regexp.MustCompile(pinned)
			if !re.MatchString("https://github.com/nox-hq/nox-plugin-taint-analysis/.github/workflows/release.yml@refs/tags/v1.0.0") && tt.name == "official release workflow, as the registry publishes it" {
				t.Errorf("pinned identity %q does not match the official workflow", pinned)
			}
			for _, other := range []string{
				"https://github.com/acme/nox-plugin-taint-analysis/.github/workflows/release.yml@refs/tags/v1",
				"https://github.com/nox-hq/nox-plugin-taint-analysis/.github/workflows/other.yml@refs/tags/v1",
				"x https://github.com/nox-hq/nox-plugin-taint-analysis/.github/workflows/release.yml@refs/tags/v1",
			} {
				if re.MatchString(other) {
					t.Errorf("pinned identity %q also matches %q", pinned, other)
				}
			}
		})
	}
}
