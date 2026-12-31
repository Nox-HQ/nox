package core

import (
	"strings"
	"testing"
	"time"

	"github.com/nox-hq/nox-core/vulnsource"
	osvsource "github.com/nox-hq/nox-core/vulnsource/osv"
)

// An advisory as one source has it, under the stamp every source names.
const fromElsewhere = `{"id":"CVE-2099-1650","modified":"2026-12-26T04:00:07.583873043Z","summary":"as another source has it",
"severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N"}],
"affected":[{"package":{"ecosystem":"npm","name":"lodash"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"4.17.21"}]}]}]}`

// Two projects share the cache folder. What the source one of them names said
// is not read for the other, which asks its own.
func TestScan_ACachedAdvisoryCountsOnlyForItsSource(t *testing.T) {
	for name, settings := range map[string]struct{ first, both string }{
		"reference":            {"scan:\n  intelligence:\n    disabled: true\n  osv:\n    base_url: %FIRST%\n", "scan:\n  intelligence:\n    disabled: true\n  osv:\n"},
		"intelligence service": {"scan:\n  intelligence:\n    endpoint: %FIRST%\n    verify_against_osv: false\n  osv:\n", "scan:\n  intelligence:\n    verify_against_osv: false\n  osv:\n"},
	} {
		t.Run(name, func(t *testing.T) {
			named := versions(t, []string{stamped(t, stampNew)}, []string{fromElsewhere})
			own := versions(t, []string{stamped(t, stampNew)}, []string{versionNew})
			t.Setenv(OSVBaseURLEnv, own.URL)
			t.Setenv(IntelligenceEndpointEnv, own.URL)
			cache := t.TempDir()
			tail := "    cache_dir: " + cache + "\n"

			first := lockfileProject(t, strings.ReplaceAll(settings.first, "%FIRST%", named.URL)+tail)
			if severity, _, message := advisoryScan(t, first); severity != "low" {
				t.Fatalf("the first project reads its own source: %s %s", severity, message)
			}
			second := lockfileProject(t, settings.both+tail)
			if severity, _, message := advisoryScan(t, second); severity != "high" {
				t.Errorf("severity %s, want high: %s", severity, message)
			}

			// Stats and clearing see every space.
			store := osvsource.NewFileCache(cache)
			if n, _ := store.Stats(); n != 2 {
				t.Errorf("%d entries, want one per source", n)
			}
			if err := store.Clear(); err != nil {
				t.Fatal(err)
			}
			if n, _ := store.Stats(); n != 0 {
				t.Errorf("%d entries after clearing", n)
			}
		})
	}
}

// An entry written without its source cannot be told apart and is not read.
func TestScan_AnEntryWithoutASourceIsNotRead(t *testing.T) {
	ref := versions(t, []string{stamped(t, stampNew)}, []string{versionNew})
	t.Setenv(OSVBaseURLEnv, ref.URL)
	cache := t.TempDir()
	osvsource.NewFileCache(cache).Put("CVE-2099-1650", stampNew, vulnsource.Record{ID: "CVE-2099-1650", Modified: stampNew, Summary: "stored before"})

	dir := lockfileProject(t, "scan:\n  intelligence:\n    disabled: true\n  osv:\n    cache_dir: "+cache+"\n")
	if severity, _, message := advisoryScan(t, dir); severity != "high" {
		t.Errorf("severity %s, want high from the source: %s", severity, message)
	}
}

func TestSourceSpace(t *testing.T) {
	shared := sourceSpace(osvsource.DefaultBaseURL)
	for _, same := range []string{DefaultIntelligenceEndpoint, "https://api.osv.dev/", "HTTPS://API.OSV.DEV:443", " https://intel.klarlabs.de "} {
		if got := sourceSpace(same); got != shared {
			t.Errorf("%q has its own space, want the built-in one", same)
		}
	}
	seen := map[string]string{shared: "built-in"}
	for _, other := range []string{"http://api.osv.dev", "https://api.osv.dev:8443", "https://api.osv.dev/mirror", "https://api.osv.dev.example.com", "https://mirror.example.com"} {
		if with, dup := seen[sourceSpace(other)]; dup {
			t.Errorf("%q shares a space with %s", other, with)
		}
		seen[sourceSpace(other)] = other
	}
	if sourceSpace("https://mirror.example.com") != sourceSpace("https://Mirror.example.com:443/") {
		t.Error("one address written two ways has two spaces")
	}
}

// Only OSV.dev, or a reference the operator set through the environment,
// replaces the service's content with its own.
func TestReferenceSetByOperator(t *testing.T) {
	for _, c := range []struct {
		configured, env string
		want            bool
	}{
		{"", "", true},
		{"", "https://mirror.example.com", true},
		{"https://api.osv.dev/", "", true},
		{"https://mirror.example.com", "", false},
		{"https://mirror.example.com", "https://mirror.example.com", false},
	} {
		t.Setenv(OSVBaseURLEnv, c.env)
		if got := (OSVConfig{BaseURL: c.configured}).referenceSetByOperator(); got != c.want {
			t.Errorf("configured %q, environment %q: %v, want %v", c.configured, c.env, got, c.want)
		}
	}
}

func TestScan_WhichReferenceReplacesTheServiceRecord(t *testing.T) {
	ahead := func(d time.Duration, record string) (string, string) {
		stamp := time.Now().Add(d).UTC().Format(time.RFC3339)
		return stamp, strings.Replace(record, "2026-12-26T04:00:07.583873043Z", stamp, 1)
	}
	futureStamp, futureNew := ahead(72*time.Hour, versionNew)
	soonStamp, soonNew := ahead(time.Hour, versionNew)
	for name, c := range map[string]struct {
		intel, refStamp, refDetail string
		configured                 bool
		want                       string
	}{
		"named by the project":     {versionOld, stampNew, versionNew, true, "medium"},
		"set in the environment":   {versionOld, stampNew, versionNew, false, "high"},
		"reference far ahead":      {versionOld, futureStamp, futureNew, false, "medium"},
		"reference an hour ahead":  {versionOld, soonStamp, soonNew, false, "high"},
		"service record far ahead": {strings.Replace(versionOld, "2026-12-23T01:00:09.993354616Z", futureStamp, 1), stampNew, versionNew, false, "high"},
	} {
		t.Run(name, func(t *testing.T) {
			intel := versions(t, []string{c.intel}, []string{c.intel})
			ref := versions(t, []string{stamped(t, c.refStamp)}, []string{c.refDetail})
			t.Setenv(IntelligenceEndpointEnv, intel.URL)
			settings := "scan:\n  osv:\n    cache_disabled: true\n"
			if c.configured {
				settings += "    base_url: " + ref.URL + "\n"
				t.Setenv(OSVBaseURLEnv, "")
			} else {
				t.Setenv(OSVBaseURLEnv, ref.URL)
			}
			if severity, _, message := advisoryScan(t, lockfileProject(t, settings)); severity != c.want {
				t.Errorf("severity %s, want %s: %s", severity, c.want, message)
			}
		})
	}
}
