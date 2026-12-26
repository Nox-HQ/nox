package vex

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/nox-hq/nox/core/findings"
)

// The scan of these tests: a project with one Dockerfile on alpine:3.25, a compose
// file that starts postgres:17, an npm package, and one finding in its own code.
func scanned() *findings.FindingSet {
	fs := findings.NewFindingSet()
	vuln := func(fp, name, version, eco, image, file string) {
		m := map[string]string{"vuln_id": "CVE-1", "package": name, "version": version, "ecosystem": eco}
		if image != "" {
			m["image"] = image
		}
		fs.Add(findings.Finding{RuleID: "VULN-001", Fingerprint: fp, Metadata: m, Location: findings.Location{FilePath: file}})
	}
	vuln("alpine", "busybox", "1.38.0-r9", "alpine:v3.25", "alpine:3.25@sha256:aa", "build/api.Dockerfile")
	vuln("postgres", "busybox", "1.37.0-r1", "alpine:v3.24", "postgres:17", "compose.yaml")
	vuln("npm", "@scope/lib", "1.2.3", "npm", "", "package-lock.json")
	fs.Add(findings.Finding{RuleID: "SEC-1", Fingerprint: "code"})
	return fs
}

func hiddenBy(t *testing.T, project *Project, statements string) (got []string, said []Note) {
	t.Helper()
	var doc Document
	if err := json.Unmarshal([]byte(`{"timestamp": "2026-06-01T00:00:00Z", "statements": [`+statements+`]}`), &doc); err != nil {
		t.Fatal(err)
	}
	fs := scanned()
	n, said := ApplyVEX(fs, &doc, project)
	for _, f := range fs.Findings() {
		if f.Status != "" {
			got = append(got, f.Fingerprint)
		}
	}
	if n != len(got) {
		t.Errorf("%d applied, but %d hidden", n, len(got))
	}
	return got, said
}

func project(dockerfiles int) *Project {
	return &Project{Names: []string{"github.com/acme/shop", "go.acme.dev/shop", "@acme/shop"}, Owner: "acme", Dockerfiles: func() int { return dockerfiles }}
}

func TestAStatementCountsForItsProduct(t *testing.T) {
	all := []string{"alpine", "postgres", "npm"}
	for _, tc := range []struct {
		product string
		hidden  []string
		note    string // a part of the only note
	}{
		{`"github.com/acme/shop"`, all, ""},
		{`"https://github.com/Acme/Shop.git"`, all, ""},
		{`"go.acme.dev/shop"`, all, ""},
		{`"shop"`, all, ""},
		{`"pkg:golang/go.acme.dev/shop@v1.2.0"`, all, ""},
		{`"pkg:golang/go.acme.dev/shop/cmd/a"`, all, ""},
		{`"pkg:github/acme/shop@main"`, all, ""},
		{`"pkg:npm/%40acme/shop"`, all, ""},
		{`"pkg:generic/shop"`, all, ""},

		{`"alpine:3.25"`, []string{"alpine"}, ""},
		{`"docker.io/library/alpine:3.25"`, []string{"alpine"}, ""},
		{`"pkg:oci/alpine"`, []string{"alpine"}, ""},
		{`"pkg:oci/alpine?repository_url=index.docker.io/library/alpine&tag=3.25"`, []string{"alpine"}, ""},
		{`"pkg:oci/alpine@sha256%3Aaa"`, []string{"alpine"}, ""},
		{`"pkg:docker/library/postgres@17"`, []string{"postgres"}, ""},
		{`"postgres"`, []string{"postgres"}, ""},
		{`"pkg:oci/alpine@sha256%3Abb"`, nil, "does not contain"},
		{`"alpine:3.24"`, nil, "does not contain"},
		{`"pkg:oci/some-other-image"`, nil, "pkg:oci/some-other-image, which this scan does not contain"},
		{`"pkg:oci/alpine?repository_url=ghcr.io/other/alpine"`, nil, "does not contain"},

		{`"pkg:oci/shop"`, []string{"alpine", "npm"}, ""},
		{`"pkg:oci/shop?repository_url=ghcr.io/acme/shop"`, []string{"alpine", "npm"}, ""},
		{`"ghcr.io/acme/shop:1.2"`, []string{"alpine", "npm"}, ""},
		{`"pkg:oci/shop?repository_url=ghcr.io/other/shop"`, nil, "does not contain"},
		{`"pkg:oci/api?repository_url=ghcr.io/acme/api"`, nil, "ghcr.io/acme/api, which may be another project's image"},

		{`"pkg:npm/%40scope/lib"`, []string{"npm"}, ""},
		{`"pkg:npm/%40scope/lib@1.2.3"`, []string{"npm"}, ""},
		{`"pkg:npm/%40scope/lib@1.2.2"`, nil, "in another version"},
		{`"pkg:pypi/%40scope/lib"`, nil, "does not contain"},
		{`"pkg:apk/alpine/busybox"`, []string{"alpine", "postgres"}, ""},
		{`"pkg:apk/alpine/busybox@1.38.0-r9?distro=alpine-3.25"`, []string{"alpine"}, ""},
		{`"pkg:deb/debian/busybox"`, nil, "does not contain"},

		{`"my-app"`, all, "my-app, a name nox doesn't know"},
		{`{"identifiers": {"purl": "pkg:oci/alpine"}}`, []string{"alpine"}, ""},
		{`{"hashes": {"sha-256": "aa"}}`, nil, "a product or package without an @id"},
		{`"pkg:oci/other", "alpine:3.25"`, []string{"alpine"}, "pkg:oci/other"},
	} {
		shapes := []string{tc.product}
		if strings.HasPrefix(tc.product, `"`) && !strings.Contains(tc.product, ", ") {
			shapes = append(shapes, `{"@id": `+tc.product+`}`)
		}
		for _, shape := range shapes {
			t.Run(shape, func(t *testing.T) {
				got, notes := hiddenBy(t, project(1), `{"vulnerability": "CVE-1", "status": "not_affected", "products": [`+shape+`]}`)
				if !slices.Equal(got, tc.hidden) {
					t.Errorf("hidden %q, want %q", got, tc.hidden)
				}
				if tc.note == "" && len(notes) > 0 || tc.note != "" && (len(notes) != 1 || !strings.Contains(notes[0].Detail, tc.note)) {
					t.Errorf("notes %q, want %q", notes, tc.note)
				}
			})
		}
	}
}

func TestStatementsWithoutAClearProduct(t *testing.T) {
	const cve = `"vulnerability": "CVE-1", "status": "not_affected"`
	for name, tc := range map[string]struct {
		dockerfiles int
		statement   string
		hidden      []string
		note        string
	}{
		"no product":                                   {1, `{` + cve + `}`, []string{"alpine", "postgres", "npm"}, "without a product"},
		"own image, two Dockerfiles":                   {2, `{` + cve + `, "products": ["pkg:oci/shop"]}`, nil, "may be another project's image"},
		"own image, no Dockerfile":                     {0, `{` + cve + `, "products": ["pkg:oci/shop"]}`, nil, "may be another project's image"},
		"owner's image, its package":                   {1, `{` + cve + `, "products": [{"@id": "pkg:oci/shopd?repository_url=ghcr.io/acme/shopd", "subcomponents": ["pkg:apk/alpine/busybox@1.38.0-r9"]}]}`, []string{"alpine"}, "may be another project's image"},
		"owner's image, package beside it":             {1, `{` + cve + `, "products": ["pkg:oci/shopd?repository_url=ghcr.io/acme/shopd"], "subcomponents": ["pkg:apk/alpine/busybox@1.38.0-r9"]}`, []string{"alpine"}, "may be another project's image"},
		"owner's image, another package":               {1, `{` + cve + `, "products": [{"@id": "pkg:oci/shopd?repository_url=ghcr.io/acme/shopd", "subcomponents": ["pkg:apk/alpine/openssl"]}]}`, nil, "does not contain"},
		"no Dockerfile, its package":                   {0, `{` + cve + `, "products": [{"@id": "pkg:oci/shop", "subcomponents": ["pkg:apk/alpine/busybox@1.38.0-r9"]}]}`, []string{"alpine"}, "may be another project's image"},
		"subcomponent":                                 {1, `{` + cve + `, "products": ["github.com/acme/shop"], "subcomponents": ["pkg:npm/%40scope/lib"]}`, []string{"npm"}, ""},
		"subcomponent in a product":                    {1, `{` + cve + `, "products": [{"@id": "pkg:oci/shop", "subcomponents": [{"@id": "pkg:apk/alpine/busybox@1.38.0-r9"}]}]}`, []string{"alpine"}, ""},
		"subcomponent of an image":                     {1, `{` + cve + `, "products": [{"@id": "postgres:17", "subcomponents": ["busybox"]}]}`, []string{"postgres"}, ""},
		"subcomponent elsewhere":                       {1, `{` + cve + `, "products": [{"@id": "postgres:17", "subcomponents": ["pkg:npm/%40scope/lib"]}]}`, nil, ""},
		"subcomponent, wrong version":                  {1, `{` + cve + `, "products": ["shop"], "subcomponents": ["pkg:apk/alpine/busybox@1.30.0-r0"]}`, nil, "in another version"},
		"fixed in a newer version":                     {1, `{"vulnerability": "CVE-1", "status": "fixed", "products": [{"@id": "pkg:oci/shop", "subcomponents": ["pkg:apk/alpine/busybox@1.38.0-r13"]}]}`, []string{"alpine"}, "taken from 1 statement: busybox: fixed in 1.38.0-r13, scan sees 1.38.0-r9"},
		"fixed in an older version":                    {1, `{"vulnerability": "CVE-1", "status": "fixed", "products": [{"@id": "pkg:oci/shop", "subcomponents": ["pkg:apk/alpine/busybox@1.36.0-r9"]}]}`, nil, "in another version"},
		"fixed in a version unordered":                 {1, `{"vulnerability": "CVE-1", "status": "fixed", "products": [{"@id": "pkg:oci/shop", "subcomponents": ["pkg:apk/alpine/busybox@latest"]}]}`, nil, "in another version"},
		"fixed in the version seen":                    {1, `{"vulnerability": "CVE-1", "status": "fixed", "products": [{"@id": "pkg:oci/shop", "subcomponents": ["pkg:apk/alpine/busybox@1.38.0-r9"]}]}`, []string{"alpine"}, ""},
		"fixed, no version":                            {1, `{"vulnerability": "CVE-1", "status": "fixed", "products": [{"@id": "pkg:oci/shop", "subcomponents": ["pkg:apk/alpine/busybox"]}]}`, []string{"alpine"}, ""},
		"fixed, another package":                       {1, `{"vulnerability": "CVE-1", "status": "fixed", "products": [{"@id": "pkg:oci/shop", "subcomponents": ["pkg:apk/alpine/openssl@3.6.0-r1"]}]}`, nil, "does not contain"},
		"subcomponent by its purl":                     {1, `{` + cve + `, "products": ["shop"], "subcomponents": [{"identifiers": {"purl": "pkg:npm/%40scope/lib"}}]}`, []string{"npm"}, ""},
		"subcomponent by its purl, in a product":       {1, `{` + cve + `, "products": [{"@id": "shop", "subcomponents": [{"identifiers": {"purl": "pkg:npm/%40scope/lib"}}]}]}`, []string{"npm"}, ""},
		"subcomponent without a name":                  {1, `{` + cve + `, "products": ["shop"], "subcomponents": [{"hashes": {"sha-256": "aa"}}]}`, nil, "a product or package without an @id"},
		"subcomponent without a name, in a product":    {1, `{` + cve + `, "products": [{"@id": "shop", "subcomponents": [{"hashes": {"sha-256": "aa"}}]}]}`, nil, "a product or package without an @id"},
		"subcomponent without a name, beside one with": {1, `{` + cve + `, "products": ["shop"], "subcomponents": [{"hashes": {"sha-256": "aa"}}, "pkg:npm/%40scope/lib"]}`, []string{"npm"}, "a product or package without an @id"},
		"status nobody knows":                          {1, `{"vulnerability": "SEC-1", "status": "accepted", "products": ["shop"]}`, nil, "accepted, which OpenVEX doesn't know"},
		"pinned":                                       {1, `{"vulnerability": "SEC-1", "status": "not_affected", "products": ["pkg:oci/other"], "_nox_fingerprint": "code"}`, []string{"code"}, ""},
		"pinned to one that is gone":                   {1, `{"vulnerability": "SEC-1", "status": "not_affected", "_nox_fingerprint": "gone"}`, nil, "pinned to a finding that is not there"},
		"rule":                                         {1, `{"vulnerability": "sec-1", "status": "fixed", "products": ["shop"]}`, []string{"code"}, ""},
	} {
		t.Run(name, func(t *testing.T) {
			got, notes := hiddenBy(t, project(tc.dockerfiles), tc.statement)
			if !slices.Equal(got, tc.hidden) {
				t.Errorf("hidden %q, want %q", got, tc.hidden)
			}
			if tc.note == "" && len(notes) > 0 || tc.note != "" && (len(notes) == 0 || slices.ContainsFunc(notes, func(n Note) bool { return !strings.Contains(n.Detail, tc.note) })) {
				t.Errorf("notes %q, want %q", notes, tc.note)
			}
		})
	}
}

// A statement that the finding matters counts if it is newer or narrower; in doubt
// the finding is visible.
func TestAffectedWinsIfNewerOrNarrower(t *testing.T) {
	const narrow, broad = `"postgres:17"`, `"shop"`
	const old, recent = `"2026-01-01T00:00:00Z"`, `"2026-02-01T00:00:00Z"`
	for _, tc := range []struct {
		name                               string
		hides, hidesAt, matters, mattersAt string
		visible                            bool
	}{
		{"narrow and old against broad and newer", narrow, old, broad, recent, true},
		{"narrow and newer against broad and old", narrow, recent, broad, old, false},
		{"broad and newer against narrow and old", broad, recent, narrow, old, true},
		{"broad and old against narrow and newer", broad, old, narrow, recent, true},
		{"same product, affected newer", broad, old, broad, recent, true},
		{"same product, affected older", broad, recent, broad, old, false},
		{"narrow against broad, a time that can't be read", narrow, `"yesterday"`, broad, `"tomorrow"`, true},
	} {
		statement := func(status, product, at string) string {
			return fmt.Sprintf(`{"vulnerability": "CVE-1", "status": %q, "products": [%s], "timestamp": %s}`, status, product, at)
		}
		hides, matters := statement("not_affected", tc.hides, tc.hidesAt), statement("affected", tc.matters, tc.mattersAt)
		t.Run(tc.name, func(t *testing.T) {
			if got, _ := hiddenBy(t, project(1), hides+","+matters); slices.Contains(got, "postgres") == tc.visible {
				t.Errorf("hidden %q, want postgres visible: %v", got, tc.visible)
			}
		})
	}
	// Without times, the later one in the file is the newer one.
	for _, tc := range []struct {
		first, second string
		visible       bool
	}{{"not_affected", "affected", true}, {"affected", "not_affected", false}} {
		got, _ := hiddenBy(t, project(1), fmt.Sprintf(`{"vulnerability": "CVE-1", "status": %q, "products": ["shop"]}, {"vulnerability": "CVE-1", "status": %q, "products": ["shop"]}`, tc.first, tc.second))
		if slices.Contains(got, "postgres") == tc.visible {
			t.Errorf("%s, then %s: hidden %q", tc.first, tc.second, got)
		}
	}
	// A third statement, broad and the newest, hides it again.
	got, _ := hiddenBy(t, project(1), `{"vulnerability": "CVE-1", "status": "not_affected", "products": ["postgres:17"], "timestamp": `+old+`},
		{"vulnerability": "CVE-1", "status": "affected", "products": ["shop"], "timestamp": `+recent+`},
		{"vulnerability": "CVE-1", "status": "not_affected", "products": ["shop"], "timestamp": "2026-03-01T00:00:00Z"}`)
	if !slices.Contains(got, "postgres") {
		t.Errorf("hidden %q, want postgres hidden by the newest", got)
	}
}

// The version of a fix is taken from the statement, so what is said about the version
// nox sees counts more.
func TestAffectedInTheVersionSeenBeatsAFix(t *testing.T) {
	const fixed = `{"vulnerability": "CVE-1", "status": "fixed", "products": [{"@id": "shop", "subcomponents": ["pkg:apk/alpine/busybox@1.38.0-r13"]}], "timestamp": "2026-03-01T00:00:00Z"}`
	for name, tc := range map[string]struct {
		affected string
		visible  bool
	}{
		"older, the version seen":      {`"subcomponents": ["pkg:apk/alpine/busybox@1.38.0-r9"], "timestamp": "2026-01-01T00:00:00Z"`, true},
		"older, no version":            {`"subcomponents": ["pkg:apk/alpine/busybox"], "timestamp": "2026-01-01T00:00:00Z"`, false},
		"newer, no version":            {`"subcomponents": ["pkg:apk/alpine/busybox"], "timestamp": "2026-04-01T00:00:00Z"`, true},
		"older, for the whole project": {`"timestamp": "2026-01-01T00:00:00Z"`, false},
	} {
		t.Run(name, func(t *testing.T) {
			got, _ := hiddenBy(t, project(1), `{"vulnerability": "CVE-1", "status": "affected", "products": ["shop"], `+tc.affected+`},`+fixed)
			if slices.Contains(got, "alpine") == tc.visible {
				t.Errorf("hidden %q, want alpine visible: %v", got, tc.visible)
			}
		})
	}
}

// When only one of the two has a time, nobody knows which is newer.
func TestAffectedWinsWhenOneTimeIsMissing(t *testing.T) {
	const hides, matters = `{"vulnerability": "CVE-1", "status": "not_affected", "products": ["shop"]%s}`, `{"vulnerability": "CVE-1", "status": "affected", "products": ["shop"]%s}`
	const at = `, "timestamp": "2026-01-01T00:00:00Z"`
	for _, times := range [][2]string{{"", at}, {at, ""}} {
		var doc Document
		if err := json.Unmarshal([]byte(`{"statements": [`+fmt.Sprintf(matters, times[0])+`,`+fmt.Sprintf(hides, times[1])+`]}`), &doc); err != nil {
			t.Fatal(err)
		}
		if n, _ := ApplyVEX(scanned(), &doc, project(1)); n != 0 {
			t.Errorf("times %q: %d findings hidden", times, n)
		}
	}
}
