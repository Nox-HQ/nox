package ruleledger

import (
	"bytes"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// differsFromItsTag are the released sections that are not as they were in their
// tag, and why. A section belongs here only when it was changed on purpose.
var differsFromItsTag = map[string]string{
	"1.60.0": "marked as yanked after the release",
	"1.56.0": "measurement notes shortened to nox's own figures", "1.49.0": "measurement notes shortened to nox's own figures",
	"1.47.0": "measurement notes shortened to nox's own figures", "1.46.0": "measurement notes shortened to nox's own figures",
	"1.45.0": "measurement notes shortened to nox's own figures", "1.44.0": "measurement notes shortened to nox's own figures",
	"1.43.0": "measurement notes shortened to nox's own figures",
	"1.55.5": "#941 stood under 1.55.4, but came with this release",
	"1.38.0": "marked as tagged, but not released",
	"1.11.1": "tagged later; a note says so",
	"1.17.1": "written after the tag",
	"1.8.0":  "written after the tag",
	"0.5.0":  "written after the tag", "0.4.3": "written after the tag", "0.4.2": "written after the tag",
	"0.4.1": "written after the tag", "0.4.0": "written after the tag", "0.3.1": "written after the tag",
	"0.3.0": "written after the tag", "0.2.1": "written after the tag", "0.2.0": "written after the tag",
	"0.1.0": "written after the tag",
}

var release = regexp.MustCompile(`(?m)^## \[(\d[^\]]*)\]`)

// releases are the versions of a changelog in its order, and their sections.
func releases(changelog string) (versions []string, sections map[string]string) {
	sections = map[string]string{}
	at := release.FindAllStringSubmatchIndex(changelog, -1)
	for i, m := range at {
		end := len(changelog)
		if i+1 < len(at) {
			end = at[i+1][0]
		}
		v := changelog[m[2]:m[3]]
		versions = append(versions, v)
		sections[v] = strings.TrimSpace(changelog[m[0]:end])
	}
	return versions, sections
}

// changedReleases compares each released section with the changelog in its tag.
// Only the newest may have no tag: its release is being prepared.
func changedReleases(changelog string, tagged, onPurpose map[string]string) (wrong []string) {
	versions, sections := releases(changelog)
	for i, v := range versions {
		then, ok := tagged[v]
		switch _, was := releases(then); {
		case onPurpose[v] != "" || !ok && i == 0:
		case !ok:
			wrong = append(wrong, v+": tag v"+v+" is not here, fetch the tags")
		case was[v] != sections[v]:
			wrong = append(wrong, v+": the section is not as it was released; an entry of a merge belongs under Unreleased")
		}
	}
	return wrong
}

func TestChangedReleases(t *testing.T) {
	const old = "## [Unreleased]\n\n## [1.1.0] - 2026-02-01\n\n- b\n\n## [1.0.0] - 2026-01-01\n\n- a\n"
	tags := map[string]string{"1.1.0": old, "1.0.0": "## [Unreleased]\n\n## [1.0.0] - 2026-01-01\n\n- a\n"}
	for name, tc := range map[string]struct {
		changelog string
		tags      map[string]string
		onPurpose map[string]string
		wrong     []string
	}{
		"as released":            {changelog: old, tags: tags},
		"new entry":              {changelog: strings.Replace(old, "[Unreleased]\n", "[Unreleased]\n\n- c\n", 1), tags: tags},
		"entry merged too low":   {changelog: strings.Replace(old, "- b\n", "- b\n- c\n", 1), tags: tags, wrong: []string{"1.1.0"}},
		"entry in an old one":    {changelog: strings.Replace(old, "- a\n", "- a\n- c\n", 1), tags: tags, wrong: []string{"1.0.0"}},
		"entry lost":             {changelog: strings.Replace(old, "- b\n", "", 1), tags: tags, wrong: []string{"1.1.0"}},
		"changed on purpose":     {changelog: strings.Replace(old, "- a\n", "- a, yanked\n", 1), tags: tags, onPurpose: map[string]string{"1.0.0": "yanked"}},
		"release in preparation": {changelog: strings.Replace(old, "## [1.1.0]", "## [1.2.0]\n\n- c\n\n## [1.1.0]", 1), tags: tags},
		"tags missing":           {changelog: old, wrong: []string{"1.0.0"}},
		"section not in its tag": {changelog: old, tags: map[string]string{"1.1.0": old, "1.0.0": "## [Unreleased]\n"}, wrong: []string{"1.0.0"}},
	} {
		t.Run(name, func(t *testing.T) {
			var got []string
			for _, w := range changedReleases(tc.changelog, tc.tags, tc.onPurpose) {
				v, _, _ := strings.Cut(w, ":")
				got = append(got, v)
			}
			if !slices.Equal(got, tc.wrong) {
				t.Errorf("wrong %v, want %v", got, tc.wrong)
			}
		})
	}
}

// A merge can put a new entry into a released section without a conflict: the
// lines around it are the same there. It happened twice on the day of 1.75.0.
//
// A CI job has the tags only when it checks out the whole history. The one that
// does sets NOX_CHANGELOG_TAGS, and there a missing tag is an error. Elsewhere
// the check covers the tags that are here.
func TestReleasedSectionsAreAsInTheirTag(t *testing.T) {
	content, err := os.ReadFile("../../CHANGELOG.md")
	if err != nil {
		t.Fatal(err)
	}
	changelog := unixLines(content)
	versions, _ := releases(changelog)
	if len(versions) < 100 {
		t.Fatalf("%d releases read from the changelog", len(versions))
	}
	tagged := changelogsInTags(t, versions)
	if os.Getenv("NOX_CHANGELOG_TAGS") == "" {
		if len(tagged) == 0 {
			t.Skip("no release tags here; CI compares them in the job Nox PR Gate")
		}
		for _, v := range versions {
			if _, ok := tagged[v]; !ok {
				tagged[v] = changelog // nothing to compare with
			}
		}
	}
	for _, w := range changedReleases(changelog, tagged, differsFromItsTag) {
		t.Error(w)
	}
}

func unixLines(b []byte) string { return strings.ReplaceAll(string(b), "\r\n", "\n") }

// changelogsInTags reads the changelog in each version's tag, where there is one.
func changelogsInTags(t *testing.T, versions []string) map[string]string {
	t.Helper()
	cmd := exec.Command("git", "cat-file", "--batch")
	cmd.Dir = "../.."
	cmd.Stdin = strings.NewReader("v" + strings.Join(versions, ":CHANGELOG.md\nv") + ":CHANGELOG.md\n")
	out, err := cmd.Output()
	if err != nil {
		t.Logf("git: %v", err) // not a checkout, or no git
		return map[string]string{}
	}
	tagged := map[string]string{}
	for _, v := range versions {
		header, rest, _ := bytes.Cut(out, []byte("\n"))
		f := strings.Fields(string(header)) // "<object> blob <size>", or "<name> missing"
		if len(f) != 3 {
			out = rest
			continue
		}
		size, err := strconv.Atoi(f[2])
		if err != nil || size >= len(rest) {
			t.Fatalf("git cat-file: %q", header)
		}
		tagged[v], out = unixLines(rest[:size]), rest[size+1:]
	}
	return tagged
}
