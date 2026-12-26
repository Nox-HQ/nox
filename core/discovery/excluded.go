package discovery

import (
	"fmt"
	"sort"
	"strings"
)

// The names a walk reports as having left files out. Each is something the
// operator can edit to bring a file back, which is why they are spelled the way
// the user wrote them rather than as an internal enum.
const (
	// SourceGitignore is a .gitignore that matched. A nested one is named by its
	// path from the scan root, e.g. "sub/.gitignore".
	SourceGitignore = ".gitignore"
	// SourceNoxignore is the .noxignore file at the scan root.
	SourceNoxignore = ".noxignore"
	// SourceScanExclude is `scan.exclude` in .nox.yaml.
	SourceScanExclude = "scan.exclude"
)

// Exclusion records what one source kept out of a walk: the ignore file (or the
// scan.exclude list) responsible, how many files it skipped one by one, and the
// directories it kept the walk out of entirely.
//
// The directories carry no count because nobody knows it: nox never entered
// them, so the number of files inside is not a fact it has. Naming the folder is
// the honest statement; a number would be invented (#1472).
type Exclusion struct {
	// Source is the file or setting responsible, e.g. ".noxignore".
	Source string `json:"source"`
	// Files is how many individual files the source skipped.
	Files int `json:"files"`
	// Dirs are the directories the source pruned, relative to the scan root.
	// Their contents were never counted.
	Dirs []string `json:"directories,omitempty"`
}

// FilesLeftOut totals the individual files every source removed. Directories
// are not included — their sizes are unknown.
func FilesLeftOut(xs []Exclusion) int {
	total := 0
	for _, x := range xs {
		total += x.Files
	}
	return total
}

// Describe renders the exclusion as one plain sentence naming the source, the
// files counted one by one, and the directories the walk never entered. It is
// the one wording every surface uses, so the terminal, the report files and
// MCP cannot drift into three different accounts of the same walk.
func (x Exclusion) Describe() string {
	var parts []string
	if x.Files > 0 {
		parts = append(parts, fmt.Sprintf("%d %s", x.Files, plural(x.Files, "file", "files")))
	}
	for _, d := range x.Dirs {
		parts = append(parts, "directory "+d+" not entered")
	}
	if len(parts) == 0 {
		return x.Source + ": nothing left out"
	}
	return x.Source + ": " + strings.Join(parts, ", ")
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}

// exclusionLog collects what a walk left out while it runs. Sources arrive in
// any order, the result is sorted, so the same tree always reports the same
// list.
type exclusionLog struct {
	files map[string]int
	dirs  map[string][]string
}

func newExclusionLog() *exclusionLog {
	return &exclusionLog{files: map[string]int{}, dirs: map[string][]string{}}
}

// file records one skipped file under the source that skipped it.
func (l *exclusionLog) file(source string) {
	l.files[source]++
}

// dir records a directory the walk did not enter.
func (l *exclusionLog) dir(source, rel string) {
	l.dirs[source] = append(l.dirs[source], rel)
}

// entries returns one Exclusion per source, sorted by source, with each
// directory list sorted too. Nil when nothing was left out.
func (l *exclusionLog) entries() []Exclusion {
	sources := make([]string, 0, len(l.files)+len(l.dirs))
	seen := map[string]bool{}
	for s := range l.files {
		if !seen[s] {
			seen[s] = true
			sources = append(sources, s)
		}
	}
	for s := range l.dirs {
		if !seen[s] {
			seen[s] = true
			sources = append(sources, s)
		}
	}
	if len(sources) == 0 {
		return nil
	}
	sort.Strings(sources)
	out := make([]Exclusion, 0, len(sources))
	for _, s := range sources {
		dirs := l.dirs[s]
		sort.Strings(dirs)
		out = append(out, Exclusion{Source: s, Files: l.files[s], Dirs: dirs})
	}
	return out
}
