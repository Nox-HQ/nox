package discovery

import (
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// Omission records what the walk skipped under one source of ignore rules.
// Files counts regular files the walk reached. Folders lists subtrees it
// pruned before reading their directory entries.
type Omission struct {
	Source  string
	Reason  string
	Git     bool
	Files   int
	Folders []string
}

type exclusion struct {
	source string
	git    bool
	reason string
}

type directory struct {
	parent *directory
	rel    string
	ignore ignoreFile
	// A .noxignore exception can open a directory Git would have pruned.
	// Keep that exclusion in force on any other paths below it.
	blockedByGit exclusion
}

// Walk returns the regular files included by the walk, sorted by path.
func (w *Walker) Walk() ([]Artifact, error) {
	return w.walk(nil)
}

// WalkWithOmissions discovers artifacts and accounts for exclusions in the
// same walk. It does not enumerate descendants of skipped directories.
func (w *Walker) WalkWithOmissions() ([]Artifact, []Omission, error) {
	omitted := map[exclusion]*Omission{}
	artifacts, err := w.walk(omitted)
	if err != nil {
		return nil, nil, err
	}
	out := make([]Omission, 0, len(omitted))
	for _, record := range omitted {
		sort.Strings(record.Folders)
		out = append(out, *record)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Source == out[j].Source {
			return out[i].Reason < out[j].Reason
		}
		return out[i].Source < out[j].Source
	})
	return artifacts, out, nil
}

func (w *Walker) walk(omitted map[exclusion]*Omission) ([]Artifact, error) {
	absRoot, err := w.absoluteRoot()
	if err != nil {
		return nil, err
	}
	var artifacts []Artifact
	dirs := map[string]*directory{".": {}}
	err = filepath.WalkDir(absRoot, func(abs string, entry fs.DirEntry, walkErr error) error {
		if abs == absRoot {
			return walkErr
		}
		rel, err := filepath.Rel(absRoot, abs)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		if walkErr != nil {
			// WalkDir reports a directory read error on a second visit.
			// An ignore exception only gave us a chance to look inside.
			if why := w.reopened(rel, dirs[rel]); why.source != "" {
				if omitted != nil {
					why.reason = "cannot be read"
					recordOmission(omitted, why, rel, abs, entry)
				}
				return filepath.SkipDir
			}
			return walkErr
		}
		parent := dirs[filepath.ToSlash(filepath.Dir(rel))]
		skip, why, blockedByGit := w.skip(abs, rel, entry.IsDir(), parent)
		if skip {
			if omitted != nil && why.source != "" {
				recordOmission(omitted, why, rel, abs, entry)
			}
			if entry.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if entry.IsDir() {
			dirs[rel] = w.enter(abs, rel, parent, blockedByGit)
			return nil
		}
		if !entry.Type().IsRegular() {
			return nil
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		artifacts = append(artifacts, Artifact{
			Path: rel, AbsPath: abs, Type: w.Registry.Classify(rel, info), Size: info.Size(),
		})
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Slice(artifacts, func(i, j int) bool { return artifacts[i].Path < artifacts[j].Path })
	return artifacts, nil
}

func recordOmission(omitted map[exclusion]*Omission, why exclusion, rel, abs string, entry fs.DirEntry) {
	if !entry.IsDir() {
		if !entry.Type().IsRegular() {
			return
		}
		if _, generated := GeneratedReport(abs); generated {
			return
		}
	}
	record := omitted[why]
	if record == nil {
		record = &Omission{Source: why.source, Reason: why.reason, Git: why.git}
		omitted[why] = record
	}
	if entry.IsDir() {
		record.Folders = append(record.Folders, rel)
	} else {
		record.Files++
	}
}

func (w *Walker) absoluteRoot() (string, error) {
	root, err := ResolveRoot(w.Root)
	if err != nil {
		return "", err
	}
	return filepath.Abs(root)
}

func (w *Walker) enter(abs, rel string, parent *directory, blockedByGit exclusion) *directory {
	dir := &directory{parent: parent, rel: rel, blockedByGit: blockedByGit}
	if w.RespectGitignore && abs != "" {
		patterns, _ := LoadNestedGitignore(abs)
		dir.ignore = ignoreFile{rel + "/.gitignore", patterns}
	}
	return dir
}

// Ignores reports whether an ignore rule excludes a root-relative,
// slash-separated path. Plugins can report paths the walker cannot read.
func (w *Walker) Ignores(rel string) bool {
	if rel == "" || rel == "." {
		return false
	}
	if isGitPath(rel) {
		return true
	}
	root, err := w.absoluteRoot()
	if err != nil {
		return false
	}
	parent := &directory{}
	probe := true
	var prefix string
	parts := strings.Split(rel, "/")
	for i, part := range parts {
		if i == 0 {
			prefix = part
		} else {
			prefix += "/" + part
		}
		var abs string
		isAncestor := i < len(parts)-1
		isDir := isAncestor
		if probe {
			abs = filepath.Join(root, filepath.FromSlash(prefix))
			if info, err := os.Lstat(abs); err == nil {
				isDir = info.IsDir()
				probe = isDir
			} else {
				probe = false
			}
		}
		skip, _, blockedByGit := w.skipRules(abs, prefix, isDir, parent)
		if skip || !isAncestor {
			return skip
		}
		if !probe {
			abs = ""
		}
		parent = w.enter(abs, prefix, parent, blockedByGit)
	}
	return false
}

func hasPathUnder(dir string, paths map[string]bool) bool {
	prefix := dir + "/"
	for p, yes := range paths {
		if yes && (p == dir || strings.HasPrefix(p, prefix)) {
			return true
		}
	}
	return false
}

// skip returns the reason to skip a path, or (for a directory we will enter)
// a Git exclusion that still applies to its children.
func (w *Walker) skip(abs, rel string, isDir bool, parent *directory) (skipped bool, why, blockedByGit exclusion) {
	none := exclusion{}
	if isGitPath(rel) || w.InternalPaths[rel] {
		return true, none, none
	}
	if len(w.IncludePaths) > 0 {
		included := w.IncludePaths[rel]
		if isDir {
			included = hasPathUnder(rel, w.IncludePaths)
		}
		if !included {
			return true, none, none
		}
	}
	return w.skipRules(abs, rel, isDir, parent)
}

func (w *Walker) skipRules(abs, rel string, isDir bool, parent *directory) (skipped bool, why, blockedByGit exclusion) {
	none := exclusion{}
	if source := ignoreMatch(rel, isDir, []ignoreFile{{scanExcludeSource, w.ExcludePatterns}}); source != "" {
		return true, exclusion{source: source}, none
	}
	if !isDir && len(w.IncludePatterns) > 0 && !matchesInclude(rel, w.IncludePatterns) {
		return true, exclusion{source: scanIncludeSource}, none
	}
	if !w.RespectGitignore {
		return false, none, none
	}
	return w.skipIgnored(abs, rel, isDir, parent)
}

func (w *Walker) skipIgnored(abs, rel string, isDir bool, parent *directory) (skipped bool, why, blockedByGit exclusion) {
	parts := strings.Split(rel, "/")
	noxIndex := lastNoxMatch(w.noxIgnores, parts, isDir)
	noxExcluded := noxIndex >= 0 && !w.noxIgnores[noxIndex].negated
	var canReopen bool
	if isDir {
		for _, pattern := range w.noxIgnores[noxIndex+1:] {
			if pattern.canReopen(parts) {
				canReopen = true
				break
			}
		}
	}
	none := exclusion{}
	if noxExcluded && !canReopen {
		return true, exclusion{source: noxignoreSource}, none
	}

	git := parent.blockedByGit
	if git.source == "" {
		git = w.gitExclusion(rel, isDir, parent)
		if git.source != "" && w.gitTracks(abs, rel, isDir) {
			git = none
		}
	}
	if git.source != "" && isDir && abs != "" && IsLinkedWorktree(abs) {
		return true, git, none // a second copy of the tree, whatever could be brought back in it
	}
	if git.source == "" || noxIndex >= 0 && !noxExcluded || canReopen {
		return false, none, git
	}
	return true, git, none
}

// reopened is the rule that excludes a directory which the walk entered all the
// same, because an exception could match below it.
func (w *Walker) reopened(rel string, dir *directory) exclusion {
	if dir == nil {
		return exclusion{}
	}
	if w.RespectGitignore {
		if i := lastNoxMatch(w.noxIgnores, strings.Split(rel, "/"), true); i >= 0 && !w.noxIgnores[i].negated {
			return exclusion{source: noxignoreSource}
		}
	}
	return dir.blockedByGit
}

func (w *Walker) gitTracks(abs, rel string, isDir bool) bool {
	if isDir {
		return hasPathUnder(rel, w.TrackedPaths) && (abs == "" || !IsLinkedWorktree(abs))
	}
	return w.TrackedPaths[rel]
}

func (w *Walker) gitExclusion(rel string, isDir bool, parent *directory) exclusion {
	files := w.rootIgnores
	if w.IgnorePatterns != nil {
		files = []ignoreFile{{".gitignore", w.IgnorePatterns}}
	}
	if source := ignoreMatch(rel, isDir, files); source != "" {
		return exclusion{source: source, git: true}
	}
	for dir := parent; dir.parent != nil; dir = dir.parent {
		if len(dir.ignore.patterns) == 0 {
			continue
		}
		scoped := strings.TrimPrefix(rel, dir.rel+"/")
		if source := ignoreMatch(scoped, isDir, []ignoreFile{dir.ignore}); source != "" {
			return exclusion{source: source, git: true}
		}
	}
	return exclusion{}
}

func ignoreMatch(rel string, isDir bool, files []ignoreFile) string {
	var source, directorySource string
	var possibleException bool
	for _, file := range files {
		for _, pattern := range file.patterns {
			pattern, negated := strings.CutPrefix(pattern, "!")
			if matchPattern(rel, pattern) {
				source = file.source
				if negated {
					source = ""
				}
			}
			// A bare directory-only pattern used to match each child
			// individually. Prune that directory early only if that cannot
			// strand an exception which the old walk could reach.
			if isDir {
				if matchPattern(rel, pattern) || strings.HasSuffix(pattern, "/") && matchPattern(rel+"/", pattern) {
					directorySource = file.source
					if negated {
						directorySource = ""
					}
				}
				if negated && parseNoxPattern("!"+pattern).canReopen(strings.Split(rel, "/")) {
					possibleException = true
				}
			}
		}
	}
	if source == "" && !possibleException {
		return directorySource
	}
	return source
}
