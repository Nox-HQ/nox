package deps

import (
	"path"
	"slices"
	"strings"
)

// writtenPaths is every path a stage could have written so far, by what it covers, so
// that a question costs the same after ten commands as after ten thousand. A nested
// script reads on a layer of its own over the stage's paths.
type writtenPaths struct {
	below *writtenPaths
	// How often each was written, less what this layer forgot of those below:
	// absolute paths, paths relative to a directory nox does not know, and base names.
	abs, rel, names map[string]int
	computed        int // paths nox cannot resolve: they may be any
	everywhere      int // "/", and relative ones that may climb to it
	// removed are the base names a removal gave each absolute path, and forgotten the
	// paths whose removals below no longer count.
	removed   map[string][]string
	forgotten map[string]bool
	// links are system binaries an ln made a link to another system binary, by link
	// path: ln -sf /bin/bash /bin/sh leaves /bin/sh the image's own as long as
	// /bin/bash is (#1349). An empty value is a link that is one no longer.
	links map[string]string
	// visits counts the entries looked at, for all layers.
	visits *int
}

func newWrittenPaths(below *writtenPaths, visits *int) *writtenPaths {
	return &writtenPaths{
		below: below, visits: visits,
		abs: map[string]int{}, rel: map[string]int{}, names: map[string]int{},
		removed: map[string][]string{}, forgotten: map[string]bool{}, links: map[string]string{},
	}
}

// add records r. What it covers is what coversPath says.
func (w *writtenPaths) add(r pathRef) {
	if r.p == "" {
		return
	}
	name := path.Base(path.Clean(r.p))
	w.names[name]++
	if strings.ContainsAny(r.p, "$`~") {
		w.computed++
		return
	}
	p, glob := beforeGlob(r.p)
	if !strings.HasPrefix(p, "/") {
		if r.cwd == "" {
			if p = path.Clean(p); p == "." || p == ".." || strings.HasPrefix(p, "../") {
				w.everywhere++
			} else {
				w.rel[p]++
			}
			return
		}
		p = path.Join(r.cwd, p)
	}
	if p = path.Clean(p); p == "/" {
		w.everywhere++
		return
	}
	w.abs[p]++
	if r.removed && !glob {
		w.removed[p] = append(w.removed[p], name)
	}
}

// forgetRemovals drops the removals of exactly these paths.
func (w *writtenPaths) forgetRemovals(paths []string) {
	for _, p := range paths {
		for l := w; l != nil; l = l.below {
			for _, name := range l.removed[p] {
				*w.visits++
				w.abs[p]--
				w.names[name]--
			}
			if l == w {
				delete(w.removed, p)
			}
			if l.forgotten[p] {
				break // what is below was forgotten before
			}
		}
		w.forgotten[p] = true
	}
}

// count adds up a number over the layers.
func (w *writtenPaths) count(of func(*writtenPaths) int) int {
	n := 0
	for l := w; l != nil; l = l.below {
		*w.visits++
		n += of(l)
	}
	return n
}

// named reports whether a file of that name was written.
func (w *writtenPaths) named(name string) bool {
	return w.count(func(l *writtenPaths) int { return l.names[name] }) > 0
}

// covers reports whether a write covers one of the targets: it, or a directory above
// it. A computed path may be any, and counts when the caller says so.
func (w *writtenPaths) covers(targets []string, computed bool) bool {
	if w.count(func(l *writtenPaths) int { return l.everywhere }) > 0 ||
		computed && w.count(func(l *writtenPaths) int { return l.computed }) > 0 {
		return true
	}
	for _, t := range targets {
		for i := 1; i <= len(t); i++ {
			if i < len(t) && t[i] != '/' {
				continue
			}
			if w.count(func(l *writtenPaths) int { return l.abs[t[:i]] }) > 0 {
				return true
			}
		}
	}
	for l := w; l != nil; l = l.below {
		if l.coversRelative(targets) {
			return true
		}
	}
	return false
}

// coversRelative looks for a relative path as consecutive parts of a target, over the
// parts or over the paths, whichever are fewer.
func (w *writtenPaths) coversRelative(targets []string) bool {
	if len(w.rel) == 0 {
		return false
	}
	for _, t := range targets {
		parts := strings.Split(strings.TrimPrefix(t, "/"), "/")
		if len(parts)*(len(parts)+1)/2 > len(w.rel) {
			for p := range w.rel {
				*w.visits++
				if relativeCouldCover(p, []string{t}) {
					return true
				}
			}
			continue
		}
		for i := range parts {
			for j := i + 1; j <= len(parts); j++ {
				*w.visits++
				if w.rel[strings.Join(parts[i:j], "/")] > 0 {
					return true
				}
			}
		}
	}
	return false
}

// link is what the system binary t was made a link to, or "".
func (w *writtenPaths) link(t string) string {
	for l := w; l != nil; l = l.below {
		*w.visits++
		if src, ok := l.links[t]; ok {
			return src
		}
	}
	return ""
}

// maxPathDirs and maxPathLen bound the PATH nox searches: a longer one is no build's, and
// every command would be looked up in all of it.
const (
	maxPathDirs = 64
	maxPathLen  = 4096
)

// prependPath puts dirs before those on PATH, and reports whether it is more than nox
// searches.
func prependPath(dirs, onPath []string) (out []string, tooLong bool) {
	for _, d := range slices.Concat(dirs, onPath) {
		if len(d) > maxPathLen {
			tooLong = true
		} else if !slices.Contains(out, d) {
			if len(out) == maxPathDirs {
				return out, true
			}
			out = append(out, d)
		}
	}
	return out, tooLong
}
