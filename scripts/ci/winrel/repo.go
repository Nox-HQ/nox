package main

import (
	"bytes"
	"errors"
	"fmt"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
)

// repository is the two revisions being compared. Base is their merge base, so
// what happened on the other branch meanwhile is not part of the change.
type repository struct {
	base, head string
}

// change is one file of the diff. old is its name at base.
type change struct {
	status    byte
	path, old string
	mode      string
}

func git(args ...string) ([]byte, error) {
	cmd := exec.Command("git", args...)
	var out, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &stderr
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("git %s: %w: %s", args[0], err, strings.TrimSpace(stderr.String()))
	}
	return out.Bytes(), nil
}

func open(base, head string) (repository, error) {
	mergeBase, err := git("merge-base", base, head)
	if err != nil {
		return repository{}, err
	}
	tip, err := git("rev-parse", "--verify", head+"^{commit}")
	if err != nil {
		return repository{}, err
	}
	return repository{base: strings.TrimSpace(string(mergeBase)), head: strings.TrimSpace(string(tip))}, nil
}

func (r repository) changes() ([]change, error) {
	out, err := git("diff", "--raw", "-M", "-z", r.base, r.head)
	if err != nil {
		return nil, err
	}
	fields := strings.Split(strings.TrimSuffix(string(out), "\x00"), "\x00")
	var changes []change
	for i := 0; i < len(fields) && fields[i] != ""; i++ {
		// ":<old mode> <new mode> <old id> <new id> <status>", then the path,
		// or both paths of a rename.
		meta := strings.Fields(fields[i])
		if len(meta) != 5 || i+1 >= len(fields) {
			return nil, errors.New("cannot read the list of changes")
		}
		c := change{status: meta[4][0], mode: meta[1]}
		i++
		c.path, c.old = fields[i], fields[i]
		if c.status == 'R' || c.status == 'C' {
			if i+1 >= len(fields) {
				return nil, errors.New("cannot read the list of changes")
			}
			i++
			c.path = fields[i]
		}
		changes = append(changes, c)
	}
	return changes, nil
}

// at reads a file at a revision; a file that is not there is empty.
func at(rev, path string) ([]byte, error) {
	listed, err := git("ls-tree", "--name-only", rev, "--", path)
	if err != nil || len(bytes.TrimSpace(listed)) == 0 {
		return nil, err
	}
	return git("cat-file", "blob", rev+":"+path)
}

var hunk = regexp.MustCompile(`(?m)^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@`)

// changedLines returns the line numbers a change removes from base and adds at
// head.
func (r repository) changedLines(c change) (removed, added map[int]bool, err error) {
	paths := []string{c.path}
	if c.old != c.path {
		paths = append(paths, c.old)
	}
	out, err := git(append([]string{"diff", "-U0", "-M", "--no-color", "--no-ext-diff", "--no-textconv", r.base, r.head, "--"}, paths...)...)
	if err != nil {
		return nil, nil, err
	}
	removed, added = map[int]bool{}, map[int]bool{}
	for _, m := range hunk.FindAllStringSubmatch(string(out), -1) {
		mark(removed, m[1], m[2])
		mark(added, m[3], m[4])
	}
	return removed, added, nil
}

func mark(lines map[int]bool, start, count string) {
	first, _ := strconv.Atoi(start)
	n := 1
	if count != "" {
		n, _ = strconv.Atoi(count)
	}
	for i := range n {
		lines[first+i] = true
	}
}

// sameBytesEverywhere says whether a checkout writes the file alike on every
// system: line endings pinned, or not text at all.
func (r repository) sameBytesEverywhere(path string) (bool, error) {
	out, err := git("check-attr", "-z", "text", "eol", "--", path)
	if err != nil {
		return false, err
	}
	fields := strings.Split(string(out), "\x00")
	for i := 0; i+2 < len(fields); i += 3 {
		if (fields[i+1] == "eol" && fields[i+2] == "lf") || (fields[i+1] == "text" && fields[i+2] == "unset") {
			return true, nil
		}
	}
	content, err := at(r.head, path)
	if err != nil {
		return false, err
	}
	// Git leaves a file with a NUL byte alone.
	return bytes.IndexByte(content, 0) >= 0, nil
}
