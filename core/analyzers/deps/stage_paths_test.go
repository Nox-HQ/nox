package deps

import (
	"fmt"
	"math/rand/v2"
	"path"
	"slices"
	"strings"
	"testing"
)

// The paths a stage wrote answer as coversPath does, asked path by path.
func TestWrittenPathsAnswerLikeTheirList(t *testing.T) {
	rnd := rand.New(rand.NewPCG(1, 2))
	pick := func(from ...string) string { return from[rnd.IntN(len(from))] }
	some := func() string {
		p := pick("/", "", "../", "./", "/usr/", "/bin/", "$D/", "/usr/bin/")
		for range rnd.IntN(3) {
			p += pick("bin", "usr", "sh", "bash", "a", "*", "b*", "..", ".", "local") + pick("/", "", "//")
		}
		return p
	}
	targets := []string{"/bin/sh", "/usr/bin/sh", "/usr/local/bin/a", "/usr/bin/bash", "/a", "/usr/local/usr/bin/sh"}
	for round := range 3000 {
		w, list := newWrittenPaths(nil, new(int)), []pathRef{}
		type outer struct {
			w    *writtenPaths
			list []pathRef
		}
		var outers []outer
		for range 1 + rnd.IntN(12) {
			switch rnd.IntN(8) {
			case 0: // a nested script starts
				outers = append(outers, outer{w, slices.Clone(list)})
				w = newWrittenPaths(w, w.visits)
			case 1: // and ends
				if n := len(outers); n > 0 {
					w, list = outers[n-1].w, outers[n-1].list
					outers = outers[:n-1]
				}
			case 2:
				names := usrMergeAliases(pick(targets...))
				w.forgetRemovals(names)
				list = slices.DeleteFunc(list, func(r pathRef) bool {
					if !r.removed || strings.ContainsAny(r.p, "$`~*?[") || !strings.HasPrefix(r.p, "/") && r.cwd == "" {
						return false
					}
					p := r.p
					if !strings.HasPrefix(p, "/") {
						p = path.Join(r.cwd, p)
					}
					return slices.Contains(names, path.Clean(p))
				})
			default:
				r := pathRef{p: some(), cwd: pick("", "/", "/usr", "/usr/local"), removed: rnd.IntN(2) == 0}
				w.add(r)
				list = append(list, r)
			}
			for _, target := range targets {
				all, resolved, named := false, false, false
				for _, r := range list {
					c := coversPath(r.p, r.cwd, []string{target})
					all = all || c
					resolved = resolved || c && !strings.ContainsAny(r.p, "$`~")
					named = named || r.p != "" && path.Base(path.Clean(r.p)) == path.Base(target)
				}
				ts := []string{target}
				if w.covers(ts, true) != all || w.covers(ts, false) != resolved || w.named(path.Base(target)) != named {
					t.Fatalf("round %d: %s after %+v: covered %v %v, named %v, want %v %v %v", round, target, list,
						w.covers(ts, true), w.covers(ts, false), w.named(path.Base(target)), all, resolved, named)
				}
			}
		}
	}
}

func asWords(line string) (ws []shellWord) {
	for _, w := range strings.Fields(line) {
		ws = append(ws, shellWord{text: w})
	}
	return ws
}

// What a nested script forgets, or links, stays its own.
func TestANestedScriptReadsOnItsOwnLayer(t *testing.T) {
	const sh = "/bin/sh"
	outer := newStageWrites(new(int))
	covered := func(sw *stageWrites) bool { return sw.mayHaveWritten(sh) }
	link := func(sw *stageWrites) { sw.recordWrites(asWords("ln -sf /bin/bash /bin/sh"), "/") }
	remove := func(sw *stageWrites) { sw.recordWrites(asWords("rm /bin/sh"), "/") }

	remove(outer)
	inner := outer.clone()
	link(inner)
	if covered(inner) || !covered(outer) {
		t.Errorf("after a link in the nested script: inside %v, outside %v; want false, true", covered(inner), covered(outer))
	}
	link(inner) // the removal below is forgotten once
	remove(inner)
	if !covered(inner) {
		t.Error("a removal after the link doesn't count")
	}
	link(inner)
	if covered(inner) {
		t.Error("a second link doesn't make up for the second removal")
	}
	link(inner)
	remove(inner)
	if !covered(inner) {
		t.Error("a link without a removal before it is held against the next removal")
	}

	link(outer)
	deeper := outer.clone()
	deeper.written.add(pathRef{p: "/bin/bash"})
	if !covered(deeper) || covered(outer) {
		t.Errorf("after bash is replaced in the nested script: inside %v, outside %v; want true, false", covered(deeper), covered(outer))
	}
	// /usr/bin/sh is /bin/sh where /usr is merged: the later link counts, not the first.
	deeper = outer.clone()
	deeper.recordWrites(asWords("ln -sf /bin/dash /usr/bin/sh"), "/")
	deeper.written.add(pathRef{p: "/bin/bash"})
	if covered(deeper) {
		t.Error("the link that was replaced still counts")
	}
}

// Twice the lines take twice the look-ups, whatever they write.
func TestAStageIsReadInLinearTime(t *testing.T) {
	for name, line := range map[string]func(i int) string{
		"commands":  func(int) string { return "RUN ls /srv/data/x" },
		"paths":     func(i int) string { return fmt.Sprintf("RUN cp a%d /srv/%d && ls b%d", i, i, i) },
		"copies":    func(i int) string { return fmt.Sprintf("COPY a%d b%d/\nRUN true", i, i) },
		"scripts":   func(i int) string { return fmt.Sprintf("RUN sh -c 'touch /srv/%d'", i) },
		"links":     func(i int) string { return fmt.Sprintf("RUN rm /bin/x%d && ln -s /bin/bash /bin/x%d", i, i) },
		"path dirs": func(i int) string { return fmt.Sprintf("ENV PATH=/d%d:$PATH\nRUN ls", i) },
		"exports":   func(i int) string { return fmt.Sprintf("RUN export PATH=/d%d:$PATH; ls", i) },
		"names":     func(i int) string { return fmt.Sprintf("RUN cd $X && cp a%d b%d", i, i) },
		"installs":  func(i int) string { return fmt.Sprintf("RUN touch /srv/%d; apt-get install -y curl=1", i) },
	} {
		visits := func(n int) int {
			var b strings.Builder
			b.WriteString("FROM debian:12\n")
			for i := range n {
				b.WriteString(line(i) + "\n")
			}
			seen := 0
			walkSteps([]byte(b.String()), "", &seen)
			return seen
		}
		if a, b := visits(400), visits(800); a == 0 || float64(b) > 2.2*float64(a) {
			t.Errorf("%s: %d look-ups for 400 lines, %d for 800", name, a, b)
		}
	}
}

// Nor does one deep directory on PATH make every command dear.
func TestADeepDirectoryOnPath(t *testing.T) {
	seen := 0
	walkSteps([]byte("FROM debian:12\nENV PATH="+strings.Repeat("/a", maxPathLen/2)+":$PATH\nWORKDIR $X\nRUN cp b c\n"+strings.Repeat("RUN ls\n", 10)), "", &seen)
	if seen == 0 || seen > 500_000 {
		t.Errorf("%d look-ups for 11 commands", seen)
	}
}

// A PATH longer than nox searches is one it can't tell a program from.
func TestAPathTooLongToSearch(t *testing.T) {
	var many []string
	for i := range maxPathDirs + 1 {
		many = append(many, fmt.Sprintf("/d%d", i))
	}
	for _, c := range []struct {
		dirs, on []string
		n        int
		tooLong  bool
	}{
		{[]string{"/a"}, []string{"/b", "/a"}, 2, false},
		{many[:maxPathDirs], nil, maxPathDirs, false},
		{many, nil, maxPathDirs, true},
		{[]string{"/a", "/" + strings.Repeat("a", maxPathLen)}, nil, 1, true},
	} {
		if out, tooLong := prependPath(c.dirs, c.on); len(out) != c.n || tooLong != c.tooLong {
			t.Errorf("%d directories, too long %v; want %d, %v", len(out), tooLong, c.n, c.tooLong)
		}
	}
	for _, set := range []string{"ENV PATH=%s\nRUN ", "RUN export PATH=%s; "} {
		steps := packageSteps([]byte("FROM debian:12\n"+fmt.Sprintf(set, strings.Join(many, ":"))+"apt-get install -y curl=1\n"), "")
		if len(steps[0].pins) != 0 && steps[0].pins[0].version != "" {
			t.Errorf("%s: the pin counts: %+v", set, steps[0].pins)
		}
	}
	sw := &stageWrites{written: newWrittenPaths(nil, new(int)), pathTooLong: true}
	if sw.replacedOnPath("ls", nil, false) == "" || sw.programReplaced("apt-get", nil) == "" {
		t.Error("a program on such a PATH counts as the image's own")
	}
}
