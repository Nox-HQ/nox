package main

import (
	"errors"
	"maps"
	"path"
	"reflect"
	"regexp"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"
)

// flow is what of a workflow decides what runs on Windows: the jobs that do,
// those that pick the systems for them, and the settings every job inherits.
type flow struct {
	jobs          map[string]any
	env, defaults any
}

var windowsRunner = regexp.MustCompile(`\bwindows-(latest|\d+)`)

// parse reads a workflow without its comments.
func parse(content []byte) (env, defaults any, jobs map[string]any, err error) {
	var doc struct {
		Env      any            `yaml:"env"`
		Defaults any            `yaml:"defaults"`
		Jobs     map[string]any `yaml:"jobs"`
	}
	if err := yaml.Unmarshal(content, &doc); err != nil {
		return nil, nil, nil, err
	}
	return doc.Env, doc.Defaults, doc.Jobs, nil
}

func text(v any) string {
	out, err := yaml.Marshal(v)
	if err != nil {
		return "windows-latest" // unknown counts
	}
	return string(out)
}

// windowsJobs: a job that names a Windows runner, one that takes its matrix or
// runner from such a job, and that job.
func windowsJobs(jobs map[string]any) map[string]bool {
	named := map[string]bool{}
	for id, job := range jobs {
		if windowsRunner.MatchString(text(job)) {
			named[id] = true
		}
	}
	all := maps.Clone(named)
	for id, job := range jobs {
		m, _ := job.(map[string]any)
		from := text(m["strategy"]) + text(m["runs-on"])
		for source := range named {
			if strings.Contains(from, "needs."+source+".") {
				all[id], all[source] = true, true
			}
		}
	}
	return all
}

// flows parses a workflow at both revisions and keeps the Windows jobs of
// either.
func (r repository) flows(c change) (before, after flow, err error) {
	var sides [2]struct {
		env, defaults any
		jobs          map[string]any
	}
	ids := map[string]bool{}
	for i, v := range []struct{ rev, path string }{{r.base, c.old}, {r.head, c.path}} {
		content, err := at(v.rev, v.path)
		if err != nil {
			return flow{}, flow{}, err
		}
		sides[i].env, sides[i].defaults, sides[i].jobs, err = parse(content)
		if err != nil {
			return flow{}, flow{}, err
		}
		maps.Copy(ids, windowsJobs(sides[i].jobs))
	}
	pick := func(i int) flow {
		f := flow{jobs: map[string]any{}}
		if len(ids) == 0 {
			return f
		}
		f.env, f.defaults = sides[i].env, sides[i].defaults
		for id := range ids {
			if job, ok := sides[i].jobs[id]; ok {
				f.jobs[id] = job
			}
		}
		return f
	}
	return pick(0), pick(1), nil
}

func (r repository) judgeWorkflow(c change) (string, error) {
	before, after, err := r.flows(c)
	if err != nil {
		return "", err
	}
	if reflect.DeepEqual(before, after) {
		return "", nil
	}
	ids := map[string]bool{}
	for _, f := range []flow{before, after} {
		for id := range f.jobs {
			if !reflect.DeepEqual(before.jobs[id], after.jobs[id]) {
				ids[id] = true
			}
		}
	}
	return c.path + " changes what runs on Windows (" + strings.Join(slices.Sorted(maps.Keys(ids)), ", ") + ")", nil
}

var (
	calledScript = regexp.MustCompile(`scripts/ci/([A-Za-z0-9_.-]+\.sh)`)
	sourced      = regexp.MustCompile(`([A-Za-z0-9_-]+\.(sh|env))\b`)
	hashComment  = regexp.MustCompile(`(?m)^\s*#.*(\n|$)|^\s*\n`)
)

func code(content []byte) string { return hashComment.ReplaceAllString(string(content), "") }

// windowsScripts are the files under scripts/ci that a Windows job runs, at
// either revision: those its steps name and those these source or run.
func (r repository) windowsScripts() (map[string]bool, error) {
	found := map[string]bool{}
	for _, rev := range []string{r.base, r.head} {
		out, err := git("ls-tree", "--name-only", rev, "--", ".github/workflows/")
		if err != nil {
			return nil, err
		}
		var queue []string
		for file := range strings.FieldsSeq(string(out)) {
			content, err := at(rev, file)
			if err != nil {
				return nil, err
			}
			_, _, jobs, err := parse(content)
			if err != nil {
				return nil, errors.New("cannot read " + file)
			}
			for id := range windowsJobs(jobs) {
				for _, m := range calledScript.FindAllStringSubmatch(text(jobs[id]), -1) {
					queue = append(queue, m[1])
				}
			}
		}
		seen := map[string]bool{}
		for len(queue) > 0 {
			name := queue[0]
			queue = queue[1:]
			if seen[name] {
				continue
			}
			seen[name] = true
			content, err := at(rev, "scripts/ci/"+name)
			if err != nil {
				return nil, err
			}
			if content == nil {
				continue
			}
			found["scripts/ci/"+name] = true
			for _, m := range sourced.FindAllStringSubmatch(code(content), -1) {
				queue = append(queue, path.Base(m[1]))
			}
		}
	}
	return found, nil
}

func (r repository) judgeScript(c change) (string, error) {
	called, err := r.windowsScripts()
	if err != nil {
		return "", err
	}
	if !called[c.path] && !called[c.old] {
		return "", nil
	}
	before, err := at(r.base, c.old)
	if err != nil {
		return "", err
	}
	after, err := at(r.head, c.path)
	if err != nil {
		return "", err
	}
	if c.status == 'M' && code(before) == code(after) {
		return "", nil
	}
	return c.path + " is run by a job that tests on Windows", nil
}
