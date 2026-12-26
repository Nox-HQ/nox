package core

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/pelletier/go-toml/v2"

	"github.com/nox-hq/nox-core/degrade"
	"github.com/nox-hq/nox/core/discovery"
	"github.com/nox-hq/nox/core/findings"
	"github.com/nox-hq/nox/core/git"
	"github.com/nox-hq/nox/core/report"
	"github.com/nox-hq/nox/core/vex"
)

// applyVEX applies the document to the findings and says what its author should know.
// A note never changes the exit code: the findings that stay visible decide the gate.
func applyVEX(fs *findings.FindingSet, doc *vex.Document, path, target string, deg *degrade.Degradations) {
	_, notes := vex.ApplyVEX(fs, doc, vexProject(ConfigRoot(target)))
	for _, n := range notes {
		deg.AddAdvisory(degrade.Suppression, path+": "+report.Visible(n.Detail), n.Impact)
	}
}

var goModule = regexp.MustCompile(`(?m)^module\s+"?([^\s"]+)`)

// vexProject reads what the project calls itself, in dir and the folders above it up
// to the root of its Git repository.
func vexProject(dir string) *vex.Project {
	p := &vex.Project{Dockerfiles: func() int { return countDockerfiles(dir) }}
	dirs := []string{dir}
	if root, err := git.RepoRoot(dir); err == nil {
		if abs, err := filepath.EvalSymlinks(dir); err == nil {
			for d := abs; d != root && strings.HasPrefix(d, root); {
				d = filepath.Dir(d)
				dirs = append(dirs, d)
			}
		}
		if name := remoteName(git.RemoteURL(dir)); name != "" {
			p.Names = append(p.Names, name)
			if parts := strings.Split(name, "/"); len(parts) > 2 {
				p.Owner = parts[1]
			}
		}
	}
	for _, d := range dirs {
		p.Names = append(p.Names, manifestNames(d)...)
	}
	return p
}

// remoteName turns the address of a Git remote into host/owner/name.
func remoteName(address string) string {
	if _, rest, ok := strings.Cut(address, "://"); ok {
		address = rest
	} else {
		address = strings.Replace(address, ":", "/", 1) // git@host:owner/name
	}
	if i := strings.LastIndexByte(address, '@'); i >= 0 {
		address = address[i+1:] // a user, or a token that must not be shown
	}
	return strings.TrimSuffix(strings.Trim(address, "/"), ".git")
}

// manifestNames are the names in dir's go.mod, package.json, pyproject.toml and
// Cargo.toml.
func manifestNames(dir string) []string {
	var names []string
	add := func(n string) {
		if n != "" {
			names = append(names, n)
		}
	}
	read := func(name string) []byte {
		b, _ := os.ReadFile(filepath.Join(dir, name)) // not there: no name from it
		return b
	}
	if m := goModule.FindSubmatch(read("go.mod")); m != nil {
		add(string(m[1]))
	}
	var npm struct {
		Name string `json:"name"`
	}
	if json.Unmarshal(read("package.json"), &npm) == nil {
		add(npm.Name)
	}
	type named struct {
		Name string `toml:"name"`
	}
	var py struct {
		Project named `toml:"project"`
		Tool    struct {
			Poetry named `toml:"poetry"`
		} `toml:"tool"`
	}
	if toml.Unmarshal(read("pyproject.toml"), &py) == nil {
		add(py.Project.Name)
		add(py.Tool.Poetry.Name)
	}
	var cargo struct {
		Package named `toml:"package"`
	}
	if toml.Unmarshal(read("Cargo.toml"), &cargo) == nil {
		add(cargo.Package.Name)
	}
	return names
}

func countDockerfiles(dir string) int {
	files, err := discovery.NewWalker(dir).Walk()
	if err != nil {
		return 2 // unknown, so no image is taken for the only one
	}
	n := 0
	for _, f := range files {
		if vex.IsDockerfile(f.Path) {
			n++
		}
	}
	return n
}
