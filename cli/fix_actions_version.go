package cli

import (
	"fmt"
	"regexp"
	"strings"

	"gopkg.in/yaml.v3"
)

// An action can take the version of what it installs as an input beside its pin. Raising
// the pin alone then changes nothing about what runs (#1573).

// versionInput is such an input of a step, where it is written out.
type versionInput struct {
	name, value string
	line, col   int // of the value: the line from 0, the column in characters
	quoted      bool
	fixed       bool // nox can't give it another value: it has an anchor, or a type, before it
}

// ownActions are nox's own ones, whose version input is the release their pin is one of.
var ownActions = map[string]bool{"nox-hq/nox": true, "nox-hq/nox/actions/remediate": true}

// writtenVersion is a version as people write it into a workflow: 1.75.2, v1.75.2.
var writtenVersion = regexp.MustCompile(`^v?\d+(?:\.\d+){0,2}(?:[-+][0-9A-Za-z.+-]+)?$`)

// inputName is the name of an input as an action can have it. It is printed.
var inputName = regexp.MustCompile(`^[A-Za-z_][\w-]*$`)

// fullVersion is one that names a release: a bare 1.75 is none.
var fullVersion = regexp.MustCompile(`^v?\d+\.\d+\.\d+$`)

// versionInputs returns the version inputs of every step in a workflow or an action, by the
// line of its uses.
func versionInputs(data []byte) map[int][]versionInput {
	var doc yaml.Node
	if yaml.Unmarshal(data, &doc) != nil {
		return nil
	}
	lines := strings.Split(string(data), "\n")
	out := map[int][]versionInput{}
	var walk func(n *yaml.Node)
	walk = func(n *yaml.Node) {
		if n.Kind == yaml.MappingNode {
			var uses, with *yaml.Node
			for i := 0; i+1 < len(n.Content); i += 2 {
				switch n.Content[i].Value {
				case "uses":
					uses = n.Content[i+1]
				case "with":
					with = n.Content[i+1]
				}
			}
			if uses != nil && with != nil && with.Kind == yaml.MappingNode {
				out[uses.Line-1] = versionsOf(uses.Value, with, lines)
			}
		}
		for _, c := range n.Content { // an alias is not followed: what it stands for is walked where it is
			walk(c)
		}
	}
	walk(&doc)
	return out
}

func versionsOf(uses string, with *yaml.Node, lines []string) []versionInput {
	var out []versionInput
	for i := 0; i+1 < len(with.Content); i += 2 {
		name, v := with.Content[i].Value, with.Content[i+1]
		if !inputName.MatchString(name) || name != "version" && !strings.HasSuffix(name, "-version") || v.Kind != yaml.ScalarNode || !writtenVersion.MatchString(v.Value) {
			continue
		}
		// setup-go is there to install the Go that go-version names.
		if tool, ok := strings.CutSuffix(name, "-version"); ok && strings.Contains(uses, "/setup-"+tool+"@") {
			continue
		}
		in := versionInput{name: name, value: v.Value, line: v.Line - 1, col: v.Column - 1, quoted: v.Style&(yaml.SingleQuotedStyle|yaml.DoubleQuotedStyle) != 0}
		_, _, err := in.around(lines)
		in.fixed = err != nil || with.Anchor != "" // other steps may use the same ones
		out = append(out, in)
	}
	return out
}

// raisedBy returns what an input of nox's own action becomes with a pin at tag, "" if it
// stays as it is. It goes to another major version only if major says so.
func (in *versionInput) raisedBy(full, tag string, major bool) string {
	if !major && majorComponent(in.value) != majorComponent(tag) {
		return ""
	}
	if in.fixed || !ownActions[strings.ToLower(full)] || in.name != "version" || !fullVersion.MatchString(in.value) || !fullVersion.MatchString(tag) || !versionLess(in.value, tag) {
		return ""
	}
	bare := strings.TrimPrefix(tag, "v")
	if strings.HasPrefix(in.value, "v") {
		return "v" + bare
	}
	return bare
}

// writeInto replaces the value in the lines of its file.
func (in *versionInput) writeInto(lines []string, value string) error {
	before, after, err := in.around(lines)
	if err == nil {
		lines[in.line] = before + value + after
	}
	return err
}

// around is what stands before and after the value on its line.
func (in *versionInput) around(lines []string) (before, after string, err error) {
	if in.line >= len(lines) {
		return "", "", fmt.Errorf("line %d: no such line", in.line+1)
	}
	line, at := []rune(lines[in.line]), in.col
	if in.quoted {
		at++
	}
	end := at + len([]rune(in.value))
	if end > len(line) || string(line[at:end]) != in.value {
		return "", "", fmt.Errorf("line %d: %s is not where it was read", in.line+1, in.name)
	}
	return string(line[:at]), string(line[end:]), nil
}
