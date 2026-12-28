package deps

import (
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/nox-hq/nox-core/degrade"
	"github.com/nox-hq/nox/core/image"
	"github.com/nox-hq/nox/core/internal/workcount"
	"github.com/nox-hq/nox/core/vex"
)

// Alpine's repositories keep only the current release of a package, so a Dockerfile
// can't pin one for long. It sets the lowest it accepts instead (#1477):
//
//	RUN apk upgrade --no-cache && apk add --no-cache 'busybox>=1.38.0-r13'
//
// apk installs that version or a later one, or fails, and keeps to it in every later
// step. So the floor is the lowest version the built image can have, and nox checks
// that one. As with an apt pin, it counts only where its failure fails the build.

var (
	// apkSpec is a package with a constraint. Unquoted, >= is a redirection of the
	// shell, and apk sees the bare name.
	apkSpec = regexp.MustCompile(`^([A-Za-z0-9][A-Za-z0-9._+-]*?)(>=|=|>|~=|=~|~)([0-9][A-Za-z0-9._-]*)$`)
	// apkName is the name a package is asked for by, whatever follows it.
	apkName = regexp.MustCompile(`^[A-Za-z0-9.][A-Za-z0-9._+:-]*`)
	// Options that change nothing about which version is installed, or that apk fails.
	apkOptions = map[string]bool{
		"--no-cache": true, "-U": true, "--update-cache": true, "--update": true, "-u": true, "--upgrade": true,
		"-l": true, "--latest": true, "-a": true, "--available": true, "-q": true, "--quiet": true, "--no-progress": true,
	}
	apkValueOptions = map[string]bool{"-t": true, "--virtual": true, "-X": true, "--repository": true}
)

// apkFiles is a mention of apk's settings; its cache and its keys name no repository.
var apkFiles = regexp.MustCompile(`etc/apk(?:/(?:cache|keys)\b)?|setup-apkrepos`)

// changesApkRepositories reports whether an instruction may change where apk gets its
// packages from: it names the directory of apk's settings, or copies onto it.
func changesApkRepositories(ins dockerInstruction, workdir, ctxDir string) bool {
	text := joinSegs(ins.segs)
	if (ins.keyword == "COPY" || ins.keyword == "ADD") &&
		coversPath(copyWrites(ins.keyword, text, ctxDir), workdir, []string{"/etc/apk/repositories"}) {
		return true
	}
	for _, body := range ins.bodies {
		text += joinSegs(body)
	}
	return slices.ContainsFunc(apkFiles.FindAllString(text, -1), func(s string) bool {
		return !strings.HasPrefix(s, "etc/apk/")
	})
}

// addApk records an apk command: the floors it sets, and whether it changes packages
// without naming a version.
func addApk(st *stageSteps, args []shellWord, line, seq int, sc shellCmd) {
	words := nonOptions(args, apkValueOptions)
	if len(words) == 0 {
		return
	}
	sub, specs := words[0].text, words[1:]
	known, elsewhere, changes := true, false, true
	for i := 0; i < len(args); i++ {
		a := args[i].text
		name, _, joined := strings.Cut(a, "=")
		switch {
		case !strings.HasPrefix(a, "-") || apkOptions[a]:
		case apkValueOptions[name]:
			elsewhere = elsewhere || name == "-X" || name == "--repository"
			if !joined {
				i++
			}
		default:
			known = false // --root, --simulate, --force-broken-world, and any other
			changes = changes && a != "--simulate" && a != "-s"
		}
	}
	blind := func() {
		st.blind = append(st.blind, aptBlind{line: line, what: "apk " + sub, manager: "apk", all: true, seq: seq})
	}
	if elsewhere {
		st.elsewhere = append(st.elsewhere, st.run)
	}
	switch sub {
	case "upgrade":
		if known && sc.trusted && len(specs) == 0 {
			st.upgraded = append(st.upgraded, st.run)
		}
		blind()
	case "add":
		named := len(specs) == 0
		for _, s := range specs {
			asked := askedPackage{name: askedName(s.text), seq: seq}
			if s.splits {
				asked.name = "" // more names can come out of it
			}
			asked.held = canHold(s.text)
			if changes {
				st.apkNames = append(st.apkNames, asked)
			}
			m := apkSpec.FindStringSubmatch(s.text)
			if m == nil || s.redirects {
				named = true
				continue
			}
			// A constraint that may not hold takes the place of one before it.
			p := aptPin{binary: m[1], op: m[2], version: m[3], line: s.line, seq: seq, run: st.run}
			if !known || !sc.trusted {
				p.version = ""
				named = true
			}
			st.floors = append(st.floors, p)
		}
		if named {
			blind()
		}
	default:
		if words[0].splits || askedName(sub) == "" { // it may be an add
			st.apkNames = append(st.apkNames, askedPackage{seq: seq})
		}
	}
}

// applyFloors sets the installed apk packages to the lowest version the stage's
// constraints accept, and returns the source packages that moved, by (name, version).
//
// Advisories name the source package, and that is as old as its oldest installed binary:
// ssl_client is built from busybox and need not follow it. A binary moves with another
// one when it depends on its exact version, when it is there only because that version is
// (apk's install_if, see onlyWith), or when the same RUN upgrades everything: what the
// repository then has of one, it has of all built with it.
func (a *Analyzer) applyFloors(dockerfile, ref string, contents *image.Contents, steps stageSteps) map[[2]string]appliedPin {
	out := map[[2]string]appliedPin{}
	last := map[string]aptPin{}
	for _, p := range steps.floors {
		last[p.binary] = p
	}
	if len(last) == 0 || len(contents.Apks) == 0 {
		return out
	}
	apks := slices.Clone(contents.Apks)
	by := make([]*aptPin, len(apks)) // the floor each package moved to
	for i, p := range apks {
		pin, ok := last[p.Name]
		if !ok || pin.version == "" {
			continue
		}
		if vex.Newer("alpine", pin.version, p.Version) || pin.op == "=" && pin.version != p.Version {
			by[i] = &pin
		}
	}
	asked := askedFor(*contents, steps)
	unchanged := func(run int) bool { // it reads the repositories the image came from
		return !slices.Contains(steps.elsewhere, run) && (steps.repositories == 0 || steps.repositories > run)
	}
	exactly := map[string]int{} // the packages with a floor of their own, by name=version
	whole := map[string]int{}   // by source, the first whose RUN upgrades everything
	for i, p := range apks {
		if by[i] == nil {
			continue
		}
		exactly[p.Name+"="+p.Version] = i
		if _, ok := whole[p.Origin]; !ok && unchanged(by[i].run) && slices.Contains(steps.upgraded, by[i].run) {
			whole[p.Origin] = i
		}
	}
	holding := steps.holding(contents.ApkWorld)
	firstAsk := steps.firstAsks()
	moved := slices.Clone(by)
	for i, p := range apks {
		if pin, ok := last[p.Name]; by[i] != nil || ok && pin.version == "" {
			continue
		}
		workcount.Add(workcount.UseScan, 1+len(p.Depends)+len(p.InstallIf))
		with := func(d string) (int, bool) {
			j, ok := exactly[d]
			return j, ok && apks[j].Origin == p.Origin
		}
		for _, d := range p.Depends {
			if j, ok := with(d); ok {
				moved[i] = by[j]
			}
		}
		if moved[i] != nil || holding[p.Name] || slices.ContainsFunc(p.Provides, func(s string) bool { return holding[bareName(s)] }) {
			continue
		}
		if j, ok := whole[p.Origin]; ok {
			moved[i] = by[j]
			continue
		}
		for _, d := range p.InstallIf {
			j, ok := with(d)
			if !ok || !unchanged(by[j].run) {
				continue
			}
			if asked.onlyWith(p, firstAsk[apks[j].Name]) {
				moved[i] = by[j]
				break
			}
		}
	}
	by = moved
	held := map[string][]string{} // by source, what stays behind
	for i, p := range apks {
		if by[i] == nil {
			held[p.Origin] = append(held[p.Origin], p.Name+" "+p.Version)
		}
	}
	for i := range apks {
		pin := by[i]
		if pin == nil {
			continue
		}
		p := &apks[i]
		if behind := held[p.Origin]; len(behind) > 0 {
			a.degradations.AddAdvisory(degrade.Lockfile,
				fmt.Sprintf("%s"+ImageDegradationMarker+"%s: line %d sets %s%s%s, but %s is built from the same source, %s, and may stay as it is", dockerfile, ref, pin.line, pin.binary, pin.op, pin.version, capList(behind, ", "), p.Origin),
				fmt.Sprintf("%s is still checked at the base image's version; upgrade in the same RUN (apk upgrade), or name those packages too", p.Origin))
		}
		out[[2]string{p.Origin, pin.version}] = appliedPin{
			imagePin: imagePin{line: pin.line, op: pin.op, binary: pin.binary, version: pin.version, baseVersion: p.Version},
			seq:      pin.seq,
		}
		p.Version = pin.version
	}
	*contents = contents.WithApks(apks)
	return out
}

// askedPackage is a name an apk add gives, "" where nox can't read it, and which
// command of the stage that is. held is a constraint that can keep or bring back an
// older version: =, ~ and <.
type askedPackage struct {
	name string
	seq  int
	held bool
}

// firstAsks are, for each package with a floor, the first command that asks for exactly
// what the last one does, with no other constraint on it in between. The same constraint
// again changes nothing.
func (st stageSteps) firstAsks() map[string]int {
	workcount.Add(workcount.UseScan, len(st.floors))
	first, before := map[string]int{}, map[string]aptPin{}
	for _, f := range st.floors {
		if b, ok := before[f.binary]; !ok || b.op != f.op || b.version != f.version {
			first[f.binary] = f.seq
		}
		before[f.binary] = f
	}
	return first
}

// canHold reports whether a constraint can keep an older version: =, ~ and < can.
func canHold(spec string) bool {
	return strings.ContainsAny(spec, "<=~") && !strings.Contains(spec, ">")
}

// holding are the packages that an apk add, or a line of the image's world file, can keep
// at an older version.
func (st stageSteps) holding(world []string) map[string]bool {
	workcount.Add(workcount.UseScan, len(st.apkNames)+len(world))
	held := map[string]bool{}
	for _, p := range st.apkNames {
		held[p.name] = held[p.name] || p.held
	}
	for _, spec := range world {
		if canHold(spec) {
			held[askedName(spec)] = true
		}
	}
	return held
}

// askedNames are the names packages are kept for, with the first command that gives them:
// those an apk add of the stage names, and from the start those in the image's world
// file and those another installed package depends on.
type askedNames map[string]int

func askedFor(contents image.Contents, steps stageSteps) askedNames {
	asked := askedNames{}
	const fromTheStart = -1
	for _, p := range steps.apkNames {
		if p.held || p.name == "" {
			p.seq = fromTheStart
		}
		if seq, ok := asked[p.name]; !ok || p.seq < seq {
			asked[p.name] = p.seq
		}
	}
	for _, spec := range contents.ApkWorld {
		asked[askedName(spec)] = fromTheStart
	}
	for _, p := range contents.Apks {
		for _, d := range p.Depends {
			asked[bareName(d)] = fromTheStart
		}
	}
	return asked
}

// askedName is the package a constraint is about, or "" where nox can't read it: the
// shell puts something into the name, or it is a file.
func askedName(spec string) string {
	name := bareName(strings.Trim(spec, `"'`))
	if strings.ContainsAny(name, "$`*?[{/") || strings.HasSuffix(name, ".apk") {
		return ""
	}
	return apkName.FindString(name)
}

// onlyWith reports whether nothing but its install_if keeps p when that command is done:
// alpine's ssl_client comes with busybox, and apk puts the matching one in its place
// when busybox moves (#1539). Tried with apk on alpine 3.25: it moves, and stays behind
// once it is in the world file. What asks for it later finds it moved.
func (asked askedNames) onlyWith(p image.APKPackage, seq int) bool {
	given := func(name string) bool {
		first, ok := asked[bareName(name)]
		return ok && first <= seq
	}
	return !given("") && !given(p.Name) && !slices.ContainsFunc(p.Provides, given)
}

// bareName is a dependency or a provided name without its version.
func bareName(s string) string {
	name, _, _ := strings.Cut(s, "=")
	name, _, _ = strings.Cut(name, ">")
	name, _, _ = strings.Cut(name, "<")
	name, _, _ = strings.Cut(name, "~")
	return name
}
