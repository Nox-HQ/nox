package deps

import (
	"context"
	"fmt"
	"strconv"
	"strings"

	"github.com/nox-hq/nox-core/degrade"

	"github.com/nox-hq/nox/core/image"
)

// ImageDegradationMarker is in the Detail of every degradation about a
// Dockerfile's base image, between the Dockerfile and the image: "Dockerfile:
// base image golang@sha256:…: …". They share the lockfile kind with the
// manifests', and a summary tells the two apart by it.
const ImageDegradationMarker = ": base image "

// imagePkg is one package read from a base image, with what the Dockerfile's
// RUN steps say about it.
type imagePkg struct {
	Package
	// pin is the pinned install that set its version, or nil when it is the
	// base image's.
	pin *imagePin
	// changedBy are the steps after that which can change it without naming
	// a version (dockerfile_apt.go): nox cannot see what they left.
	changedBy []aptBlind
	// headers names the packages a kernel source is installed as when the
	// image, as far as nox can tell, has no kernel (kernel_headers.go).
	headers string
}

// imagePin is a pinned `apt-get install binary=version` applied to a package.
type imagePin struct {
	line            int
	binary, version string
	op              string // how it is written: "=", or apk's ">=", ">" or "~"
	baseVersion     string // the source package's version in the base image
}

// readImage reads the software installed in the base image a FROM line
// names (nox-hq/nox#1013), as the stage's pinned installs leave it
// (nox-hq/nox#1305). Only a digest names fixed content, so a tag is
// reported as not checked rather than resolved: resolving it would make the
// answer depend on when the scan ran. read is true when the image's contents
// were read, whatever they held.
func (a *Analyzer) readImage(ctx context.Context, dockerfile string, img Package, steps stageSteps) (pkgs []imagePkg, read bool) {
	ref := img.Name + ":" + img.Version
	if !imageIsPinnedToDigest(img.Version) {
		a.degradations.AddAdvisory(degrade.Lockfile,
			fmt.Sprintf("%s"+ImageDegradationMarker+"%s is named by a tag, which names no fixed content", dockerfile, ref),
			"the software inside it was NOT checked; pin it by digest (FROM name@sha256:…) for nox to read it")
		return nil, false
	}
	ref = img.Name + "@" + img.Version
	contents, err := a.images.Contents(ctx, img.Name, img.Version)
	if err != nil {
		a.degradations.Add(degrade.Lockfile,
			fmt.Sprintf("%s"+ImageDegradationMarker+"%s could not be read: %v", dockerfile, ref, err),
			"the software inside it was NOT checked for known vulnerabilities")
		return nil, false
	}
	for _, note := range contents.Notes {
		a.degradations.AddAdvisory(degrade.Lockfile, fmt.Sprintf("%s"+ImageDegradationMarker+"%s: %s", dockerfile, ref, note),
			"its distribution packages were NOT checked")
	}
	pinned := a.applyPins(dockerfile, ref, &contents, steps)
	for k, pin := range a.applyFloors(dockerfile, ref, &contents, steps) {
		pinned[k] = pin
	}
	a.noteBlindSteps(dockerfile, ref, steps)

	// The binaries each source package is installed as, for the steps that
	// name binaries.
	binaries := map[[2]string][]string{}
	for _, d := range contents.Debs {
		k := [2]string{d.Source, d.SourceVersion}
		binaries[k] = append(binaries[k], d.Name)
	}
	for _, p := range contents.Apks {
		k := [2]string{p.Origin, p.Version}
		binaries[k] = append(binaries[k], p.Name)
	}
	noKernel := !hasKernelPackage(contents) && !steps.mayAddKernel
	for _, p := range contents.Packages {
		ip := imagePkg{Package: Package{Name: p.Name, Version: p.Version, Ecosystem: p.Ecosystem, Origin: OriginImage}}
		after := 0
		if pin, ok := pinned[[2]string{p.Name, p.Version}]; ok {
			ip.pin = &pin.imagePin
			after = pin.seq
		}
		ip.changedBy = steps.blindAfter(after, packageManager(p.Path), binaries[[2]string{p.Name, p.Version}])
		// A version a pin set is not the one the binaries were read at.
		if noKernel && ip.pin == nil {
			ip.headers = kernelHeaders(p.Name, binaries[[2]string{p.Name, p.Version}])
		}
		pkgs = append(pkgs, ip)
	}
	return pkgs, true
}

// packageManager names the package database a package was read from.
func packageManager(file string) string {
	switch {
	case strings.HasPrefix(file, "var/lib/dpkg/"):
		return "dpkg"
	case strings.HasPrefix(file, "lib/apk/"):
		return "apk"
	case strings.HasPrefix(file, "var/lib/rpm/"):
		return "rpm"
	}
	return ""
}

type appliedPin struct {
	imagePin
	seq int
}

// applyPins sets the binaries the stage pins to their pinned versions, and
// returns the source packages that moved, by (name, version). A pin nox
// cannot apply is recorded as a degradation saying what was not checked.
func (a *Analyzer) applyPins(dockerfile, ref string, contents *image.Contents, steps stageSteps) map[[2]string]appliedPin {
	last := steps.lastPins()
	out := map[[2]string]appliedPin{}
	if len(last) == 0 {
		return out
	}
	versions := make(map[string]string, len(last))
	for b, p := range last {
		versions[b] = p.version
	}
	if len(contents.Debs) == 0 {
		a.degradations.AddAdvisory(degrade.Lockfile,
			fmt.Sprintf("%s"+ImageDegradationMarker+"%s: lists no dpkg packages, so the build's pinned apt packages cannot be applied to it", dockerfile, ref),
			"the pinned packages were NOT checked")
		return out
	}
	var changes []image.DebChange
	*contents, changes = contents.WithDebVersions(versions)
	var absent []string
	for _, ch := range changes {
		pin := last[ch.Binary]
		switch {
		case !ch.Installed && pin.onlyUpgrade:
			// --only-upgrade of a package the image does not have installs
			// nothing.
		case !ch.Installed:
			absent = append(absent, fmt.Sprintf("line %d installs %s=%s", pin.line, ch.Binary, ch.Version))
		case ch.SourceAfter == "":
			a.degradations.AddAdvisory(degrade.Lockfile,
				fmt.Sprintf("%s"+ImageDegradationMarker+"%s: line %d pins %s=%s, but %s", dockerfile, ref, pin.line, ch.Binary, ch.Version, ch.Reason),
				fmt.Sprintf("%s is checked at the base image's version, %s", ch.Source, ch.SourceBefore))
		case ch.SourceAfter != ch.SourceBefore:
			out[[2]string{ch.Source, ch.SourceAfter}] = appliedPin{
				imagePin: imagePin{line: pin.line, op: "=", binary: ch.Binary, version: ch.Version, baseVersion: ch.SourceBefore},
				seq:      pin.seq,
			}
		}
	}
	if len(absent) > 0 {
		a.degradations.AddAdvisory(degrade.Lockfile,
			fmt.Sprintf("%s"+ImageDegradationMarker+"%s: the build pins packages the image does not have (%s)", dockerfile, ref, capList(absent, "; ")),
			"they were NOT checked: the base image's dpkg status does not say which source package, the name advisories use, they are built from")
	}
	return out
}

// noteBlindSteps records, once per stage, the steps that change the image's
// packages without naming versions.
func (a *Analyzer) noteBlindSteps(dockerfile, ref string, steps stageSteps) {
	if len(steps.blind) == 0 {
		return
	}
	what := make([]string, 0, len(steps.blind))
	for _, b := range steps.blind {
		what = append(what, fmt.Sprintf("line %d: %s", b.line, b.what))
	}
	a.degradations.AddAdvisory(degrade.Lockfile,
		fmt.Sprintf("%s"+ImageDegradationMarker+"%s: the build changes its packages without naming their versions (%s)", dockerfile, ref, capList(what, "; ")),
		"the packages those steps install or upgrade were NOT checked, and a finding against the base image's version of a package they upgrade may be fixed in the built image; "+
			"pin the version (apt-get install name=version) or set the lowest one (apk add 'name>=version') for nox to check it")
}

// blindNote says, on a finding, which steps may have changed the package
// after the version nox checked.
func blindNote(meta map[string]string, imageRef string, steps []aptBlind) string {
	if len(steps) == 0 {
		return ""
	}
	var lines, what []string
	seen := map[int]bool{}
	for _, b := range steps {
		if !seen[b.line] {
			seen[b.line] = true
			lines = append(lines, strconv.Itoa(b.line))
		}
		what = append(what, fmt.Sprintf("line %d (%s)", b.line, b.what))
	}
	meta["image_changed_at_lines"] = capList(lines, ",")
	return fmt.Sprintf(" [version read from base image %s; the build changes it at %s without naming a version, so the built image may differ: nox reads the base image, not the built one]",
		imageRef, capList(what, ", "))
}

// maxListed bounds a list written into a message: a Dockerfile with thousands
// of package steps must not put thousands of them on every finding.
const maxListed = 5

// capList joins the first maxListed items, then says how many more there are.
func capList(items []string, sep string) string {
	if len(items) <= maxListed {
		return strings.Join(items, sep)
	}
	return fmt.Sprintf("%s%sand %d more", strings.Join(items[:maxListed], sep), sep, len(items)-maxListed)
}

// uncheckedImageRefs leaves out the base images whose contents were read:
// they are checked through what they hold, and the "no OSV ecosystem for
// docker" notice is for the ones that were not.
func uncheckedImageRefs(pkgs []Package) []Package {
	out := make([]Package, 0, len(pkgs))
	for _, p := range pkgs {
		if p.Ecosystem == "docker" && p.Origin == OriginImage {
			continue
		}
		out = append(out, p)
	}
	return out
}

// addImageRemediation: software inside a base image moves when the image
// does, or with the pin that set its version. No package-manager command
// applies to it from this tree.
func addImageRemediation(meta map[string]string, imageRef, pkg, fixVer string, pin *imagePin) {
	delete(meta, "remediation_command")
	meta["remediation_action"] = "manual"
	if pin != nil {
		meta["remediation_note"] = fmt.Sprintf(
			"%s is at the version the Dockerfile pins %s to (%s%s%s, line %d). Raise that pin to the release built from %s %s or later.",
			pkg, pin.binary, pin.binary, pin.op, pin.version, pin.line, pkg, fixVer)
		return
	}
	meta["remediation_note"] = fmt.Sprintf(
		"%s is inside the base image %s. Move the FROM line to a newer digest whose %s is %s or later; nox fix does not change base images.",
		pkg, imageRef, pkg, fixVer)
}
