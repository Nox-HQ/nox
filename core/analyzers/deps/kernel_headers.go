package deps

import (
	"fmt"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/nox-hq/nox/core/findings"
	"github.com/nox-hq/nox/core/image"
)

// A container runs on its host's kernel. An image built on a compiler has the
// kernel's header files (golang:bookworm has linux-libc-dev), which Debian and
// Ubuntu file under the source package linux, so every advisory for the kernel
// matched it, at full severity from the day a fix was released
// (nox-hq/nox#1649). Where the image holds only headers, those are recorded at
// info. What is harmless is listed, never what is dangerous: any other binary
// of a kernel source leaves the severity alone.

// notAKernel are packages named linux-* that are no part of a kernel. libatm1,
// built from linux-atm, comes with iproute2.
var notAKernel = map[string]bool{"linux-atm": true, "linux-pam": true}

// isKernelSource reports whether a source package (Alpine: an origin) is the
// kernel or one of its variants: linux, linux-6.1, linux-signed-amd64,
// linux-meta-hwe-6.8, linux-headers.
func isKernelSource(name string) bool {
	return name == "linux" || strings.HasPrefix(name, "linux-") && !notAKernel[name]
}

// isKernelHeaderPackage reports whether a binary package carries only the
// kernel's headers and what compiles a module against them.
func isKernelHeaderPackage(name string) bool {
	switch {
	case name == "linux-libc-dev", name == "linux-headers":
		return true
	case strings.HasPrefix(name, "linux-headers-"), strings.HasPrefix(name, "linux-kbuild-"):
		return true
	}
	return strings.HasPrefix(name, "linux-libc-dev-") && strings.HasSuffix(name, "-cross")
}

// hasKernelPackage reports whether any installed package of a kernel source is
// more than headers. The whole image is asked, not one source: Debian files the
// installed kernel under linux-signed-* and the advisories under linux.
func hasKernelPackage(c image.Contents) bool {
	for _, d := range c.Debs {
		if isKernelSource(d.Source) && !isKernelHeaderPackage(d.Name) {
			return true
		}
	}
	for _, p := range c.Apks {
		if isKernelSource(p.Origin) && !isKernelHeaderPackage(p.Name) {
			return true
		}
	}
	return false
}

// kernelHeaders names the header packages a kernel source is installed as, or
// "" when the rule does not apply: another package, binaries that are not
// known (rpm, a package list alone), or one that is not headers.
func kernelHeaders(source string, binaries []string) string {
	if !isKernelSource(source) || len(binaries) == 0 {
		return ""
	}
	for _, b := range binaries {
		if !isKernelHeaderPackage(b) {
			return ""
		}
	}
	names := slices.Clone(binaries)
	slices.Sort(names)
	return capList(slices.Compact(names), ", ")
}

// reQuotedInstall matches an install inside one word: sh -c '…' is a shell
// nox does not read.
var reQuotedInstall = regexp.MustCompile(`(?s)\b(?:apt-get|apt|aptitude)\b.*\b(?:install|satisfy)\b|\bapk\b.*\badd\b|\bdpkg\b.*\s(?:-i|--install)\b`)

// mayAddKernel reports whether a RUN command may install a kernel in the built
// image, which nox does not read: it names a linux-* package that is not
// headers, or what it installs cannot be told from the Dockerfile. An upgrade
// installs no kernel where there is none.
func mayAddKernel(sc shellCmd) bool {
	for _, w := range sc.words {
		if strings.ContainsAny(w.text, " \t\n") && reQuotedInstall.MatchString(w.text) {
			return true
		}
	}
	cmd, viaXargs := unwrapAll(sc.words)
	if len(cmd) == 0 {
		return false
	}
	var values map[string]bool
	switch path.Base(cmd[0].text) {
	case "apt-get", "apt", "aptitude":
		if aptInstallsNothing(cmd[1:]) {
			return false
		}
		values = aptValueOptions
	case "apk":
		values = apkValueOptions
	case "dpkg":
		return slices.ContainsFunc(cmd[1:], func(w shellWord) bool { return w.text == "-i" || w.text == "--install" })
	default:
		return false
	}
	words := nonOptions(cmd[1:], values)
	if viaXargs {
		return len(words) > 0 && words[0].text != "update"
	}
	if len(words) == 0 {
		return false
	}
	switch words[0].text {
	case "satisfy":
		return true
	case "install", "reinstall", "in", "add":
		return slices.ContainsFunc(words[1:], func(w shellWord) bool { return mayBeKernel(w.text) })
	}
	return false
}

// mayBeKernel reports whether an argument of an install may be a kernel.
func mayBeKernel(spec string) bool {
	if strings.HasSuffix(spec, ".deb") || strings.HasPrefix(spec, "/") || strings.HasPrefix(spec, ".") {
		return true
	}
	name := spec
	if i := strings.IndexAny(name, "=<>~/:"); i >= 0 {
		name = name[:i]
	}
	name = strings.TrimRight(name, "+-")
	if name == "" || strings.ContainsAny(name, "$*?[^(`") {
		return true
	}
	return isKernelSource(name) && !isKernelHeaderPackage(name)
}

// demoteKernelHeaders records an advisory for a kernel the image does not have
// at info, keeping its severity in original_severity. It takes over from
// no_fix_available, which ends the day a fix is released. An advisory already
// info for another reason keeps that reason.
func demoteKernelHeaders(meta map[string]string, headers string, sev findings.Severity) (newSev findings.Severity, note string) {
	if headers == "" || sev == findings.SeverityInfo && meta["severity_source"] != "no_fix_available" {
		return sev, ""
	}
	if sev != findings.SeverityInfo {
		meta["original_severity"] = string(sev)
	}
	meta["severity_source"] = "kernel_headers_only"
	meta["severity_reason"] = fmt.Sprintf(
		"the base image has only header packages of the kernel (%s) and no kernel package; a container runs on its host's kernel", headers)
	return findings.SeverityInfo, fmt.Sprintf(
		" [only kernel headers are installed (%s), and a container runs on its host's kernel: recorded at info, not gating]", headers)
}
