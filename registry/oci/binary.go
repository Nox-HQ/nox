package oci

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// goos is the operating system the executable rules follow; tests set it.
var goos = runtime.GOOS

// metadataFile reports whether a file in an extracted plugin archive is
// packaging metadata (license, docs, manifests, signatures) rather than the
// executable.
func metadataFile(name string) bool {
	lower := strings.ToLower(name)
	switch {
	case strings.HasSuffix(lower, ".md"),
		strings.HasSuffix(lower, ".yaml"),
		strings.HasSuffix(lower, ".yml"),
		strings.HasSuffix(lower, ".json"),
		strings.HasSuffix(lower, ".txt"),
		strings.HasSuffix(lower, ".sig"),
		strings.HasSuffix(lower, ".pem"),
		strings.HasSuffix(lower, ".sbom"),
		lower == "license",
		strings.HasPrefix(lower, "license."),
		strings.HasPrefix(lower, "readme"),
		strings.HasPrefix(lower, "changelog"):
		return true
	}
	return false
}

// isExecutableFile reports whether path is a regular file the system will run:
// one with an executable permission bit set, or on Windows, which reports no
// execute bits (os.Stat gives 0444 or 0666), one named as a program (#1333).
//
// A symbolic link is never one: the extension rule would read the link's
// name while the system runs its target, so nox-plugin-x.exe pointing at
// install.bat would run a script (#1367 review).
func isExecutableFile(path string) bool {
	fi, err := os.Lstat(path)
	if err != nil || !fi.Mode().IsRegular() {
		return false
	}
	if goos == "windows" {
		return windowsProgram(path)
	}
	return fi.Mode().Perm()&0o111 != 0
}

// windowsProgram reports whether name has the extension of a program that
// CreateProcess runs itself, .exe or .com. The rest of PATHEXT (.bat, .cmd,
// .js, ...) needs an interpreter, so such a file is not the plugin.
func windowsProgram(name string) bool {
	switch strings.ToLower(filepath.Ext(name)) {
	case ".exe", ".com":
		return true
	}
	return false
}

// bestNamed is the program among execs whose name holds short: one whose
// stem is the repository's name (nox-plugin-<short>) or short itself, else the
// shortest, so a helper such as nox-plugin-x-updater.exe that sorts first is
// not taken for the plugin (#1367 review). Ties keep directory order.
func bestNamed(execs []string, short string) string {
	best := ""
	for _, p := range execs {
		base := filepath.Base(p)
		if !nameHolds(base, short) {
			continue
		}
		stem := base
		if goos == "windows" {
			stem = strings.ToLower(strings.TrimSuffix(base, filepath.Ext(base)))
			short = strings.ToLower(short)
		}
		if stem == short || stem == "nox-plugin-"+short {
			return p
		}
		if best == "" || len(base) < len(filepath.Base(best)) {
			best = p
		}
	}
	return best
}

// programNames are the file names a program called short can have here.
func programNames(short string) []string {
	if goos == "windows" {
		return []string{short + ".exe", short + ".com"}
	}
	return []string{short}
}

// nameHolds reports whether the file name base contains the plugin's short
// name, ignoring case on Windows, whose file names do.
func nameHolds(base, short string) bool {
	if goos == "windows" {
		return strings.Contains(strings.ToLower(base), strings.ToLower(short))
	}
	return strings.Contains(base, short)
}

// findPluginBinary locates the plugin executable inside an extracted archive.
//
// goreleaser names the binary after the plugin's repository (e.g.
// "nox-plugin-taint-analysis"), not its short registry name ("taint-analysis"),
// so a fixed base-name guess misses it — leaving BinaryPath pointing at a file
// that does not exist and the plugin failing to start. Resolution order:
//
//  1. a file matching the plugin's short name (the simple case; on Windows
//     with .exe or .com),
//  2. an executable whose name contains the short name: one named for the
//     repository or the plugin, else the shortest,
//  3. the sole executable in the directory.
//
// Otherwise it is the short-name path if that is a regular file (a link of
// that name is not: #1367 review), or "" when there is no binary.
func findPluginBinary(extractDir, name string) string {
	short := filepath.Base(name)

	exact := filepath.Join(extractDir, short)
	for _, n := range programNames(short) {
		if p := filepath.Join(extractDir, n); isExecutableFile(p) {
			return p
		}
	}

	entries, err := os.ReadDir(extractDir)
	if err != nil {
		return regularOrNone(exact)
	}
	var execs []string
	for _, e := range entries {
		if e.IsDir() || metadataFile(e.Name()) {
			continue
		}
		p := filepath.Join(extractDir, e.Name())
		if isExecutableFile(p) {
			execs = append(execs, p)
		}
	}
	if p := bestNamed(execs, short); p != "" {
		return p
	}
	if len(execs) == 1 {
		return execs[0]
	}
	return regularOrNone(exact)
}

// regularOrNone is p when it is a regular file itself, not a link, or "".
func regularOrNone(p string) string {
	if fi, err := os.Lstat(p); err == nil && fi.Mode().IsRegular() {
		return p
	}
	return ""
}
