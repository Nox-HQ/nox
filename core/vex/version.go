package vex

import (
	"cmp"
	"regexp"
	"strings"
)

var (
	numbersRe = regexp.MustCompile(`^v?\d+(\.\d+)*$`)
	apkRe     = regexp.MustCompile(`^(\d+(?:\.\d+)*)([a-z]?)((?:_(?:alpha|beta|pre|rc|cvs|svn|git|hg|p)\d*)*)(?:-r(\d+))?$`)
	apkPartRe = regexp.MustCompile(`_([a-z]+)(\d*)`)
	debRe     = regexp.MustCompile(`^(?:(\d+):)?(\d[A-Za-z0-9.+~-]*)$`)
)

// Newer reports whether version a comes after b in the ecosystem. False when the two
// can't be ordered for certain.
func Newer(ecosystem, a, b string) bool { return newer(ecosystem, a, b) }

// newer reports whether version a comes after b in the ecosystem. False when the two
// can't be ordered for certain.
func newer(ecosystem, a, b string) bool {
	switch ecosystem {
	case "alpine", "wolfi", "chainguard":
		x, y := apkRe.FindStringSubmatch(a), apkRe.FindStringSubmatch(b)
		return x != nil && y != nil && compareAPK(x, y) > 0
	case "debian", "ubuntu":
		x, y := debRe.FindStringSubmatch(a), debRe.FindStringSubmatch(b)
		return x != nil && y != nil && compareDebian(x, y) > 0
	}
	if !numbersRe.MatchString(a) || !numbersRe.MatchString(b) {
		return false
	}
	return compareDotted(strings.TrimPrefix(a, "v"), strings.TrimPrefix(b, "v")) > 0
}

// compareNumber compares two numbers of any length.
func compareNumber(a, b string) int {
	a, b = strings.TrimLeft(a, "0"), strings.TrimLeft(b, "0")
	return cmp.Or(cmp.Compare(len(a), len(b)), cmp.Compare(a, b))
}

func compareDotted(a, b string) int {
	for a != "" || b != "" {
		var x, y string
		x, a, _ = strings.Cut(a, ".")
		y, b, _ = strings.Cut(b, ".")
		if c := compareNumber(x, y); c != 0 {
			return c
		}
	}
	return 0
}

// apkSuffix orders Alpine's suffixes; a version without one is 0.
var apkSuffix = map[string]int{"alpha": -4, "beta": -3, "pre": -2, "rc": -1, "cvs": 1, "svn": 2, "git": 3, "hg": 4, "p": 5}

func compareAPK(x, y []string) int {
	if c := cmp.Or(compareDotted(x[1], y[1]), cmp.Compare(x[2], y[2])); c != 0 {
		return c
	}
	p, q := apkPartRe.FindAllStringSubmatch(x[3], -1), apkPartRe.FindAllStringSubmatch(y[3], -1)
	for i := range max(len(p), len(q)) {
		var pk, qk int
		var pn, qn string
		if i < len(p) {
			pk, pn = apkSuffix[p[i][1]], p[i][2]
		}
		if i < len(q) {
			qk, qn = apkSuffix[q[i][1]], q[i][2]
		}
		if c := cmp.Or(cmp.Compare(pk, qk), compareNumber(pn, qn)); c != 0 {
			return c
		}
	}
	return compareNumber(x[4], y[4])
}

func compareDebian(x, y []string) int {
	split := func(v string) (upstream, revision string) {
		if i := strings.LastIndexByte(v, '-'); i >= 0 {
			return v[:i], v[i+1:]
		}
		return v, ""
	}
	xu, xr := split(x[2])
	yu, yr := split(y[2])
	return cmp.Or(compareNumber(x[1], y[1]), compareDebianPart(xu, yu), compareDebianPart(xr, yr))
}

// compareDebianPart is the comparison of deb-version(7): text and numbers in turn; in
// text, ~ comes before the end, and letters before everything else.
func compareDebianPart(a, b string) int {
	weight := func(s string) int {
		switch {
		case s == "" || s[0] >= '0' && s[0] <= '9':
			return 0
		case s[0] == '~':
			return -1
		case s[0] >= 'A' && s[0] <= 'Z' || s[0] >= 'a' && s[0] <= 'z':
			return int(s[0])
		}
		return int(s[0]) + 256
	}
	for a != "" || b != "" {
		for weight(a) != 0 || weight(b) != 0 {
			if c := cmp.Compare(weight(a), weight(b)); c != 0 {
				return c
			}
			a, b = a[1:], b[1:]
		}
		i, j := digits(a), digits(b)
		if c := compareNumber(a[:i], b[:j]); c != 0 {
			return c
		}
		a, b = a[i:], b[j:]
	}
	return 0
}

func digits(s string) int {
	return len(s) - len(strings.TrimLeft(s, "0123456789"))
}
