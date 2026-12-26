package deps

import (
	"strconv"
	"strings"
)

// A Dockerfile's `apk add 'busybox>=1.38.0-r13'` is a floor: apk installs that
// version or newer, or fails and fails the build. The base image, though, still
// lists busybox 1.38.0-r9, and nox reported the advisories of that version
// although the built image cannot hold it (nox-hq/nox#1477).
//
// Ordering the two versions is what decides whether a floor raises what nox
// checks. Alpine's versions are not semver: the last `-rN` is a package
// revision compared as a number (so 1.38.0-r13 is newer than 1.38.0-r9, which
// a lexical comparison gets backwards), and the suffix words have an order of
// their own. Anything nox cannot read that way is refused rather than guessed:
// a floor nox cannot order leaves the constraint a step it cannot see, never a
// version it reports as fixed.

// apkVersion is a comparable Alpine package version: its dotted numbers, an
// optional _alpha/_beta/_pre/_rc/_cvs/_svn/_git/_hg/_p suffix with an optional
// number, and the -rN package revision.
type apkVersion struct {
	nums    []int
	suffix  string
	suffixN int
	rev     int
}

// apkSuffixRank is apk's order of the version suffixes: pre-releases sort
// below the release with no suffix, and the ones that only mark a packaging
// change sort above it.
var apkSuffixRank = map[string]int{
	"_alpha": 0, "_beta": 1, "_pre": 2, "_rc": 3, "": 4,
	"_cvs": 5, "_svn": 6, "_git": 7, "_hg": 8, "_p": 9,
}

// parseApkVersion reads a version of the form apk writes, or says it cannot.
func parseApkVersion(v string) (apkVersion, bool) {
	v = strings.TrimSpace(v)
	if v == "" {
		return apkVersion{}, false
	}
	var out apkVersion
	// The package revision: -rN, on the end.
	if i := strings.LastIndex(v, "-r"); i >= 0 {
		n, err := strconv.Atoi(v[i+2:])
		if err != nil {
			return apkVersion{}, false
		}
		out.rev = n
		v = v[:i]
	}
	// The suffix: _alpha, _rc2, _p1, on the end of what is left.
	if i := strings.IndexByte(v, '_'); i >= 0 {
		word := v[i:]
		if j := strings.IndexAny(word[1:], "0123456789"); j >= 0 {
			no, err := strconv.Atoi(word[1+j:])
			if err != nil {
				return apkVersion{}, false
			}
			out.suffixN = no
			word = word[:1+j]
		}
		if _, known := apkSuffixRank[word]; !known {
			return apkVersion{}, false
		}
		out.suffix = word
		v = v[:i]
	}
	for _, p := range strings.Split(v, ".") {
		n, err := strconv.Atoi(p)
		if err != nil {
			return apkVersion{}, false
		}
		out.nums = append(out.nums, n)
	}
	if len(out.nums) == 0 {
		return apkVersion{}, false
	}
	return out, true
}

// apkVersionCompare orders two Alpine package versions, returning -1, 0 or 1.
// ok is false when either version is not one nox can order.
func apkVersionCompare(a, b string) (int, bool) {
	av, ok := parseApkVersion(a)
	if !ok {
		return 0, false
	}
	bv, ok := parseApkVersion(b)
	if !ok {
		return 0, false
	}
	for i := 0; i < max(len(av.nums), len(bv.nums)); i++ {
		var x, y int
		if i < len(av.nums) {
			x = av.nums[i]
		}
		if i < len(bv.nums) {
			y = bv.nums[i]
		}
		if x != y {
			if x < y {
				return -1, true
			}
			return 1, true
		}
	}
	switch {
	case apkSuffixRank[av.suffix] != apkSuffixRank[bv.suffix]:
		if apkSuffixRank[av.suffix] < apkSuffixRank[bv.suffix] {
			return -1, true
		}
		return 1, true
	case av.suffixN != bv.suffixN:
		if av.suffixN < bv.suffixN {
			return -1, true
		}
		return 1, true
	case av.rev != bv.rev:
		if av.rev < bv.rev {
			return -1, true
		}
		return 1, true
	}
	return 0, true
}
