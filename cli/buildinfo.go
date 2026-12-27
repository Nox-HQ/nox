package cli

import (
	"regexp"
	"runtime/debug"
	"strings"
	"time"
)

// buildStamp is what a build says about itself: the three values the release
// pipeline sets with -ldflags.
type buildStamp struct {
	version, commit, date string
	// committed is when the commit was made, where the go command recorded that and
	// no build time is known.
	committed string
}

// String is what `nox --version` says after the name. It names what is known: a
// release build its commit and build time, a build from a checkout its commit and
// when that was made. An install of a release through the module system knows its
// version only, and says where it comes from.
func (s buildStamp) String() string {
	var known []string
	if s.commit != "none" {
		known = append(known, "commit: "+s.commit)
	}
	switch {
	case s.date != "unknown":
		known = append(known, "built: "+s.date)
	case s.committed != "":
		known = append(known, "committed: "+s.committed)
	}
	if len(known) == 0 {
		known = []string{"built from source"}
		if s.version != "dev" {
			known = []string{"installed with go install, which records no commit"}
		}
	}
	return s.version + " (" + strings.Join(known, ", ") + ")"
}

// releaseTagRE matches a module version that is a release tag: vX.Y.Z with an
// optional pre-release. pseudoVersionRE matches the suffix the go command gives
// a version it invented for an untagged commit, which is not a release.
var (
	releaseTagRE    = regexp.MustCompile(`^v\d+\.\d+\.\d+(-[0-9A-Za-z.-]+)?$`)
	pseudoVersionRE = regexp.MustCompile(`(?:^|[.-])(\d{14})-([0-9a-f]{12})$`)
)

// stampFromBuildInfo fills the placeholders of a build that was not stamped
// with -ldflags from what the go command recorded in the binary. Main calls it
// with the stamp cmd/nox received.
//
// `go install …/cmd/nox@v1.66.0` records the module version and nothing else, so
// such a build reports its release and has no commit. `…@main` records a version
// the go command made up from the commit and its time, and those are read from
// it. A build from a checkout records both, and that there were uncommitted
// changes. Neither is a release, so the version stays "dev". When a binary was
// built is recorded nowhere: the time is that of the commit, and String says so.
// A value that was stamped is never replaced.
func stampFromBuildInfo(s buildStamp, info *debug.BuildInfo) buildStamp {
	if info == nil {
		return s
	}
	version, _, _ := strings.Cut(info.Main.Version, "+")
	made := pseudoVersionRE.FindStringSubmatch(version)
	if v := info.Main.Version; s.version == "dev" && releaseTagRE.MatchString(v) && made == nil {
		s.version = strings.TrimPrefix(v, "v")
	}
	if s.commit != "none" {
		return s
	}
	revision, at, modified := "", "", false
	for _, kv := range info.Settings {
		switch kv.Key {
		case "vcs.revision":
			revision = kv.Value
		case "vcs.time":
			at = kv.Value
		case "vcs.modified":
			modified = kv.Value == "true"
		}
	}
	if revision == "" && len(made) == 3 {
		revision = made[2]
		if t, err := time.Parse("20060102150405", made[1]); err == nil {
			at = t.Format(time.RFC3339)
		}
	}
	if revision == "" {
		return s
	}
	s.commit, s.committed = revision, at
	if modified {
		s.commit += "+dirty"
	}
	return s
}
