package deps

import (
	"reflect"
	"strings"
	"testing"
)

// What packageSteps reads from a RUN step, and what it refuses to read as a
// version.
func TestPackageSteps(t *testing.T) {
	const from = "FROM debian:12@sha256:0000000000000000000000000000000000000000000000000000000000000000\n"
	type pin struct {
		binary, version string
		line            int
		onlyUpgrade     bool
	}
	type blind struct {
		line int
		what string
		all  bool
	}
	cases := []struct {
		name   string
		body   string
		pins   []pin
		blinds []blind
	}{
		{"pinned install", "RUN apt-get install -y libexpat1=2.5.0-1+deb12u6\n",
			[]pin{{"libexpat1", "2.5.0-1+deb12u6", 2, false}}, nil},
		{"only-upgrade, architecture, quotes and options with values",
			"RUN DEBIAN_FRONTEND=noninteractive apt-get -o Dpkg::Options::=--force-confnew install -y --only-upgrade \"libexpat1:amd64=2.5.0-1+deb12u6\"\n",
			[]pin{{"libexpat1", "2.5.0-1+deb12u6", 2, true}}, nil},
		{"each pin at its own line, a comment line inside the continuation",
			"RUN apt-get update \\\n  # security fixes\n  && apt-get install -y \\\n     zlib1g=1:1.2.13.dfsg-1 \\\n     libc6=2.36-9+deb12u15\n",
			[]pin{{"zlib1g", "1:1.2.13.dfsg-1", 5, false}, {"libc6", "2.36-9+deb12u15", 6, false}}, nil},
		{"upgrade and unpinned install are blind", "RUN apt-get update && apt-get upgrade -y && apt-get install -y -t bookworm-backports jq curl/bookworm\n",
			nil, []blind{{2, "apt-get upgrade", true}, {2, "apt-get install jq curl", false}}},
		{"a variable or glob is not a version", "RUN apt-get install -y libc6=${GLIBC} zlib1g=1:1.2.*\n",
			nil, []blind{{2, "apt-get install libc6 zlib1g", false}}},
		{"wrappers that run the rest (#1345)", "RUN sudo -E -u root timeout -s KILL 600 nice -n 10 nohup stdbuf -oL apt-get install -y libexpat1=2.5.0-1+deb12u6\n",
			[]pin{{"libexpat1", "2.5.0-1+deb12u6", 2, false}}, nil},
		{"xargs hands the package manager names nox cannot see", "RUN xargs -a pkgs.txt apt-get install -y\n",
			nil, []blind{{2, "xargs apt-get install", true}}},
		{"exec form", `RUN ["apt-get", "install", "-y", "libexpat1=2.5.0-1+deb12u6"]` + "\n",
			[]pin{{"libexpat1", "2.5.0-1+deb12u6", 2, false}}, nil},
		{"heredoc body is shell", "RUN <<EOF\nset -e\napt-get install -y libexpat1=2.5.0-1+deb12u6\nEOF\n",
			[]pin{{"libexpat1", "2.5.0-1+deb12u6", 4, false}}, nil},
		{"a .deb from a file", "RUN apt-get install -y ./vendor.deb && dpkg -i other.deb\n",
			nil, []blind{{2, "apt-get install ./vendor.deb", true}, {2, "dpkg --install", true}}},
		{"other words are not apt", "RUN echo apt-get install x=1 && pip install requests==2.0 # apt-get upgrade\nENV X=apt-get\n", nil, nil},
		{"a heredoc another interpreter reads is not shell", "RUN python3 <<EOF\nprint('apt-get install x=1')\nEOF\nRUN apt-get install -y libc6=2.36-9+deb12u15\n",
			[]pin{{"libc6", "2.36-9+deb12u15", 5, false}}, nil},
		{"apk upgrade is blind, apk update is not", "RUN apk update && apk upgrade --no-cache\n",
			nil, []blind{{2, "apk upgrade", true}}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			st := packageSteps([]byte(from+c.body), "")
			if len(st) != 1 {
				t.Fatalf("%d stages, want 1", len(st))
			}
			var pins []pin
			for _, p := range st[0].pins {
				pins = append(pins, pin{p.binary, p.version, p.line, p.onlyUpgrade})
			}
			var blinds []blind
			for _, b := range st[0].blind {
				blinds = append(blinds, blind{b.line, b.what, b.all})
			}
			if !reflect.DeepEqual(pins, c.pins) {
				t.Errorf("pins %+v, want %+v", pins, c.pins)
			}
			if !reflect.DeepEqual(blinds, c.blinds) {
				t.Errorf("blind %+v, want %+v", blinds, c.blinds)
			}
		})
	}
}

// Steps are attributed to the stage whose FROM names the image, aligned with
// ParseDockerfile, through skipped FROMs and derived stages.
func TestPackageStepsFollowTheImagesStages(t *testing.T) {
	df := strings.Join([]string{
		"FROM golang:1.26@sha256:1111111111111111111111111111111111111111111111111111111111111111 AS build",
		"RUN apt-get install -y gcc=4:12.2.0-3",
		"FROM build AS test",
		"RUN apt-get install -y libc6=2.36-9+deb12u15",
		"FROM scratch",
		"FROM debian:12@sha256:2222222222222222222222222222222222222222222222222222222222222222",
		"RUN apt-get upgrade -y",
		"",
	}, "\n")
	pkgs, _ := ParseDockerfile([]byte(df))
	st := packageSteps([]byte(df), "")
	if len(st) != len(pkgs) || len(st) != 2 {
		t.Fatalf("%d step sets for %d images", len(st), len(pkgs))
	}
	if len(st[0].pins) != 1 || st[0].pins[0].binary != "gcc" {
		t.Errorf("golang stage: %+v (the derived stage's libc6 pin is not the image's)", st[0].pins)
	}
	if len(st[1].blind) != 1 || st[1].blind[0].what != "apt-get upgrade" {
		t.Errorf("debian stage: %+v", st[1].blind)
	}
}

// A heredoc line that reads like a FROM (SQL, here) is a FROM to
// ParseDockerfile, which does not skip heredocs. The steps stay with their own
// image all the same.
func TestPackageStepsStayAlignedPastAHeredocFROM(t *testing.T) {
	df := strings.Join([]string{
		"FROM debian:12@sha256:2222222222222222222222222222222222222222222222222222222222222222",
		"COPY <<SQL /init.sql",
		"SELECT *",
		"FROM users",
		"SQL",
		"RUN apt-get install -y libc6=2.36-9+deb12u15",
		"",
	}, "\n")
	pkgs, _ := ParseDockerfile([]byte(df))
	st := packageSteps([]byte(df), "")
	if len(st) != len(pkgs) {
		t.Fatalf("%d step sets for %d images", len(st), len(pkgs))
	}
	if len(st[0].pins) != 1 || st[0].pins[0].binary != "libc6" {
		t.Errorf("debian stage lost its pin: %+v", st)
	}
}
