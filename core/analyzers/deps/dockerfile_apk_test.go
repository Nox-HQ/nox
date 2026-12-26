package deps

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/nox-hq/nox-core/degrade"

	"github.com/nox-hq/nox-core/vulnsource"
	"github.com/nox-hq/nox/core/image"
)

// The packages of alpine:3.25 that busybox and openssl are installed as.
const alpineDatabase = `P:busybox
V:1.38.0-r9
o:busybox
D:so:libc.musl-x86_64.so.1

P:busybox-binsh
V:1.38.0-r9
o:busybox
D:busybox=1.38.0-r9

P:ssl_client
V:1.38.0-r9
o:busybox
D:so:libc.musl-x86_64.so.1

P:musl
V:1.2.6-r7
o:musl
`

func scanAlpine(t *testing.T, db, build string) scanResult {
	t.Helper()
	cache := t.TempDir()
	digest := seedImage(t, cache, map[string]string{"etc/os-release": "ID=alpine\nVERSION_ID=3.25.0\n", "lib/apk/db/installed": db})
	record := func(id, fixed string) vulnsource.Record {
		r := debianRecord(id, "busybox", fixed)
		r.Affected[0].Package.Ecosystem = "Alpine:v3.25"
		return r
	}
	fixed, later := record("ALPINE-CVE-2026-1", "1.38.0-r13"), record("ALPINE-CVE-2099-1", "1.38.0-r15")
	source := &versionedSource{records: map[string][]vulnsource.Record{
		"busybox@1.38.0-r9": {fixed, later}, "busybox@1.38.0-r10": {fixed, later}, "busybox@1.38.0-r13": {later}, "busybox@1.38.0-r15": {},
	}}
	deg := &degrade.Degradations{}
	a := NewAnalyzer(WithSource(source), WithDegradations(deg), WithImages(&image.Client{CacheDir: cache, Offline: true}))
	file := "FROM alpine:3.25@sha256:" + strings.Repeat("0", 64) + "\n" + build + "\n"
	inv, fs, err := a.ScanArtifacts(context.Background(), pinTreeCtx(t, []byte(file), digest, nil))
	if err != nil {
		t.Fatal(err)
	}
	r := scanResult{inv: inv, deg: deg}
	for _, f := range fs.Findings() {
		if f.RuleID == "VULN-001" {
			r.all = append(r.all, f)
		}
	}
	return r
}

// The lowest version an apk constraint accepts is the lowest the image can have (#1477).
func TestAnApkFloorIsTheLowestVersion(t *testing.T) {
	const (
		first, second = "ALPINE-CVE-2026-1", "ALPINE-CVE-2099-1"
		all           = first + " " + second
	)
	for build, want := range map[string]string{
		"RUN true": all,
		"RUN apk upgrade --no-cache && apk add --no-cache 'busybox>=1.38.0-r13'":        second,
		"RUN apk upgrade --no-cache \\\n && apk add --no-cache \"busybox>=1.38.0-r13\"": second,
		"RUN apk add --no-cache 'busybox>=1.38.0-r13' && apk upgrade --no-cache":        second,
		"RUN apk add --no-cache 'busybox>=1.38.0-r13' 'ssl_client>=1.38.0-r13'":         second,
		"RUN apk add 'busybox=1.38.0-r13' 'ssl_client=1.38.0-r13'":                      second,
		"RUN apk add 'busybox~1.38.0-r13' 'ssl_client~=1.38.0-r13'":                     second,
		"RUN apk add -t .deps --no-cache 'busybox>1.38.0-r13' 'ssl_client>1.38.0-r13'":  second,
		"RUN apk add 'busybox>=1.38.0-r15' 'ssl_client>=1.38.0-r15'":                    "",
		"RUN apk upgrade && apk add 'busybox>=1.38.0-r13'\nRUN apk add --no-cache curl": second,

		// These leave the repositories of the upgrade as they were.
		"RUN --mount=type=cache,target=/etc/apk/cache apk upgrade && apk add 'busybox>=1.38.0-r13'":            second,
		"COPY k.pub /etc/apk/keys/\nRUN apk upgrade && apk add 'busybox>=1.38.0-r13'":                          second,
		"WORKDIR /app\nCOPY . .\nCOPY x /etc/nginx/\nRUN apk upgrade && apk add 'busybox>=1.38.0-r13'":         second,
		"RUN apk add -X https://a.b/edge curl\nRUN apk upgrade && apk add 'busybox>=1.38.0-r13'":               second,
		"RUN apk upgrade && apk add 'busybox>=1.38.0-r13'\nRUN echo https://a.b/edge >> /etc/apk/repositories": second,

		"RUN apk add 'busybox=1.38.0-r2' 'ssl_client=1.38.0-r2'":                     "", // older, and not affected
		"RUN apk add curl>log 'busybox>=1.38.0-r13' 'ssl_client>=1.38.0-r13'":        second,
		"RUN apk add --virtual=.deps 'busybox>=1.38.0-r13' 'ssl_client>=1.38.0-r13'": second,

		// ssl_client is built from busybox and stays where it is.
		"RUN apk add --no-cache 'busybox>=1.38.0-r13'":                                                                         all,
		"RUN apk upgrade --no-cache\nRUN apk add --no-cache 'busybox>=1.38.0-r13'":                                             all,
		"RUN apk upgrade busybox && apk add 'busybox>=1.38.0-r13'":                                                             all,
		"RUN apk upgrade && apk add -X https://a.b/edge 'busybox>=1.38.0-r13'":                                                 all,
		"RUN apk upgrade && apk add --repository=https://a.b/edge 'busybox>=1.38.0-r13'":                                       all,
		"RUN apk upgrade && echo https://a.b/edge >> /etc/apk/repositories && apk add 'busybox>=1.38.0-r13'":                   all,
		"RUN echo https://a.b/edge >> /etc/apk/repositories\nRUN apk upgrade && apk add 'busybox>=1.38.0-r13'":                 all,
		"RUN cd /etc/apk && echo https://a.b/edge >> repositories\nRUN true\nRUN apk upgrade && apk add 'busybox>=1.38.0-r13'": all,
		"RUN <<E\necho https://a.b/edge >> /etc/apk/repositories\nE\nRUN apk upgrade && apk add 'busybox>=1.38.0-r13'":         all,
		"COPY r /etc/apk/repositories\nRUN apk upgrade && apk add 'busybox>=1.38.0-r13'\nCOPY s /etc/apk/repositories":         all,
		"RUN setup-apkrepos -1\nRUN apk upgrade && apk add 'busybox>=1.38.0-r13'":                                              all,
		"RUN --mount=type=bind,source=r,target=/etc/apk/repositories apk upgrade && apk add 'busybox>=1.38.0-r13'":             all,
		"COPY repositories /etc/apk/repositories\nRUN apk upgrade && apk add 'busybox>=1.38.0-r13'":                            all,
		"COPY a b \\\n  /etc/apk/\nRUN apk upgrade && apk add 'busybox>=1.38.0-r13'":                                           all,
		"ADD rootfs.tar /\nRUN apk upgrade && apk add 'busybox>=1.38.0-r13'":                                                   all,
		"COPY --from=x /out/etc /etc\nRUN apk upgrade && apk add 'busybox>=1.38.0-r13'":                                        all,
		"WORKDIR /etc/apk\nCOPY x repositories\nRUN apk upgrade && apk add 'busybox>=1.38.0-r13'":                              all,
		"WORKDIR /etc/apk\nRUN echo https://a.b/edge >> repositories\nRUN apk upgrade && apk add 'busybox>=1.38.0-r13'":        all,
		"COPY x $DIR/\nRUN apk upgrade && apk add 'busybox>=1.38.0-r13'":                                                       all,
		"RUN apk upgrade --simulate && apk add 'busybox>=1.38.0-r13'":                                                          all,
		"RUN apk upgrade || true; apk add 'busybox>=1.38.0-r13'":                                                               all,

		// A constraint that may not hold.
		"RUN apk add 'busybox>=1.38.0-r13' 'ssl_client>=1.38.0-r13' || true":                         all,
		"RUN apk add -t 'busybox>=1.38.0-r13' 'ssl_client>=1.38.0-r13'":                              all,
		"RUN apk upgrade && apk add busybox>=1.38.0-r13":                                             all, // a redirection
		"RUN apk upgrade && apk add 'busybox>=1.38.0-r13' || true":                                   all,
		"RUN apk upgrade && apk add --force-broken-world 'busybox>=1.38.0-r13'":                      all,
		"RUN apk upgrade && apk add --root /x 'busybox>=1.38.0-r13'":                                 all,
		"RUN apk upgrade && apk add --simulate 'busybox>=1.38.0-r13'":                                all,
		"RUN apk upgrade && apk add 'busybox<1.38.0-r13'":                                            all,
		"RUN apk upgrade && apk add \"busybox>=$V\"":                                                 all,
		"RUN apk upgrade && apk add 'busybox>=1.38.0-r2'":                                            all,
		"RUN apk upgrade && apk add 'busybox>=1.38.0-r13'\nRUN apk add 'busybox=1.38.0-r9'":          all,
		"RUN apk upgrade && apk add 'busybox>=1.38.0-r13'\nRUN apk add 'busybox=1.38.0-r9' || true":  all,
		"RUN apk upgrade && apk add 'busybox>=1.38.0-r13' && apk add 'ssl_client=1.38.0-r9' || true": all,
		"RUN apk upgrade && apk add 'musl>=1.2.7-r0'":                                                all,
	} {
		t.Run(build, func(t *testing.T) {
			r := scanAlpine(t, alpineDatabase, build)
			var got []string
			for _, f := range r.all {
				if id := f.Metadata["vuln_id"]; !slices.Contains(got, id) {
					got = append(got, id)
				}
			}
			slices.Sort(got)
			if strings.Join(got, " ") != want {
				t.Errorf("reported %q, want %q", got, want)
			}
		})
	}
}

// What stays behind is named, and what moved says where.
func TestAnApkFloorSaysWhatItLeaves(t *testing.T) {
	r := scanAlpine(t, alpineDatabase, "RUN apk add --no-cache 'busybox>=1.38.0-r13'")
	if !degradationMentions(r.deg, "busybox>=1.38.0-r13", "ssl_client 1.38.0-r9", "may stay as it is") {
		t.Errorf("the package that stays behind is not named: %+v", r.deg.Items())
	}
	r = scanAlpine(t, alpineDatabase, "RUN apk upgrade && apk add 'busybox>=1.38.0-r13'")
	if len(r.all) != 1 || r.all[0].Location.StartLine != 2 || r.all[0].Metadata["pinned_package"] != "busybox>=1.38.0-r13" ||
		r.all[0].Metadata["base_image_version"] != "1.38.0-r9" || !strings.Contains(r.all[0].Message, "busybox>=1.38.0-r13 at line 2") {
		t.Errorf("findings %+v", r.all)
	}
	if degradationMentions(r.deg, "may stay as it is") {
		t.Error("nothing stays behind")
	}
	if degradationMentions(scanAlpine(t, alpineDatabase, "RUN apk add 'busybox>=1.38.0-r13'").deg, "without naming their versions") {
		t.Error("each package has a version")
	}
	if !degradationMentions(scanAlpine(t, alpineDatabase, "RUN apk add curl 'busybox>=1.38.0-r13'").deg, "without naming their versions") {
		t.Error("curl has no version")
	}
}
