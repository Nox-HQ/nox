package deps

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/nox-hq/nox-core/degrade"
	"github.com/nox-hq/nox-core/vulnsource"
	"github.com/nox-hq/nox/core/image"
	"github.com/nox-hq/nox/core/internal/workcount"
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
D:so:libc.musl-x86_64.so.1 so:libcrypto.so.3 so:libssl.so.3
p:cmd:ssl_client=1.38.0-r9
i:busybox=1.38.0-r9 libssl3

P:musl
V:1.2.6-r7
o:musl
`

// named is alpineDatabase with a world file that names ssl_client.
const named = alpineDatabase + "\nworld: ssl_client"

func scanAlpine(t *testing.T, db, build string) scanResult {
	t.Helper()
	db, world, _ := strings.Cut(db, "\nworld: ")
	cache := t.TempDir()
	digest := seedImage(t, cache, map[string]string{"etc/os-release": "ID=alpine\nVERSION_ID=3.25.0\n", "lib/apk/db/installed": db, "etc/apk/world": "alpine-baselayout\nbusybox\n" + world + "\n"})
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

		// ssl_client is installed by itself with busybox, and moves with it (#1539).
		"RUN apk add --no-cache 'busybox>=1.38.0-r13'":                             second,
		"RUN apk add --no-cache git 'busybox>=1.38.0-r13'":                         second,
		"RUN apk upgrade --no-cache\nRUN apk add --no-cache 'busybox>=1.38.0-r13'": second,
		"RUN apk upgrade busybox && apk add 'busybox>=1.38.0-r13'":                 second,
		"RUN apk upgrade || true; apk add 'busybox>=1.38.0-r13'":                   second,
		"RUN apk upgrade --simulate && apk add 'busybox>=1.38.0-r13'":              second,
		"RUN apk add --no-cache 'busybox>=1.38.0-r15'":                             "",

		// Asked for by name it stays, as does busybox when only ssl_client moves.
		"RUN apk add ssl_client\nRUN apk add 'busybox>=1.38.0-r13'":                                                                     all,
		"RUN apk add cmd:ssl_client 'busybox>=1.38.0-r13'":                                                                              all,
		"RUN apk add 'busybox>=1.38.0-r13'\nRUN apk add ssl_client":                                                                     second,
		"RUN apk add 'busybox>=1.38.0-r13'\nRUN apk add 'ssl_client=1.38.0-r9'":                                                         all,
		"RUN apk add 'busybox>=1.38.0-r13'\nRUN apk add 'ssl_client<1.38.0-r13'":                                                        all,
		"RUN apk upgrade && apk add 'busybox>=1.38.0-r13'\nRUN apk add 'ssl_client=1.38.0-r9'":                                          all,
		"RUN apk add 'busybox>=1.38.0-r13'\nRUN apk add \"curl=$VERSION\"":                                                              second,
		"RUN apk add 'busybox>=1.38.0-r13'\nRUN apk add \"ssl_client=$VERSION\"":                                                        all,
		"RUN apk add 'busybox>=1.38.0-r13'\nRUN apk add curl=$VERSION":                                                                  all,
		"RUN apk add 'busybox>=1.38.0-r13' && apk add ssl_client":                                                                       second,
		"RUN apk add ssl_client && apk add 'busybox>=1.38.0-r13'":                                                                       all,
		"RUN apk add 'busybox-binsh<2'\nRUN apk add 'busybox>=1.38.0-r13' 'ssl_client>=1.38.0-r13'":                                     second,
		"RUN apk add 'busybox>=1.38.0-r13'\nRUN apk add ssl_client\nRUN apk add 'busybox>=1.38.0-r13'":                                  second,
		"RUN apk add 'busybox>=1.38.0-r13'\nRUN apk add ssl_client\nRUN apk add 'busybox>=1.38.0-r15'":                                  all,
		"RUN v=add; apk \"$v\" ssl_client\nRUN apk add 'busybox>=1.38.0-r13'":                                                           all,
		"RUN apk add 'busybox>=1.38.0-r13'\nRUN apk add 'busybox=1.38.0-r9'\nRUN apk add ssl_client\nRUN apk add 'busybox>=1.38.0-r13'": all,
		"RUN apk add --simulate ssl_client\nRUN apk add 'busybox>=1.38.0-r13'":                                                          second,
		"RUN apk add ssl_\\\nclient\nRUN apk add 'busybox>=1.38.0-r13'":                                                                 all,
		"RUN apk add --root / ssl_client\nRUN apk add 'busybox>=1.38.0-r13'":                                                            all,
		"RUN apk add ssl_client-1.38.0-r9.apk\nRUN apk add 'busybox>=1.38.0-r13'":                                                       all,
		"RUN apk add ./ssl_client-1.38.0-r9.apk\nRUN apk add 'busybox>=1.38.0-r13'":                                                     all,
		"RUN S=client; apk add ssl_${S}\nRUN apk add 'busybox>=1.38.0-r13'":                                                             all,
		"RUN apk add $PKGS 'busybox>=1.38.0-r13'":                                                                                       all,
		"RUN apk add 'ssl_client>=1.38.0-r13'":                                                                                          all,
		"RUN apk add 'busybox>=1.38.0-r13' || true":                                                                                     all,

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

// What the image was asked for by name, or another package needs, stays (#1539).
func TestAnApkFloorLeavesWhatIsNamed(t *testing.T) {
	const floor = "RUN apk add 'busybox>=1.38.0-r13'"
	for name, db := range map[string]string{
		"in the world file":        named,
		"with a version":           alpineDatabase + "\nworld: ssl_client>1.0",
		"another package needs it": alpineDatabase + "\nP:.deps\nV:0\nD:cmd:ssl_client\n",
		"no install_if":            strings.Replace(alpineDatabase, "i:busybox=1.38.0-r9 libssl3\n", "", 1),
		"install_if of another":    strings.Replace(alpineDatabase, "i:busybox=1.38.0-r9 libssl3\n", "i:musl\n", 1),
	} {
		if n := len(scanAlpine(t, db, floor).all); n != 3 {
			t.Errorf("%s: %d findings, want the two of ssl_client and the later one of busybox", name, n)
		}
	}
}

// A version the image's own world file pins stays through an apk upgrade.
func TestAnApkUpgradeLeavesWhatTheWorldFilePins(t *testing.T) {
	const upgrade = "RUN apk upgrade && apk add 'busybox>=1.38.0-r13'"
	for world, want := range map[string]int{"ssl_client=1.38.0-r9": 3, "cmd:ssl_client=1.38.0-r9": 3, "ssl_client": 1, "ssl_client>1.0": 1} {
		if n := len(scanAlpine(t, alpineDatabase+"\nworld: "+world, upgrade).all); n != want {
			t.Errorf("%s: %d findings, want %d", world, n, want)
		}
	}
}

// What stays behind is named, and what moved says where.
func TestAnApkFloorSaysWhatItLeaves(t *testing.T) {
	r := scanAlpine(t, named, "RUN apk add --no-cache 'busybox>=1.38.0-r13'")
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

// Many packages of one source, each named and half of them with a floor, are read in one
// pass: comparing each with each and with every name is millions of steps.
func TestManyApkFloorsAreReadOnce(t *testing.T) {
	const n = 3000
	var db, add, world strings.Builder
	for i := range n {
		fmt.Fprintf(&db, "P:part%d\nV:1.0-r0\no:whole\ni:part%d=1.0-r0 musl\n\n", i, i-1)
		fmt.Fprintf(&world, " other%d", i)
		if i%2 == 0 {
			fmt.Fprintf(&add, " 'part%d>=2.0-r0'", i)
		}
	}
	stop := workcount.Start()
	scanAlpine(t, db.String()+"\nworld:"+world.String(), "RUN apk add"+add.String())
	if work := stop()[workcount.UseScan]; work == 0 || work > 10*n {
		t.Errorf("%d names compared for %d packages", work, n)
	}
}
