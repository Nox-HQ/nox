package iac

import (
	"strings"
	"testing"

	"github.com/nox-hq/nox/core/findings"
)

// kiln's Dockerfile shape (#1259): a build stage on a full Debian Go image, and
// a final distroless stage that copies the binaries in and runs as nonroot.
const kilnShape = `# syntax=docker/dockerfile:1
FROM golang:1.27-bookworm AS build
RUN apt-get update && apt-get install -y sqlite3
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -o /out/kiln ./cmd/kiln

FROM gcr.io/distroless/static:nonroot
COPY --from=build /out/kiln /usr/local/bin/kiln
COPY config/defaults.yaml /etc/kiln/defaults.yaml
USER nonroot
ENTRYPOINT ["/usr/local/bin/kiln"]
`

func scanDockerfile(t *testing.T, content string) map[string][]int {
	t.Helper()
	got, err := NewAnalyzer().ScanFile("Dockerfile", []byte(content))
	if err != nil {
		t.Fatal(err)
	}
	out := map[string][]int{}
	for _, f := range got {
		out[f.RuleID] = append(out[f.RuleID], f.Location.StartLine)
	}
	return out
}

// IAC-123's claim is that a COPY without --chown leaves files owned by the
// wrong user. In a stage that does not ship there is no runtime user, and in
// an image that runs as a non-root USER, root-owned copies are read-only to
// the process: the hardened state, which --chown would undo.
func TestIAC123OnlyWhereOwnershipCanMatter(t *testing.T) {
	tests := []struct {
		name, dockerfile string
		want             []int
	}{
		{"kiln: build stage and non-root final", kilnShape, nil},
		{"final stage runs as root", "FROM alpine:3.19\nCOPY app /app\nENTRYPOINT [\"/app\"]\n", []int{2}},
		{"USER root explicitly", "FROM alpine:3.19\nCOPY app /app\nUSER root\n", []int{2}},
		{"final stage inherits a non-root USER from the stage it is built on",
			"FROM alpine:3.19 AS base\nRUN adduser -D app\nUSER app\n\nFROM base AS final\nCOPY app /app\n", nil},
		{"a stage the final image is built FROM ships, and runs as root",
			"FROM alpine:3.19 AS base\nCOPY lib /lib/app\n\nFROM base\nCOPY app /app\n", []int{2, 5}},
		{"a USER that cannot be read is kept", "FROM alpine:3.19\nCOPY app /app\nUSER $APP_USER\n", []int{2}},
		// docker build --target prod: prod is not the last stage, but nothing
		// builds FROM or copies from it, so it can be the image that ships.
		{"a stage before the last can be the build target",
			"FROM golang:1.27 AS build\nCOPY . .\nRUN go build -o /app .\n\nFROM alpine:3.19 AS prod\nCOPY --from=build /app /app\nCOPY config.yaml /etc/app.yaml\n\nFROM golang:1.27 AS test\nCOPY . .\nRUN go test ./...\n",
			[]int{6, 7, 10}},
		{"a possible target that runs as root keeps a stage it is built FROM",
			"FROM alpine:3.19 AS base\nCOPY app /app\n\nFROM base AS prod\nUSER app\n\nFROM base AS debug\nRUN apk add curl\n",
			[]int{2}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := scanDockerfile(t, tt.dockerfile)["IAC-123"]
			if strings.Trim(strings.Join(strings.Fields(fmtInts(got)), ","), "[]") != strings.Trim(strings.Join(strings.Fields(fmtInts(tt.want)), ","), "[]") {
				t.Errorf("IAC-123 at %v, want %v", got, tt.want)
			}
		})
	}
}

// A finding in a stage that does not reach the final image says so, so the
// threat model does not attach it to the image that ships.
func TestBuildStageFindingsAreMarked(t *testing.T) {
	got, err := NewAnalyzer().ScanFile("Dockerfile", []byte(kilnShape))
	if err != nil {
		t.Fatal(err)
	}
	var marked, unmarked int
	for _, f := range got {
		inBuild := f.Location.StartLine >= 2 && f.Location.StartLine <= 8
		// No HEALTHCHECK, no LABEL: about the whole image, anchored at the
		// first FROM only because a finding needs a line.
		fileScoped := f.RuleID == "IAC-121" || f.RuleID == "IAC-124"
		switch {
		case fileScoped && f.Metadata["in_final_image"] != "":
			t.Errorf("%s is about the whole image but was marked %v", f.RuleID, f.Metadata)
		case fileScoped:
		case inBuild && f.Metadata["in_final_image"] == "false" && f.Metadata["dockerfile_stage"] == "build":
			marked++
		case inBuild:
			t.Errorf("%s at line %d in the build stage is not marked: %v", f.RuleID, f.Location.StartLine, f.Metadata)
		case f.Metadata["in_final_image"] != "":
			t.Errorf("%s at line %d in the final stage is marked %q", f.RuleID, f.Location.StartLine, f.Metadata["in_final_image"])
		default:
			unmarked++
		}
	}
	if marked == 0 {
		t.Error("no build-stage finding to check the marking on; the fixture needs one")
	}
}

func fmtInts(xs []int) string {
	var b strings.Builder
	for _, x := range xs {
		b.WriteString(" ")
		b.WriteString(itoa(x))
	}
	return b.String()
}

func itoa(i int) string {
	if i == 0 {
		return "0"
	}
	var d []byte
	for ; i > 0; i /= 10 {
		d = append([]byte{byte('0' + i%10)}, d...)
	}
	return string(d)
}

// With --target prod, prod's findings are the image's: a stage that can be a
// target is never marked as not shipping.
func TestATargetableStageIsNotMarkedBuildOnly(t *testing.T) {
	df := "FROM golang:1.27 AS build\nRUN apt-get update && apt-get install -y curl\n\n" +
		"FROM debian:12 AS prod\nRUN apt-get update && apt-get install -y curl\nCOPY --from=build /app /app\n\n" +
		"FROM golang:1.27 AS test\nRUN go test ./...\n"
	got, err := NewAnalyzer().ScanFile("Dockerfile", []byte(df))
	if err != nil {
		t.Fatal(err)
	}
	var sawProd, sawBuild bool
	for _, f := range got {
		switch {
		case f.Location.StartLine >= 4 && f.Location.StartLine <= 6:
			sawProd = true
			if f.Metadata["in_final_image"] != "" {
				t.Errorf("%s at line %d in prod, a possible target, is marked %v", f.RuleID, f.Location.StartLine, f.Metadata)
			}
		case f.Location.StartLine == 2:
			if f.Metadata["in_final_image"] == "false" {
				sawBuild = true
			}
		}
	}
	if !sawProd || !sawBuild {
		t.Errorf("fixture checks nothing: prod finding %v, marked build finding %v", sawProd, sawBuild)
	}
}

// The reason an IAC-123 is dropped names the users of the images that stage
// can ship in, not of every possible target: a root debug image that does not
// include the stage is not why its COPY is harmless.
func TestIAC123DropReasonNamesOnlyTheStagesTargets(t *testing.T) {
	const df = "FROM alpine:3.19 AS prod\nCOPY app /app\nUSER app\n\nFROM alpine:3.19 AS debug\nRUN apk add curl\n"
	in := []findings.Finding{{RuleID: "IAC-123", Location: findings.Location{FilePath: "Dockerfile", StartLine: 2}}}
	var reasons []string
	out := refineDockerfileStages("Dockerfile", in, []byte(df), nil, func(_ findings.Finding, reason string) {
		reasons = append(reasons, reason)
	})
	if len(out) != 0 || len(reasons) != 1 {
		t.Fatalf("kept %d, dropped %d; want the COPY in prod dropped", len(out), len(reasons))
	}
	if !strings.Contains(reasons[0], "non-root user (app)") {
		t.Errorf("reason %q should name only prod's user", reasons[0])
	}
}
