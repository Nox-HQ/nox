package iac

import (
	"fmt"
	"strings"
	"testing"

	"github.com/nox-hq/nox/core/findings"
)

const finalOnDistroless = "\nFROM gcr.io/distroless/static\nCOPY --from=build /app /app\nENTRYPOINT [\"/app\"]\n"

func manyBases(n int, body string) string {
	var b strings.Builder
	for i := range n {
		fmt.Fprintf(&b, "FROM alpine:3.19 AS base-%d\n%s", i, body)
	}
	return b.String()
}

// #1557: only the final stage, and the stages it is built FROM, become the
// image. IAC-121, IAC-122 and IAC-124 judge those, and point to the final FROM.
func TestTheImageIsJudgedOnItsFinalStage(t *testing.T) {
	const all = "USER 1000\nHEALTHCHECK CMD true\nLABEL org.opencontainers.image.authors=team\n"
	tests := []struct {
		name, dockerfile string
		want             int // the line all three are reported at, 0 for none
	}{
		{"one stage without them", "FROM alpine:3.19\nRUN true\n", 1},
		{"one stage with them", "FROM alpine:3.19\n" + all, 0},
		{"set in the build stage only", "FROM golang:1.27 AS build\n" + all + finalOnDistroless, 6},
		{"set nowhere", "FROM golang:1.27 AS build\nRUN go build -o /app .\n" + finalOnDistroless, 4},
		{"set in the final stage", "FROM golang:1.27 AS build\n" + finalOnDistroless + all, 0},
		{"inherited from the stage it is built FROM", "FROM alpine:3.19 AS base\n" + all + "FROM base\nRUN true\n", 0},
		{"inherited over two stages", "FROM alpine:3.19 AS a\n" + all + "FROM a AS b\nRUN true\nFROM B\nRUN true\n", 0},
		{"built on a stage that sets nothing", "FROM alpine:3.19 AS base\nRUN true\nFROM base\nRUN true\n", 3},
		{"the base stage is the default of an ARG", "ARG FLAVOUR=full\nFROM alpine:3.19 AS full\n" + all +
			"FROM alpine:3.19 AS slim\nFROM ${FLAVOUR}\nRUN true\n", 0},
		{"a default inside a default", "ARG FALLBACK=full\nFROM alpine:3.19 AS full\n" + all +
			"FROM alpine:3.19 AS slim\nRUN true\nFROM ${BASE:-${FALLBACK}}\nRUN true\n", 0},
		{"a word for an ARG that is not set", "FROM alpine:3.19 AS base\n" + all + "FROM alpine:3.19 AS base-debug\nRUN true\n" +
			"FROM base${DEBUG:+-debug}\nRUN true\n", 0},
		{"a word for an ARG the build sets", "FROM alpine:3.19 AS base\n" + all + "FROM alpine:3.19 AS base-arch\nRUN true\n" +
			"FROM base${TARGETARCH:+-arch}\nRUN true\n", 7},
		{"a heredoc that ends in an unusual word", "FROM alpine:3.19 AS base\n" + all + "FROM base\nCOPY <<'END:FILE' /f\nFROM alpine:3.19\nEND:FILE\n", 0},
		{"an ARG that has the text of another in quotes", "ARG BASE=alpine:3.19\nARG ABOUT=\"build BASE=full\"\nFROM alpine:3.19 AS full\n" + all + "FROM ${BASE}\nRUN true\n", 7},
		{"an ARG after an escaped quote", "ARG BASE=full\nARG ABOUT=foo\\\" BASE=slim\nFROM alpine:3.19 AS full\n" + all + "FROM alpine:3.19 AS slim\nRUN true\nFROM ${BASE}\nRUN true\n", 9},
		{"a backslash that escapes nothing", "# escape=`\nARG BASE=full\nARG DIR=C:\\ BASE=slim\nFROM alpine:3.19 AS full\n" + all + "FROM alpine:3.19 AS slim\nRUN true\nFROM ${BASE}\nRUN true\n", 10},
		{"an escape directive after a plain comment", "# owner=team\n# escape=`\nFROM alpine:3.19 AS \\\nbase\n" + all + "FROM base\nRUN true\n", 0},
		{"another character that continues a line", "# escape=`\nFROM alpine:3.19 AS `\nbase\n" + all + "FROM base\nRUN true\n", 0},
		{"a stage name over two lines", "FROM alpine:3.19 AS builder\n" + all + "FROM build\\\ner\nRUN true\n", 0},
		{"a base only the build names", "ARG BASE\nFROM alpine:3.19 AS builder\n" + all + "FROM ${BASE}\nRUN true\n", 6},
		{"a blank line inside a FROM", "FROM alpine:3.19 AS \\\n\nbase\n" + all + "FROM base\nRUN true\n", 0},
		{"an ending that need not be given", "ARG SUFFIX\nFROM alpine:3.19 AS alpine-tools\n" + all + "FROM alpine${SUFFIX}\nRUN true\n", 6},
		{"a word for an ARG that takes another one", "ARG SUFFIX\nARG FLAVOUR=$SUFFIX\nFROM alpine:3.19 AS base\nRUN true\nFROM alpine:3.19 AS base-debug\n" + all +
			"FROM base${FLAVOUR:+-debug}\nRUN true\n", 9},
		{"a heredoc that ends in a long word", "FROM alpine:3.19 AS base\n" + all + "FROM base\nCOPY <<" + strings.Repeat("E", 300) + " /f\nFROM alpine:3.19\n" + strings.Repeat("E", 300) + "\n", 0},
		{"a variant that most platforms have not", "FROM alpine:3.19 AS alpine-arm\n" + all + "FROM alpine${TARGETVARIANT:+-arm}\nRUN true\n", 5},
		{"a line that ends in two backslashes", "FROM alpine:3.19 AS build\n" + all + "RUN echo \\\\\nFROM alpine:3.19\nRUN true\n", 6},
		{"a suffix that nothing sets", "ARG SUFFIX=$UNSET\nFROM alpine:3.19 AS alpine-tools\n" + all + "FROM alpine${SUFFIX}\nRUN true\n", 6},
		{"a FROM over two lines", "FROM alpine:3.19 AS build\n" + all + "FR\\\nOM scratch\n", 5},
		{"a comment inside a FROM", "FROM alpine:3.19 AS \\\n# the tools\nbase\n" + all + "FROM base\nRUN true\n", 0},
		{"a brace that is never closed", "FROM alpine:3.19 AS build\n" + all + "FROM ${BASE\nRUN true\n", 5},
		{"a word with an unknown part", "FROM alpine:3.19 AS base-amd64\n" + all + "FROM alpine:3.19 AS tools\nRUN true\n" +
			"FROM ${BASE:-base-$TARGETARCH}\nRUN true\n", 0},
		{"a word that names an ARG", "ARG FALLBACK=full\nFROM alpine:3.19 AS full\n" + all +
			"FROM alpine:3.19 AS slim\nRUN true\nFROM ${BASE:-$FALLBACK}\nRUN true\n", 0},
		{"an ARG that is empty adds nothing", "ARG SUFFIX=\nFROM alpine:3.19 AS base\n" + all +
			"FROM alpine:3.19 AS base-debug\nRUN true\nFROM base${SUFFIX}\nRUN true\n", 0},
		{"the ARG names an image, not the stage before", "ARG BASE=alpine:3.19\nFROM golang:1.27 AS build\n" + all +
			"FROM $BASE\nRUN true\n", 6},
		{"the build chooses among stages that set them", "FROM alpine:3.19 AS base-amd64\n" + all + "FROM alpine:3.19 AS base-arm64\n" + all +
			"FROM base-${TARGETARCH}\nRUN true\n", 0},
		{"a variable that fits no stage", "FROM golang:1.27 AS build\n" + all + "FROM base-${TARGETARCH}\nRUN true\n", 5},
		{"one of the stages the build chooses among lacks them", "FROM alpine:3.19 AS base-amd64\n" + all + "FROM alpine:3.19 AS base-arm64\nRUN true\n" +
			"FROM base-${TARGETARCH}\nRUN true\n", 7},
		{"more stages to choose from than nox tells apart", manyBases(17, all) + "FROM base-${N}\nRUN true\n", 69},
		{"an ARG made of another", "ARG FLAVOUR=full\nARG BASE=$FLAVOUR\nFROM alpine:3.19 AS full\n" + all +
			"FROM alpine:3.19 AS slim\nFROM ${BASE:-slim}\nRUN true\n", 0},
		{"a word for an ARG that is set", "ARG BASE=full\nFROM alpine:3.19 AS full\n" + all + "FROM alpine:3.19 AS slim\nFROM ${BASE:+slim}\nRUN true\n", 7},
		{"a name that is no text", "FROM alpine:3.19 AS a\n" + all + "FROM $BASE\xff\nRUN true\n", 0},
		{"a heredoc whose word is partly in quotes", "FROM alpine:3.19 AS base\n" + all + "FROM base\nCOPY <<'END'FILE /f\nFROM alpine:3.19\nENDFILE\n", 0},
		{"a heredoc behind ONBUILD", "FROM alpine:3.19 AS base\n" + all + "FROM base\nONBUILD RUN\t<<EOF\nFROM alpine:3.19\nEOF\n", 0},
		{"a tab before a heredoc", "FROM alpine:3.19\nCOPY\t<<EOF /file\n" + all + "EOF\n", 1},
		{"a heredoc in quotes is text", "FROM alpine:3.19 AS build\n" + all + "RUN echo 'example <<EOF'\nFROM scratch\nCOPY <<EOF /file\nx\nEOF\n", 6},
		{"a comment is no instruction", "FROM alpine:3.19\n# USER 1000\n# HEALTHCHECK CMD true\n# LABEL maintainer=team\n", 1},
		{"a heredoc's FROM starts no stage", "FROM alpine:3.19\nRUN <<EOF psql\nSELECT 1\nFROM users;\nEOF\n" + all, 0},
		{"a heredoc's lines are no instructions", "FROM alpine:3.19\nCOPY <<-'EOF' /Dockerfile.child\n" + all + "\tEOF\nRUN true\n", 1},
		{"what looks like a heredoc and never ends hides nothing", "FROM alpine:3.19\nRUN echo <<EOF\n" + all, 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := scanDockerfile(t, tt.dockerfile)
			for _, id := range finalStageRules {
				lines := got[id]
				if tt.want == 0 && len(lines) != 0 {
					t.Errorf("%s at %v, want none", id, lines)
				}
				if tt.want != 0 && (len(lines) != 1 || lines[0] != tt.want) {
					t.Errorf("%s at %v, want line %d", id, lines, tt.want)
				}
			}
		})
	}
}

func finalStageFinding(t *testing.T, dockerfile, id string) findings.Finding {
	t.Helper()
	got, err := NewAnalyzer().ScanFile("Dockerfile", []byte(dockerfile))
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range got {
		if f.RuleID == id {
			return f
		}
	}
	t.Fatalf("no %s in\n%s", id, dockerfile)
	return findings.Finding{}
}

// A change to the build stage leaves the fingerprint alone, and an entry
// written when the finding was anchored at the first FROM still matches.
func TestTheBuildStageDoesNotChangeTheFingerprint(t *testing.T) {
	for _, id := range finalStageRules {
		plain := finalStageFinding(t, "FROM golang:1.27 AS build\nRUN true\n"+finalOnDistroless, id)
		platform := finalStageFinding(t, "FROM --platform=$BUILDPLATFORM golang:1.27 AS build\nRUN true\n"+finalOnDistroless, id)
		if plain.Fingerprint != platform.Fingerprint {
			t.Errorf("%s: the build stage's --platform changed the fingerprint", id)
		}
		// What 1.75.2 computed for the build stage of the second file.
		old := findings.ComputeFingerprint(id, findings.Location{FilePath: "Dockerfile", StartLine: 1}, "FROM -")
		if !platform.MatchesFingerprint(old) {
			t.Errorf("%s: an entry with the former fingerprint no longer matches: %v", id, platform.AliasFingerprints)
		}
	}
}

// Where nothing was reported before, there is no former entry to honour.
func TestANewFinalStageFindingHasNoFormerIdentity(t *testing.T) {
	f := finalStageFinding(t, "FROM golang:1.27 AS build\nUSER 1000\n"+finalOnDistroless, "IAC-122")
	if len(f.AliasFingerprints) != 0 {
		t.Errorf("AliasFingerprints = %v, want none", f.AliasFingerprints)
	}
}

// A small file must not take long, nor grow without end.
func TestASmallDockerfileStaysSmall(t *testing.T) {
	var stages, args strings.Builder
	args.WriteString("ARG A0=x\n")
	for i := range 2000 {
		fmt.Fprintf(&stages, "FROM alpine:3.19 AS s%d\n", i)
		if i > 0 && i < 60 {
			fmt.Fprintf(&args, "ARG A%d=${A%d}${A%d}\n", i, i-1, i-1)
		}
	}
	var row strings.Builder
	row.WriteString("FROM alpine:3.19 AS r0\nUSER 1000\n")
	for i := 1; i < 20000; i++ {
		fmt.Fprintf(&row, "FROM r%d AS r%d\n", i-1, i)
	}
	if texts := finalImageTexts([]byte(row.String())); len(texts) != 1 || !strings.Contains(string(texts[0]), "\nUSER 1000\n") {
		t.Error("the USER of the first stage is not inherited along the row")
	}
	if n := len(finalImageTexts([]byte(stages.String() + "FROM ${BASE}\n"))); n > maxImages {
		t.Errorf("%d images told apart, want at most %d", n, maxImages)
	}
	var full strings.Builder
	for i := range maxImages {
		fmt.Fprintf(&full, "FROM alpine:3.19 AS base-%d\nUSER 1000\n", i)
	}
	if n := len(finalImageTexts([]byte(full.String() + "FROM base-${TARGETARCH}\n"))); n != maxImages {
		t.Errorf("%d images told apart, want all %d", n, maxImages)
	}
	if n := len(finalImageTexts([]byte(args.String() + "FROM alpine:3.19 AS a\nFROM ${A59}\n"))); n != 1 {
		t.Errorf("%d images, want 1", n)
	}
	h := heredocLines{raw: strings.Split(strings.Repeat("RUN <<EOF\n", 1000), "\n")}
	if h.end("RUN <<EOF", 0) != 0 || len(h.at["EOF"]) != 0 || h.at == nil {
		t.Error("an opening without an end should be answered from the index")
	}
}
