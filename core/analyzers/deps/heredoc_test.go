package deps

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nox-hq/nox/core/discovery"
)

// A heredoc body is not an instruction: a line in it that reads like
// `FROM users` is SQL, a script or a config, not a base image (#1326).

const alpinePinned = "alpine:3.21@sha256:a8560b36e8b8210634f77d9f7f9efd7ffa463e380b75e2e74aff4511df3ef88c"

const heredocIssueExample = "FROM " + alpinePinned + "\nCOPY <<SQL /init.sql\nSELECT *\nFROM users\nSQL\nUSER 1000\n"

func TestAHeredocFROMIsNotAnImage(t *testing.T) {
	pkgs, err := ParseDockerfile([]byte(heredocIssueExample))
	if err != nil {
		t.Fatal(err)
	}
	if len(pkgs) != 1 || pkgs[0].Name != "alpine:3.21" {
		t.Fatalf("images = %+v, want only alpine", pkgs)
	}

	dir := t.TempDir()
	p := filepath.Join(dir, "Dockerfile")
	if err := os.WriteFile(p, []byte(heredocIssueExample), 0o600); err != nil {
		t.Fatal(err)
	}
	_, fs, err := NewAnalyzer(WithOSVDisabled()).ScanArtifacts(context.Background(), []discovery.Artifact{
		{Path: "Dockerfile", AbsPath: p, Type: discovery.Container, Size: int64(len(heredocIssueExample))},
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range fs.Findings() {
		if f.RuleID == "CONT-002" || f.RuleID == "CONT-001" {
			t.Errorf("%s at line %d: %s", f.RuleID, f.Location.StartLine, f.Message)
		}
	}
}

// heredocStages has heredocs of every delimiter form between two real
// stages, each with a body line that reads like a FROM, and a continued RUN
// whose next line does.
const heredocStages = `FROM golang:1.27@sha256:aaaa AS build
RUN <<EOF
go build -o /app
FROM evil:latest
EOF
COPY <<-"SQL" /init.sql
	FROM users AS u
	SQL
RUN cat <<'EOT' > /etc/motd && \
    echo done
FROM nobody
EOT
RUN echo building \
  FROM continued
FROM gcr.io/distroless/static@sha256:bbbb
COPY --from=build /app /app
`

func TestHeredocsBetweenStagesLeaveTheStages(t *testing.T) {
	pkgs, err := ParseDockerfile([]byte(heredocStages))
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, p := range pkgs {
		names = append(names, p.Name)
	}
	if strings.Join(names, ",") != "golang:1.27,gcr.io/distroless/static" {
		t.Fatalf("images = %v, want golang and distroless", names)
	}
	if got := dockerfileFromLines([]byte(heredocStages)); len(got) != 2 || got[0] != 1 || got[1] != 15 {
		t.Errorf("FROM lines = %v, want [1 15]", got)
	}
	if got := buildOnlyStages([]byte(heredocStages)); len(got) != 2 || got[0] != "build" || got[1] != "" {
		t.Errorf("build-only stages = %q, want [build \"\"]", got)
	}
}

// The walks are index-aligned: images[i], fromLines[i], buildOnly[i] and
// packageSteps[i] are one stage. They agree on every Dockerfile here, and
// each FROM line is a FROM instruction.
func TestDockerfileWalksAgreeWithHeredocs(t *testing.T) {
	for name, df := range map[string]string{
		"heredoc stages":    heredocStages,
		"issue example":     heredocIssueExample,
		"unclosed heredoc":  "FROM " + alpinePinned + "\nRUN <<EOF\nFROM x\n",
		"two heredocs":      "FROM " + alpinePinned + "\nRUN <<A <<B\nFROM a\nA\nFROM b\nB\nFROM redis:7\n",
		"multi-stage plain": multiStageDockerfile,
	} {
		t.Run(name, func(t *testing.T) {
			b := []byte(df)
			pkgs, err := ParseDockerfile(b)
			if err != nil {
				t.Fatal(err)
			}
			lines := dockerfileFromLines(b)
			build := buildOnlyStages(b)
			steps := packageSteps(b)
			if len(lines) != len(pkgs) || len(build) != len(pkgs) || len(steps) != len(pkgs) {
				t.Fatalf("images %d, FROM lines %d, build-only %d, step sets %d", len(pkgs), len(lines), len(build), len(steps))
			}
			src := strings.Split(df, "\n")
			for i, l := range lines {
				if !strings.HasPrefix(strings.ToUpper(strings.TrimSpace(src[l-1])), "FROM ") {
					t.Errorf("FROM line %d of image %s is %q", l, pkgs[i].Name, src[l-1])
				}
			}
		})
	}
}

func TestTwoHeredocsOnOneLine(t *testing.T) {
	pkgs, _ := ParseDockerfile([]byte("FROM " + alpinePinned + "\nRUN <<A <<B\nFROM a\nA\nFROM b\nB\nFROM redis:7\n"))
	if len(pkgs) != 2 || pkgs[1].Name != "redis" {
		t.Fatalf("images = %+v, want alpine and redis", pkgs)
	}
}

// A reference with no name (a bare digest) is not a component, in every walk.
func TestANamelessReferenceIsNotAnImage(t *testing.T) {
	df := []byte("FROM @sha256:aaaa\nRUN true\nFROM redis:7\n")
	pkgs, _ := ParseDockerfile(df)
	if len(pkgs) != 1 || pkgs[0].Name != "redis" {
		t.Fatalf("images = %+v, want only redis", pkgs)
	}
	if got := dockerfileFromLines(df); len(got) != 1 || got[0] != 3 {
		t.Errorf("FROM lines = %v, want [3]", got)
	}
}
