package deps

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/nox-hq/nox-core/degrade"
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
		"unclosed heredoc":  "FROM " + alpinePinned + "\nRUN <<EOF\nFROM redis:7\n",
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
			steps := packageSteps(b, "")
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

func imageNames(t *testing.T, df string) []string {
	t.Helper()
	pkgs, err := ParseDockerfile([]byte(df))
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, p := range pkgs {
		names = append(names, p.Name)
	}
	if lines := dockerfileFromLines([]byte(df)); len(lines) != len(pkgs) {
		t.Fatalf("FROM lines %v for images %v", lines, names)
	}
	if b := buildOnlyStages([]byte(df)); len(b) != len(pkgs) {
		t.Fatalf("build-only %q for images %v", b, names)
	}
	return names
}

// What is not a heredoc must not swallow the rest of the file: a later FROM
// is still read (#1355 review).
func TestWhatIsNotAHeredocKeepsTheRestOfTheFile(t *testing.T) {
	head := "FROM " + alpinePinned + "\n"
	for name, df := range map[string]string{
		"here-string":                  head + "RUN cat <<< \"x\"\nFROM redis:7\n",
		"here-string checksum":         head + "RUN echo ok && sha256sum -c <<< \"abc  /f\"\nFROM redis:7\n",
		"shift in a quoted script":     head + "RUN python3 -c \"print(1<<x)\"\nFROM redis:7\n",
		"shift in arithmetic":          head + "RUN echo $((1<<x))\nFROM redis:7\n",
		"shift in single quotes":       head + "RUN python3 -c 'print(1 <<EOF)'\nFROM redis:7\n",
		"unterminated heredoc":         head + "RUN <<EOF\necho one\nFROM redis:7\n",
		"heredoc text inside quotes":   head + "RUN bash -c \"cat <<EOF > /x\"\nFROM redis:7\nEOF\n",
		"here-string of a word":        head + "RUN cat <<<EOF\nFROM redis:7\n<EOF\n",
		"heredoc with no delimiter":    head + "RUN cat <<\nFROM redis:7\n",
		"three angle brackets, quoted": head + "RUN cat <<<'EOF'\nFROM redis:7\nEOF\n",
	} {
		t.Run(name, func(t *testing.T) {
			if got := imageNames(t, df); len(got) != 2 || got[1] != "redis" {
				t.Fatalf("images = %v, want alpine and redis", got)
			}
		})
	}
}

// Docker's documented form names files with dots: COPY <<a.txt <<b.txt /d/.
func TestDottedHeredocDelimiters(t *testing.T) {
	df := "FROM " + alpinePinned + "\nCOPY <<a.txt <<\"b.txt\" /d/\nhello\nFROM x\na.txt\nFROM y\nb.txt\nFROM redis:7\n"
	if got := imageNames(t, df); len(got) != 2 || got[1] != "redis" {
		t.Fatalf("images = %v, want alpine and redis", got)
	}
	dotted := "FROM " + alpinePinned + "\nCOPY <<a.txt /d/a.txt\nFROM x\na.txt\nFROM redis:7\n"
	if got := imageNames(t, dotted); len(got) != 2 || got[1] != "redis" {
		t.Fatalf("images = %v, want alpine and redis (<<a.txt is a heredoc)", got)
	}
	fd := "FROM " + alpinePinned + "\nRUN cat 0<<EOF\nFROM x\nEOF\nFROM redis:7\n"
	if got := imageNames(t, fd); len(got) != 2 || got[1] != "redis" {
		t.Fatalf("images = %v, want alpine and redis (0<<EOF is a heredoc)", got)
	}
}

// An unterminated heredoc consumes nothing, and the scan says it could not
// tell where the heredoc ends.
func TestAnUnterminatedHeredocIsADegradation(t *testing.T) {
	df := "FROM " + alpinePinned + "\nRUN <<EOF\necho one\nFROM redis:7\n"
	dir := t.TempDir()
	p := filepath.Join(dir, "Dockerfile")
	if err := os.WriteFile(p, []byte(df), 0o600); err != nil {
		t.Fatal(err)
	}
	deg := &degrade.Degradations{}
	if _, _, err := NewAnalyzer(WithOSVDisabled(), WithDegradations(deg)).ScanArtifacts(context.Background(), []discovery.Artifact{
		{Path: "Dockerfile", AbsPath: p, Type: discovery.Container, Size: int64(len(df))},
	}); err != nil {
		t.Fatal(err)
	}
	if !degradationMentions(deg, "Dockerfile", "heredoc", "EOF", "line 2") {
		t.Errorf("no degradation for the unterminated heredoc: %+v", deg.Items())
	}
	ok := &degrade.Degradations{}
	q := filepath.Join(dir, "Dockerfile.ok")
	if err := os.WriteFile(q, []byte(heredocIssueExample), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := NewAnalyzer(WithOSVDisabled(), WithDegradations(ok)).ScanArtifacts(context.Background(), []discovery.Artifact{
		{Path: "Dockerfile.ok", AbsPath: q, Type: discovery.Container, Size: int64(len(heredocIssueExample))},
	}); err != nil {
		t.Fatal(err)
	}
	if degradationMentions(ok, "heredoc") {
		t.Errorf("a terminated heredoc was reported: %+v", ok.Items())
	}
}

// The escape parser directive changes the continuation character: with
// escape=` a Windows path ending in a backslash does not continue, and a
// backtick does.
func TestEscapeDirective(t *testing.T) {
	df := "# escape=`\nFROM mcr.microsoft.com/windows/servercore:ltsc2022\nWORKDIR C:\\app\\\nFROM redis:7\nRUN echo a `\n    FROM folded\n"
	if got := imageNames(t, df); len(got) != 2 || got[1] != "redis" {
		t.Fatalf("images = %v, want servercore and redis", got)
	}
	if got := dockerfileFromLines([]byte(df)); len(got) != 2 || got[0] != 2 || got[1] != 4 {
		t.Errorf("FROM lines = %v, want [2 4]", got)
	}
	if got := imageNames(t, "FROM redis:7\nCOPY <<'END'FILE /f\nFROM alpine:3.19\nENDFILE\n"); len(got) != 1 {
		t.Errorf("images = %v, want redis only: a heredoc's word can be partly in quotes", got)
	}
	if got := imageNames(t, "FROM redis:7\nENV EXAMPLE <<'#'END\nFROM alpine:3.19\n#END\n"); len(got) != 2 {
		t.Errorf("images = %v, want two: ENV opens no heredoc", got)
	}
	if got := imageNames(t, "FROM redis:7\nONBUILD RUN <<END\nFROM alpine:3.19\nEND\n"); len(got) != 1 {
		t.Errorf("images = %v, want redis only: ONBUILD RUN opens one", got)
	}
	if got := imageNames(t, "FROM redis:7\nONBUILD \\\n  RUN <<END\nFROM alpine:3.19\nEND\n"); len(got) != 1 {
		t.Errorf("images = %v, want redis only: RUN stands on the next line", got)
	}
	for _, run := range []string{"RUN echo 'fo\\\no <<#END more'", "RUN echo 'foo \\\n <<#END more'"} {
		if got := imageNames(t, "FROM redis:7\n"+run+"\nFROM alpine:3.19\n#END\n"); len(got) != 2 {
			t.Errorf("images = %v, want two: the << stands in quotes that began a line before", got)
		}
	}
	// Two at the end are one written out, and the line ends there.
	if got := imageNames(t, "FROM redis:7\nRUN echo \\\\\nFROM alpine:3.19\n"); len(got) != 2 || got[1] != "alpine" {
		t.Errorf("images = %v, want redis and alpine", got)
	}
	if got := imageNames(t, "FROM redis:7\nRUN echo \\\nFROM alpine:3.19\n"); len(got) != 1 {
		t.Errorf("images = %v, want redis only", got)
	}
	// Not a directive once an instruction, a comment or a blank line came first.
	late := "FROM redis:7\n# escape=`\nWORKDIR C:\\app\\\nFROM folded\n"
	if got := imageNames(t, late); len(got) != 1 {
		t.Errorf("images = %v, want redis only: a late escape= is a comment", got)
	}
}

// A word that goes over lines is one word, what follows it keeps its own line, and many
// lines of one word are put together once.
func TestAWordOverLines(t *testing.T) {
	ins, _ := readDockerfileInstructions([]byte("RUN echo foo\\\nbar && apk add x\\\n y\n"))
	want := []shellSeg{{line: 1, text: "echo foobar"}, {line: 2, text: " && apk add x"}, {line: 3, text: "y"}}
	if len(ins) != 1 || len(ins[0].segs) != len(want) {
		t.Fatalf("read %+v", ins)
	}
	for i, w := range want {
		if got := ins[0].segs[i]; got.line != w.line || got.text != w.text {
			t.Errorf("part %d is %+v, want %+v", i, got, w)
		}
	}
	const n = 200_000
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	ins, _ = readDockerfileInstructions([]byte("RUN x\\\n" + strings.Repeat("x\\\n", n) + "x\n"))
	if len(ins) != 1 || len(ins[0].segs) != 1 || len(ins[0].segs[0].text) != n+2 {
		t.Errorf("not one word: %d parts", len(ins[0].segs))
	}
	runtime.ReadMemStats(&after)
	if copied := after.TotalAlloc - before.TotalAlloc; copied > 1<<30 { // joined again for each line, it is 40 GB
		t.Errorf("%d MB written for a text of %d lines", copied>>20, n)
	}
}
