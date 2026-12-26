package engine

import (
	"testing"

	"github.com/nox-hq/nox/core/lexctx"
	"github.com/nox-hq/nox/core/taint"
)

func rustFlows(t *testing.T, src string) []taint.Flow {
	t.Helper()
	eng := NewStructuralEngine(nil)
	return eng.AnalyzeFile(ExtractUnits("t.rs", lexctx.LangRust, []byte(src)))
}

// The issue's program (#1106): a CLI with no request input. Nothing here is
// an HTTP source, and `Command::new("git")` is not a tainted executable.
func TestRust1106_FilesystemPathIsNotAnHTTPSource(t *testing.T) {
	src := `use std::path::Path;
use std::process::Command;

fn status(root: &Path) -> std::io::Result<std::process::Output> {
    Command::new("git").arg("-C").arg(root).args(["status", "--short"]).output()
}

fn main() {
    let root = std::env::current_dir().unwrap();
    let _ = status(&root).unwrap();
}
`
	for _, f := range rustFlows(t, src) {
		t.Errorf("unexpected flow: %s %s via %s from %s", f.Sink.RuleID, f.Sink.Call, f.SourceVar, f.Source.Kind)
	}
}

func TestRustCommandClasses(t *testing.T) {
	handler := func(body string) string {
		return "use axum::extract::Query;\nuse std::process::Command;\n\n" +
			"fn run(Query(user): Query<Params>) {\n" + body + "\n}\n"
	}
	cases := []struct {
		name     string
		src      string
		wantRule string // "" = no flow
		wantCWE  string
	}{
		{"tainted executable", handler(`    Command::new(user).output();`), "TAINT-002", "CWE-78"},
		{"shell -c chain", handler(`    Command::new("sh").arg("-c").arg(user).output();`), "TAINT-002", "CWE-78"},
		{"shell -c args vector", handler(`    Command::new("bash").args(["-c", user]).output();`), "TAINT-002", "CWE-78"},
		{"shell by absolute path", handler(`    Command::new("/bin/sh").arg("-c").arg(user).output();`), "TAINT-002", "CWE-78"},
		{"shell held in a binding", handler("    let mut c = Command::new(\"sh\");\n    c.arg(\"-c\");\n    c.arg(user);\n    c.output();"), "TAINT-002", "CWE-78"},
		{"literal program, no separator", handler(`    Command::new("git").arg(user).output();`), "TAINT-012", "CWE-88"},
		{"literal program, args vector", handler(`    Command::new("git").args(["log", user]).output();`), "TAINT-012", "CWE-88"},
		{"binding, no separator", handler("    let mut c = Command::new(\"git\");\n    c.arg(user);\n    c.output();"), "TAINT-012", "CWE-88"},
		{"separator after the value", handler(`    Command::new("git").arg(user).arg("--").output();`), "TAINT-012", "CWE-88"},
		{"separator first", handler(`    Command::new("git").arg("--").arg(user).output();`), "", ""},
		{"separator in the args vector", handler(`    Command::new("git").args(["log", "--", user]).output();`), "", ""},
		{"separator in a binding", handler("    let mut c = Command::new(\"git\");\n    c.arg(\"--\");\n    c.arg(user);\n    c.output();"), "", ""},
		{"value before the separator in the vector", handler(`    Command::new("git").args([user, "--", "x"]).output();`), "TAINT-012", "CWE-88"},
		{"shell is not rescued by a separator", handler(`    Command::new("sh").arg("--").arg("-c").arg(user).output();`), "TAINT-002", "CWE-78"},
		{"shell, builder written one call per line", handler("    Command::new(\"sh\")\n        .arg(\"-c\") // run it\n        .arg(user)\n        .output();"), "TAINT-002", "CWE-78"},
		{"git, builder written one call per line", handler("    Command::new(\"git\")\n        .arg(\"log\")\n        .arg(user)\n        .output();"), "TAINT-012", "CWE-88"},
		{"git with separator, one call per line", handler("    Command::new(\"git\")\n        .arg(\"log\")\n        .arg(\"--\")\n        .arg(user)\n        .output();"), "", ""},
		{"literals only", handler(`    Command::new("git").arg("-C").arg(".").output();`), "", ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			flows := rustFlows(t, c.src)
			if c.wantRule == "" {
				for _, f := range flows {
					t.Errorf("unexpected flow %s via %s (%s)", f.Sink.RuleID, f.SourceVar, f.Sink.Call)
				}
				return
			}
			if len(flows) == 0 {
				t.Fatalf("no flow, want %s", c.wantRule)
			}
			for _, f := range flows {
				if f.Sink.RuleID != c.wantRule || f.Sink.CWE != c.wantCWE {
					t.Errorf("flow %s %s via %s, want %s %s", f.Sink.RuleID, f.Sink.CWE, f.SourceVar, c.wantRule, c.wantCWE)
				}
				if f.Source.Kind != taint.SourceHTTPQuery {
					t.Errorf("source kind %s, want http_query for a Query extractor", f.Source.Kind)
				}
			}
		})
	}
}

// Local-operator inputs reach the same sinks as in Python (`sys.argv`) and Go
// (`os.Args`): labelled argv/env, not http_*.
func TestRustArgvAndEnvKeepTheirOrigin(t *testing.T) {
	cases := []struct {
		name string
		body string
		kind taint.SourceKind
		rule string
	}{
		{"argv to executable", "    let p = std::env::args().nth(1).unwrap();\n    Command::new(p).output();", taint.SourceArgv, "TAINT-002"},
		{"env to executable", "    let p = std::env::var(\"TOOL\").unwrap();\n    Command::new(p).output();", taint.SourceEnv, "TAINT-002"},
		{"argv to a shell -c", "    let p = std::env::args().nth(1).unwrap();\n    Command::new(\"sh\").arg(\"-c\").arg(p).output();", taint.SourceArgv, "TAINT-002"},
		{"argv to git, no separator", "    let p = std::env::args().nth(1).unwrap();\n    Command::new(\"git\").arg(p).output();", taint.SourceArgv, "TAINT-012"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			flows := rustFlows(t, "use std::process::Command;\nfn main() {\n"+c.body+"\n}\n")
			if len(flows) == 0 {
				t.Fatalf("no flow")
			}
			for _, f := range flows {
				if f.Source.Kind != c.kind || f.Sink.RuleID != c.rule {
					t.Errorf("got %s from %s, want %s from %s", f.Sink.RuleID, f.Source.Kind, c.rule, c.kind)
				}
			}
		})
	}
}

// TestRust1466StdPathIsNotARequestValue is the issue's program: a CLI with
// no server, no framework and no request type. `program: &Path` is
// std::path::Path and `Path::new(...)` builds a fixed filesystem path, so
// neither is an HTTP source, and no flow may be reported.
func TestRust1466StdPathIsNotARequestValue(t *testing.T) {
	src := `use std::path::Path;
use std::process::Command;

fn token_from(program: &Path) -> Vec<u8> {
    Command::new(program)
        .args(["auth", "print-access-token"])
        .output()
        .map(|output| output.stdout)
        .unwrap_or_default()
}

fn stop(root: &str) {
    let _ = Command::new(Path::new(root).join("System32").join("taskkill.exe")).status();
}

fn main() {
    println!("{}", token_from(Path::new("/usr/bin/gcloud")).len());
    stop("C:\\Windows");
}
`
	for _, f := range rustFlows(t, src) {
		t.Errorf("unexpected flow: %s %s via %s from %s", f.Sink.RuleID, f.Sink.Call, f.SourceVar, f.Source.Kind)
	}
}

// TestRust1466RealExtractorStillReachesCommand: a real web-framework
// extractor reaching Command::new is still reported, in both the named and
// destructured forms, including the `Path(id): Path<String>` form.
func TestRust1466RealExtractorStillReachesCommand(t *testing.T) {
	cases := []struct {
		name string
		src  string
	}{
		{"axum Path destructured", "async fn h(Path(id): Path<String>) {\n    Command::new(id).output();\n}\n"},
		{"axum Path named", "async fn h(p: Path<String>) {\n    Command::new(p).output();\n}\n"},
		{"actix web::Path", "async fn h(p: web::Path<String>) {\n    Command::new(p).output();\n}\n"},
		{"axum Query destructured", "async fn h(Query(q): Query<Params>) {\n    Command::new(q).output();\n}\n"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			flows := rustFlows(t, tc.src)
			if len(flows) == 0 {
				t.Fatalf("no flow, want TAINT-002 from %s", tc.name)
			}
			for _, f := range flows {
				if f.Sink.RuleID != "TAINT-002" {
					t.Errorf("flow %s via %s, want TAINT-002", f.Sink.RuleID, f.SourceVar)
				}
			}
		})
	}
}
