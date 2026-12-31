package engine

import (
	"strings"
	"testing"

	"github.com/nox-hq/nox/core/lexctx"
	"github.com/nox-hq/nox/core/taint"
)

func TestLogFlowWithMixedSources(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		want       bool
	}{
		{"request alone", `const msg = req.body.text; console.log(msg);`, true},
		{"operator alone", `const msg = process.env.LABEL; console.log(msg);`, false},
		{"operator before request", `const a = process.env.LABEL; const z = req.body.text; const msg = a + z; console.log(msg);`, true},
		{"copied message", `const a = process.env.LABEL; const z = req.body.text; const msg = a + z; const copy = msg; console.log(copy);`, true},
		{"request before operator", `const a = req.body.text; const z = process.env.LABEL; const msg = a + z; console.log(msg);`, true},
		{"request cleaned", `const a = process.env.LABEL; const z = JSON.stringify(req.body.text); const msg = a + z; console.log(msg);`, false},
		{"operator used to choose", `const a = process.env.LABEL; const z = req.body.text; const msg = a + table.find(z); console.log(msg);`, false},
		{"request passed to unknown helper", `const a = process.argv; const z = req.body.text; const msg = combine(z); console.log(msg);`, true},
		{"unknown result with two inputs keeps baseline", `const a = process.argv; const z = req.body.text; const msg = combine(a, z); console.log(msg);`, false},
		{"unknown result with a mixed input keeps baseline", `const a = process.env.LABEL; const z = req.body.text; const msg = a + z; const copy = combine(msg); console.log(copy);`, false},
		{"unknown result at the log keeps baseline", `const a = process.env.LABEL; const z = req.body.text; const msg = a + z; console.log(combine(msg));`, false},
		{"still clean after copying", `const a = process.env.LABEL; const z = req.body.text; const msg = JSON.stringify(a + z); const copy = msg; console.log(copy);`, false},
		{"encoded text sorts before environment", `const label = process.env.A;
const clean = JSON.stringify(label + req.body.text);
const z = process.env.B;
const msg = clean + z;
console.log(msg);`, false},
		{"encoded text sorts after environment", `const label = process.env.A;
const clean = JSON.stringify(label + req.body.text);
const a = process.env.B;
const msg = clean + a;
console.log(msg);`, false},
		{"conditional request assignment", `
let msg = process.env.LABEL;
if (ready) {
  msg = req.body.text;
}
console.log(msg);
`, true},
		{"conditional cleaned assignment", `
let msg = process.env.LABEL;
if (ready) {
  msg = JSON.stringify(req.body.text);
}
console.log(msg);
`, false},
		{"helper parameter beside operator", `
function logText(text) {
  const a = process.env.LABEL;
  const message = a + text;
  console.log(message);
}
logText(req.body.text);
`, true},
		{"passed to a helper", `
function logText(text) {
  console.log(text);
}
const a = process.env.LABEL;
const z = req.body.text;
logText(a + z);
`, true},
		{"returned from a helper", `
function makeMessage(text) {
  const a = process.env.LABEL;
  const message = a + text;
  return message;
}
const message = makeMessage(req.body.text);
console.log(message);
`, true},
		{"mixed message handed on by a helper", `
function identity(value) {
  return value;
}
const a = process.env.LABEL;
const z = req.body.text;
const message = a + z;
const copy = identity(message);
console.log(copy);
`, true},
		{"mixed message returned by a getter", `
function makeMessage() {
  const a = process.env.LABEL;
  const z = req.body.text;
  const message = a + z;
  return message;
}
const message = makeMessage();
console.log(message);
`, true},
		{"helper argument that is an unknown result keeps baseline", `
function identity(value) {
  return value;
}
const a = process.env.LABEL;
const z = req.body.text;
const message = a + z;
const copy = identity(combine(message));
console.log(copy);
`, false},
		{"helper returning an unknown result keeps baseline", `
function format(value) {
  const message = combine(value);
  return message;
}
const a = process.env.LABEL;
const z = req.body.text;
const message = a + z;
const copy = format(message);
console.log(copy);
`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			units := ExtractUnits("route.js", lexctx.LangJavaScript, []byte(tc.body))
			var logs []taint.Flow
			for _, flow := range NewStructuralEngine(nil).AnalyzeFile(units) {
				if flow.Sink.RuleID == "TAINT-013" {
					logs = append(logs, flow)
				}
			}
			if (len(logs) != 0) != tc.want {
				t.Fatalf("got %v, want a log flow: %v", logs, tc.want)
			}
			for _, flow := range logs {
				if flow.Source.Kind != taint.SourceHTTPBody {
					t.Errorf("source = %v, want request body", flow.Source)
				}
			}
		})
	}
}

func TestLogFlowWithMixedSourcesUsesRawInput(t *testing.T) {
	const script = `const label = process.env.A;
const clean = JSON.stringify(label + req.body.text);
const raw = req.body.other;
const msg = clean + raw;
console.log(msg);`
	units := ExtractUnits("route.js", lexctx.LangJavaScript, []byte(script))
	for _, flow := range NewStructuralEngine(nil).AnalyzeFile(units) {
		if flow.Sink.RuleID == "TAINT-013" {
			if flow.Source.Kind != taint.SourceHTTPBody || flow.SourceLine != 3 {
				t.Fatalf("got origin %v on line %d, want the raw request on line 3", flow.Source, flow.SourceLine)
			}
			return
		}
	}
	t.Fatal("missing log flow from the raw request")
}

func TestLogFlowWithSeparateHelperResults(t *testing.T) {
	const script = `
function first(value) {
  return value;
}
function second(value) {
  return value;
}
const a = LABEL;
const z = TEXT;
const msg = MESSAGE;
console.log(msg);
`
	const combined = "combine(first(a), second(z))"
	for _, tc := range []struct {
		name, label, content, message string
		want                          bool
	}{
		{"fixed label", "'status'", "req.body.text", combined, true},
		{"separate helper results with environment label keep baseline", "process.env.LABEL", "req.body.text", combined, false},
		{"separate helper results with cleaned environment label keep baseline", "JSON.stringify(process.env.LABEL)", "req.body.text", combined, false},
		{"cleaned request text", "process.env.LABEL", "JSON.stringify(req.body.text)", combined, false},
		{"cleaned result", "process.env.LABEL", "req.body.text", "JSON.stringify(" + combined + ")", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			source := strings.NewReplacer("LABEL", tc.label, "TEXT", tc.content, "MESSAGE", tc.message).Replace(script)
			units := ExtractUnits("route.js", lexctx.LangJavaScript, []byte(source))
			flows := NewStructuralEngine(nil).AnalyzeFile(units)
			logged := false
			for _, flow := range flows {
				if flow.Sink.RuleID == "TAINT-013" {
					logged = true
					if flow.Source.Kind != taint.SourceHTTPBody {
						t.Errorf("source = %v, want request body", flow.Source)
					}
				}
			}
			if logged != tc.want {
				t.Fatalf("got %v, want a log flow: %v", flows, tc.want)
			}
		})
	}
}
