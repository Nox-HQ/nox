package taintflow

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/nox-hq/nox/core/discovery"
)

const (
	pyLogs = "import logging\nfrom flask import request\n\nlogger = logging.getLogger(__name__)\n\n\ndef h():\n    q = request.args.get(\"q\")\n"
	jsLogs = "const logger = pino();\napp.get('/', (req, res) => {\n  const q = req.query.q;\n"
	jvLogs = "class A {\n  private static final Logger log = LoggerFactory.getLogger(A.class);\n  void h(HttpServletRequest request) {\n    String q = request.getParameter(\"q\");\n"
)

// logLines returns the lines on which TAINT-013 is reported.
func logLines(t *testing.T, name, src string, enable ...string) []int {
	t.Helper()
	a := NewAnalyzer()
	a.EnableOptIn(enable)
	fs, err := a.ScanArtifacts(context.Background(), []discovery.Artifact{writeArtifact(t, t.TempDir(), name, src)})
	if err != nil {
		t.Fatal(err)
	}
	var lines []int
	for _, f := range fs.Findings() {
		if f.RuleID == "TAINT-013" {
			lines = append(lines, f.Location.StartLine)
		}
	}
	slices.Sort(lines)
	return lines
}

// Lines at debug and trace level are off in most programs that run (#1418).
func TestDebugLogLinesAreOptIn(t *testing.T) {
	java := func(call string) string { return jvLogs + "    log." + call + ";\n  }\n}\n" }
	for name, c := range map[string]struct {
		file, src string
		line      int
		quiet     bool
	}{
		"python logger":        {"a.py", pyLogs + "    logger.debug(\"q %s\", q)\n", 9, true},
		"python logging":       {"a.py", pyLogs + "    logging.debug(\"q %s\", q)\n", 9, true},
		"javascript debug":     {"a.js", jsLogs + "  logger.debug('q ' + q);\n});\n", 4, true},
		"javascript trace":     {"a.js", jsLogs + "  logger.trace('q ' + q);\n});\n", 4, true},
		"javascript verbose":   {"a.js", jsLogs + "  logger.verbose('q ' + q);\n});\n", 4, true},
		"java debug":           {"A.java", java(`debug("q " + q)`), 5, true},
		"java debugf":          {"A.java", java(`debugf("q %s", q)`), 5, true},
		"java trace":           {"A.java", java(`trace("q " + q)`), 5, true},
		"java tracef":          {"A.java", java(`tracef("q %s", q)`), 5, true},
		"java fine":            {"A.java", java(`fine("q " + q)`), 5, true},
		"java finer":           {"A.java", java(`finer("q " + q)`), 5, true},
		"java finest":          {"A.java", java(`finest("q " + q)`), 5, true},
		"python info":          {"a.py", pyLogs + "    logger.info(\"q %s\", q)\n", 9, false},
		"python log":           {"a.py", pyLogs + "    logger.log(level, \"q \" + q)\n", 9, false},
		"javascript console":   {"a.js", jsLogs + "  console.debug('q ' + q);\n});\n", 4, false},
		"javascript and trace": {"a.js", jsLogs + "  console.trace('q ' + q);\n});\n", 4, false},
		"java warn":            {"A.java", java(`warn("q " + q)`), 5, false},
	} {
		if got := logLines(t, c.file, c.src, "TAINT-013"); !slices.Equal(got, []int{c.line}) {
			t.Errorf("%s, enabled: lines %v, want %d", name, got, c.line)
		}
		if got := logLines(t, c.file, c.src); (len(got) == 0) != c.quiet {
			t.Errorf("%s: lines %v, quiet should be %v", name, got, c.quiet)
		}
	}
	for _, r := range NewAnalyzer().Rules().Rules() {
		if r.ID == "TAINT-013" && r.OptIn {
			t.Error("the rule itself is not opt-in")
		}
	}
}

// What is left out may not stand for a line that is not.
func TestADebugLineHidesNoOther(t *testing.T) {
	helper := "def note(v):\n    logger.debug(\"q %s\", v)\n    logger.info(\"q %s\", v)\n\n\n"
	for name, c := range map[string]struct {
		file, src string
		line      int
	}{
		"next line":               {"a.py", pyLogs + "    logger.debug(\"q %s\", q)\n    logger.info(\"q %s\", q)\n", 10},
		"same line":               {"a.js", jsLogs + "  logger.debug('q ' + q); logger.info('q ' + q);\n});\n", 4},
		"same statement":          {"a.js", jsLogs + "  on ? logger.debug('q ' + q) : logger.info('q ' + q);\n});\n", 4},
		"same statement, in java": {"A.java", jvLogs + "    if (on) log.debug(\"q \" + q); else log.info(\"q \" + q);\n  }\n}\n", 5},
		"one in the other":        {"a.js", jsLogs + "  logger.debug(logger.info('q ' + q));\n});\n", 4},
		"in a helper":             {"a.py", strings.Replace(pyLogs, "def h", helper+"def h", 1) + "    note(q)\n", 9},
		"in a helper on one line": {"a.js", "const logger = pino();\nfunction note(v) {\n  logger.debug('q ' + v); logger.info('q ' + v);\n}\napp.get('/', (req, res) => {\n  note(req.query.q);\n});\n", 3},
	} {
		if got := logLines(t, c.file, c.src); !slices.Equal(got, []int{c.line}) {
			t.Errorf("%s: lines %v, want %d", name, got, c.line)
		}
	}
}
