package settle_test

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	nox "github.com/nox-hq/nox/core"
	"github.com/nox-hq/nox/core/findings"
	"github.com/nox-hq/nox/core/settle"
	"github.com/nox-hq/nox/core/suppress"
)

// rules are the rules with advice.
var rules = []string{"TAINT-001", "TAINT-002", "TAINT-004", "TAINT-006", "SQLI-001", "FILEPATH-001", "AI-006"}

// scan returns the findings of a file with one of the rules, and of CMDI-001 and SSRF-001, which
// look at the same lines.
func scan(t *testing.T, file, src string) []findings.Finding {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, file), []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	res, err := nox.RunScanWithOptions(dir, nox.ScanOptions{Offline: true})
	if err != nil {
		t.Fatal(err)
	}
	var out []findings.Finding
	for _, f := range res.Findings.ActiveFindings() {
		if slices.Contains(rules, f.RuleID) || f.RuleID == "CMDI-001" || f.RuleID == "SSRF-001" {
			out = append(out, f)
		}
	}
	return out
}

// printed returns the code of a form as the advice for a file prints it, without its indentation.
func printed(t *testing.T, rule, file string, form settle.Form) string {
	t.Helper()
	var code []string
	at := 0 // the form that the lines belong to
	wanted := slices.Index(settle.For(rule, file).Forms, form)
	for _, line := range settle.For(rule, file).Lines() {
		text, isCode := strings.CutPrefix(line, settle.CodeIndent)
		switch {
		case !isCode:
			at++
		case at == wanted+1:
			code = append(code, text)
		}
	}
	if wanted < 0 || len(code) == 0 {
		t.Fatalf("the advice for %s does not print %q", file, form.Code)
	}
	return strings.Join(code, "\n")
}

// fill puts code into the gap of a frame, indented like the line before it.
func fill(t *testing.T, frame, code string) string {
	t.Helper()
	before, after, ok := strings.Cut(frame, gap)
	if !ok {
		t.Fatal("a frame without a gap")
	}
	last := strings.TrimRight(before, "\n")
	last = last[strings.LastIndexByte(last, '\n')+1:]
	indent := last[:len(last)-len(strings.TrimLeft(last, " \t"))]
	if strings.HasSuffix(last, "{") || strings.HasSuffix(last, ":") {
		if strings.HasPrefix(last, "\t") || strings.HasPrefix(last, "func ") {
			indent += "\t"
		} else {
			indent += "    "
		}
	}
	return before + indent + strings.ReplaceAll(code, "\n", "\n"+indent) + after
}

// nox promises nothing it does not keep: the code of each form, exactly as it is printed, is quiet in
// a program that is reported with other code in the same place, and it has every part that makes it
// safe. The mark is held to the same: on the line above, it settles it.
func TestEveryFormIsQuiet(t *testing.T) {
	forms := map[string][]settle.Form{} // by rule and language, those without an example so far
	for _, rule := range rules {
		for _, f := range settle.Forms(rule) {
			forms[rule+f.Language] = append(forms[rule+f.Language], f)
		}
	}
	for _, ex := range examples {
		left := forms[ex.rule+ex.language]
		if len(left) == 0 {
			t.Fatalf("%s %s: an example without a form", ex.rule, ex.language)
		}
		form := left[0]
		forms[ex.rule+ex.language] = left[1:]
		t.Run(ex.rule+" "+ex.language+" "+form.Code, func(t *testing.T) {
			t.Parallel()
			code := printed(t, ex.rule, ex.file, form)
			for _, part := range ex.needs {
				if !strings.Contains(code, part) {
					t.Errorf("the printed code lacks %q:\n%s", part, code)
				}
			}
			with, without := fill(t, ex.frame, code), fill(t, ex.frame, ex.unsafe)
			if got := scan(t, ex.file, with); len(got) != 0 {
				t.Errorf("reported with the form: %s at line %d", got[0].RuleID, got[0].Location.StartLine)
			}
			got := scan(t, ex.file, without)
			i := slices.IndexFunc(got, func(f findings.Finding) bool { return f.RuleID == ex.rule })
			if i < 0 {
				t.Fatalf("not reported without the form: %v", got)
			}
			advice := settle.For(ex.rule, ex.file)
			lines := strings.Split(without, "\n")
			lines = slices.Insert(lines, got[i].Location.StartLine-1, advice.Mark)
			if slices.ContainsFunc(scan(t, ex.file, strings.Join(lines, "\n")), func(f findings.Finding) bool { return f.RuleID == ex.rule }) {
				t.Errorf("still reported under %q", advice.Mark)
			}
		})
	}
	for _, left := range forms {
		for _, f := range left {
			t.Errorf("%s %q has no example", f.Language, f.Code)
		}
	}
}

// Whatever file a finding is in, the mark is one that nox reads there, or there is none.
func TestTheMarkIsReadInEveryLanguage(t *testing.T) {
	for _, file := range strings.Fields("a.py a.js a.ts a.tsx a.go a.php a.java a.rb a.rs a.cs a.cpp a.c a.pl a.scala a.kt a.sh a.ps1 a.swift a.m a.lua a.dart a.ex a.clj a.groovy a.txt a.json") {
		advice := settle.For("TAINT-002", file)
		if advice == nil {
			if file != "a.clj" && file != "a.txt" && file != "a.json" {
				t.Errorf("%s: no advice", file)
			}
			continue
		}
		first := "\n"
		if file == "a.php" {
			first = "<?php\n"
		}
		got := suppress.ScanForSuppressions([]byte(first+"  "+advice.Mark+"\ncode\n"), file)
		if len(got) != 1 || got[0].Line != 3 || got[0].Reason == "" || !slices.Equal(got[0].RuleIDs, []string{"TAINT-002"}) {
			t.Errorf("%s: %q is not read: %+v", file, advice.Mark, got)
		}
	}
}

// The repair comes first and the mark last, with the condition in front of it.
func TestTheMarkComesLast(t *testing.T) {
	lines := settle.For("SQLI-001", "a.go").Lines()
	if len(lines) != 5 || !strings.HasPrefix(lines[0], "Bind the value") || !strings.Contains(lines[3], "pgx.Identifier{") ||
		!strings.HasPrefix(lines[4], "Only if you have checked") || !strings.HasSuffix(lines[4], "// nox:ignore SQLI-001 -- <why it is safe>") {
		t.Errorf("%q", lines)
	}
	if settle.For("SEC-001", "a.go") != nil || settle.Has("SEC-001") || settle.For("SEC-001", "a.go").Lines() != nil {
		t.Error("advice for a rule that has none")
	}
}
