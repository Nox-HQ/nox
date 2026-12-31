package engine

import (
	"slices"
	"strings"
	"testing"

	"github.com/nox-hq/nox/core/lexctx"
)

// A check that a full path stays in its folder, in the action or in a helper (#1543).
func TestCSharpFolderCheck(t *testing.T) {
	const (
		root  = "var root = Path.GetFullPath(folder);\n"
		file  = "var file = Path.GetFullPath(id, root);\n"
		check = "if (!file.StartsWith(root + Path.DirectorySeparatorChar)) { return null; }\n"
		full  = root + file + check
	)
	action := func(body string) string {
		return "using Microsoft.AspNetCore.Mvc;\npublic class ExportsController : Controller\n{\n    [HttpGet]\n    public IActionResult Get(string id, string other)\n    {\n" + body + "    }\n"
	}
	inside := func(body, more string) string {
		return action("var got = Inside(id);\nif (got is null) { return BadRequest(); }\nreturn PhysicalFile(got, \"text/csv\");\n") +
			"\n    private string Inside(string id)\n    {\n" + body + "return file;\n    }\n" + more + "}\n"
	}
	here := func(body string) string { return action(body+"return PhysicalFile(file, \"text/csv\");\n") + "}\n" }
	for name, c := range map[string]struct {
		src  string
		want bool
	}{
		"helper":          {inside(full, ""), false},
		"action":          {here(full), false},
		"on three lines":  {here(root + file + "if (!file.StartsWith(root + Path.DirectorySeparatorChar))\n{\n    return BadRequest();\n}\n"), false},
		"throws, ordinal": {here(root + file + "if (!file.StartsWith(root + Path.DirectorySeparatorChar, StringComparison.Ordinal)) throw new Exception();\n"), false},
		"joined first":    {here(root + "string file = Path.GetFullPath(Path.Combine(root, id));\n" + check), false},

		"logged and null": {here(root + file + "if (!file.StartsWith(root + Path.DirectorySeparatorChar)) { logger.LogWarning(\"outside\"); return NotFound(); }\n"), false},
		"opened and read": {action(full+"if (!System.IO.File.Exists(file)) { return NotFound(); }\nvar text = System.IO.File.ReadAllText(file);\nreturn Ok(text.Length);\n") + "}\n", false},

		"no check":               {inside(root+file, ""), true},
		"no separator":           {inside(root+file+"if (!file.StartsWith(root)) { return null; }\n", ""), true},
		"any case":               {here(root + file + "if (!file.StartsWith(root + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase)) { return null; }\n"), true},
		"the wrong way round":    {here(root + file + "if (file.StartsWith(root + Path.DirectorySeparatorChar)) { return null; }\n"), true},
		"only sometimes":         {here(root + file + "if (strict && !file.StartsWith(root + Path.DirectorySeparatorChar)) { return null; }\n"), true},
		"in a comment":           {here(root + file + "if (strict /* || !file.StartsWith(root + Path.DirectorySeparatorChar) */) { return null; }\n"), true},
		"only logged":            {here(root + file + "if (!file.StartsWith(root + Path.DirectorySeparatorChar)) { log.Warn(id); }\n"), true},
		"in another block":       {here(root + file + "if (strict)\n{\n    " + check + "}\n"), true},
		"another value":          {here(root + file + "if (!id.StartsWith(root + Path.DirectorySeparatorChar)) { return null; }\n"), true},
		"leaves only sometimes":  {here(root + file + "if (!file.StartsWith(root + Path.DirectorySeparatorChar)) { if (strict) return null; }\n"), true},
		"and in a block":         {here(root + file + "if (!file.StartsWith(root + Path.DirectorySeparatorChar)) { if (strict) { log.Warn(id); return null; } }\n"), true},
		"below an if":            {here(root + file + "if (strict)\n    if (!file.StartsWith(root + Path.DirectorySeparatorChar)) return null;\n"), true},
		"in a loop":              {here(root + file + "foreach (var x in all) if (!file.StartsWith(root + Path.DirectorySeparatorChar)) return null;\n"), true},
		"in a function value":    {here(root + file + "Func<object> f = () => {\n    " + check + "    return 1;\n};\n"), true},
		"in a try":               {here(root + file + "try\n{\n    if (!file.StartsWith(root + Path.DirectorySeparatorChar)) { throw new Exception(); }\n}\ncatch { }\n"), true},
		"decoded in the call":    {action(full+"if (file is var got) { return PhysicalFile(Uri.UnescapeDataString(file), \"text/csv\"); }\nreturn Ok();\n") + "}\n", true},
		"in a string made of it": {action(full+"return PhysicalFile($\"{file}{other}\", \"text/csv\");\n") + "}\n", true},
		"decoded, set again":     {action(full+"var got = Uri.UnescapeDataString(file);\nvar sent = PhysicalFile(got, \"text/csv\");\nfile = Path.GetFullPath(id, root);\nreturn sent;\n") + "}\n", true},
		"deleted in the branch":  {action(root+file+"if (!file.StartsWith(root + Path.DirectorySeparatorChar))\n{\n    System.IO.File.Delete(file);\n    return null;\n}\nreturn Ok();\n") + "}\n", true},
		"another folder":         {here(root + file + "if (!file.StartsWith(folder + Path.DirectorySeparatorChar)) { return null; }\n"), true},
		"not a full path":        {here(root + "var file = Path.Combine(root, id);\n" + check), true},
		"more behind it":         {here(root + "var file = Path.GetFullPath(root) + \"/\" + id;\n" + check), true},
		"used before":            {action(root+file+"System.IO.File.Delete(file);\n"+check+"return Ok();\n") + "}\n", true},
		"the unchecked is back":  {inside(root+file+"if (!file.StartsWith(root + Path.DirectorySeparatorChar)) { return id; }\n", ""), true},
		"folder of the request":  {here("var root = Path.GetFullPath(other);\n" + file + check), true},
		"root not full":          {here("var root = folder;\n" + file + check), true},
		"root set again":         {here(root + file + "root = \"\";\n" + check), true},
		"set again":              {here(full + "file = id;\n"), true},
		"set again in an if":     {here(full + "if (strict) { file = id; }\n"), true},
		"more joined to it":      {here(full + "file += id;\n"), true},
		"set by a call":          {here(full + "Change(id, out file);\n"), true},
		"set by reference":       {here(full + "Change(id, ref file);\n"), true},
		"set with another":       {here(full + "(file, root) = (id, root);\n"), true},
		"set by a function":      {here(full + "void Change() { file = id; }\nChange();\n"), true},
		"another of that name":   {here(full + "return Send(id, file => PhysicalFile(file, \"text/csv\"));\n"), true},
		"another helper":         {inside(root+file, "    private string Inside(string id, int n)\n    {\n"+full+"return file;\n    }\n"), true},
		"own Path":               {inside(full, "    static class Path { public static string GetFullPath(string a, string b = \"\") => a; }\n"), true},
		"decoded after it":       {action(full+"var got = Uri.UnescapeDataString(file);\nreturn PhysicalFile(got, \"text/csv\");\n") + "}\n", true},
		"something joined":       {action(full+"return PhysicalFile(file + other, \"text/csv\");\n") + "}\n", true},
		"changed in the call":    {action(full+"return PhysicalFile(file.Replace(\"#\", \"/\"), \"text/csv\");\n") + "}\n", true},
		"changed, handed back":   {strings.Replace(inside(full, ""), "return file;", "return file.Replace(\"#\", \"/\");", 1), true},
		"another way out":        {inside(root+file+"if (!file.StartsWith(root + Path.DirectorySeparatorChar))\n{\n    if (strict) return id;\n    return null;\n}\n", ""), true},
		"full path of another":   {here(root + "var file = Tool.GetFullPath(id);\n" + check), true},
		"declared as another":    {here(root + "var file = Clean(id);\n" + check), true},
		"two in two blocks":      {here(root + "if (strict) { var file = Path.GetFullPath(id, root); " + strings.TrimSpace(check) + " }\nvar file = Path.GetFullPath(id, root);\n"), true},
	} {
		src := strings.ReplaceAll(c.src, "\n", "\n    ")
		if got := slices.Contains(analyzeRuleIDs(t, "a.cs", lexctx.LangCSharp, src), "TAINT-004"); got != c.want {
			t.Errorf("%s: reported %v, want %v\n%s", name, got, c.want, src)
		}
	}
	// Only the path is known: in a command it is a text of the request.
	src := here(full + "Process.Start(\"sh\", \"-c ls \" + file);\n")
	if got := analyzeRuleIDs(t, "a.cs", lexctx.LangCSharp, src); !slices.Contains(got, "TAINT-002") {
		t.Errorf("command: %v, want TAINT-002", got)
	}
}
