package taint

import "testing"

// A path sink that creates or overwrites the file it is given lets the caller
// choose which file gets written: CWE-73, external control of file name or
// path. A sink that reads, serves, lists or deletes — or that can do either
// (open, new File, Files.copy, shutil.copy) — keeps CWE-22. The rule is
// TAINT-004 either way; only the claim the finding makes differs.
func TestPathSinkCWEFollowsWhatTheSinkDoes(t *testing.T) {
	cat := MustDefault()
	tests := []struct {
		lang, call, wantCWE string
	}{
		{"javascript", "fs.writeFileSync", "CWE-73"},
		{"javascript", "fs.writeFile", "CWE-73"},
		{"javascript", "fs.createWriteStream", "CWE-73"},
		{"javascript", "fs.promises.writeFile", "CWE-73"},
		{"javascript", "fs.readFileSync", "CWE-22"},
		{"javascript", "res.sendFile", "CWE-22"},
		{"javascript", "path.join", "CWE-22"},
		{"go", "os.WriteFile", "CWE-73"},
		{"go", "os.Create", "CWE-73"},
		{"go", "os.MkdirAll", "CWE-73"},
		{"go", "os.Open", "CWE-22"},
		{"go", "os.Remove", "CWE-22"},
		{"java", "Files.write", "CWE-73"},
		{"java", "Files.newOutputStream", "CWE-73"},
		{"java", "FileOutputStream", "CWE-73"},
		{"java", "FileWriter", "CWE-73"},
		{"java", "Files.createFile", "CWE-73"},
		{"java", "Files.copy", "CWE-22"},
		{"java", "File", "CWE-22"},
		{"java", "Files.readAllBytes", "CWE-22"},
		{"csharp", "File.WriteAllText", "CWE-73"},
		{"csharp", "StreamWriter", "CWE-73"},
		{"csharp", "File.ReadAllText", "CWE-22"},
		{"rust", "fs.write", "CWE-73"},
		{"rust", "fs.read", "CWE-22"},
		{"cpp", "ofstream", "CWE-73"},
		{"cpp", "ifstream", "CWE-22"},
		{"swift", "createFile.atPath", "CWE-73"},
		{"swift", "removeItem.atPath", "CWE-22"},
		{"python", "open", "CWE-22"},
		{"python", "shutil.copy", "CWE-22"},
		{"php", "fopen", "CWE-22"},
		{"ruby", "File.open", "CWE-22"},
	}
	for _, tt := range tests {
		s, ok := cat.IsSink(tt.lang, tt.call)
		if !ok {
			t.Errorf("%s %s: not a sink", tt.lang, tt.call)
			continue
		}
		if s.VulnClass != VulnPathTraversal || s.RuleID != "TAINT-004" {
			t.Errorf("%s %s: class %q rule %q, want path_traversal TAINT-004", tt.lang, tt.call, s.VulnClass, s.RuleID)
		}
		if s.CWE != tt.wantCWE {
			t.Errorf("%s %s: CWE %q, want %q", tt.lang, tt.call, s.CWE, tt.wantCWE)
		}
	}
	for _, lang := range cat.Languages() {
		for _, s := range cat.Sinks(lang) {
			if s.VulnClass == VulnPathTraversal && s.CWE != "CWE-22" && s.CWE != "CWE-73" {
				t.Errorf("%s %s: path sink claims %q", lang, s.Call, s.CWE)
			}
		}
	}
}
