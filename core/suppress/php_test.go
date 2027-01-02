package suppress

import "testing"

// A line of a PHP file is judged by itself, so it has to be read as PHP although the opening tag
// stands further up. A mark in a string is still none.
func TestAMarkInPHP(t *testing.T) {
	for line, want := range map[string]int{
		"// nox:ignore TAINT-002 -- checked":                           1,
		"# nox:ignore TAINT-002 -- checked":                            1,
		"/* nox:ignore TAINT-002 -- checked */":                        1,
		"system($v); // nox:ignore TAINT-002 -- checked":               1,
		"<?php system($v); // nox:ignore TAINT-002 -- checked":         1,
		"<!-- nox:ignore TAINT-002 -- checked -->":                     1,
		"?> <b>a</b> <!-- nox:ignore TAINT-002 -- checked -->":         1,
		"echo '// nox:ignore TAINT-002 -- checked';":                   0,
		"echo \"// nox:ignore TAINT-002 -- checked\";":                 0,
		"<?php echo '// nox:ignore TAINT-002 -- checked';":             0,
		"$a = 'x'; echo '# nox:ignore TAINT-002'; // and nothing else": 0,
	} {
		if got := ScanForSuppressions([]byte("<?php\n"+line+"\nsystem($v);\n"), "a.php"); len(got) != want {
			t.Errorf("%s: %d marks, want %d", line, len(got), want)
		}
	}
}
