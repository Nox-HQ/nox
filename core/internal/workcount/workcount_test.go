package workcount

import "testing"

// A failure message names the kind of work, so each needs a name of its own.
func TestKindNames(t *testing.T) {
	seen := map[string]Kind{}
	for _, k := range Kinds() {
		name := k.String()
		if other, dup := seen[name]; name == "" || name == "unknown" || dup {
			t.Errorf("kind %d is called %q, like kind %d or none", k, name, other)
		}
		seen[name] = k
	}
}
