package secrets

import "testing"

// A path is not a credential, whatever the name it is assigned to says.
//
// nox 1.73.0 reported SEC-161 on
//
//	[]string{"-e", "ROLLOPS_COSIGN_KEY=/keys/cosign.pub"}
//
// — a container flag mounting a PUBLIC key. The rule's candidate is the whole
// `ROLLOPS_COSIGN_KEY=/keys/cosign.pub` token, so isLikelyNotSecret's path test
// (a string with a `/` and no `+` or `=`) never saw it: the `=` that binds the
// name to the value is also what excuses the value from that filter. The value
// after the `=` is a path and nothing else.
func TestAPublicKeyPathIsNotAHighEntropySecret(t *testing.T) {
	for _, value := range []string{
		"/keys/cosign.pub",
		"./keys/cosign.pub",
		"~/keys/cosign.pub",
	} {
		for _, src := range []struct{ name, body string }{
			{"probe.go", "package probe\n\nfunc args() []string {\n\treturn []string{\"-e\", \"ROLLOPS_COSIGN_KEY=" + value + "\"}\n}\n"},
			{"config.env", "ROLLOPS_COSIGN_KEY=" + value + "\n"},
			{"values.yaml", "rollops_cosign_key: " + value + "\n"},
		} {
			if reports(t, src.name, src.body, "SEC-161") {
				t.Errorf("SEC-161 reported the path %q in %s: a value made of path "+
					"segments is a path, not key material, whatever the name says",
					value, src.name)
			}
		}
	}
}

// The path filter must stay about paths. A real high-entropy secret is still
// reported, including one that merely contains a `/` or starts with a `/`
// followed by something no filesystem path can hold.
func TestARealHighEntropySecretIsStillReported(t *testing.T) {
	for _, src := range []struct{ name, value string }{
		{"config.env", "xK9mR3pZ7wL2jY5nQ8vB4fH1cT6gD0sA"},
		// Base64 carrying `/` and `+`: not a path.
		{"config.env", "/9jK3kLmN0pQrStUvWxYzAbCdEfGh+/12=="},
		// Contains a `/` but starts as base64 does, not as a path does.
		{"config.env", "AbCdEfGh/IjKlMnOpQrStUvWxYz012345+/AbCdEfGh=="},
		// An assignment to a name ending in _KEY whose value is real key
		// material, not a path.
		{"probe.go", "eK9xR2pZ7wL2jY5nQ8vB4fH1cT6gD0sA"},
	} {
		if !reports(t, src.name, "ROLLOPS_COSIGN_KEY="+src.value+"\n", "SEC-161") {
			t.Errorf("SEC-161 did not report %q in %s: it is high-entropy secret "+
				"material, not a path", src.value, src.name)
		}
	}
}

// isPathValue is the whole judgement, pinned at its edges.
func TestIsPathValue(t *testing.T) {
	paths := []string{
		"/keys/cosign.pub",
		"./keys/cosign.pub",
		"~/keys/cosign.pub",
		"/etc/ssl/certs/ca-certificates.crt",
		"./a/b-c_d.txt",
	}
	for _, p := range paths {
		if !isPathValue(p) {
			t.Errorf("%q is not recognised as a path", p)
		}
	}
	notPaths := []string{
		"",
		"/",
		"./",
		"~/",
		"/keys/",            // trailing separator: a directory, not a value
		"/keys//cosign.pub", // empty segment
		"keys/cosign.pub",   // no path prefix
		"/keys/cosign.pub?x=1",
		"/9jK3kLmN0pQrStUvWxYzAbCdEfGh+/12==",
		"xK9mR3pZ7wL2jY5nQ8vB4fH1cT6gD0sA",
		"/keys/cosign.pub ",
	}
	for _, p := range notPaths {
		if isPathValue(p) {
			t.Errorf("%q is treated as a path", p)
		}
	}
}
