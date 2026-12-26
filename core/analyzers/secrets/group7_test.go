package secrets

import (
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/nox-hq/nox/core/discovery"
)

func linesOf(t *testing.T, rule, name, src string) []int {
	t.Helper()
	path := filepath.Join(t.TempDir(), filepath.Base(name))
	if err := os.WriteFile(path, []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	found, err := NewAnalyzer().ScanArtifacts(t.Context(), []discovery.Artifact{{Path: name, AbsPath: path}})
	if err != nil {
		t.Fatal(err)
	}
	var lines []int
	for _, f := range found.Findings() {
		if f.RuleID == rule {
			lines = append(lines, f.Location.StartLine)
		}
	}
	return lines
}

func randomText(alphabet string, n int) string {
	r := rand.New(rand.NewSource(1457)) //nolint:gosec // a fixed text for a test
	b := make([]byte, n)
	for i := range b {
		b[i] = alphabet[r.Intn(len(alphabet))]
	}
	return string(b)
}

const base62 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"

// A name set to a path is no secret, a name set to a key is one (#1456, #1473).
func TestAPathIsNoHighEntropyValue(t *testing.T) {
	key := randomText(base62, 40)
	for value, want := range map[string]bool{
		`COSIGN_DRYRUN_SIGNING_CONFIG=$key_dir/no-services.json`:                          false,
		`COSIGN_DRYRUN_KEY=${key_dir}/dry-run.key`:                                        false,
		`ROLLOPS_COSIGN_KEY=/keys/cosign.pub`:                                             false,
		`ROLLOPS_COSIGN_KEY=./deploy/Keys/cosign-2026.pub`:                                false,
		`ROLLOPS_COSIGN_KEY=~/.config/rollops/cosign.pub`:                                 false,
		`--Cosign-Signing-Key=/etc/rollops/Keys2026/xq-prod_v3.pub`:                       false,
		`API_KEY=$prefix` + key:                                                           true,
		`API_KEY=$prefix` + key[:9] + `-` + key[9:20] + `-` + key[20:31] + `-` + key[31:]: true,
		`API_KEY=$prefix/` + key:                                                          true,
		`API_KEY=/` + key:                                                                 true,
		`API_KEY=` + key[:10] + `/` + key[10:]:                                            true,
	} {
		for name, line := range map[string]string{"a.yml": "      echo \"" + value + "\"\n", "a.go": "package a\n\nvar a = []string{\"-e\", \"" + value + "\"}\n"} {
			if got := len(linesOf(t, "SEC-161", name, line)) > 0; got != want {
				t.Errorf("%s: %s: reported %v, want %v", name, strings.ReplaceAll(value, key, "<key>"), got, want)
			}
		}
	}
}

// A field read from a variable named s is no Vault token (#1430).
func TestAFieldIsNoVaultToken(t *testing.T) {
	token := "s." + randomText(base62, 24)
	for _, c := range []struct {
		name, src string
		want      []int
	}{
		{"a.go", "package a\n\nfunc f(s T) int {\n\tn := s.RetryBackoffMultiplierMs + 1\n\treturn n\n}\n", nil},
		{"a.ts", "const n = s.retryBackoffMultiplierMs;\n", nil},
		{"a.py", "n = s.retrybackoffmultiplierms\n", nil},
		{"a.go", "package a\n\nvar t = \"" + token + "\"\n", []int{3}},
		{"a.go", "package a\n\n// " + token + "\n", []int{3}},
		{"a.py", "t = '" + token + "'\n", []int{1}},
		{"a.sh", "export VAULT_TOKEN=" + token + "\n", []int{1}},
		{"a.yml", "token: " + token + "\n", []int{1}},
		{".github/workflows/a.yml", "env:\n  T: " + token + "\n", []int{2}},
		{"a.py", "t = hvs." + randomText(base62, 95) + "\n", []int{1}},
		{"a.env", "VAULT_TOKEN=" + token + "\n", []int{1}},
		{"Dockerfile", "ENV VAULT_TOKEN " + token + "\n", []int{1}},
	} {
		if got := linesOf(t, "SEC-351", c.name, c.src); !slices.Equal(got, c.want) {
			t.Errorf("%s: %s: lines %v, want %v", c.name, strings.ReplaceAll(c.src, token, "<token>"), got, c.want)
		}
	}
}

// The finding is at the curl that sends the header (#1475).
func TestTheCurlThatSendsTheToken(t *testing.T) {
	header := fmt.Sprintf("-H \"X-Vault-Token: %s\"", randomText(base62, 24))
	for _, c := range []struct {
		src  string
		want []int
	}{
		{"curl -s http://a/health\nsleep 1\ncurl -s " + header + " http://a/x\n", []int{3}},
		{"if curl -s http://a; then\n  break\nfi\ncurl -s \\\n  " + header + " \\\n  http://a/x\n", []int{4}},
		{"curl -s http://a && curl " + header + " http://b\n", []int{1}},
		{"curl " + header + " http://a/x\n", []int{1}},
		{"curl " + header + " http://a/x\ncurl " + header + " http://a/y\n", []int{1, 2}},
		{"curl -s http://a \\\n  " + fmt.Sprintf("-H \"X-Vault-Token: %scurl%s\"", randomText(base62, 12), randomText(base62, 9)) + "\n", []int{1}},
		{"curl -s http://a/curl/x \\\n  " + header + "\n", []int{1}},
		// The word in an address, or in a longer one, sends nothing.
		{"curl -s \\\n  https://libcurl.se/x \\\n  " + header + "\n", []int{1}},
		{"curl -s \\\n  https://a/curl/x \\\n  " + header + "\n", []int{1}},
		{"curl -s \\\n  https://a/get/curl \\\n  " + header + "\n", []int{1}},
		{"curl -s \\\n  -o my-curl \\\n  -o curl_x \\\n  " + header + "\n", []int{1}},
		{"curl -s \\\n  -o out/curl/x \\\n  " + header + "\n", []int{1}},
		{"curl -s \\\n  -o curl-config \\\n  " + header + "\n", []int{1}},
		{"curl -s http://a\nx=$(/usr/bin/curl " + header + " http://a/x)\n", []int{2}},
		{"curl -s http://a\nx=`curl " + header + " http://a/x`\n", []int{2}},
		{"curl -s http://a\ncurl.exe " + header + " http://a/x\n", []int{2}},
	} {
		if got := linesOf(t, "SEC-183", "a.sh", c.src); !slices.Equal(got, c.want) {
			t.Errorf("%q: lines %v, want %v", c.src, got, c.want)
		}
	}
}
