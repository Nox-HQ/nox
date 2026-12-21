package oci

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/nox-hq/nox/registry"
	"github.com/nox-hq/nox/registry/trust"
)

// permissiveVerifier records verification without refusing, for tests of the
// store's mechanics (download, cache, mirror, extraction) rather than of its
// trust policy, which store_policy_test.go covers.
func permissiveVerifier() *trust.Verifier {
	return trust.NewVerifier(trust.WithPolicy(trust.PermissivePolicy()))
}

// serveBlob serves data at any path and returns the server.
func serveBlob(t *testing.T, data []byte) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(data)
	}))
	t.Cleanup(srv.Close)
	return srv
}

// TestStoreRefusesBeforeUnpacking: an artifact the trust policy refuses is
// neither unpacked nor made executable. Fetch returns a *TrustError naming
// the violations; the caller never gets a BinaryPath to run.
func TestStoreRefusesBeforeUnpacking(t *testing.T) {
	tarGz := buildTarGz(t, map[string]string{"plugin": "#!/bin/sh\necho hello"})
	raw := []byte("\x7fELF not really a binary")
	tests := []struct {
		name string
		data []byte
	}{
		{"tar.gz", tarGz},
		{"raw binary", raw},
	}
	for _, tt := range tests {
		for _, policy := range []struct {
			name    string
			p       trust.Policy
			refused bool
		}{
			{"default", trust.DefaultPolicy(), true},
			{"enterprise", trust.EnterprisePolicy(), true},
			{"permissive", trust.PermissivePolicy(), false},
		} {
			t.Run(tt.name+"/"+policy.name, func(t *testing.T) {
				srv := serveBlob(t, tt.data)
				digest := sha256Digest(tt.data)
				store := NewStore(
					WithCacheDir(t.TempDir()),
					WithHTTPClient(srv.Client()),
					WithVerifier(trust.NewVerifier(trust.WithPolicy(policy.p))),
				)
				ve := registry.VersionEntry{Version: "1.0.0", APIVersion: "v1", Artifacts: []registry.PlatformArtifact{{
					OS: runtime.GOOS, Arch: runtime.GOARCH, URL: srv.URL + "/a", Size: int64(len(tt.data)), Digest: digest,
				}}}

				installed, err := store.Fetch(context.Background(), "plugin", &ve)
				if !policy.refused {
					if err != nil {
						t.Fatalf("Fetch under %s: %v", policy.name, err)
					}
					if installed.BinaryPath == "" {
						t.Fatal("no BinaryPath under a policy that accepts the artifact")
					}
					return
				}

				var te *TrustError
				if !errors.As(err, &te) {
					t.Fatalf("Fetch error = %v, want a *TrustError", err)
				}
				if len(te.Result.Violations) == 0 {
					t.Error("TrustError carries no violations")
				}
				if installed != nil {
					t.Errorf("a refused artifact was returned: %+v", installed)
				}
				if _, statErr := os.Stat(store.extractPath(digest)); statErr == nil {
					t.Error("a refused archive was unpacked")
				}
				if info, statErr := os.Stat(store.BlobPath(digest)); statErr == nil && runtime.GOOS != "windows" && info.Mode()&0o111 != 0 {
					t.Errorf("a refused artifact was made executable: %v", info.Mode())
				}
			})
		}
	}
}

// recordingCosign puts a cosign on PATH that records its arguments in
// argsPath, one per line, and reports success.
func recordingCosign(t *testing.T, argsPath string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("fake cosign shim uses a POSIX shell script")
	}
	binDir := t.TempDir()
	script := "#!/bin/sh\n" +
		"[ \"$1\" = version ] && { echo 'GitVersion:    v2.5.0'; exit 0; }\n" +
		"for a; do printf '%s\\n' \"$a\"; done >> \"" + argsPath + "\"\n" +
		"exit 0\n"
	if err := os.WriteFile(filepath.Join(binDir, "cosign"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))
}

// TestStoreKeylessIdentityIsPinned: a keyless signature raises an artifact to
// community trust only when the identity is an official nox-hq release
// workflow, and cosign is asked to check the identity nox pins, never the
// pattern the index supplies. An index naming its own identity is refused
// under the default policy before anything is unpacked.
func TestStoreKeylessIdentityIsPinned(t *testing.T) {
	tarGz := buildTarGz(t, map[string]string{"plugin": "plugin binary"})
	digest := sha256Digest(tarGz)
	artifactName := "plugin_" + runtime.GOOS + "_" + runtime.GOARCH + ".tar.gz"
	checksums := strings.TrimPrefix(digest, "sha256:") + "  " + artifactName + "\n"

	tests := []struct {
		name, identity, issuer string
		promoted               bool
	}{
		{"official release workflow", "(?i)https://github.com/nox-hq/nox-plugin-taint-analysis/.github/workflows/release.yml@.*", "https://token.actions.githubusercontent.com", true},
		{"matches every certificate", ".*", "https://token.actions.githubusercontent.com", false},
		{"another organisation", "(?i)https://github.com/acme/nox-plugin-x/.github/workflows/release.yml@.*", "https://token.actions.githubusercontent.com", false},
		{"another official plugin's release workflow", "(?i)https://github.com/nox-hq/nox-plugin-grc/.github/workflows/release.yml@.*", "https://token.actions.githubusercontent.com", false},
		{"another issuer", "(?i)https://github.com/nox-hq/nox-plugin-taint-analysis/.github/workflows/release.yml@.*", "https://issuer.example", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch {
				case strings.HasSuffix(r.URL.Path, "/"+artifactName):
					_, _ = w.Write(tarGz)
				case strings.HasSuffix(r.URL.Path, "checksums.txt.sigstore.json"):
					_, _ = w.Write([]byte(`{}`))
				case strings.HasSuffix(r.URL.Path, "checksums.txt"):
					_, _ = w.Write([]byte(checksums))
				default:
					w.WriteHeader(http.StatusNotFound)
				}
			}))
			defer srv.Close()
			argsPath := filepath.Join(t.TempDir(), "cosign-args")
			recordingCosign(t, argsPath)

			store := NewStore(WithCacheDir(t.TempDir()), WithHTTPClient(srv.Client()), WithVerifier(trust.NewVerifier()))
			ve := registry.VersionEntry{Version: "1.0.0", APIVersion: "v1", Artifacts: []registry.PlatformArtifact{{
				OS: runtime.GOOS, Arch: runtime.GOARCH, URL: srv.URL + "/" + artifactName, Size: int64(len(tarGz)), Digest: digest,
				CosignBundleURL:          srv.URL + "/checksums.txt.sigstore.json",
				CosignCertIdentityRegexp: tt.identity,
				CosignOIDCIssuer:         tt.issuer,
			}}}

			installed, err := store.Fetch(context.Background(), "nox/taint-analysis", &ve)
			args, _ := os.ReadFile(argsPath)
			if tt.promoted {
				if err != nil {
					t.Fatalf("Fetch: %v", err)
				}
				if installed.VerifyResult.Level < trust.TrustCommunity {
					t.Errorf("TrustLevel = %v, want community", installed.VerifyResult.Level)
				}
				if strings.Contains(string(args), tt.identity+"\n") {
					t.Errorf("cosign was given the index's identity pattern:\n%s", args)
				}
				if !strings.Contains(string(args), `^(?i)https://github\.com/nox-hq/nox-plugin-taint-analysis/\.github/workflows/release\.yml@.+$`) {
					t.Errorf("cosign was not given the pinned identity:\n%s", args)
				}
				return
			}
			var te *TrustError
			if !errors.As(err, &te) {
				t.Fatalf("Fetch error = %v, want a *TrustError", err)
			}
			if strings.Contains(string(args), "verify-blob") {
				t.Errorf("cosign was asked to verify against an identity nox does not pin:\n%s", args)
			}
			if _, statErr := os.Stat(store.extractPath(digest)); statErr == nil {
				t.Error("a refused archive was unpacked")
			}
		})
	}
}
