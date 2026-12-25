package cli

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/nox-hq/nox/registry"
	"github.com/nox-hq/nox/registry/oci"
	"github.com/nox-hq/nox/registry/trust"
)

// signedRawArtifact serves a raw artifact signed with priv and returns the
// version entry that names it, with the public key beside the signature as an
// index would carry it.
func signedRawArtifact(t *testing.T, pub ed25519.PublicKey, priv ed25519.PrivateKey) *registry.VersionEntry {
	t.Helper()
	blob := []byte("plugin bytes for the keyring test")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(blob)
	}))
	t.Cleanup(srv.Close)
	return &registry.VersionEntry{
		Version:      "1.0.0",
		APIVersion:   "v1",
		Signature:    ed25519.Sign(priv, blob),
		SignerKeyPEM: trust.ExportKeyPEM(pub),
		Artifacts: []registry.PlatformArtifact{{
			OS: runtime.GOOS, Arch: runtime.GOARCH, URL: srv.URL + "/a",
			Size: int64(len(blob)), Digest: trust.ComputeDigest(blob).String(),
		}},
	}
}

// TestPluginStoreUsesTheOperatorKeyring: the CLI's store verifies against the
// operator's keyring under NOX_HOME. A key there makes a signed artifact
// verified, which the enterprise policy requires; the same key outside the
// keyring leaves it unverified and refused. A keyring that cannot be read
// refuses every install rather than verifying against nothing.
func TestPluginStoreUsesTheOperatorKeyring(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	t.Run("a keyring key verifies", func(t *testing.T) {
		t.Setenv("NOX_HOME", t.TempDir())
		key, err := trust.NewKey("operator", trust.ExportKeyPEM(pub))
		if err != nil {
			t.Fatal(err)
		}
		kr := trust.NewKeyring()
		kr.Add(key)
		if err := trust.SaveKeyring(filepath.Join(noxHome(), "trust", "keyring.json"), kr); err != nil {
			t.Fatal(err)
		}
		store, err := newOCIStoreWithPolicy("enterprise")
		if err != nil {
			t.Fatalf("newOCIStoreWithPolicy: %v", err)
		}
		got, err := store.Fetch(context.Background(), "acme/signed", signedRawArtifact(t, pub, priv))
		if err != nil {
			t.Fatalf("Fetch under enterprise with the signer in the keyring: %v", err)
		}
		if got.VerifyResult.Level != trust.TrustVerified || got.VerifyResult.SignerName != "operator" {
			t.Errorf("level %v signer %q, want verified by operator", got.VerifyResult.Level, got.VerifyResult.SignerName)
		}
	})

	t.Run("the same key outside the keyring is refused", func(t *testing.T) {
		t.Setenv("NOX_HOME", t.TempDir())
		store, err := newOCIStoreWithPolicy("enterprise")
		if err != nil {
			t.Fatalf("newOCIStoreWithPolicy: %v", err)
		}
		_, err = store.Fetch(context.Background(), "acme/signed", signedRawArtifact(t, pub, priv))
		var refused *oci.TrustError
		if !errors.As(err, &refused) {
			t.Fatalf("Fetch error = %v, want a *TrustError", err)
		}
	})

	t.Run("a corrupt keyring refuses", func(t *testing.T) {
		t.Setenv("NOX_HOME", t.TempDir())
		path := filepath.Join(noxHome(), "trust", "keyring.json")
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte("{not json"), 0o600); err != nil {
			t.Fatal(err)
		}
		for _, policy := range []string{"default", "enterprise", "permissive"} {
			if _, err := newOCIStoreWithPolicy(policy); err == nil {
				t.Errorf("policy %s: a corrupt keyring was accepted", policy)
			}
		}
		if err := installOne("acme/signed", "*", &State{}); err == nil || !strings.Contains(err.Error(), "keyring") {
			t.Errorf("installOne error = %v, want the corrupt keyring named", err)
		}
	})
}
