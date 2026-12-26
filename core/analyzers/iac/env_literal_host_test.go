package iac

import "testing"

// IAC-502 read a credential-named environment variable as a leaked secret by
// looking at the value alone, so a variable that names the HOST of a credential
// - SHOP_REGISTRY_CREDENTIAL_HOST = registry.example.test - was reported at
// high. The name says what the value is (a host), and the value says what the
// name is (not a secret): two independent reasons the finding is wrong.
//
// Both halves have to hold in the other direction too: a credential-named
// variable with an actual secret in it is still reported. The cases below pair
// each safe form with the leak it resembles.
func TestIAC502CredentialHostIsNotACredential(t *testing.T) {
	deployment := func(env string) string {
		return `apiVersion: apps/v1
kind: Deployment
metadata: {name: shop}
spec:
  selector: {matchLabels: {app: shop}}
  template:
    metadata: {labels: {app: shop}}
    spec:
      containers:
        - name: shop
          image: registry.example.test/shop@sha256:0000000000000000000000000000000000000000000000000000000000000000
          env:
` + env
	}
	pair := func(name, value string) string {
		return "            - {name: " + name + ", value: " + value + "}\n"
	}

	cases := []struct {
		name string
		env  string
		want int
	}{
		// ---- the issue's own manifest ------------------------------------
		{
			name: "CREDENTIAL_HOST holding a hostname",
			env:  pair("SHOP_REGISTRY_CREDENTIAL_HOST", "registry.example.test"),
			want: 0,
		},
		{
			name: "CREDENTIAL_HOST in block form",
			env: "            - name: SHOP_REGISTRY_CREDENTIAL_HOST\n" +
				"              value: registry.example.test\n",
			want: 0,
		},
		// ---- other non-secret trailing tokens ----------------------------
		{
			name: "a credential name whose last token describes the value",
			env: pair("SHOP_REGISTRY_CREDENTIAL_HOSTNAME", "registry.example.test") +
				pair("REGISTRY_CREDENTIAL_URL", "https://registry.example.test") +
				pair("DB_PASSWORD_FILE", "/run/secrets/db_password") +
				pair("OAUTH_TOKEN_ENDPOINT", "auth.example.test") +
				pair("AWS_ACCESS_KEY_ID", "AKIAIOSFODNN7EXAMPLE") +
				pair("VAULT_SECRET_REF", "shop/registry") +
				pair("TLS_CERTIFICATE_CREDENTIAL_NAME", "shop-registry"),
			want: 0,
		},
		// ---- a hostname value under a name that IS a credential ----------
		{
			name: "a hostname value is not a credential whatever the name",
			env:  pair("API_TOKEN", "auth.example.test"),
			want: 0,
		},
		// ---- the leaks the exclusion must not swallow --------------------
		{
			name: "a real password is still reported",
			env:  pair("DB_PASSWORD", "hunter2-prod-Passw0rd"),
			want: 1,
		},
		{
			name: "a credential whose value is a single opaque token is still reported",
			env:  pair("SHOP_REGISTRY_CREDENTIAL", "Zx9pQ4mN7vB2kL8w"),
			want: 1,
		},
		{
			name: "a single lowercase label is a secret, not a hostname",
			env:  pair("SERVICE_TOKEN", "myactuallongtokenvalue"),
			want: 1,
		},
		{
			name: "a credential with a dotted but mixed-case value is still reported",
			env:  pair("SMTP_PASSWORD", "Hunter2.Prod.Passw0rd"),
			want: 1,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := iacFindings(t, "deployment.yaml", deployment(tc.env), "IAC-502")
			if len(got) != tc.want {
				for _, f := range got {
					t.Logf("  %s line %d: %s", f.RuleID, f.Location.StartLine, f.Message)
				}
				t.Fatalf("IAC-502 fired %d times, want %d", len(got), tc.want)
			}
		})
	}
}

// The name and value decisions are pure functions of the match, so the same
// exclusions hold on the Compose form (IAC-503) without a second rule.
func TestIAC503CredentialHostIsNotACredential(t *testing.T) {
	compose := func(lines ...string) string {
		out := "services:\n  shop:\n    image: app:1\n    environment:\n"
		for _, l := range lines {
			out += "      - " + l + "\n"
		}
		return out
	}
	cases := []struct {
		name string
		body string
		want int
	}{
		{"credential host", compose("SHOP_REGISTRY_CREDENTIAL_HOST=registry.example.test"), 0},
		{"credential hostname", compose("SHOP_REGISTRY_CREDENTIAL_HOSTNAME=registry.example.test"), 0},
		{"a hostname value under a credential name", compose("API_TOKEN=auth.example.test"), 0},
		{"a real password", compose("DB_PASSWORD=hunter2-prod-Passw0rd"), 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := iacFindings(t, "docker-compose.yml", tc.body, "IAC-503"); len(got) != tc.want {
				t.Fatalf("IAC-503 fired %d times, want %d", len(got), tc.want)
			}
		})
	}
}
