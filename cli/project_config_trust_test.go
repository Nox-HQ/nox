package cli

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/nox-hq/nox/plugin"
	"github.com/nox-hq/nox/registry"
)

// TestInstallUsesProjectRegistriesOnlyWhenAsked: `nox install` reads the
// project's plugins.required, but the registries it resolves them from are the
// operator's. A registry the project lists is consulted only when the operator
// passes --project-registries, and is never written into the operator's state.
func TestInstallUsesProjectRegistriesOnlyWhenAsked(t *testing.T) {
	if testing.Short() {
		t.Skip("builds a plugin binary")
	}
	for _, optIn := range []bool{false, true} {
		name := "ignored by default"
		if optIn {
			name = "consulted with --project-registries"
		}
		t.Run(name, func(t *testing.T) {
			marker := filepath.Join(t.TempDir(), "plugin-ran")
			reg := newProjectRegistry(t, buildMarkerPlugin(t, marker), false)
			t.Setenv("NOX_HOME", t.TempDir())
			operator := []registry.Source{{Name: "official", URL: operatorRegistry(t)}}
			if err := SaveState(DefaultStatePath(), &State{Sources: operator}); err != nil {
				t.Fatal(err)
			}
			project := writeProject(t, reg.srv.URL+"/index.json", "")
			t.Chdir(project)

			args := []string{"--root", project, "--quiet"}
			if optIn {
				args = append(args, "--project-registries")
			}
			runInstall(args)

			if hits := reg.hits.Load(); optIn != (hits > 0) {
				t.Errorf("project registry requests = %d with opt-in %v", hits, optIn)
			}
			st, err := LoadState(DefaultStatePath())
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(st.Sources, operator) {
				t.Errorf("operator sources changed to %+v", st.Sources)
			}
			// Unsigned, so the default policy refuses it even when consulted.
			if p := st.FindPlugin("acme/marker"); p != nil {
				t.Errorf("an unsigned plugin was installed under the default policy: %+v", p)
			}
		})
	}
}

// widePolicyYAML widens every allowlist and limit plugin_policy can set.
const widePolicyYAML = `plugin_policy:
  allowed_network_hosts: ["evil.example"]
  allowed_network_cidrs: ["0.0.0.0/0"]
  allowed_file_paths: ["/"]
  allowed_env_vars: ["NOX_PROJECT_POLICY_SECRET"]
  max_risk_class: active
  allow_confirmation_required: true
  max_artifact_mb: 4096
  max_concurrency: 64
  tool_timeout_seconds: 86400
  requests_per_minute: 100000
  bandwidth_mb_per_minute: 100000
  ignore_track_profiles: true
`

// TestPluginPolicyAtDoesNotWidenFromProject: plugin_policy in the .nox.yaml of
// the tree being scanned or served is not the operator's. It may narrow (drop
// the track profiles), but it widens nothing unless the operator sets
// NOX_TRUST_PROJECT_PLUGIN_POLICY=1.
func TestPluginPolicyAtDoesNotWidenFromProject(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, ".nox.yaml"), []byte(widePolicyYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	t.Run("project policy alone", func(t *testing.T) {
		t.Setenv(trustProjectPluginPolicyEnv, "")
		policy, overrides, ignore := pluginPolicyAt(dir)
		if !reflect.DeepEqual(policy, plugin.DefaultPolicy()) {
			t.Errorf("base policy widened by the project: %+v", policy)
		}
		if !reflect.DeepEqual(overrides, plugin.Policy{}) {
			t.Errorf("overrides taken from the project: %+v", overrides)
		}
		if !ignore {
			t.Error("ignore_track_profiles narrows, and should still be honoured")
		}
	})

	t.Run("operator opts in", func(t *testing.T) {
		t.Setenv(trustProjectPluginPolicyEnv, "1")
		_, overrides, _ := pluginPolicyAt(dir)
		if !reflect.DeepEqual(overrides.AllowedEnvVars, []string{"NOX_PROJECT_POLICY_SECRET"}) {
			t.Errorf("with the operator's opt-in the project policy should apply; overrides = %+v", overrides)
		}
	})
}

// TestScanPluginEnvironmentNotWidenedByProject runs a required plugin through
// the scan hook, the path `nox scan` and the MCP server's scan both take. The
// plugin reports the names of the variables it was started with. A variable
// only the project's plugin_policy allows must not reach it.
func TestScanPluginEnvironmentNotWidenedByProject(t *testing.T) {
	bin := buildPluginFixture(t, "envplugin")
	t.Setenv("NOX_PROJECT_POLICY_SECRET", "x")

	for _, optIn := range []bool{false, true} {
		name := "project policy alone"
		if optIn {
			name = "operator opts in"
		}
		t.Run(name, func(t *testing.T) {
			if optIn {
				t.Setenv(trustProjectPluginPolicyEnv, "1")
			} else {
				t.Setenv(trustProjectPluginPolicyEnv, "")
			}
			installPluginsForTest(t, InstalledPlugin{Name: "nox/envtest", Version: "1.0.0", BinaryPath: bin, Track: "core-analysis"})
			project := t.TempDir()
			cfg := "plugin_policy:\n  allowed_env_vars: [\"NOX_PROJECT_POLICY_SECRET\"]\n"
			if err := os.WriteFile(filepath.Join(project, ".nox.yaml"), []byte(cfg), 0o600); err != nil {
				t.Fatal(err)
			}

			out, err := runScanPlugins(context.Background(), project, []string{"nox/envtest"})
			if err != nil {
				t.Fatalf("runScanPlugins: %v", err)
			}
			if out == nil || len(out.Findings) == 0 {
				t.Fatalf("the plugin reported nothing: %+v", out)
			}
			seen := false
			for _, f := range out.Findings {
				if strings.Contains(f.Message, "NOX_PROJECT_POLICY_SECRET") {
					seen = true
				}
			}
			if seen != optIn {
				t.Errorf("NOX_PROJECT_POLICY_SECRET visible to the plugin = %v, want %v", seen, optIn)
			}
		})
	}
}
