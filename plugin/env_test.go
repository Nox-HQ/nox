package plugin

import (
	"context"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"testing"
	"time"

	"github.com/nox-hq/nox/registry"
)

func names(env []string) []string {
	out := make([]string, 0, len(env))
	for _, kv := range env {
		for i := 0; i < len(kv); i++ {
			if kv[i] == '=' {
				out = append(out, kv[:i])
				break
			}
		}
	}
	return out
}

func TestPluginEnv_WithholdsEverythingNotAllowed(t *testing.T) {
	host := []string{
		"PATH=/usr/bin", "HOME=/home/u", "LC_CTYPE=C.UTF-8", "https_proxy=http://proxy:3128",
		"AWS_SECRET_ACCESS_KEY=x", "GITHUB_TOKEN=x", "NOX_AI_API_KEY=x", "KUBECONFIG=/k",
		"MALFORMED", "=x",
	}
	tests := []struct {
		name    string
		allowed []string
		goos    string
		want    []string
	}{
		{"baseline only", nil, "linux", []string{"PATH", "HOME", "LC_CTYPE", "https_proxy"}},
		{"allowed name passes, in host order", []string{"KUBECONFIG", "NOX_AI_API_KEY"}, "linux",
			[]string{"PATH", "HOME", "LC_CTYPE", "https_proxy", "NOX_AI_API_KEY", "KUBECONFIG"}},
		{"allowlist is exact on POSIX", []string{"nox_ai_api_key"}, "linux", []string{"PATH", "HOME", "LC_CTYPE", "https_proxy"}},
		{"allowlist folds case on Windows", []string{"nox_ai_api_key"}, "windows",
			[]string{"PATH", "HOME", "LC_CTYPE", "https_proxy", "NOX_AI_API_KEY"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := names(pluginEnv(host, tt.allowed, tt.goos))
			if !slices.Equal(got, tt.want) {
				t.Fatalf("got %v, want %v", got, tt.want)
			}
		})
	}
}

func TestPluginEnv_WindowsBaselineFoldsCase(t *testing.T) {
	got := names(pluginEnv([]string{"Path=C:\\bin", "SystemRoot=C:\\Windows", "GITHUB_TOKEN=x"}, nil, "windows"))
	if want := []string{"Path", "SystemRoot"}; !slices.Equal(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

// The credentials a provider CAN use but its track does not grant must stay
// out of every track's plugins unless the operator allows them.
func TestTrackProfiles_DoNotGrantAmbientCredentials(t *testing.T) {
	for _, track := range []registry.Track{
		registry.TrackCoreAnalysis, registry.TrackDynamicRuntime, registry.TrackAISecurity,
		registry.TrackThreatModeling, registry.TrackSupplyChain, registry.TrackIntelligence,
		registry.TrackPolicyGovernance, registry.TrackIncidentReadiness,
		registry.TrackDeveloperExperience, registry.TrackAgentAssistance, "",
	} {
		allowed := ProfileForTrack(track).AllowedEnvVars
		for _, cred := range []string{"AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN", "GITHUB_TOKEN", "GOAUTH"} {
			if slices.Contains(allowed, cred) {
				t.Errorf("track %q grants %s by default", track, cred)
			}
		}
	}
	// Every NOX_AI_ name nox/triage-agent reads. A scan invokes it with no
	// tool input, so a name missing here is a setting that cannot be made.
	for _, name := range []string{
		"NOX_AI_PROVIDER", "NOX_AI_API_KEY", "NOX_AI_MODEL", "NOX_AI_BASE_URL",
		"NOX_AI_TRIAGE", "NOX_AI_CACHE", "NOX_AI_MAX_FINDINGS", "NOX_AI_CONCURRENCY", "NOX_AI_TIMEOUT",
	} {
		if got := ProfileForTrack(registry.TrackAgentAssistance).AllowedEnvVars; !slices.Contains(got, name) {
			t.Errorf("agent-assistance must pass %s, got %v", name, got)
		}
	}
	if got := ProfileForTrack(registry.TrackDynamicRuntime).AllowedEnvVars; !slices.Contains(got, "KUBECONFIG") {
		t.Errorf("dynamic-runtime must pass KUBECONFIG, got %v", got)
	}
	if got := ProfileForTrack(registry.TrackCoreAnalysis).AllowedEnvVars; !slices.Contains(got, "GOPROXY") {
		t.Errorf("core-analysis must pass the Go toolchain settings, got %v", got)
	}
}

// End-to-end: a real plugin, registered under a track, sees the baseline and
// its track's variables and nothing else from the host environment.
func TestRegisterBinaryWithTrack_PluginSeesOnlyAllowedEnv(t *testing.T) {
	if testing.Short() {
		t.Skip("builds a plugin binary; skipped under -short")
	}
	bin := filepath.Join(t.TempDir(), "envplugin")
	if runtime.GOOS == "windows" {
		bin += ".exe"
	}
	if out, err := exec.Command("go", "build", "-o", bin, "./testdata/envplugin").CombinedOutput(); err != nil {
		t.Fatalf("building test plugin: %v\n%s", err, out)
	}

	t.Setenv("NOX_ENVTEST_AMBIENT_SECRET", "x")
	t.Setenv("NOX_AI_API_KEY", "x")
	t.Setenv("NOX_AI_TRIAGE", "true")
	t.Setenv("KUBECONFIG", "x")

	tests := []struct {
		track    registry.Track
		visible  []string
		withheld []string
	}{
		{registry.TrackAgentAssistance, []string{"NOX_AI_API_KEY", "NOX_AI_TRIAGE", "NOX_PLUGIN_TOKEN"}, []string{"NOX_ENVTEST_AMBIENT_SECRET", "KUBECONFIG"}},
		{registry.TrackDynamicRuntime, []string{"KUBECONFIG"}, []string{"NOX_ENVTEST_AMBIENT_SECRET", "NOX_AI_API_KEY"}},
		{"", nil, []string{"NOX_ENVTEST_AMBIENT_SECRET", "NOX_AI_API_KEY", "KUBECONFIG"}},
	}
	for _, tt := range tests {
		t.Run(string(tt.track), func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
			defer cancel()
			h := NewHost()
			defer func() { _ = h.Close() }()
			if err := h.RegisterBinaryWithTrack(ctx, bin, nil, tt.track); err != nil {
				t.Fatalf("register: %v", err)
			}
			resp, err := h.InvokeTool(ctx, "scan", map[string]any{}, t.TempDir())
			if err != nil {
				t.Fatalf("invoke: %v", err)
			}
			var seen []string
			for _, f := range resp.GetFindings() {
				seen = append(seen, f.GetMessage())
			}
			if !slices.Contains(seen, "PATH") && !slices.Contains(seen, "Path") {
				t.Errorf("baseline PATH missing; plugin saw %v", seen)
			}
			for _, name := range tt.visible {
				if !slices.Contains(seen, name) {
					t.Errorf("%s should be passed under track %q; plugin saw %v", name, tt.track, seen)
				}
			}
			for _, name := range tt.withheld {
				if slices.Contains(seen, name) {
					t.Errorf("%s leaked to a plugin on track %q", name, tt.track)
				}
			}
		})
	}
}
