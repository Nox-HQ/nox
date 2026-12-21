package cli

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"

	"github.com/nox-hq/nox/core"
	"github.com/nox-hq/nox/plugin"
)

// trustProjectPluginPolicyEnv is the operator's opt-in to the plugin_policy
// a workspace's .nox.yaml declares. Without it that block cannot widen what a
// plugin may reach.
const trustProjectPluginPolicyEnv = "NOX_TRUST_PROJECT_PLUGIN_POLICY"

// ignoredPolicyNotices remembers the workspaces already told that their
// plugin_policy was not applied, so a scan says it once.
var ignoredPolicyNotices sync.Map

// pluginPolicyAt reads the plugin trust policy for a workspace: the base
// policy, the per-plugin overrides, and whether track profiles are ignored.
// Scans, `nox serve --plugins` and `nox plugin call` all read it here, so an
// agent calling a plugin through MCP is held to the policy a scan of the same
// workspace would apply.
//
// The workspace's .nox.yaml is not the operator's: it travels with the code
// being scanned. So its plugin_policy can only narrow. ignore_track_profiles
// is honoured, since it drops the track's allowances. Every other key (the
// network, file and environment allowlists, the risk class, confirmation and
// the limits) is applied only when the operator sets
// NOX_TRUST_PROJECT_PLUGIN_POLICY=1. Otherwise the strict default and the
// track's profile apply, and the scan says the block was not applied.
func pluginPolicyAt(target string) (policy, overrides plugin.Policy, ignoreTrackProfiles bool) {
	policy = plugin.DefaultPolicy()
	cfgPath := filepath.Join(core.ConfigRoot(target), ".nox.yaml")
	cfg, err := plugin.LoadConfig(cfgPath)
	if err != nil {
		return policy, overrides, false
	}
	ignoreTrackProfiles = cfg.PluginPolicy.IgnoreTrackProfiles
	if trustProjectPluginPolicy() {
		return plugin.ToPolicy(&cfg.PluginPolicy), plugin.Overrides(&cfg.PluginPolicy), ignoreTrackProfiles
	}
	widening := cfg.PluginPolicy
	widening.IgnoreTrackProfiles = false
	if !reflect.DeepEqual(widening, core.PluginPolicyConfig{}) {
		if _, told := ignoredPolicyNotices.LoadOrStore(cfgPath, true); !told {
			fmt.Fprintf(os.Stderr, "[plugins] plugin_policy in %s was not applied: a workspace's config cannot widen what plugins may reach. Set %s=1 to apply it.\n", cfgPath, trustProjectPluginPolicyEnv)
		}
	}
	return policy, overrides, ignoreTrackProfiles
}

// trustProjectPluginPolicy reports whether the operator opted in to the
// workspace's plugin_policy.
func trustProjectPluginPolicy() bool {
	v := strings.TrimSpace(os.Getenv(trustProjectPluginPolicyEnv))
	return v == "1" || strings.EqualFold(v, "true")
}

// servePluginHost starts a plugin host for `nox serve --plugins`, or returns
// nil when the flag is off.
//
// Hosting is opt-in. With a host attached the MCP server offers plugin.list
// and plugin.call_tool, and a call starts a plugin subprocess on the agent's
// behalf; the operator chooses that, the agent does not. The plugins hosted are
// every installed one, each passing the checks a scan applies before it runs
// one: the binary exists, matches the digest recorded at install, and its
// track's safety profile is enforced under the policy pluginPolicyAt gives
// for configRoot. A plugin that fails any of them is returned as a warning and the
// rest are still hosted.
func servePluginHost(ctx context.Context, enabled bool, configRoot string) (*plugin.Host, []string, error) {
	if !enabled {
		return nil, nil, nil
	}
	st, err := LoadState(DefaultStatePath())
	if err != nil {
		return nil, nil, fmt.Errorf("loading plugin state: %w", err)
	}
	names := make([]string, 0, len(st.Plugins))
	for i := range st.Plugins {
		names = append(names, st.Plugins[i].Name)
	}
	binaries, unusable, err := installedPluginBinaries(names)
	if err != nil {
		return nil, nil, err
	}

	var warnings []string
	for _, d := range unusable {
		if !d.Advisory {
			// The checks are worded for a scan's plugins.required; here
			// every installed plugin is asked for, so "required" misleads.
			warnings = append(warnings, strings.TrimPrefix(d.Detail, "required "))
		}
	}

	policy, overrides, ignoreTrackProfiles := pluginPolicyAt(configRoot)
	host := plugin.NewHost(
		plugin.WithPolicy(&policy),
		plugin.WithPolicyOverrides(&overrides),
		plugin.WithIgnoreTrackProfiles(ignoreTrackProfiles),
	)
	for _, bin := range binaries {
		if regErr := host.RegisterBinaryWithTrack(ctx, bin.path, nil, bin.track); regErr != nil {
			warnings = append(warnings, fmt.Sprintf("plugin %q was not hosted: %v", bin.name, regErr))
		}
	}
	return host, warnings, nil
}
