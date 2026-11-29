package plugin

import (
	"time"

	"github.com/nox-hq/nox/registry"
)

// ProfileForTrack returns a pre-built safety Policy for the given track.
// The returned policy encodes the default safety characteristics for the track
// (e.g. passive tracks get stricter limits than active tracks).
// Returns DefaultPolicy() for unrecognized tracks.
func ProfileForTrack(track registry.Track) Policy {
	switch track {
	case registry.TrackCoreAnalysis:
		return Policy{
			MaxRiskClass: RiskClassPassive,
			// Analysis plugins drive the language toolchain (nox/reachability
			// runs the Go toolchain), which must see the operator's module
			// proxy, private-module and cache settings.
			AllowedEnvVars:        goToolchainEnvVars,
			MaxArtifactBytes:      50 * 1024 * 1024, // 50 MB — large codebases
			MaxConcurrency:        4,
			ToolInvocationTimeout: 2 * time.Minute,
			RequestsPerMinute:     120,
			BandwidthBytesPerMin:  100 * 1024 * 1024,
		}

	case registry.TrackDynamicRuntime:
		return Policy{
			MaxRiskClass:          RiskClassActive,
			AllowConfirmationReqd: true,
			AllowedNetworkHosts:   []string{"localhost", "127.0.0.1", "::1"},
			// Where the cluster is: nox/k8s-runtime reads KUBECONFIG, and
			// in-cluster configuration is found through the service variables.
			AllowedEnvVars:        []string{"KUBECONFIG", "KUBERNETES_SERVICE_HOST", "KUBERNETES_SERVICE_PORT"},
			MaxArtifactBytes:      10 * 1024 * 1024,
			MaxConcurrency:        2,
			ToolInvocationTimeout: 5 * time.Minute,
			RequestsPerMinute:     60,
			BandwidthBytesPerMin:  50 * 1024 * 1024,
		}

	case registry.TrackAISecurity:
		return Policy{
			MaxRiskClass:          RiskClassPassive,
			MaxArtifactBytes:      50 * 1024 * 1024,
			MaxConcurrency:        4,
			ToolInvocationTimeout: 2 * time.Minute,
			RequestsPerMinute:     120,
			BandwidthBytesPerMin:  100 * 1024 * 1024,
		}

	case registry.TrackThreatModeling:
		return Policy{
			MaxRiskClass:          RiskClassPassive,
			MaxArtifactBytes:      20 * 1024 * 1024,
			MaxConcurrency:        2,
			ToolInvocationTimeout: 2 * time.Minute,
			RequestsPerMinute:     60,
			BandwidthBytesPerMin:  50 * 1024 * 1024,
		}

	case registry.TrackSupplyChain:
		return Policy{
			MaxRiskClass: RiskClassPassive,
			// The package registries a provenance check has to read. npm and
			// PyPI were here; Go's module proxy, the same thing for Go, was
			// not, so nox/freshness -- which checks a Go dependency's age and
			// withdrawal at proxy.golang.org -- was rejected at registration
			// under the track built for it. Exactly that host, no wildcard.
			//
			// pypi.org is listed as well as *.pypi.org because a wildcard does
			// not match its apex, and PyPI's JSON API is the apex
			// (pypi.org/pypi/<name>/json): *.pypi.org alone let a plugin reach
			// every PyPI host except the one with the metadata.
			AllowedNetworkHosts:   []string{"*.osv.dev", "*.github.com", "*.npmjs.org", "*.pypi.org", "pypi.org", "proxy.golang.org"},
			MaxArtifactBytes:      20 * 1024 * 1024,
			MaxConcurrency:        4,
			ToolInvocationTimeout: 3 * time.Minute,
			RequestsPerMinute:     120,
			BandwidthBytesPerMin:  100 * 1024 * 1024,
		}

	case registry.TrackIntelligence:
		return Policy{
			MaxRiskClass:          RiskClassPassive,
			AllowedNetworkHosts:   []string{"*.osv.dev", "*.github.com", "*.nvd.nist.gov"},
			MaxArtifactBytes:      10 * 1024 * 1024,
			MaxConcurrency:        2,
			ToolInvocationTimeout: 3 * time.Minute,
			RequestsPerMinute:     60,
			BandwidthBytesPerMin:  50 * 1024 * 1024,
		}

	case registry.TrackPolicyGovernance:
		return Policy{
			MaxRiskClass:          RiskClassPassive,
			MaxArtifactBytes:      10 * 1024 * 1024,
			MaxConcurrency:        2,
			ToolInvocationTimeout: 1 * time.Minute,
			RequestsPerMinute:     60,
			BandwidthBytesPerMin:  50 * 1024 * 1024,
		}

	case registry.TrackIncidentReadiness:
		return Policy{
			MaxRiskClass:          RiskClassPassive,
			MaxArtifactBytes:      10 * 1024 * 1024,
			MaxConcurrency:        2,
			ToolInvocationTimeout: 1 * time.Minute,
			RequestsPerMinute:     60,
			BandwidthBytesPerMin:  50 * 1024 * 1024,
		}

	case registry.TrackDeveloperExperience:
		return Policy{
			MaxRiskClass:          RiskClassPassive,
			MaxArtifactBytes:      20 * 1024 * 1024,
			MaxConcurrency:        4,
			ToolInvocationTimeout: 1 * time.Minute,
			RequestsPerMinute:     120,
			BandwidthBytesPerMin:  100 * 1024 * 1024,
		}

	case registry.TrackAgentAssistance:
		return Policy{
			MaxRiskClass:        RiskClassPassive,
			AllowedNetworkHosts: []string{"*.openai.com", "*.anthropic.com", "*.googleapis.com"},
			// The model provider the operator configured for nox (NOX_AI_*),
			// and the vendor keys of the two default providers. Other
			// credentials a provider can use (AWS keys for Bedrock,
			// GITHUB_TOKEN for Copilot) are the operator's to allow in
			// plugin_policy.allowed_env_vars; that list replaces this one.
			//
			// The NOX_AI_ triage settings are listed too: a scan's post-scan
			// call carries no tool input, so for nox/triage-agent in a scan the
			// environment is the only place they can come from. Without
			// NOX_AI_TRIAGE its AI pass cannot be switched on at all.
			AllowedEnvVars: []string{
				"NOX_AI_PROVIDER", "NOX_AI_API_KEY", "NOX_AI_MODEL", "NOX_AI_BASE_URL",
				"NOX_AI_TRIAGE", "NOX_AI_CACHE", "NOX_AI_MAX_FINDINGS",
				"NOX_AI_CONCURRENCY", "NOX_AI_TIMEOUT",
				"OPENAI_API_KEY", "ANTHROPIC_API_KEY",
			},
			MaxArtifactBytes:      10 * 1024 * 1024,
			MaxConcurrency:        2,
			ToolInvocationTimeout: 2 * time.Minute,
			RequestsPerMinute:     30,
			BandwidthBytesPerMin:  50 * 1024 * 1024,
		}

	default:
		return DefaultPolicy()
	}
}

// MergeWithUserPolicy merges a track-specific profile with user-provided policy
// overrides. User values take precedence where set (non-zero). This allows users
// to tighten or relax track defaults via .nox.yaml.
func MergeWithUserPolicy(profile, user *Policy) Policy {
	merged := *profile

	if len(user.AllowedNetworkHosts) > 0 {
		merged.AllowedNetworkHosts = user.AllowedNetworkHosts
	}
	if len(user.AllowedNetworkCIDRs) > 0 {
		merged.AllowedNetworkCIDRs = user.AllowedNetworkCIDRs
	}
	if len(user.AllowedFilePaths) > 0 {
		merged.AllowedFilePaths = user.AllowedFilePaths
	}
	if len(user.AllowedEnvVars) > 0 {
		merged.AllowedEnvVars = user.AllowedEnvVars
	}
	if user.MaxRiskClass != "" {
		merged.MaxRiskClass = user.MaxRiskClass
	}
	if user.AllowConfirmationReqd {
		merged.AllowConfirmationReqd = true
	}
	if user.MaxArtifactBytes > 0 {
		merged.MaxArtifactBytes = user.MaxArtifactBytes
	}
	if user.MaxConcurrency > 0 {
		merged.MaxConcurrency = user.MaxConcurrency
	}
	if user.ToolInvocationTimeout > 0 {
		merged.ToolInvocationTimeout = user.ToolInvocationTimeout
	}
	if user.RequestsPerMinute > 0 {
		merged.RequestsPerMinute = user.RequestsPerMinute
	}
	if user.BandwidthBytesPerMin > 0 {
		merged.BandwidthBytesPerMin = user.BandwidthBytesPerMin
	}

	return merged
}

// EffectivePolicy resolves the policy enforced against a single plugin.
//
// The track is the base: it decides what class of plugin this is and therefore
// what it may reasonably need — a dynamic-runtime scanner has to reach
// localhost, a core-analysis plugin never does. The operator's .nox.yaml then
// overrides on top, so a project can always widen or tighten what its own
// plugins get.
//
// SECURITY: track MUST come from the registry entry the plugin was installed
// from, never from the plugin itself. The gRPC manifest deliberately carries no
// track field — a self-declared track would let a plugin choose its own
// sandbox, which is not a sandbox. Callers that cannot establish a trustworthy
// track (a --local sideloaded binary, an install predating track recording)
// must pass an empty track, which falls back to the strict DefaultPolicy.
//
// ignoreTrackProfiles forces that strict base regardless of track; see
// PolicyConfig.IgnoreTrackProfiles for why an explicit opt-out is required
// rather than expressible through overrides.
func EffectivePolicy(track registry.Track, overrides *Policy, ignoreTrackProfiles bool) Policy {
	base := DefaultPolicy()
	if !ignoreTrackProfiles && registry.ValidTrack(track) {
		base = ProfileForTrack(track)
	}
	if overrides == nil {
		return base
	}
	return MergeWithUserPolicy(&base, overrides)
}

// goToolchainEnvVars are the Go toolchain's configuration variables: module
// proxy and checksum settings, private-module patterns, cache and workspace
// locations. GOAUTH is deliberately absent; it names a credential helper.
var goToolchainEnvVars = []string{
	"GOPATH", "GOROOT", "GOMODCACHE", "GOCACHE", "GOTMPDIR", "GOENV", "GOWORK",
	"GOFLAGS", "GOTOOLCHAIN", "GOPROXY", "GOPRIVATE", "GONOPROXY", "GONOSUMDB",
	"GOSUMDB", "GOINSECURE", "GOVCS", "GO111MODULE", "GOBIN",
}
