package plugin

import (
	"runtime"
	"strings"
)

// baselineEnvVars are passed to every plugin process whatever its policy.
//
// They describe the machine, not the operator's accounts: where programs and
// temporary files live, the locale, and how to reach the network (proxy and CA
// bundle). Without them a plugin cannot start a subprocess, resolve its home
// directory or make any HTTPS call behind a corporate proxy. Nothing here is a
// credential by design; a proxy URL can embed one, which is the operator's
// choice and the one way to reach the network they configured.
var baselineEnvVars = []string{
	// POSIX
	"PATH", "HOME", "USER", "LOGNAME", "SHELL", "TMPDIR", "TMP", "TEMP",
	"LANG", "LANGUAGE", "LC_ALL", "TZ", "TERM", "NO_COLOR",
	"XDG_CACHE_HOME", "XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_RUNTIME_DIR",
	// Network reachability
	"HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "SSL_CERT_FILE", "SSL_CERT_DIR",
	// Windows: without SystemRoot even DNS resolution fails in a child.
	"SYSTEMROOT", "SYSTEMDRIVE", "WINDIR", "COMSPEC", "PATHEXT", "USERPROFILE",
	"USERNAME", "HOMEDRIVE", "HOMEPATH", "APPDATA", "LOCALAPPDATA",
	"PROGRAMDATA", "PROGRAMFILES", "PROGRAMFILES(X86)", "NUMBER_OF_PROCESSORS",
	"PROCESSOR_ARCHITECTURE",
}

// baselineEnvPrefixes admits every locale category (LC_CTYPE, LC_TIME, ...).
var baselineEnvPrefixes = []string{"LC_"}

// pluginEnv builds the environment a plugin process starts with: the baseline,
// plus the variables the plugin's policy allows, taken from the host
// environment in its order. Every other host variable is withheld.
//
// This is where AllowedEnvVars is enforced. ValidateManifest checks only what a
// plugin DECLARES against the allowlist, and the plugin was started before its
// manifest could be read, so until this existed every plugin inherited the
// whole host environment — cloud keys and GITHUB_TOKEN included — whatever its
// track allowed. Enforcing at launch needs nothing from the plugin: the policy
// is resolved from the registry track before the process starts.
//
// Names compare case-insensitively on Windows, where the environment is
// case-insensitive (Path and PATH are one variable), and exactly elsewhere.
// Proxy variables are admitted in both cases on every OS, because curl-style
// tools read the lower-case form.
func pluginEnv(environ, allowed []string, goos string) []string {
	fold := goos == "windows"
	admit := make(map[string]bool, len(baselineEnvVars)+len(allowed))
	add := func(name string) {
		if fold {
			name = strings.ToUpper(name)
		}
		admit[name] = true
	}
	for _, name := range baselineEnvVars {
		add(name)
	}
	for _, name := range []string{"http_proxy", "https_proxy", "no_proxy"} {
		add(name)
	}
	for _, name := range allowed {
		add(name)
	}

	out := make([]string, 0, len(admit))
	for _, kv := range environ {
		name, _, ok := strings.Cut(kv, "=")
		if !ok || name == "" {
			continue
		}
		key := name
		if fold {
			key = strings.ToUpper(name)
		}
		if admit[key] || hasAnyPrefix(key, baselineEnvPrefixes) {
			out = append(out, kv)
		}
	}
	return out
}

func hasAnyPrefix(s string, prefixes []string) bool {
	for _, p := range prefixes {
		if strings.HasPrefix(s, p) {
			return true
		}
	}
	return false
}

// hostGOOS is indirected so tests can exercise the Windows folding rule.
var hostGOOS = runtime.GOOS
