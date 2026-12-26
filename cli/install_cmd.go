package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	nox "github.com/nox-hq/nox/core"
	"github.com/nox-hq/nox/registry"
	"github.com/nox-hq/nox/registry/oci"
)

// runInstall reads .nox.yaml's plugins.required block and installs every
// listed plugin at the requested version constraint. Operates like
// `npm install` / `bundle install`: idempotent, fast on repeat runs,
// pulls only what's missing or version-mismatched.
//
// On success exits 0; non-zero on any individual plugin failure (the
// rest still attempt to install so a single bad entry doesn't block
// the whole project).
func runInstall(args []string) int {
	fs := flag.NewFlagSet("install", flag.ContinueOnError)
	var (
		root              string
		quiet             bool
		projectRegistries bool
	)
	fs.StringVar(&root, "root", ".", "project root containing .nox.yaml")
	fs.BoolVar(&quiet, "quiet", false, "suppress per-plugin progress lines")
	fs.BoolVar(&projectRegistries, "project-registries", false, "also resolve from the registries .nox.yaml lists (plugins.registries), for this install only")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	cfg, err := nox.LoadScanConfig(root)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: loading .nox.yaml: %v\n", err)
		return 2
	}
	if len(cfg.Plugins.Required) == 0 {
		fmt.Fprintln(os.Stderr, "no plugins listed in .nox.yaml (plugins.required is empty)")
		return 0
	}

	statePath := DefaultStatePath()
	st, err := LoadState(statePath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: loading state: %v\n", err)
		return 2
	}

	// The registries a project lists are the project's, not the operator's:
	// they are consulted only when the operator passes --project-registries,
	// and only for this install. They are never written into the state.
	operatorSources := st.Sources
	if projectRegistries {
		st.Sources = withRegistries(st.Sources, cfg.Plugins.Registries)
	} else if len(cfg.Plugins.Registries) > 0 {
		fmt.Fprintf(os.Stderr, "[install] plugins.registries in .nox.yaml was not used; pass --project-registries to use it for this install, or add a registry with `nox registry add`.\n")
	}
	noteIgnoredTrustPolicy("[install]", &cfg.Plugins)

	if len(st.Sources) == 0 {
		fmt.Fprintln(os.Stderr, "no registries configured (default registry should auto-add — try `nox doctor`)")
		return 2
	}

	failed := 0
	for _, spec := range cfg.Plugins.Required {
		name, constraint := parseNameVersion(spec)
		if !quiet {
			fmt.Printf("[install] %s@%s\n", name, constraint)
		}
		if err := installOne(name, constraint, st); err != nil {
			fmt.Fprintf(os.Stderr, "error: %s: %v\n", name, err)
			failed++
		}
	}

	st.Sources = operatorSources
	if err := SaveState(statePath, st); err != nil {
		fmt.Fprintf(os.Stderr, "error: saving state: %v\n", err)
		return 2
	}

	if failed > 0 {
		return 1
	}
	if !quiet {
		fmt.Printf("[install] %d plugins resolved.\n", len(cfg.Plugins.Required))
	}
	return 0
}

// autoInstallProjectPlugins is the entry point used by `nox scan` to
// silently install the project's required plugins before the scan
// runs. Tolerates partial failure — the scan should still proceed in
// e.g. offline environments where a plugin can't be fetched.
//
// Only a requirement the installed state does not satisfy is installed, and
// under --offline nothing is: the plugins still missing are named and the
// scan runs without them.
func autoInstallProjectPlugins(root string, pcfg *nox.PluginsConfig, quiet, offline bool) int {
	_ = root
	statePath := DefaultStatePath()
	st, err := LoadState(statePath)
	if err != nil {
		return 2
	}

	missing := unsatisfiedRequired(pcfg.Required, st)
	if len(missing) == 0 {
		return 0
	}
	if offline {
		fmt.Fprintf(os.Stderr, "[plugins] --offline: not installing %d required plugin(s), which will not run: %s\n",
			len(missing), strings.Join(missing, ", "))
		return 1
	}

	// The project being scanned may ask for plugins, but it does not choose
	// where they come from or how far they are trusted: those are the
	// operator's (state, flags, environment). A registry or trust policy the
	// project names is reported and not used.
	if len(pcfg.Registries) > 0 {
		fmt.Fprintf(os.Stderr, "[plugins] plugins.registries in the scanned project's .nox.yaml was not used: plugins are installed only from the registries you configured (`nox registry add`).\n")
	}
	noteIgnoredTrustPolicy("[plugins]", pcfg)

	if !quiet {
		fmt.Printf("[plugins] auto-installing %d required plugin(s) from .nox.yaml\n", len(missing))
	}

	failed := 0
	for _, spec := range missing {
		name, constraint := parseNameVersion(spec)
		if err := installOne(name, constraint, st); err != nil {
			fmt.Fprintf(os.Stderr, "[plugins] %s: %v\n", name, err)
			failed++
		}
	}
	if err := SaveState(statePath, st); err != nil {
		fmt.Fprintf(os.Stderr, "[plugins] saving state: %v\n", err)
		return 2
	}
	if failed > 0 {
		return 1
	}
	return 0
}

// withRegistries returns sources plus each registry ref not already among
// them, as a new slice: the caller's sources are left as they were.
func withRegistries(sources []registry.Source, refs []string) []registry.Source {
	out := append([]registry.Source(nil), sources...)
	for _, r := range refs {
		src := parseRegistryRef(r)
		if src.URL == "" {
			continue
		}
		have := false
		for _, existing := range out {
			if existing.URL == src.URL {
				have = true
				break
			}
		}
		if !have {
			out = append(out, src)
		}
	}
	return out
}

// noteIgnoredTrustPolicy says that plugins.trust_policy in a project's
// .nox.yaml was not applied, and how the operator chooses one.
func noteIgnoredTrustPolicy(prefix string, pcfg *nox.PluginsConfig) {
	if strings.TrimSpace(pcfg.TrustPolicy) == "" {
		return
	}
	fmt.Fprintf(os.Stderr, "%s plugins.trust_policy in .nox.yaml was not applied; the trust policy is the operator's: pass --trust-policy to `nox plugin install`, or set %s.\n", prefix, pluginTrustPolicyEnv)
}

// unsatisfiedRequired returns the plugins.required specs the installed state
// does not satisfy, in order. The installed version is matched against the
// constraint; it used to be compared to it as a string, so `^0.7.0` never
// equalled `0.7.3` and every scan resolved every requirement against the
// registry again (#936). A constraint that does not parse is satisfied only by
// that exact version, as before.
func unsatisfiedRequired(required []string, st *State) []string {
	var missing []string
	for _, spec := range required {
		name, constraint := parseNameVersion(spec)
		ip := st.FindPlugin(name)
		if ip == nil || !versionSatisfies(ip.Version, constraint) {
			missing = append(missing, spec)
		}
	}
	return missing
}

func versionSatisfies(installed, constraint string) bool {
	if constraint == "*" || installed == constraint {
		return true
	}
	con, err := registry.ParseConstraint(constraint)
	if err != nil {
		return false
	}
	v, err := registry.ParseVersion(installed)
	return err == nil && con.Match(v)
}

// warnDeprecatedRequired names each required plugin the registry has retired.
// It reads only the cached index, so it holds under --offline and costs a scan
// nothing; with no cache it says nothing. It runs on every scan because the
// projects that need it most installed the plugin before it was retired and
// never see `nox plugin install` again (#936).
func warnDeprecatedRequired(w io.Writer, required []string, st *State) {
	c := newRegistryClient(st)
	for _, spec := range required {
		name, _ := parseNameVersion(spec)
		if p, ok := c.CachedEntry(name); ok {
			printDeprecation(w, &p)
		}
	}
}

// installOne resolves and installs a single plugin into the given
// state. Idempotent: skips if already present at the resolved version.
// State is mutated in place; caller persists.
func installOne(name, constraint string, st *State) error {
	if ip := st.FindPlugin(name); ip != nil && constraint != "*" && ip.Version == constraint {
		return nil
	}

	// Enforce the operator's trust policy here too: this path drives .nox.yaml
	// plugins.required installs (including scan-time auto-install). The
	// policy is the operator's (NOX_PLUGIN_TRUST_POLICY, else "default"),
	// never the project's, and the store refuses before it unpacks.
	policyName := resolveTrustPolicy("", false, false, false)
	store, err := newOCIStoreWithPolicy(policyName)
	if err != nil {
		return err
	}
	client := newRegistryClient(st)
	ctx := context.Background()

	ve, err := client.Resolve(ctx, name, constraint, registry.WithNoxVersion(version))
	if err != nil && ve == nil {
		// Nothing resolved. When a registry could not be read the error says so,
		// because the version may be listed there (#1470).
		return fmt.Errorf("resolving: %w", err)
	}
	// Resolved from a registry that answered while another one failed: the
	// install proceeds and the gap is named on stderr.
	warnRegistryGaps(err)
	if ip := st.FindPlugin(name); ip != nil && ip.Version == ve.Version {
		return nil
	}

	artifact, err := store.Fetch(ctx, name, ve)
	var refused *oci.TrustError
	if errors.As(err, &refused) {
		return fmt.Errorf("blocked by trust policy %q: %w", policyName, err)
	}
	if err != nil {
		return fmt.Errorf("fetching: %w", err)
	}

	// Fail closed: never auto-install an artifact that violates the trust policy.
	if msgs, fatal := trustViolationsBlock(artifact.VerifyResult, policyName, false); fatal {
		return fmt.Errorf("blocked by trust policy %q: %s", policyName, strings.Join(msgs, "; "))
	}

	now := time.Now()
	ip := &InstalledPlugin{
		Name:        name,
		Version:     ve.Version,
		Digest:      artifact.Digest,
		BinaryPath:  artifact.BinaryPath,
		TrustLevel:  artifact.VerifyResult.Level.String(),
		RiskClass:   ve.RiskClass,
		Track:       string(trackForPlugin(ctx, client, name)),
		InstalledAt: now,
		UpdatedAt:   now,
	}
	ip.RecordBinaryDigest()
	st.AddPlugin(ip)
	return nil
}

// parseRegistryRef accepts a bare URL or `name=url` and returns a
// registry.Source. Names are derived from the URL host when omitted.
func parseRegistryRef(ref string) registry.Source {
	ref = strings.TrimSpace(ref)
	if ref == "" {
		return registry.Source{}
	}
	if eq := strings.IndexByte(ref, '='); eq > 0 {
		return registry.Source{
			Name: strings.TrimSpace(ref[:eq]),
			URL:  strings.TrimSpace(ref[eq+1:]),
		}
	}
	return registry.Source{Name: deriveSourceName(ref), URL: ref}
}

func deriveSourceName(rawURL string) string {
	// Cheap parse: take the host portion between "://" and the next "/".
	rest := rawURL
	if i := strings.Index(rest, "://"); i >= 0 {
		rest = rest[i+3:]
	}
	if j := strings.IndexByte(rest, '/'); j >= 0 {
		rest = rest[:j]
	}
	return rest
}
