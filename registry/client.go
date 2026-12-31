package registry

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/nox-hq/nox/core/httpretry"
)

const (
	defaultCacheTTL    = 1 * time.Hour
	defaultHTTPTimeout = 30 * time.Second
	maxIndexSize       = 10 * 1024 * 1024 // 10 MB
)

// supportedSchemas lists schema versions the client can parse.
var supportedSchemas = map[string]bool{
	"1": true,
	"2": true,
}

// Client fetches, caches, and queries plugin registry indexes.
type Client struct {
	sources    []Source
	cache      *fileCache
	httpClient *http.Client
}

// ClientOption is a functional option for configuring a Client.
type ClientOption func(*Client)

// WithCacheDir sets the directory for caching registry indexes.
func WithCacheDir(dir string) ClientOption {
	return func(c *Client) { c.cache.dir = dir }
}

// WithCacheTTL sets how long cached indexes are considered fresh.
func WithCacheTTL(ttl time.Duration) ClientOption {
	return func(c *Client) { c.cache.ttl = ttl }
}

// WithHTTPClient sets a custom HTTP client for registry fetches.
func WithHTTPClient(hc *http.Client) ClientOption {
	return func(c *Client) { c.httpClient = hc }
}

// NewClient creates a registry Client with the given options.
func NewClient(opts ...ClientOption) *Client {
	cacheDir := filepath.Join(os.Getenv("HOME"), ".nox", "cache", "registry")

	c := &Client{
		cache:      newFileCache(cacheDir, defaultCacheTTL),
		httpClient: &http.Client{Timeout: defaultHTTPTimeout},
	}
	for _, opt := range opts {
		opt(c)
	}
	return c
}

// AddSource adds a registry source. Duplicate URLs are silently skipped.
func (c *Client) AddSource(s Source) error {
	if s.Name == "" {
		return errors.New("source name is required")
	}
	if s.URL == "" {
		return errors.New("source URL is required")
	}
	for _, existing := range c.sources {
		if existing.URL == s.URL {
			return nil
		}
	}
	c.sources = append(c.sources, s)
	return nil
}

// RemoveSource removes a registry source by name.
func (c *Client) RemoveSource(name string) error {
	for i, s := range c.sources {
		if s.Name == name {
			c.sources = append(c.sources[:i], c.sources[i+1:]...)
			return nil
		}
	}
	return fmt.Errorf("source %q not found", name)
}

// Sources returns all configured sources.
func (c *Client) Sources() []Source {
	out := make([]Source, len(c.sources))
	copy(out, c.sources)
	return out
}

// Refresh fetches fresh indexes from all sources, updating the cache.
func (c *Client) Refresh(ctx context.Context) error {
	var errs []error
	for _, src := range c.sources {
		idx, err := c.fetch(ctx, src)
		if err != nil {
			errs = append(errs, fmt.Errorf("source %q: %w", src.Name, err))
			continue
		}
		if err := c.cache.store(src, idx); err != nil {
			errs = append(errs, fmt.Errorf("caching %q: %w", src.Name, err))
		}
	}
	return errors.Join(errs...)
}

// SearchOption configures the behavior of Search.
type SearchOption func(*searchConfig)

type searchConfig struct {
	track Track
	tags  []string
}

// WithTrackFilter restricts search results to plugins in the given track.
func WithTrackFilter(t Track) SearchOption {
	return func(sc *searchConfig) { sc.track = t }
}

// WithTagFilter restricts search results to plugins that have all given tags.
func WithTagFilter(tags ...string) SearchOption {
	return func(sc *searchConfig) { sc.tags = tags }
}

// SourceFailure is one registry source that could not be read, and why.
type SourceFailure struct {
	// Source is the configured name of the registry that failed.
	Source string
	// Err is what stopped it: an HTTP error, a parse error, a timeout.
	Err error
}

func (f SourceFailure) Error() string { return fmt.Sprintf("source %q: %v", f.Source, f.Err) }

func (f SourceFailure) Unwrap() error { return f.Err }

// IncompleteError reports registry sources that could not be read while at
// least one other source answered. Whatever the sources that did answer hold is
// still returned to the caller: this error only says the answer is missing
// whatever the failed sources would have contributed, so a plugin that lives
// only there looks like it does not exist.
type IncompleteError struct {
	Failures []SourceFailure
}

func (e *IncompleteError) Error() string {
	parts := make([]string, 0, len(e.Failures))
	for _, f := range e.Failures {
		parts = append(parts, f.Error())
	}
	return "the registry answer is incomplete: could not read " + strings.Join(parts, "; ")
}

// Unwrap exposes the individual source failures to errors.Is and errors.As.
func (e *IncompleteError) Unwrap() []error {
	errs := make([]error, 0, len(e.Failures))
	for _, f := range e.Failures {
		errs = append(errs, f)
	}
	return errs
}

// IsIncomplete reports whether err says that some registry sources could not be
// read although others answered. Results returned together with such an error
// are usable; they are just incomplete, and the error names the sources that
// were missed and why. Callers that need everything should warn on it, and
// callers reporting "not found" should say the answer is incomplete.
func IsIncomplete(err error) bool {
	var inc *IncompleteError
	return errors.As(err, &inc)
}

// Search returns plugins matching a query string (case-insensitive substring
// match on name, description, or tags) across all sources. Optional filters
// restrict results by track and tags.
//
// When some sources could not be read but others answered, the results from the
// working sources are returned together with an *IncompleteError: use
// IsIncomplete to tell that apart from a failure that leaves nothing to show.
func (c *Client) Search(ctx context.Context, query string, opts ...SearchOption) ([]PluginEntry, error) {
	var sc searchConfig
	for _, opt := range opts {
		opt(&sc)
	}

	indexes, err := c.loadAll(ctx)
	if err != nil && !IsIncomplete(err) {
		return nil, err
	}
	incomplete := err

	query = strings.ToLower(query)
	seen := make(map[string]bool)
	var results []PluginEntry

	for _, idx := range indexes {
		for i := range idx.Plugins {
			p := &idx.Plugins[i]
			if seen[p.Name] {
				continue
			}
			if sc.track != "" && p.Track != sc.track {
				continue
			}
			if len(sc.tags) > 0 && !hasAllTags(p.Tags, sc.tags) {
				continue
			}
			if matchesQuery(p, query) {
				seen[p.Name] = true
				results = append(results, *p)
			}
		}
	}
	return results, incomplete
}

// CachedEntry returns the named plugin's entry from the cached indexes, at any
// age, and never fetches. A scan uses it to describe the plugins it is about to
// run, which must work under --offline; with nothing cached it reports false.
func (c *Client) CachedEntry(name string) (PluginEntry, bool) {
	for _, src := range c.sources {
		idx, err := c.cache.load(src)
		if err != nil {
			continue
		}
		for i := range idx.Plugins {
			if idx.Plugins[i].Name == name {
				return idx.Plugins[i], true
			}
		}
	}
	return PluginEntry{}, false
}

// matchesQuery checks if a plugin matches a text query by name, description,
// track, or tags.
func matchesQuery(p *PluginEntry, query string) bool {
	if strings.Contains(strings.ToLower(p.Name), query) {
		return true
	}
	if strings.Contains(strings.ToLower(p.Description), query) {
		return true
	}
	if strings.Contains(strings.ToLower(string(p.Track)), query) {
		return true
	}
	for _, tag := range p.Tags {
		if strings.Contains(strings.ToLower(tag), query) {
			return true
		}
	}
	return false
}

// hasAllTags returns true if pluginTags contains every tag in required.
func hasAllTags(pluginTags, required []string) bool {
	set := make(map[string]bool, len(pluginTags))
	for _, t := range pluginTags {
		set[strings.ToLower(t)] = true
	}
	for _, r := range required {
		if !set[strings.ToLower(r)] {
			return false
		}
	}
	return true
}

// ResolveOption configures the behavior of Resolve.
type ResolveOption func(*resolveConfig)

type resolveConfig struct {
	filter func(PluginEntry) bool
	// nox is the running nox version, when it is a release. Versions whose
	// minimum_nox_version is newer are skipped.
	nox *Version
}

// WithNoxVersion skips plugin versions that declare a minimum_nox_version
// newer than v, the version of nox doing the resolving.
//
// The field was in the index schema, and `nox plugin entry` wrote it, but
// nothing read it: a plugin that needed a newer host -- nox/freshness, which
// needs the supply-chain track to allow proxy.golang.org (nox 1.38.3) --
// installed cleanly on an older one and was then rejected at registration on
// every scan. A dev build names no release; pass "" and nothing is skipped.
func WithNoxVersion(v string) ResolveOption {
	return func(rc *resolveConfig) {
		if parsed, err := ParseVersion(strings.TrimPrefix(v, "v")); err == nil {
			rc.nox = &parsed
		}
	}
}

// WithFilter adds a filter that must return true for a plugin to be
// considered during resolution. This allows callers to enforce safety
// policies without coupling the registry package to the plugin package.
func WithFilter(fn func(PluginEntry) bool) ResolveOption {
	return func(rc *resolveConfig) { rc.filter = fn }
}

// Resolve finds the highest version of the named plugin that satisfies the
// given constraint string across all sources. Returns an error if no matching
// version is found.
//
// When a version is found in a source that answered while another source could
// not be read, the version is returned together with an *IncompleteError: the
// install can go ahead, and the gap is reported. When nothing matches and a
// source failed, the failure is part of the returned error, because the version
// may well be in the registry that could not be read.
func (c *Client) Resolve(ctx context.Context, name, constraint string, opts ...ResolveOption) (*VersionEntry, error) {
	var rc resolveConfig
	for _, opt := range opts {
		opt(&rc)
	}

	con, err := ParseConstraint(constraint)
	if err != nil {
		return nil, fmt.Errorf("invalid constraint: %w", err)
	}

	indexes, err := c.loadAll(ctx)
	if err != nil && !IsIncomplete(err) {
		return nil, err
	}
	incomplete := err

	var best *VersionEntry
	var bestVer Version
	// The newest version passed over only because it needs a newer nox, so
	// the error can say that instead of "no version matches".
	var tooNew *VersionEntry
	var tooNewVer Version

	for _, idx := range indexes {
		for i := range idx.Plugins {
			p := &idx.Plugins[i]
			if p.Name != name {
				continue
			}
			if rc.filter != nil && !rc.filter(*p) {
				continue
			}
			for i := range p.Versions {
				ve := &p.Versions[i]
				v, err := ParseVersion(ve.Version)
				if err != nil {
					continue
				}
				if !con.Match(v) {
					continue
				}
				if rc.nox != nil && ve.MinNoxVersion != "" {
					if need, err := ParseVersion(strings.TrimPrefix(ve.MinNoxVersion, "v")); err == nil && need.Compare(*rc.nox) > 0 {
						if tooNew == nil || v.Compare(tooNewVer) > 0 {
							tooNew, tooNewVer = ve, v
						}
						continue
					}
				}
				if best == nil || v.Compare(bestVer) > 0 {
					best = ve
					bestVer = v
				}
			}
		}
	}

	if best == nil {
		if tooNew != nil {
			needsNox := fmt.Errorf("%s %s requires nox >= %s, and this is nox %s; upgrade nox to install it",
				name, tooNew.Version, strings.TrimPrefix(tooNew.MinNoxVersion, "v"), rc.nox.String())
			if incomplete != nil {
				// The registry that could not be read may have a version that fits.
				return nil, fmt.Errorf("%w; %w", needsNox, incomplete)
			}
			return nil, needsNox
		}
		notFound := fmt.Errorf("no version of %q matches constraint %q", name, constraint)
		if incomplete != nil {
			// The version may be in the registry that could not be read, so the
			// "no version matches" answer must not stand on its own.
			return nil, fmt.Errorf("%w; %w", notFound, incomplete)
		}
		return nil, notFound
	}

	// Return a copy to prevent mutation.
	result := *best
	return &result, incomplete
}

// loadAll returns indexes for all sources, using cache when fresh and fetching
// otherwise.
//
// A source that cannot be read is never dropped silently: when at least one
// other source answered, the indexes that answered come back with an
// *IncompleteError naming the failures, and when none answered the failures are
// the answer.
func (c *Client) loadAll(ctx context.Context) ([]*Index, error) {
	var indexes []*Index
	var failures []SourceFailure

	for _, src := range c.sources {
		idx, err := c.getIndex(ctx, src)
		if err != nil {
			failures = append(failures, SourceFailure{Source: src.Name, Err: err})
			continue
		}
		indexes = append(indexes, idx)
	}

	if len(failures) == 0 {
		return indexes, nil
	}
	if len(indexes) == 0 {
		errs := make([]error, 0, len(failures))
		for _, f := range failures {
			errs = append(errs, f)
		}
		return nil, errors.Join(errs...)
	}
	return indexes, &IncompleteError{Failures: failures}
}

// getIndex returns the index for a source, using cache if fresh.
func (c *Client) getIndex(ctx context.Context, src Source) (*Index, error) {
	if !c.cache.isStale(src) {
		idx, err := c.cache.load(src)
		if err == nil {
			return idx, nil
		}
		// Cache corrupt or unreadable — fall through to fetch.
	}

	idx, err := c.fetch(ctx, src)
	if err != nil {
		// Try stale cache as fallback.
		cached, cacheErr := c.cache.load(src)
		if cacheErr == nil {
			return cached, nil
		}
		return nil, err
	}

	_ = c.cache.store(src, idx)
	return idx, nil
}

// fetch retrieves and validates a registry index from a source URL.
func (c *Client) fetch(ctx context.Context, src Source) (*Index, error) {
	var body []byte
	err := httpretry.Get(ctx, c.httpClient, src.URL, func(r io.Reader) (err error) {
		body, err = io.ReadAll(io.LimitReader(r, maxIndexSize))
		return err
	})
	if status, ok := errors.AsType[*httpretry.StatusError](err); ok {
		return nil, fmt.Errorf("registry returned %w", status)
	}
	if err != nil {
		return nil, fmt.Errorf("fetching index: %w", err)
	}

	var idx Index
	if err := json.Unmarshal(body, &idx); err != nil {
		return nil, fmt.Errorf("parsing index: %w", err)
	}

	if !supportedSchemas[idx.SchemaVersion] {
		return nil, fmt.Errorf("unsupported schema version %q", idx.SchemaVersion)
	}

	return &idx, nil
}
