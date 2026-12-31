package core

import (
	"context"
	"time"

	"github.com/nox-hq/nox-core/vulnsource"
	osvsource "github.com/nox-hq/nox-core/vulnsource/osv"
)

// One advisory can reach a scan in two versions: the service and the reference
// hold copies of different age, and the service has answered one request with
// the old one and the next with the new one. An advisory without a severity is
// rated medium, so the rating moved between two scans of one image
// (nox-hq/nox#1650). The rule: of the versions that answer in a scan, the one
// with the newest `modified` counts. Only OSV.dev, or a reference the operator
// set through the environment, replaces the service's record.

// olderVersion reports whether stamp a is provably before stamp b. OSV writes
// one `modified` to the microsecond in a batch answer and to the nanosecond in
// the record, so finer differences are not versions. A stamp that cannot be
// read proves nothing.
func olderVersion(a, b string) bool {
	ta, errA := time.Parse(time.RFC3339, a)
	tb, errB := time.Parse(time.RFC3339, b)
	return errA == nil && errB == nil && ta.Truncate(time.Microsecond).Before(tb.Truncate(time.Microsecond))
}

// currentCache is one source's space in the cache (sourceSpace), and keeps an
// advisory only as the version it is filed under, or a
// later one. A detail endpoint that lags the batch answer serves the previous
// version, which would otherwise stay until the advisory changed again. An
// entry written that way before is fetched anew.
type currentCache struct {
	store osvsource.AdvisoryCache
	space string
}

// sourceCache is the part of store that holds what address answered.
func sourceCache(store osvsource.AdvisoryCache, address string) osvsource.AdvisoryCache {
	if store == nil {
		return nil
	}
	return currentCache{store: store, space: sourceSpace(address)}
}

// filed is the validator an entry of this source is kept under. An entry
// written without a source matches none. Without a stamp nothing is cached.
func (c currentCache) filed(validator string) string {
	if validator == "" {
		return ""
	}
	return c.space + " " + validator
}

// Get misses an entry older than the version it is filed under.
func (c currentCache) Get(id, validator string) (vulnsource.Record, bool) {
	rec, ok := c.store.Get(id, c.filed(validator))
	if !ok || olderVersion(rec.Modified, validator) {
		return vulnsource.Record{}, false
	}
	return rec, true
}

// Put stores nothing older than the version it would be filed under.
func (c currentCache) Put(id, validator string, rec vulnsource.Record) {
	if !olderVersion(rec.Modified, validator) {
		c.store.Put(id, c.filed(validator), rec)
	}
}

// keptAnswer is the reference source, keeping what it last answered. The
// verifier compares ids and hands on the service's records alone.
type keptAnswer struct {
	*osvsource.Source
	last map[int][]vulnsource.Record
}

// Lookup asks the source and keeps what it said.
func (k *keptAnswer) Lookup(ctx context.Context, qs []vulnsource.Query) (map[int][]vulnsource.Record, error) {
	out, err := k.Source.Lookup(ctx, qs)
	k.last = out
	return out, err
}

// newestVersion gives each record of the verified answer the reference's
// content where the reference holds a newer version of it. What the service
// says about the record beside the advisory's content stays.
type newestVersion struct {
	*vulnsource.VerifyingSource
	reference *keptAnswer
	now       func() time.Time
}

// replaces reports whether the reference's version, stamped ref, takes the
// place of the service's: it is newer, or the service's stamp is one that cannot
// be true. A stamp more than a day ahead never wins.
func replaces(ref, service string, now time.Time) bool {
	ahead := func(stamp string) bool {
		t, err := time.Parse(time.RFC3339, stamp)
		return err == nil && t.After(now.Add(24*time.Hour))
	}
	return !ahead(ref) && (olderVersion(service, ref) || ahead(service))
}

// Lookup returns the verified answer with the newest content that answered.
func (n newestVersion) Lookup(ctx context.Context, qs []vulnsource.Query) (map[int][]vulnsource.Record, error) {
	out, err := n.VerifyingSource.Lookup(ctx, qs)
	if err != nil {
		return out, err
	}
	// Lookup has returned, so the reference's goroutine is done.
	unread := n.reference.DetailFailures()
	for i, recs := range out {
		newer := map[string]vulnsource.Record{}
		for _, r := range n.reference.last[i] {
			if _, failed := unread[r.ID]; !failed {
				newer[r.ID] = r
			}
		}
		for j := range recs {
			if r, ok := newer[recs[j].ID]; ok && replaces(r.Modified, recs[j].Modified, n.now()) {
				takeContent(&recs[j], &r)
			}
		}
	}
	return out, nil
}

// takeContent replaces the advisory's own content, empty fields included: a
// severity the newer version no longer has is gone.
func takeContent(dst, src *vulnsource.Record) {
	dst.Modified, dst.Published, dst.Withdrawn = src.Modified, src.Published, src.Withdrawn
	dst.Summary, dst.Details = src.Summary, src.Details
	dst.Severity, dst.DatabaseSpecific = src.Severity, src.DatabaseSpecific
	dst.Aliases, dst.Affected = src.Aliases, src.Affected
}
