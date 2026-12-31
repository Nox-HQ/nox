package core

import (
	"crypto/sha256"
	"encoding/hex"
	"net/url"
	"strings"

	osvsource "github.com/nox-hq/nox-core/vulnsource/osv"
)

// A scanned project can name the sources its scan asks. The advisory cache is
// shared by every project of a user, and an entry's id and stamp do not say who
// answered, so each source has its own space: what one said is read only when
// that one is asked again.

// builtInSpace is shared by the two addresses nox is built with.
const builtInSpace = "built-in"

// sourceSpace names the part of the cache that answers from address belong to.
func sourceSpace(address string) string {
	n := normaliseAddress(address)
	if n == normaliseAddress(osvsource.DefaultBaseURL) || n == normaliseAddress(DefaultIntelligenceEndpoint) {
		return builtInSpace
	}
	sum := sha256.Sum256([]byte(n))
	return hex.EncodeToString(sum[:])
}

// normaliseAddress writes one address one way: scheme and host in lower case,
// without the scheme's own port or a trailing slash.
func normaliseAddress(address string) string {
	u, err := url.Parse(strings.TrimSpace(address))
	if err != nil {
		return strings.TrimSpace(address)
	}
	u.Scheme, u.Host = strings.ToLower(u.Scheme), strings.ToLower(u.Host)
	if port := map[string]string{"https": ":443", "http": ":80"}[u.Scheme]; port != "" {
		u.Host = strings.TrimSuffix(u.Host, port)
	}
	u.Path, u.RawPath = strings.TrimRight(u.Path, "/"), strings.TrimRight(u.RawPath, "/")
	return u.String()
}

// referenceSetByOperator reports whether the reference database is OSV.dev or
// one the operator set through the environment, and not one the scanned
// project's .nox.yaml names.
func (c OSVConfig) referenceSetByOperator() bool {
	configured := strings.TrimSpace(c.BaseURL)
	if configured == "" {
		return true // NOX_OSV_BASE_URL, or the built-in address
	}
	return normaliseAddress(configured) == normaliseAddress(osvsource.DefaultBaseURL)
}
