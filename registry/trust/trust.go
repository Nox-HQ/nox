// Package trust provides plugin trust and verification primitives for Nox.
// It validates artifact digests, Ed25519 signatures, and enforces trust policies.
// This package depends only on the Go standard library.
package trust

import (
	"fmt"
	"strings"
	"time"
)

// Level classifies the level of trust established for an artifact.
// Higher ordinal values indicate stronger trust guarantees.
type Level int

const (
	// TrustUnverified indicates no valid signature was found.
	TrustUnverified Level = iota
	// TrustCommunity indicates a publisher identity nox itself pins: a
	// keyless signature from an official nox-hq release workflow. An Ed25519
	// signature from a key that is not in the keyring does NOT reach it, since
	// that key comes from the same index entry as the signature.
	TrustCommunity
	// TrustVerified indicates a valid signature from a key IN the keyring.
	TrustVerified
)

// String returns the human-readable name of the trust level.
func (t Level) String() string {
	switch t {
	case TrustUnverified:
		return "unverified"
	case TrustCommunity:
		return "community"
	case TrustVerified:
		return "verified"
	default:
		return fmt.Sprintf("Level(%d)", int(t))
	}
}

// ParseLevel parses a trust level string. Returns an error for unknown values.
func ParseLevel(s string) (Level, error) {
	switch strings.ToLower(s) {
	case "unverified":
		return TrustUnverified, nil
	case "community":
		return TrustCommunity, nil
	case "verified":
		return TrustVerified, nil
	default:
		return 0, fmt.Errorf("unknown trust level: %q", s)
	}
}

// Violation describes a single trust constraint violation.
type Violation struct {
	Field   string
	Message string
}

// Error implements the error interface for Violation.
func (v Violation) Error() string {
	return fmt.Sprintf("trust violation on %s: %s", v.Field, v.Message)
}

// VerifyResult holds the outcome of artifact verification.
type VerifyResult struct {
	Level          Level
	DigestMatch    bool
	SignatureValid bool
	SignerKey      string // SHA-256 fingerprint of the signing key
	SignerName     string // name from keyring, empty if unknown
	Violations     []Violation
	VerifiedAt     time.Time
}

// OK returns true if verification passed without any violations and the digest matched.
func (r *VerifyResult) OK() bool {
	return len(r.Violations) == 0 && r.DigestMatch
}
