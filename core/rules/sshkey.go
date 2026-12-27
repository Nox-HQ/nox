package rules

import (
	"encoding/base64"
	"encoding/binary"
	"strings"
)

// maxSSHKey is longer than any public key in use: RSA with 16384 bits has 2800 characters.
const maxSSHKey = 4096

// sshKeyFields says, by the type of an OpenSSH public key, what follows the type. Every
// field has a length of its own, so a blob is a public key only if all of them are there
// and nothing is left over.
var sshKeyFields = map[string][]func([]byte) bool{
	"ssh-ed25519":                        {ofLength(32)},
	"ssh-rsa":                            {mpint(1, 8), mpint(128, 2049)},
	"ecdsa-sha2-nistp256":                {exactly("nistp256"), pointOf(65)},
	"ecdsa-sha2-nistp384":                {exactly("nistp384"), pointOf(97)},
	"ecdsa-sha2-nistp521":                {exactly("nistp521"), pointOf(133)},
	"sk-ssh-ed25519@openssh.com":         {ofLength(32), application},                     // nox:ignore DATA-001 -- a key type, not an address
	"sk-ecdsa-sha2-nistp256@openssh.com": {exactly("nistp256"), pointOf(65), application}, // nox:ignore DATA-001 -- a key type, not an address
}

func ofLength(n int) func([]byte) bool { return func(b []byte) bool { return len(b) == n } }

func exactly(s string) func([]byte) bool { return func(b []byte) bool { return string(b) == s } }

// pointOf is an uncompressed point on a curve.
func pointOf(n int) func([]byte) bool {
	return func(b []byte) bool { return len(b) == n && b[0] == 4 }
}

// mpint is a positive number of at least low and at most high bytes.
func mpint(low, high int) func([]byte) bool {
	return func(b []byte) bool { return len(b) >= low && len(b) <= high && b[0] < 0x80 }
}

// application names what a security key was made for: "ssh:" and what the user adds.
func application(b []byte) bool { return strings.HasPrefix(string(b), "ssh:") && len(b) <= 64 }

// isSSHPublicKey reports whether s is the base64 part of an OpenSSH public key.
func isSSHPublicKey(s string) bool {
	if !strings.HasPrefix(s, "AAAA") || len(s) > maxSSHKey {
		return false
	}
	b, err := base64.RawStdEncoding.DecodeString(strings.TrimRight(s, "="))
	if err != nil {
		return false
	}
	next := func() ([]byte, bool) {
		if len(b) < 4 {
			return nil, false
		}
		n := uint64(binary.BigEndian.Uint32(b))
		if b = b[4:]; n > uint64(len(b)) {
			return nil, false
		}
		var f []byte
		f, b = b[:n], b[n:]
		return f, true
	}
	typ, ok := next()
	if !ok {
		return false
	}
	fields, ok := sshKeyFields[string(typ)]
	if !ok {
		return false
	}
	for _, fits := range fields {
		if f, ok := next(); !ok || !fits(f) {
			return false
		}
	}
	return len(b) == 0
}
