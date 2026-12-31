package rules

import (
	"encoding/base64"
	"encoding/binary"
	"math/rand"
	"strings"
	"testing"
)

// field writes one length-prefixed field of the SSH wire format.
func field(b []byte) string {
	return string(binary.BigEndian.AppendUint32(nil, uint32(len(b)))) + string(b)
}

func noise(r *rand.Rand, n int) []byte {
	b := make([]byte, n)
	r.Read(b)
	b[0] = 1 // an mpint that is positive, a point that is not empty
	return b
}

// An SSH public key is meant to be shared (#1537). It is one only if every field is there
// and nothing else is.
func TestAnSSHPublicKeyIsNoSecret(t *testing.T) {
	r := rand.New(rand.NewSource(1537))
	f := func(parts ...[]byte) string {
		var s string
		for _, p := range parts {
			s += field(p)
		}
		return s
	}
	point := func(n int) []byte { b := noise(r, n); b[0] = 4; return b }
	exp := []byte{1, 0, 1}
	name := func(s string) []byte { return []byte(s) }
	for what, tc := range map[string]struct {
		blob string
		want bool
	}{
		"ed25519":                {f(name("ssh-ed25519"), noise(r, 32)), true},
		"rsa":                    {f(name("ssh-rsa"), exp, noise(r, 257)), true},
		"p256":                   {f(name("ecdsa-sha2-nistp256"), name("nistp256"), point(65)), true},
		"p521":                   {f(name("ecdsa-sha2-nistp521"), name("nistp521"), point(133)), true},
		"sk ed25519":             {f(name("sk-ssh-ed25519@openssh.com"), noise(r, 32), name("ssh:")), true},
		"sk p256":                {f(name("sk-ecdsa-sha2-nistp256@openssh.com"), name("nistp256"), point(65), name("ssh:")), true},
		"private part added":     {f(name("ssh-ed25519"), noise(r, 32), noise(r, 64)), false},
		"bytes left over":        {f(name("ssh-ed25519"), noise(r, 32)) + "x", false},
		"cut off":                {f(name("ssh-ed25519"), noise(r, 32))[:40], false},
		"wrong length":           {f(name("ssh-ed25519"), noise(r, 48)), false},
		"another type":           {f(name("ssh-ed99999"), noise(r, 32)), false},
		"another curve":          {f(name("ecdsa-sha2-nistp256"), name("nistp384"), point(65)), false},
		"compressed point":       {f(name("ecdsa-sha2-nistp256"), name("nistp256"), noise(r, 65)), false},
		"short rsa":              {f(name("ssh-rsa"), exp, noise(r, 32)), false},
		"long exponent":          {f(name("ssh-rsa"), noise(r, 32), noise(r, 257)), false},
		"long application":       {f(name("sk-ssh-ed25519@openssh.com"), noise(r, 32), noise(r, 40)), false},
		"private key file":       {"openssh-key-v1\x00" + f(name("none"), name("none"), nil, noise(r, 200)), false},
		"a length beyond memory": {f(name("ssh-ed25519")) + "\xff\xff\xff\xff" + string(noise(r, 32)), false},
		"nothing":                {"", false},
	} {
		s := base64.StdEncoding.EncodeToString([]byte(tc.blob))
		if got := isSSHPublicKey(s); got != tc.want {
			t.Errorf("%s: %v, want %v", what, got, tc.want)
		}
		if got := isSSHPublicKey(strings.TrimRight(s, "=")); got != tc.want {
			t.Errorf("%s without padding: %v, want %v", what, got, tc.want)
		}
		if tc.want && !looksHarmless(s) {
			t.Errorf("%s is still a candidate", what)
		}
	}
	if isSSHPublicKey(strings.Repeat("A", 1<<20)) {
		t.Error("a long run of one letter is no key")
	}
}
