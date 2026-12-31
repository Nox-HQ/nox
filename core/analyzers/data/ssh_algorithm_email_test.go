package data

import "testing"

// DATA-001 must not report SSH algorithm/extension names as e-mail addresses.
// RFC 4251 §6 reserves the name@domain form for locally defined SSH algorithm
// names; these are protocol identifiers, not PII (CWE-359).
func TestSSHAlgorithmNamesAreNotEmailAddresses(t *testing.T) {
	for _, line := range []string{
		`var types = []string{"sk-ssh-ed25519@openssh.com", "chacha20-poly1305@openssh.com", "ssh-ed25519-cert-v01@openssh.com"}`,
		`cipher = "aes128-gcm@openssh.com"`,
		`mac = "hmac-sha2-256-etm@openssh.com"`,
		`kex = "curve25519-sha256@libssh.org"`,
		`key = "sk-ecdsa-sha2-nistp256@openssh.com"`,
	} {
		if dataFired(t, "config/ssh.go", line+"\n") {
			t.Errorf("DATA-001 reported an SSH algorithm name as an e-mail address: %s", line)
		}
	}
}

// A real address at the same domain must still be reported (only known names
// are excluded, not every address at such a domain).
func TestRealAddressAtOpenSSHDomainStillReported(t *testing.T) {
	if !dataFired(t, "config/contact.go", `contact = "jane.doe@openssh.com"`+"\n") {
		t.Error("DATA-001 should still report a real/unknown mailbox at openssh.com")
	}
}
