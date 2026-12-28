package secrets

import (
	"net/netip"
	neturl "net/url"
	"regexp"
	"strings"

	"github.com/nox-hq/nox/core/findings"
	"github.com/nox-hq/nox/core/lexctx"
)

// localDSNRules are the connection-string rules whose address can be one of
// this machine, with a user named user and a password such as pw, in a test or a setup
// guide. Such an address opens nothing for a reader of the repository, so the
// finding stays at info (#1550). A real host, or a password that is no
// placeholder, keeps the rule's rating.
var localDSNRules = map[string]bool{"SEC-073": true, "SEC-076": true}

// placeholderPasswords are the words people type where a password has to
// stand. The user's own name in its place counts too.
var placeholderPasswords = map[string]bool{"p": true, "pw": true, "pass": true, "password": true, "secret": true}

// plainHostRe is a name without a dot, as a local machine or a container has.
var plainHostRe = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9_-]*[A-Za-z0-9])?$`)

// numberHostRe is an address written as one number: 134744072 is 8.8.8.8.
var numberHostRe = regexp.MustCompile(`^(?:0[xX][0-9a-fA-F]+|\d+)$`)

// elsewhereRe is a parameter that replaces what the address says: another host, a
// service, the user, or the password itself.
var elsewhereRe = regexp.MustCompile(`(?i)host|service|user|pass|pwd|secret|token`)

func classifyLocalDSN(content []byte, f *findings.Finding) {
	if !localDSNRules[f.RuleID] {
		return
	}
	start := lexctx.LineColToOffset(content, f.Location.StartLine, f.Location.StartColumn)
	end := lexctx.LineColToOffset(content, f.Location.EndLine, f.Location.EndColumn)
	if start < 0 || end <= start || end > len(content) || !isLocalPlaceholderDSN(string(content[start:end])) {
		return
	}
	reclassify(f, findings.SeverityInfo, findings.ValueClassLocalPlaceholder,
		"Database address with a placeholder password on this machine or a name without a domain: an example, not a credential")
}

// isLocalPlaceholderDSN reports whether url is scheme://user:password@host with
// a placeholder for the password and a host only this machine or its network
// knows, and nothing in its query replaces either.
func isLocalPlaceholderDSN(url string) bool {
	url, query, _ := strings.Cut(url, "?")
	password, ok := urlPassword(url)
	params, err := neturl.ParseQuery(query)
	if !ok || err != nil {
		return false
	}
	for name := range params {
		if elsewhereRe.MatchString(name) {
			return false
		}
	}
	_, rest, _ := strings.Cut(url, "://")
	user, _, _ := strings.Cut(rest, ":")
	if !placeholderPasswords[strings.ToLower(password)] && password != user {
		return false
	}
	authority := rest
	if i := strings.IndexAny(rest, "/?#\\`;)}>"); i >= 0 {
		authority = rest[:i]
	}
	at := strings.LastIndexByte(authority, '@')
	if at < 0 {
		return false // the password holds one of those
	}
	authority = authority[at+1:]
	if strings.Contains(authority, ",") {
		return false // several hosts, or text nox does not read
	}
	if v6, _, ok := strings.Cut(strings.TrimPrefix(authority, "["), "]"); ok && strings.HasPrefix(authority, "[") {
		ip, err := netip.ParseAddr(v6)
		return err == nil && ip.IsLoopback()
	}
	host, _, _ := strings.Cut(authority, ":")
	if ip, err := netip.ParseAddr(host); err == nil {
		return ip.IsLoopback()
	}
	return plainHostRe.MatchString(host) && !numberHostRe.MatchString(host)
}
