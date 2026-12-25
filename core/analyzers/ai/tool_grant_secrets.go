package ai

import (
	"bytes"
	"encoding/json"
	"regexp"
	"strings"
	"sync"

	"github.com/nox-hq/nox/core/analyzers/secrets"
)

// A tool name and a token have the same shape: letters, digits and `_`. So a
// secret someone put where a tool or a server is named would be repeated in the
// evidence. The secrets rules decide, as they do for the file itself.

// secretRules is built on first use: only a scan that finds a .mcp.json with
// servers needs it.
var secretRules = sync.OnceValue(secrets.NewAnalyzer)

// longHexRe is a run of hex digits as long as a digest or a hex token. The
// secrets rules leave some lengths out because a source file is full of commit
// and content hashes; no tool or server is named by one.
var longHexRe = regexp.MustCompile(`[0-9A-Fa-f]{32,}`)

// wordSplit separates the parts of a server name, which can be any text. A
// secret inside a sentence or a URL is found only when it stands on its own.
func wordSplit(r rune) bool {
	switch {
	case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', strings.ContainsRune("_-.+=~", r):
		return false
	}
	return true
}

// withholdSecrets removes every server name and tool name that looks like a
// secret. A server keeps its entry, line and reason; a grant whose tools hold
// one is unresolved, as the value was not a list of tool names.
func withholdSecrets(entries []ToolGrantEvidence) {
	var names []string
	for i := range entries {
		names = append(names, entries[i].Server)
		names = append(names, entries[i].Tools...)
	}
	secret := secretLike(names)
	for i := range entries {
		ev := &entries[i]
		if secret[ev.Server] {
			ev.Server, ev.ServerOmitted = "", serverOmittedSecretLike
		}
		for _, tool := range ev.Tools {
			if secret[tool] {
				ev.Reason, ev.Detail, ev.Tools = GrantUnresolved, grantDetailSecretLikeValue, nil
				break
			}
		}
	}
}

// secretLike returns the names that look like a secret. They are written into
// one JSON text, each as the value of a key called token, and scanned together:
// that is how the rules for tokens without a vendor's prefix read a value.
func secretLike(names []string) map[string]bool {
	found := map[string]bool{}
	seen := map[string]bool{}
	var text bytes.Buffer
	var owner []string // the name each line belongs to
	enc := json.NewEncoder(&text)
	enc.SetEscapeHTML(false)
	for _, name := range names {
		if seen[name] {
			continue
		}
		seen[name] = true
		if longHexRe.MatchString(name) {
			found[name] = true
			continue
		}
		parts := strings.FieldsFunc(name, wordSplit)
		if len(parts) != 1 || parts[0] != name {
			parts = append(parts, name)
		}
		for _, part := range parts {
			text.WriteString(`"token": `)
			// Encode ends the line; a line break in the name is escaped.
			if enc.Encode(part) != nil {
				found[name] = true
				text.WriteByte('\n')
			}
			owner = append(owner, name)
		}
	}
	results, err := secretRules().ScanFile("names.json", text.Bytes())
	if err != nil {
		// Nothing is known about any of them, so none is repeated.
		return seen
	}
	for i := range results {
		loc := results[i].Location
		for line := loc.StartLine; line <= max(loc.StartLine, loc.EndLine); line++ {
			if line >= 1 && line <= len(owner) {
				found[owner[line-1]] = true
			}
		}
	}
	return found
}
