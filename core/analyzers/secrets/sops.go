package secrets

import (
	"bytes"
	"regexp"

	"github.com/nox-hq/nox/core/findings"
	"github.com/nox-hq/nox/core/lexctx"
)

// Encrypted content is not a leaked secret (#1284). A repository that keeps
// its signing keys as SOPS documents or age files commits ciphertext by
// design, and every byte of it is uniformly random: the entropy rules fired on
// each ENC[...] value and on sops.mac, and the loose vendor rules can fire
// anywhere in an age armor. Waiving those per repository would also hide a
// plaintext value left in the same file, which is the one finding such a file
// can carry.
//
// So the refiner is positional and narrow. It trusts two shapes, and only
// where the document establishes them:
//
//   - An age armor whose body is an age payload. The armor markers alone are
//     not enough -- anyone can type them -- so the body must open with the
//     age header ("age-encryption.org/v1", base64 YWdlLWVuY3J5cHRpb24ub3JnL3Yx)
//     and hold nothing but base64 up to the END marker. That holds in any
//     file: a standalone .age, sops.age[].enc in YAML (a block scalar), and
//     the same stanza in JSON, dotenv or INI (one line with \n escapes). Both
//     the X25519 and the post-quantum ML-KEM-768 hybrid stanzas sit inside
//     such a payload.
//
//   - Inside a SOPS document only: an ENC[AES256_GCM,...] envelope, and the
//     single-line encrypted data key under an enc field of the sops metadata
//     (KMS, GCP KMS, Azure Key Vault, Vault transit). A document is a
//     SOPS document when its sops metadata names mac, lastmodified and at
//     least one key group. An envelope copied out of one is just a string.
//
// A match is ciphertext only when it lies wholly inside one of those spans. A
// value sops left in clear -- an unencrypted_suffix key, a key encrypted_regex
// does not name, or one edited in by hand after encryption -- is outside every
// span and is reported as before. So is an age identity (AGE-SECRET-KEY-1...),
// which is never inside an age payload.

// ageArmorBegin and ageArmorEnd are age's ASCII armor markers.
//
// A PGP key group's armored data key is not handled: measured with nox 1.70.0
// on a sops document carrying a gpg-written stanza, no rule fires inside it.
var (
	ageArmorBegin = []byte("-----BEGIN AGE ENCRYPTED FILE-----")
	ageArmorEnd   = []byte("-----END AGE ENCRYPTED FILE-----")
)

// ageHeaderBase64 is how every age payload's first line,
// "age-encryption.org/v1\n", begins once base64-encoded.
var ageHeaderBase64 = []byte("YWdlLWVuY3J5cHRpb24ub3JnL3Yx")

// sopsEnvelope is the value format sops writes for every encrypted leaf and
// for sops.mac. data is empty for an empty string.
var sopsEnvelope = regexp.MustCompile(
	`ENC\[AES256_GCM,data:[A-Za-z0-9+/=]*,iv:[A-Za-z0-9+/=]+,tag:[A-Za-z0-9+/=]+,type:[a-z]+\]`)

// sopsKeyGroups are the key groups sops records a data key under.
const sopsKeyGroups = `(?:age|pgp|kms|gcp_kms|azure_kv|hc_vault|key_groups)`

// sopsFormat recognises one serialisation of the sops metadata. block finds
// where the metadata begins; the three field patterns must each match at or
// after that point for the document to be a SOPS document.
type sopsFormat struct {
	block, mac, lastModified, keyGroup *regexp.Regexp
	// encValue captures (group 1) the encrypted data key of a single-line
	// enc field, in the format's own syntax.
	encValue *regexp.Regexp
}

var sopsFormats = []sopsFormat{
	{ // YAML: a top-level sops mapping, written last.
		block:        regexp.MustCompile(`(?m)^sops:[ \t]*$`),
		mac:          regexp.MustCompile(`(?m)^[ \t]+mac:[ \t]`),
		lastModified: regexp.MustCompile(`(?m)^[ \t]+lastmodified:[ \t]`),
		keyGroup:     regexp.MustCompile(`(?m)^[ \t]+` + sopsKeyGroups + `:`),
		encValue:     regexp.MustCompile(`(?m)^[ \t]+(?:-[ \t]+)?enc:[ \t]+["']?([^\s"'|>][^\s"']*)`),
	},
	{ // JSON: a top-level "sops" object, written last.
		block:        regexp.MustCompile(`"sops"[ \t]*:[ \t]*\{`),
		mac:          regexp.MustCompile(`"mac"[ \t]*:[ \t]*"`),
		lastModified: regexp.MustCompile(`"lastmodified"[ \t]*:[ \t]*"`),
		keyGroup:     regexp.MustCompile(`"` + sopsKeyGroups + `"[ \t]*:`),
		encValue:     regexp.MustCompile(`"enc"[ \t]*:[ \t]*"([^"]+)"`),
	},
	{ // dotenv: the metadata flattened into sops_-prefixed keys.
		block:        regexp.MustCompile(`(?m)^sops_`),
		mac:          regexp.MustCompile(`(?m)^sops_mac=`),
		lastModified: regexp.MustCompile(`(?m)^sops_lastmodified=`),
		keyGroup:     regexp.MustCompile(`(?m)^sops_` + sopsKeyGroups + `__`),
		encValue:     regexp.MustCompile(`(?m)^sops_\w+__map_enc=(.+)$`),
	},
	{ // INI: a [sops] section with the same flattened keys.
		block:        regexp.MustCompile(`(?m)^\[sops\][ \t]*$`),
		mac:          regexp.MustCompile(`(?m)^mac[ \t]*=`),
		lastModified: regexp.MustCompile(`(?m)^lastmodified[ \t]*=`),
		keyGroup:     regexp.MustCompile(`(?m)^` + sopsKeyGroups + `__`),
		encValue:     regexp.MustCompile(`(?m)^\w+__map_enc[ \t]*=[ \t]*(.+)$`),
	},
}

// sopsMarker is a cheap prefilter: every SOPS serialisation names its
// metadata "sops".
var sopsMarker = []byte("sops")

// ciphertextIndex holds the spans of one file that are ciphertext by
// construction. Built once per file; the zero value holds none.
type ciphertextIndex struct{ spans []byteSpan }

// newCiphertextIndex finds the age payloads anywhere in content and, when the
// content is a SOPS document, its encrypted values and data keys.
func newCiphertextIndex(_ string, content []byte) ciphertextIndex {
	hasAge := bytes.Contains(content, ageArmorBegin)
	hasSOPS := bytes.Contains(content, sopsMarker)
	if !hasAge && !hasSOPS {
		return ciphertextIndex{}
	}
	var idx ciphertextIndex
	if hasAge {
		idx.spans = append(idx.spans, ageArmorSpans(content)...)
	}
	if hasSOPS {
		if format, blockStart, ok := sopsMetadataStart(content); ok {
			for _, m := range sopsEnvelope.FindAllIndex(content, -1) {
				idx.spans = append(idx.spans, byteSpan{start: m[0], end: m[1]})
			}
			for _, s := range encValueSpans(format, content[blockStart:]) {
				idx.spans = append(idx.spans, byteSpan{start: s.start + blockStart, end: s.end + blockStart})
			}
		}
	}
	return idx
}

// contains reports whether a finding's match lies wholly inside one
// ciphertext span.
func (c ciphertextIndex) contains(content []byte, f *findings.Finding) bool {
	if len(c.spans) == 0 {
		return false
	}
	start := lexctx.LineColToOffset(content, f.Location.StartLine, f.Location.StartColumn)
	end := lexctx.LineColToOffset(content, f.Location.EndLine, f.Location.EndColumn)
	if start < 0 || end > len(content) || end <= start {
		return false
	}
	for _, s := range c.spans {
		if start >= s.start && end <= s.end {
			return true
		}
	}
	return false
}

// sopsMetadataStart returns where the sops metadata begins, if content holds
// metadata naming mac, lastmodified and a key group in one of sops's formats,
// and which format it is written in.
func sopsMetadataStart(content []byte) (*sopsFormat, int, bool) {
	for i := range sopsFormats {
		f := &sopsFormats[i]
		loc := f.block.FindIndex(content)
		if loc == nil {
			continue
		}
		meta := content[loc[0]:]
		if f.mac.Match(meta) && f.lastModified.Match(meta) && f.keyGroup.Match(meta) {
			return f, loc[0], true
		}
	}
	return nil, 0, false
}

// ageArmorSpans returns the span of every age armor in content, from its
// BEGIN marker through its END marker, whose body is an age payload: base64
// only, opening with the age header. The body may be wrapped by real newlines
// with YAML indentation, or by the two-character \n escape of a JSON, dotenv
// or INI string.
func ageArmorSpans(content []byte) []byteSpan {
	begin, end := ageArmorBegin, ageArmorEnd
	var spans []byteSpan
	for off := 0; ; {
		rel := bytes.Index(content[off:], begin)
		if rel < 0 {
			return spans
		}
		at := off + rel
		bodyStart := at + len(begin)
		off = bodyStart
		closeRel := bytes.Index(content[bodyStart:], end)
		if closeRel < 0 {
			return spans
		}
		bodyEnd := bodyStart + closeRel
		if !isAgeArmorBody(content[bodyStart:bodyEnd]) {
			continue
		}
		spans = append(spans, byteSpan{start: at, end: bodyEnd + len(end)})
		off = bodyEnd + len(end)
	}
}

// isAgeArmorBody reports whether body is base64 lines and nothing else, the
// first of them opening with the age header.
func isAgeArmorBody(body []byte) bool {
	sawData := false
	for i := 0; i < len(body); {
		switch {
		case body[i] == ' ' || body[i] == '\t' || body[i] == '\r' || body[i] == '\n':
			i++
		case body[i] == '\\' && i+1 < len(body) && (body[i+1] == 'n' || body[i+1] == 'r'):
			i += 2
		default:
			j := i
			for j < len(body) && isBase64Byte(body[j]) {
				j++
			}
			if j == i {
				return false
			}
			if !sawData && !bytes.HasPrefix(body[i:j], ageHeaderBase64) {
				return false
			}
			sawData = true
			i = j
		}
	}
	return sawData
}

// encValueSpans returns the span of each single-line enc value in the sops
// metadata: the data key as KMS, GCP KMS, Azure Key Vault or Vault transit
// returned it. An armored enc (a block scalar in YAML, one escaped line
// elsewhere) is left to ageArmorSpans, which checks its body: being written
// under enc does not make a value ciphertext.
func encValueSpans(f *sopsFormat, meta []byte) []byteSpan {
	var spans []byteSpan
	for _, m := range f.encValue.FindAllSubmatchIndex(meta, -1) {
		if m[2] < 0 || bytes.HasPrefix(meta[m[2]:m[3]], []byte("-----BEGIN")) {
			continue
		}
		spans = append(spans, byteSpan{start: m[2], end: m[3]})
	}
	return spans
}
