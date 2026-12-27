package secrets

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"regexp"
	"time"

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
// So the refiner is positional, narrow, and checks structure rather than
// shape -- a shape is something anyone can type around a secret:
//
//   - An age armor counts only when its body decodes, at age's 64-column
//     wrapping, to an age file: the version line, one or more recipient
//     stanzas each of a fixed shape age writes (X25519, mlkem768x25519,
//     scrypt, ssh-ed25519, ssh-rsa; see validStanza), the header MAC line,
//     and a payload no shorter than a nonce and one tag. Any other header is
//     plain text. That holds in any file: a standalone .age, sops.age[].enc in
//     YAML (a block scalar), and the same stanza in JSON, dotenv or INI (one
//     line with \n escapes). Both the X25519 and the post-quantum ML-KEM-768
//     hybrid stanzas sit inside such a payload.
//
//   - Inside a SOPS document only: an ENC[AES256_GCM,...] envelope with
//     sops's own 32-byte iv, 16-byte tag and one of its value types, and the
//     encrypted data key of a KMS, GCP KMS, Azure Key Vault or Vault transit
//     key-group entry inside the sops metadata, in that service's charset. A
//     document is a SOPS document when its sops metadata block holds a mac
//     that is a valid envelope, a lastmodified that is an RFC 3339 time, and
//     at least one key-group entry whose data key verifies as above. An
//     envelope copied out of one is just a string.
//
// Even then only the rules whose claim is shape -- the entropy rules, the
// keyword-bound vendor rules, the generic fallback -- are refuted (see
// refutableAsCiphertext). A rule that anchors a vendor's format (ghp_, AKIA,
// sk_live_, AGE-SECRET-KEY-1, ...) has established a credential, and no
// wrapper around it changes that. Findings on DECODED text are never refuted
// either: a rule that matches what a base64 run decodes to has found
// plaintext, which ciphertext never decodes to.
//
// An age header vouches only for itself. Its MAC cannot be checked without
// the file key, so a header that parses may sit ahead of a payload in clear:
// only a shape-rule finding decoded from the armor lines that hold header
// bytes alone is refuted, and only when every stanza has one of age's fixed
// shapes; a payload that decodes to text is scanned whole (see inAgeHeader
// and agePayloadSegments).
//
// A match is ciphertext only when it lies wholly inside one of those spans. A
// value sops left in clear -- an unencrypted_suffix key, a key encrypted_regex
// does not name, or one edited in by hand after encryption -- is outside every
// span and is reported as before. So is an age identity (AGE-SECRET-KEY-1...),
// which is never inside an age payload.
//
// The limit: someone who writes a structurally valid envelope or age file by
// hand around a secret, on purpose, gets an entropy finding refuted. That is
// forging ciphertext, not leaking a secret by mistake, and a vendor-format
// secret inside it is still reported.
//
// A PGP key group's armored data key is not handled: measured with nox 1.70.0
// on a sops document carrying a gpg-written stanza, no rule fires inside it,
// and a document whose only key group is PGP is not recognised, as before.

// ageArmorBegin and ageArmorEnd are age's ASCII armor markers.
var (
	ageArmorBegin = []byte("-----BEGIN AGE ENCRYPTED FILE-----")
	ageArmorEnd   = []byte("-----END AGE ENCRYPTED FILE-----")
)

const (
	// ageVersionLine opens every age file.
	ageVersionLine = "age-encryption.org/v1\n"
	// ageColumns is the width age wraps both its armor and its stanza bodies at.
	ageColumns = 64
	// ageMACLen is the header MAC, ageMACBytes in unpadded base64.
	ageMACLen   = 43
	ageMACBytes = 32
	// ageMinPayload is a 16-byte nonce and one 16-byte STREAM tag.
	ageMinPayload = 32
)

// refutableAsCiphertext reports whether a rule's finding may be refuted for
// lying inside ciphertext: only a rule whose claim is shape -- entropy, a
// vendor pattern bound to its keyword because the vendor publishes no format
// (the specificity tiers below an anchored provider, and the binding rules,
// SEC-629 among them, which were written bound and so carry no tier of their
// own), the generic fallback. A rule the analyzer does not know is not
// refutable.
func (a *Analyzer) refutableAsCiphertext(ruleID string) bool {
	if bindingRuleIDs[ruleID] {
		return true
	}
	tier, ok := a.spec[ruleID]
	return ok && tier < specProviderDefault
}

// ciphertextIndex holds the spans of one file that are ciphertext by
// construction. Built once per file; the zero value holds none.
type ciphertextIndex struct {
	spans []byteSpan
	// ageFiles are the age armors among spans, decoded and parsed here;
	// see inAgeHeader and agePayloadSegments.
	ageFiles []ageArmor
}

// ageArmor is one verified age armor: its non-empty base64 lines, where they
// lie in the file, and the decoded file split at the end of its header.
type ageArmor struct {
	lines     []byteSpan
	headerLen int
	payload   []byte
}

// ageWindow is the number of decoded bytes one full armor line holds.
const ageWindow = ageColumns / 4 * 3

// sopsMarker is a cheap prefilter: every SOPS serialisation names its
// metadata "sops".
var sopsMarker = []byte("sops")

// newCiphertextIndex finds the age files anywhere in content and, when the
// content is a SOPS document, its encrypted values and data keys.
func newCiphertextIndex(content []byte) ciphertextIndex {
	var idx ciphertextIndex
	if bytes.Contains(content, ageArmorBegin) {
		for _, s := range ageArmorSpans(content) {
			idx.spans = append(idx.spans, s)
			if f, ok := parseAgeArmor(content, s); ok {
				idx.ageFiles = append(idx.ageFiles, f)
			}
		}
	}
	if bytes.Contains(content, sopsMarker) {
		if doc, ok := parseSOPSDocument(content); ok {
			idx.spans = append(idx.spans, doc.spans...)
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

// inAgeHeader reports whether a decoded finding lies wholly inside the
// armor lines of a verified age file that decode to header bytes alone.
//
// The generic base64 decoder reads an armor one 64-column line at a time,
// and a line of an age header decodes to a slice of the header: the version
// line, recipient stanzas and MAC. In the post-quantum stanza that slice is
// a long run of base64, which an entropy rule fires on (2 of 150 fresh
// encryptions). Since a verified header holds only stanzas of age's fixed
// shapes (see validStanza), such a run is key material, and a shape-rule
// finding on it may be refuted. A rule anchoring a vendor's format is never
// refuted: a 43-character share has room for an AKIA id. Lines holding a
// payload byte are outside, as the header is no evidence about the payload.
func (c ciphertextIndex) inAgeHeader(content []byte, f *findings.Finding) bool {
	start := lexctx.LineColToOffset(content, f.Location.StartLine, f.Location.StartColumn)
	end := lexctx.LineColToOffset(content, f.Location.EndLine, f.Location.EndColumn)
	for _, h := range c.ageHeaders() {
		if start >= h.start && end <= h.end && end > start {
			return true
		}
	}
	return false
}

// ageHeaders returns, for each verified age armor, the span from its first
// line through its last line that decodes wholly to header bytes; none for
// an armor whose first line already holds a payload byte.
func (c ciphertextIndex) ageHeaders() []byteSpan {
	var spans []byteSpan
	for _, f := range c.ageFiles {
		n := f.headerLen / ageWindow
		if n > 0 {
			spans = append(spans, byteSpan{start: f.lines[0].start, end: f.lines[n-1].end})
		}
	}
	return spans
}

// agePayloadSegments returns, as decoded segments, the payload of every
// verified age armor that decodes to text. An age payload is a nonce and
// ChaCha20-Poly1305 output, never text; one that is was written by hand, and
// the decoder, which sees at most one armor line (48 bytes) at a time, would
// miss any secret longer than that or split across two lines. The segment
// covers the armor lines from the first one holding a payload byte.
func (c ciphertextIndex) agePayloadSegments(content []byte) []DecodedSegment {
	var segs []DecodedSegment
	for _, f := range c.ageFiles {
		if !isPrintable(f.payload) {
			continue
		}
		first := f.lines[f.headerLen/ageWindow].start
		last := f.lines[len(f.lines)-1].end
		segs = append(segs, DecodedSegment{
			Original:    string(content[first:last]),
			Decoded:     string(f.payload),
			Encoding:    "base64",
			StartOffset: first,
		})
	}
	return segs
}

// --- armors ------------------------------------------------------------

// armorSpans returns the span of every armor in content, from its begin
// marker through its end marker, whose body verify accepts.
func armorSpans(content, begin, end []byte, verify func(body []byte) bool) []byteSpan {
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
		if !verify(content[bodyStart:bodyEnd]) {
			continue
		}
		spans = append(spans, byteSpan{start: at, end: bodyEnd + len(end)})
		off = bodyEnd + len(end)
	}
}

// armorLines splits an armor body into lines, empty ones included. A line
// ends at a real newline, with any YAML indentation trimmed, or at the
// two-character \n escape of a JSON, dotenv or INI string.
func armorLines(body []byte) [][]byte {
	spans := armorLineSpans(body)
	lines := make([][]byte, len(spans))
	for i, l := range spans {
		lines[i] = body[l.start:l.end]
	}
	return lines
}

// armorLineSpans is armorLines as spans of body.
func armorLineSpans(body []byte) []byteSpan {
	var lines []byteSpan
	start := 0
	flush := func(end int) {
		for start < end && (body[start] == ' ' || body[start] == '\t' || body[start] == '\r') {
			start++
		}
		for end > start && (body[end-1] == ' ' || body[end-1] == '\t' || body[end-1] == '\r') {
			end--
		}
		if bytes.HasSuffix(body[start:end], []byte(`\r`)) {
			end -= 2
		}
		lines = append(lines, byteSpan{start: start, end: end})
	}
	for i := 0; i < len(body); i++ {
		switch {
		case body[i] == '\n':
			flush(i)
			start = i + 1
		case body[i] == '\\' && i+1 < len(body) && body[i+1] == 'n':
			flush(i)
			i++
			start = i + 1
		}
	}
	flush(len(body))
	return lines
}

// isBase64Line reports whether l is a non-empty run of padded base64.
func isBase64Line(l []byte) bool {
	for _, c := range l {
		if !isBase64Byte(c) && c != '=' {
			return false
		}
	}
	return len(l) > 0
}

// --- age ---------------------------------------------------------------

// ageArmorSpans returns the span of every age armor in content whose body
// decodes to an age file.
func ageArmorSpans(content []byte) []byteSpan {
	return armorSpans(content, ageArmorBegin, ageArmorEnd, func(body []byte) bool {
		raw, ok := decodeAgeArmorBody(body)
		return ok && isAgeFile(raw)
	})
}

// parseAgeArmor decodes the age armor at span s of content, which
// ageArmorSpans has verified, into an ageArmor.
func parseAgeArmor(content []byte, s byteSpan) (ageArmor, bool) {
	bodyStart := s.start + len(ageArmorBegin)
	body := content[bodyStart : s.end-len(ageArmorEnd)]
	var f ageArmor
	for _, l := range armorLineSpans(body) {
		if l.end > l.start {
			f.lines = append(f.lines, byteSpan{start: bodyStart + l.start, end: bodyStart + l.end})
		}
	}
	raw, ok := decodeAgeArmorBody(body)
	if !ok {
		return ageArmor{}, false
	}
	if f.headerLen, ok = ageHeaderLen(raw); !ok {
		return ageArmor{}, false
	}
	f.payload = raw[f.headerLen:]
	return f, true
}

// decodeAgeArmorBody decodes an armor body: padded base64 wrapped at 64
// columns, the last line no longer, and nothing else.
func decodeAgeArmorBody(body []byte) ([]byte, bool) {
	var lines [][]byte
	for _, l := range armorLines(body) {
		if len(l) == 0 {
			continue
		}
		if !isBase64Line(l) {
			return nil, false
		}
		lines = append(lines, l)
	}
	if len(lines) == 0 {
		return nil, false
	}
	for k, l := range lines {
		if len(l) > ageColumns || (k < len(lines)-1 && len(l) != ageColumns) {
			return nil, false
		}
	}
	raw, err := base64.StdEncoding.Strict().DecodeString(string(bytes.Join(lines, nil)))
	return raw, err == nil
}

// isAgeFile reports whether raw is an age file: the version line, one or
// more recipient stanzas ("-> type args" and a body wrapped at 64 columns
// whose last line is shorter), the header MAC line, and a payload.
func isAgeFile(raw []byte) bool {
	_, ok := ageHeaderLen(raw)
	return ok
}

// ageHeaderLen returns the length of raw's age header, through the MAC
// line's newline, and whether raw is an age file (see isAgeFile).
func ageHeaderLen(raw []byte) (int, bool) {
	rest, ok := bytes.CutPrefix(raw, []byte(ageVersionLine))
	if !ok {
		return 0, false
	}
	stanzas := 0
	for {
		var line []byte
		if line, rest, ok = bytes.Cut(rest, []byte{'\n'}); !ok {
			return 0, false
		}
		if mac, isMAC := bytes.CutPrefix(line, []byte("--- ")); isMAC {
			ok := stanzas > 0 && len(mac) == ageMACLen && rawBase64Len(mac) == ageMACBytes &&
				len(rest) >= ageMinPayload
			return len(raw) - len(rest), ok
		}
		args, isStanza := bytes.CutPrefix(line, []byte("-> "))
		if !isStanza {
			return 0, false
		}
		var body []byte
		for {
			var bodyLine []byte
			if bodyLine, rest, ok = bytes.Cut(rest, []byte{'\n'}); !ok {
				return 0, false
			}
			if len(bodyLine) > ageColumns {
				return 0, false
			}
			body = append(body, bodyLine...)
			if len(bodyLine) < ageColumns {
				break
			}
		}
		words := bytes.Split(args, []byte{' '})
		if isGreaseStanza(words, len(body)) {
			continue // it encrypts the file to nobody, so it doesn't count
		}
		if !validStanza(words, rawBase64Len(body)) {
			return 0, false
		}
		stanzas++
	}
}

// Stanza sizes, in decoded bytes, of the recipient types age and its ssh
// recipients write (age-encryption.org/v1 and the age README).
const (
	ageFileKeyWrap   = 32   // every body but ssh-rsa's: a wrapped 16-byte file key and its tag
	ageX25519Share   = 32   // an ephemeral X25519 public key
	ageMLKEMShare    = 1120 // an ML-KEM-768 ciphertext and an X25519 share
	ageScryptSalt    = 16
	ageSSHTag        = 4    // the first bytes of the recipient key's hash
	ageP256Point     = 33   // a compressed P-256 point (age-plugin-yubikey, piv-p256)
	ageSSHRSAMinBody = 256  // RSA-OAEP under a key of 2048 bits or more
	ageSSHRSAMaxBody = 2048 // 16384 bits
)

// ageScryptWorkFactor is scrypt's log2(N): a decimal without leading zeros.
var ageScryptWorkFactor = regexp.MustCompile(`^[1-9]\d?$`)

// validStanza reports whether a recipient stanza -- its type and arguments,
// and the decoded length of its body (-1 when the body is not canonical raw
// base64) -- has one of the fixed shapes age writes. A stanza's arguments are
// text the header carries in clear, so a header with any other stanza is not
// taken for an age file, and nothing in it is treated as ciphertext. Of the
// plugins, only age-plugin-yubikey's piv-p256 is known; an armor with a stanza
// of another one is read as plain text, as before #1284.
func validStanza(args [][]byte, bodyLen int) bool {
	if len(args) == 0 {
		return false
	}
	argLen := func(i, want int) bool { return rawBase64Len(args[i]) == want }
	switch string(args[0]) {
	case "X25519":
		return len(args) == 2 && argLen(1, ageX25519Share) && bodyLen == ageFileKeyWrap
	case "mlkem768x25519":
		return len(args) == 2 && argLen(1, ageMLKEMShare) && bodyLen == ageFileKeyWrap
	case "scrypt":
		return len(args) == 3 && argLen(1, ageScryptSalt) &&
			ageScryptWorkFactor.Match(args[2]) && bodyLen == ageFileKeyWrap
	case "ssh-ed25519":
		return len(args) == 3 && argLen(1, ageSSHTag) && argLen(2, ageX25519Share) &&
			bodyLen == ageFileKeyWrap
	case "piv-p256":
		return len(args) == 3 && argLen(1, ageSSHTag) && argLen(2, ageP256Point) &&
			bodyLen == ageFileKeyWrap
	case "ssh-rsa":
		return len(args) == 2 && argLen(1, ageSSHTag) &&
			bodyLen >= ageSSHRSAMinBody && bodyLen <= ageSSHRSAMaxBody
	}
	return false
}

// Bounds of the stanza rage adds to every file so that readers learn to pass
// over what they don't know (grease_the_joint in age-core's format.rs).
const (
	greaseWord = 8  // the longest random word
	greaseArgs = 4  // the most arguments
	greaseBody = 99 // the longest body, in bytes
)

// isGreaseStanza reports whether a stanza is such a one: "<word>-grease", up to
// four words, and a short random body. No word is long enough to hold a
// credential, so this lets no free text through (#1288).
func isGreaseStanza(args [][]byte, bodyText int) bool {
	kind, ok := bytes.CutSuffix(args[0], []byte("-grease"))
	if !ok || len(args) > 1+greaseArgs || bodyText > base64.RawStdEncoding.EncodedLen(greaseBody) {
		return false
	}
	for _, word := range append([][]byte{kind}, args[1:]...) {
		if len(word) == 0 || len(word) > greaseWord || bytes.ContainsFunc(word, func(r rune) bool { return r < '!' || r > '~' }) {
			return false
		}
	}
	return true
}

// rawBase64Len returns the length b decodes to as canonical unpadded
// base64, or -1 when it is not.
func rawBase64Len(b []byte) int {
	out, err := base64.RawStdEncoding.Strict().DecodeString(string(b))
	if err != nil {
		return -1
	}
	return len(out)
}

// --- OpenPGP -----------------------------------------------------------

// pgpArmorBegin and pgpArmorEnd are OpenPGP's markers for an encrypted
// message, the form sops writes a PGP key group's data key in.
var (
	pgpArmorBegin = []byte("-----BEGIN PGP MESSAGE-----")
	pgpArmorEnd   = []byte("-----END PGP MESSAGE-----")
)

// pgpArmorSpans returns the span of every PGP message armor in content whose
// body decodes to an encrypted OpenPGP message.
func pgpArmorSpans(content []byte) []byteSpan {
	return armorSpans(content, pgpArmorBegin, pgpArmorEnd, isPGPMessageArmorBody)
}

// isPGPMessageArmorBody reports whether body is an OpenPGP armor (RFC 9580
// §6.2): optional "Key: value" headers, a blank line, base64 data, an
// optional =CRC24 line, and nothing more -- whose data is an encrypted
// message.
func isPGPMessageArmorBody(body []byte) bool {
	lines := armorLines(body)
	// lines[0] is what follows the BEGIN marker on its own line.
	if len(lines) < 2 || len(lines[0]) != 0 {
		return false
	}
	i := 1
	for i < len(lines) && bytes.Contains(lines[i], []byte(": ")) {
		i++
	}
	if i >= len(lines) || len(lines[i]) != 0 {
		return false
	}
	var data [][]byte
	var checksum []byte
	for i++; i < len(lines) && len(lines[i]) != 0; i++ {
		if l := lines[i]; l[0] == '=' {
			checksum = l[1:]
			i++
			break
		}
		data = append(data, lines[i])
	}
	for ; i < len(lines); i++ {
		if len(lines[i]) != 0 {
			return false
		}
	}
	raw, err := base64.StdEncoding.Strict().DecodeString(string(bytes.Join(data, nil)))
	if err != nil {
		return false
	}
	if checksum != nil {
		sum, err := base64.StdEncoding.Strict().DecodeString(string(checksum))
		if err != nil || len(sum) != 3 ||
			uint32(sum[0])<<16|uint32(sum[1])<<8|uint32(sum[2]) != crc24(raw) {
			return false
		}
	}
	return isEncryptedPGPMessage(raw)
}

// crc24 is the armor checksum of RFC 9580 §6.1.1.
func crc24(b []byte) uint32 {
	crc := uint32(0xB704CE)
	for _, c := range b {
		crc ^= uint32(c) << 16
		for range 8 {
			crc <<= 1
			if crc&0x1000000 != 0 {
				crc ^= 0x1864CFB
			}
		}
	}
	return crc & 0xFFFFFF
}

// OpenPGP packet tags of an encrypted message (RFC 9580 §5).
const (
	pgpTagPKESK = 1  // public-key encrypted session key
	pgpTagSKESK = 3  // symmetric-key encrypted session key
	pgpTagSED   = 9  // symmetrically encrypted data
	pgpTagSEIPD = 18 // symmetrically encrypted and integrity protected data
	pgpTagAEAD  = 20 // AEAD encrypted data
)

// isEncryptedPGPMessage reports whether raw is an encrypted OpenPGP message
// (RFC 9580 §10.3.1): one or more session-key packets, then one encrypted
// data packet that ends the message.
func isEncryptedPGPMessage(raw []byte) bool {
	sessionKeys := 0
	for len(raw) > 0 {
		tag, n, rest, ok := nextPGPPacket(raw)
		if !ok {
			return false
		}
		switch tag {
		case pgpTagPKESK, pgpTagSKESK:
			sessionKeys++
		case pgpTagSED, pgpTagSEIPD, pgpTagAEAD:
			return sessionKeys > 0 && n > 0 && len(rest) == 0
		default:
			return false
		}
		raw = rest
	}
	return false
}

// nextPGPPacket reads one packet header (RFC 9580 §4.2, both the legacy and
// the current format, partial body lengths included) and returns the
// packet's tag, its body length, and what follows it.
func nextPGPPacket(b []byte) (tag byte, n int, rest []byte, ok bool) {
	h := b[0]
	if h&0x80 == 0 {
		return 0, 0, nil, false
	}
	if h&0x40 == 0 { // legacy format
		tag = (h >> 2) & 0x0f
		switch h & 3 {
		case 0:
			if len(b) < 2 {
				return 0, 0, nil, false
			}
			n, b = int(b[1]), b[2:]
		case 1:
			if len(b) < 3 {
				return 0, 0, nil, false
			}
			n, b = int(b[1])<<8|int(b[2]), b[3:]
		case 2:
			if len(b) < 5 {
				return 0, 0, nil, false
			}
			n, b = int(binary.BigEndian.Uint32(b[1:5])), b[5:]
		default: // indeterminate: the packet runs to the end
			return tag, len(b) - 1, nil, true
		}
		if n < 0 || n > len(b) {
			return 0, 0, nil, false
		}
		return tag, n, b[n:], true
	}
	tag, b = h&0x3f, b[1:]
	for total := 0; ; {
		if len(b) == 0 {
			return 0, 0, nil, false
		}
		var chunk int
		partial := false
		switch o := int(b[0]); {
		case o < 192:
			chunk, b = o, b[1:]
		case o < 224:
			if len(b) < 2 {
				return 0, 0, nil, false
			}
			chunk, b = (o-192)<<8+int(b[1])+192, b[2:]
		case o == 255:
			if len(b) < 5 {
				return 0, 0, nil, false
			}
			chunk, b = int(binary.BigEndian.Uint32(b[1:5])), b[5:]
		default:
			chunk, b, partial = 1<<(o&0x1f), b[1:], true
		}
		if chunk < 0 || chunk > len(b) {
			return 0, 0, nil, false
		}
		total += chunk
		b = b[chunk:]
		if !partial {
			return tag, total, b, true
		}
	}
}

// --- SOPS --------------------------------------------------------------

// sopsEnvelope is the value format sops writes for every encrypted leaf and
// for sops.mac.
var sopsEnvelope = regexp.MustCompile(
	`ENC\[AES256_GCM,data:([A-Za-z0-9+/=]*),iv:([A-Za-z0-9+/=]+),tag:([A-Za-z0-9+/=]+),type:([a-z]+)\]`)

// sopsValueTypes are the types sops records in an envelope.
var sopsValueTypes = map[string]bool{
	"str": true, "int": true, "float": true, "bool": true, "bytes": true, "comment": true,
}

const (
	sopsIVLen  = 32
	sopsTagLen = 16
)

// validEnvelope reports whether an envelope submatch (as sopsEnvelope
// returns it) is one sops could have written: base64 data, a 32-byte iv, a
// 16-byte tag and a known type.
func validEnvelope(m [][]byte) bool {
	strict := base64.StdEncoding.Strict()
	if _, err := strict.DecodeString(string(m[1])); err != nil {
		return false
	}
	iv, err := strict.DecodeString(string(m[2]))
	if err != nil || len(iv) != sopsIVLen {
		return false
	}
	tag, err := strict.DecodeString(string(m[3]))
	if err != nil || len(tag) != sopsTagLen {
		return false
	}
	return sopsValueTypes[string(m[4])]
}

// isEnvelope reports whether v is exactly one valid envelope.
func isEnvelope(v []byte) bool {
	m := sopsEnvelope.FindSubmatch(v)
	return len(m) == 5 && len(m[0]) == len(v) && validEnvelope(m)
}

// sopsKeyGroup names the key groups sops records a data key under.
const sopsKeyGroup = `(?P<g>age|pgp|kms|gcp_kms|azure_kv|hc_vault)`

// sopsFormat recognises one serialisation of the sops metadata.
type sopsFormat struct {
	// block returns the bounds of the sops metadata in content.
	block func(content []byte) (start, end int, ok bool)
	// mac and lastModified capture (group 1) the field's value.
	mac, lastModified *regexp.Regexp
	// enc captures an entry's data key as group v and, where the format
	// writes it on the same line, its key group as g. Otherwise the key
	// group is the nearest groupHead before it.
	enc, groupHead *regexp.Regexp
}

var sopsFormats = []sopsFormat{
	{ // YAML: a top-level sops mapping, its fields indented beneath it.
		block:        yamlSOPSBlock,
		mac:          regexp.MustCompile(`(?m)^[ \t]+mac:[ \t]*([^\r\n]*)\r?$`),
		lastModified: regexp.MustCompile(`(?m)^[ \t]+lastmodified:[ \t]*([^\r\n]*)\r?$`),
		enc:          regexp.MustCompile(`(?m)^[ \t]+(?:-[ \t]+)?enc:[ \t]*(?P<v>[^\r\n]*)\r?$`),
		groupHead:    regexp.MustCompile(`(?m)^[ \t]+(?:-[ \t]+)?` + sopsKeyGroup + `:[ \t]*\r?$`),
	},
	{ // JSON: a top-level "sops" object.
		block:        jsonSOPSBlock,
		mac:          regexp.MustCompile(`"mac"[ \t]*:[ \t]*("[^"]*")`),
		lastModified: regexp.MustCompile(`"lastmodified"[ \t]*:[ \t]*("[^"]*")`),
		enc:          regexp.MustCompile(`"enc"[ \t]*:[ \t]*"(?P<v>[^"]*)"`),
		groupHead:    regexp.MustCompile(`"` + sopsKeyGroup + `"[ \t]*:[ \t]*\[`),
	},
	{ // dotenv: the metadata flattened into sops_-prefixed keys.
		block:        func(c []byte) (int, int, bool) { return 0, len(c), true },
		mac:          regexp.MustCompile(`(?m)^sops_mac=([^\r\n]*)\r?$`),
		lastModified: regexp.MustCompile(`(?m)^sops_lastmodified=([^\r\n]*)\r?$`),
		enc:          regexp.MustCompile(`(?m)^sops_(?:key_groups__list_\d+__map_)?` + sopsKeyGroup + `__list_\d+__map_enc=(?P<v>[^\r\n]*)\r?$`),
	},
	{ // INI: a [sops] section with the same flattened keys.
		block:        iniSOPSBlock,
		mac:          regexp.MustCompile(`(?m)^mac[ \t]*=[ \t]*([^\r\n]*)\r?$`),
		lastModified: regexp.MustCompile(`(?m)^lastmodified[ \t]*=[ \t]*([^\r\n]*)\r?$`),
		enc:          regexp.MustCompile(`(?m)^(?:key_groups__list_\d+__map_)?` + sopsKeyGroup + `__list_\d+__map_enc[ \t]*=[ \t]*(?P<v>[^\r\n]*)\r?$`),
	},
}

var (
	yamlSOPSHead = regexp.MustCompile(`(?m)^sops:[ \t]*\r?$`)
	jsonSOPSHead = regexp.MustCompile(`"sops"[ \t]*:[ \t]*\{`)
	iniSOPSHead  = regexp.MustCompile(`(?m)^\[sops\][ \t]*\r?$`)
	iniSection   = regexp.MustCompile(`(?m)^\[`)
)

// yamlSOPSBlock: from the sops: line to the next line that is not indented.
func yamlSOPSBlock(c []byte) (start, end int, ok bool) {
	loc := yamlSOPSHead.FindIndex(c)
	if loc == nil {
		return 0, 0, false
	}
	for i := loc[1]; i < len(c); i++ {
		if c[i-1] == '\n' && c[i] != ' ' && c[i] != '\t' && c[i] != '\n' && c[i] != '\r' {
			return loc[0], i, true
		}
	}
	return loc[0], len(c), true
}

// jsonSOPSBlock: the "sops" object, to its closing brace.
func jsonSOPSBlock(c []byte) (start, end int, ok bool) {
	loc := jsonSOPSHead.FindIndex(c)
	if loc == nil {
		return 0, 0, false
	}
	depth, inString := 0, false
	for i := loc[1] - 1; i < len(c); i++ {
		switch b := c[i]; {
		case inString && b == '\\':
			i++
		case b == '"':
			inString = !inString
		case inString:
		case b == '{':
			depth++
		case b == '}':
			depth--
			if depth == 0 {
				return loc[0], i + 1, true
			}
		}
	}
	return 0, 0, false
}

// iniSOPSBlock: the [sops] section, to the next section header.
func iniSOPSBlock(c []byte) (start, end int, ok bool) {
	loc := iniSOPSHead.FindIndex(c)
	if loc == nil {
		return 0, 0, false
	}
	if next := iniSection.FindIndex(c[loc[1]:]); next != nil {
		return loc[0], loc[1] + next[0], true
	}
	return loc[0], len(c), true
}

// sopsDocument is what parseSOPSDocument establishes: the spans of the
// document's valid envelopes and verified data keys.
type sopsDocument struct{ spans []byteSpan }

// parseSOPSDocument recognises a SOPS document by its metadata: a mac that
// is a valid envelope, an RFC 3339 lastmodified, and at least one key-group
// entry whose data key verifies -- an age armor inside the block that
// decodes to an age file, or a cloud KMS data key in that service's charset.
func parseSOPSDocument(content []byte) (sopsDocument, bool) {
	for i := range sopsFormats {
		f := &sopsFormats[i]
		start, end, ok := f.block(content)
		if !ok {
			continue
		}
		meta := content[start:end]
		if !f.validMAC(meta) || !f.validLastModified(meta) {
			continue
		}
		keys := f.dataKeySpans(meta)
		if len(keys) == 0 && len(ageArmorSpans(meta)) == 0 && len(pgpArmorSpans(meta)) == 0 {
			continue
		}
		doc := sopsDocument{spans: make([]byteSpan, 0, len(keys))}
		for _, k := range keys {
			doc.spans = append(doc.spans, byteSpan{start: k.start + start, end: k.end + start})
		}
		for _, m := range sopsEnvelope.FindAllSubmatchIndex(content, -1) {
			sub := make([][]byte, 5)
			for g := range sub {
				sub[g] = content[m[2*g]:m[2*g+1]]
			}
			if validEnvelope(sub) {
				doc.spans = append(doc.spans, byteSpan{start: m[0], end: m[1]})
			}
		}
		return doc, true
	}
	return sopsDocument{}, false
}

// unquote strips surrounding blanks and one pair of matching quotes.
func unquote(v []byte) []byte {
	v = bytes.TrimSpace(v)
	if len(v) >= 2 && (v[0] == '"' || v[0] == '\'') && v[len(v)-1] == v[0] {
		v = v[1 : len(v)-1]
	}
	return v
}

func (f *sopsFormat) validMAC(meta []byte) bool {
	m := f.mac.FindSubmatch(meta)
	return len(m) == 2 && isEnvelope(unquote(m[1]))
}

func (f *sopsFormat) validLastModified(meta []byte) bool {
	m := f.lastModified.FindSubmatch(meta)
	if m == nil {
		return false
	}
	_, err := time.Parse(time.RFC3339, string(unquote(m[1])))
	return err == nil
}

// dataKeySpans returns, relative to meta, the span of each cloud KMS data
// key in a key-group entry that verifies in its service's charset.
func (f *sopsFormat) dataKeySpans(meta []byte) []byteSpan {
	gi, vi := f.enc.SubexpIndex("g"), f.enc.SubexpIndex("v")
	var heads [][]int
	if f.groupHead != nil {
		heads = f.groupHead.FindAllSubmatchIndex(meta, -1)
	}
	var spans []byteSpan
	for _, m := range f.enc.FindAllSubmatchIndex(meta, -1) {
		var group []byte
		if gi > 0 && m[2*gi] >= 0 {
			group = meta[m[2*gi]:m[2*gi+1]]
		} else {
			group = nearestGroup(meta, heads, m[0])
		}
		vs, ve := m[2*vi], m[2*vi+1]
		v := unquote(meta[vs:ve])
		if !verifyDataKey(string(group), v) {
			continue
		}
		vs += bytes.Index(meta[vs:ve], v)
		spans = append(spans, byteSpan{start: vs, end: vs + len(v)})
	}
	return spans
}

// nearestGroup is the key group of the last head before at.
func nearestGroup(meta []byte, heads [][]int, at int) []byte {
	var group []byte
	for _, h := range heads {
		if h[0] >= at {
			break
		}
		group = meta[h[2]:h[3]]
	}
	return group
}

var vaultTransitPrefix = regexp.MustCompile(`^vault:v\d+:`)

// minDataKeyLen: every service's ciphertext carries at least a 32-byte data
// key plus its own framing, so anything shorter is not one.
const minDataKeyLen = 32

// verifyDataKey reports whether v is a data key as the key group's service
// returns it: standard base64 for AWS and GCP KMS, URL-safe base64 for Azure
// Key Vault, and vault:vN: plus standard base64 for Vault transit. An age or
// PGP entry is an armor and is never verified here.
func verifyDataKey(group string, v []byte) bool {
	var encs []*base64.Encoding
	switch group {
	case "kms", "gcp_kms":
		encs = []*base64.Encoding{base64.StdEncoding}
	case "azure_kv":
		encs = []*base64.Encoding{base64.RawURLEncoding, base64.URLEncoding}
	case "hc_vault":
		loc := vaultTransitPrefix.FindIndex(v)
		if loc == nil {
			return false
		}
		v = v[loc[1]:]
		encs = []*base64.Encoding{base64.StdEncoding}
	default:
		return false
	}
	for _, e := range encs {
		if raw, err := e.Strict().DecodeString(string(v)); err == nil && len(raw) >= minDataKeyLen {
			return true
		}
	}
	return false
}

// appendNewRuleLines appends to have each finding of more whose rule have
// does not already report on a line the finding spans: an age payload scanned
// whole is placed on all of its armor lines, and finds again what the decoder
// found on one of them.
func appendNewRuleLines(have, more []findings.Finding) []findings.Finding {
	n := len(have)
	for _, m := range more {
		dup := false
		for _, h := range have[:n] {
			if h.RuleID == m.RuleID && h.Location.StartLine >= m.Location.StartLine &&
				h.Location.StartLine <= m.Location.EndLine {
				dup = true
				break
			}
		}
		if !dup {
			have = append(have, m)
		}
	}
	return have
}
