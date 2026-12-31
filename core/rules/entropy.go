package rules

import (
	"bytes"
	"math"
	"regexp"
	"strconv"
	"strings"
	"unicode"
)

// defaultEntropyThreshold is the minimum Shannon entropy for a candidate
// string to be flagged as a potential secret. This value is used when the
// rule does not specify an "entropy_threshold" metadata key.
const defaultEntropyThreshold = 5.0

// contextBoostReduction is subtracted from the entropy threshold when the
// line containing a candidate includes a secret-suggestive variable name.
const contextBoostReduction = 0.5

// minCandidateLen is the minimum length for any candidate string. Strings
// shorter than this are ignored to avoid false positives on short tokens.
const minCandidateLen = 12

// maxCandidateLen is the length past which a high-entropy run stops being a
// plausible credential and starts being a payload.
//
// There was no ceiling at all, and on crewAI's recorded cassettes that meant
// entropy findings with spans of 8,192 and 37,392 characters -- base64 response
// bodies reported as "possible secret". 89 of 540 entropy findings there ran
// past 1,024 characters.
//
// The number is derived, not chosen: the longest credential ANY rule in the set
// models is 1,000 characters (SEC-302), and the 99th percentile across all
// 1,423 length quantifiers is 135. 2,048 is twice the longest format anyone has
// written down, so no credential the catalogue knows about can reach it, and a
// candidate that does is something else.
//
// It is a ceiling on the CANDIDATE, not on the file: a 40-character key inside
// a 2MB cassette is still found. Only the run itself has to be credential-sized.
const maxCandidateLen = 2048

// secretHints are lowercase substrings that, when present in the same line
// as a candidate, lower the entropy threshold to increase detection
// sensitivity.
var secretHints = []string{
	"password",
	"secret",
	"key",
	"token",
	"credential",
	"api_key",
	"private",
}

// base64Chars and hexChars are the classes of the base64 and hex tokenizers:
// a base64 candidate is a run of at least 30 of `[A-Za-z0-9+/=]`, a hex one a
// run of at least 32 of `[0-9a-fA-F]`.
var base64Chars, hexChars = byteClass("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/="), byteClass("0123456789abcdefABCDEF")

func byteClass(members string) *[256]bool {
	var c [256]bool
	for i := range len(members) {
		c[members[i]] = true
	}
	return &c
}

// candidateKind records which tokenizer produced a candidate. It is the
// tokenizer, not the text, that decides: hex is a subset of the base64
// alphabet, so re-testing a matched string cannot tell the two apart.
//
// A candidate carries the SET of kinds that found it, not one kind, because the
// tokenizers genuinely overlap — `secret_key = xK9mR3pZ...` is both an
// assignment RHS and a base64-shaped blob, and both descriptions are true. A
// single kind would mean whichever tokenizer ran first stole the candidate from
// the others, silently disabling the rules scoped to them.
type candidateKind string

// The kinds, one per tokenizer.
const (
	candidateQuoted     candidateKind = "quoted"
	candidateAssignment candidateKind = "assignment"
	candidateBase64     candidateKind = "base64"
	candidateHex        candidateKind = "hex"
)

// candidateMatchesKinds reports whether a candidate found by the kinds in got is
// one that a rule scoped to want should report. A rule that declares no kinds
// (want == nil) takes everything, as every entropy rule did before kinds
// existed.
func candidateMatchesKinds(got, want map[candidateKind]bool) bool {
	if want == nil {
		return true
	}
	for k := range want {
		if got[k] {
			return true
		}
	}
	return false
}

// parseCandidateKinds reads a rule's "candidate_kinds" metadata: a
// comma-separated list of the kinds that rule reports on. An empty or absent
// value means every kind, which is what every rule did before kinds existed and
// what rules that have not opted in still do.
//
// Scoping exists because SEC-161/162/163 share one matcher. Without it the rule
// ID on a finding names the rule rather than the candidate, so the rule called
// "High-entropy hex string" reported an identifier with no hex in it (#467).
func parseCandidateKinds(rule *Rule) map[candidateKind]bool {
	raw := strings.TrimSpace(rule.Metadata["candidate_kinds"])
	if raw == "" {
		return nil
	}
	kinds := map[candidateKind]bool{}
	for _, part := range strings.Split(raw, ",") {
		if k := candidateKind(strings.TrimSpace(part)); k != "" {
			kinds[k] = true
		}
	}
	if len(kinds) == 0 {
		return nil
	}
	return kinds
}

// EntropyMatcher implements the Matcher interface using Shannon entropy
// analysis. It extracts candidate strings from file content using multiple
// tokenizers (quoted strings, assignment RHS values, base64 blobs, hex
// strings) and flags candidates whose entropy exceeds a configurable
// threshold.
type EntropyMatcher struct{}

// kindPolicy is the threshold and context requirement that apply to one
// candidate kind.
//
// A threshold is only meaningful against the alphabet it is measured over.
// Shannon entropy cannot exceed log2(|alphabet|): 5.95 bits for the 62 symbols
// a base64-ish blob draws on, but 4.0 for the 16 a hex string draws on. A
// single number therefore cannot serve both — 5.0 rejects every hex string
// that exists, and 3.5 accepts almost every base64 one. That is why the
// high-entropy hex detector had to be a separate rule with a separate
// threshold, and why it stops having to be one now that a rule can state a
// policy per kind.
type kindPolicy struct {
	threshold      float64
	requireContext bool
}

// policyFor reads the policy for one candidate kind. `entropy_threshold` and
// `require_context` set the default; `entropy_threshold_<kind>` and
// `require_context_<kind>` override it for that kind alone.
func policyFor(rule *Rule, kind candidateKind, base kindPolicy) kindPolicy {
	p := base
	if v, ok := rule.Metadata["entropy_threshold_"+string(kind)]; ok {
		if parsed, err := strconv.ParseFloat(v, 64); err == nil {
			p.threshold = parsed
		}
	}
	if v, ok := rule.Metadata["require_context_"+string(kind)]; ok {
		p.requireContext = v == "true"
	}
	return p
}

// Match scans content line by line, extracts candidate strings using
// multiple tokenizers, calculates Shannon entropy for each candidate, and
// returns matches that exceed the threshold for the kind that produced them.
// The threshold can be customised via rule.Metadata["entropy_threshold"], and
// per kind via rule.Metadata["entropy_threshold_<kind>"]. When
// rule.Metadata["require_context"] (or its per-kind form) is "true", candidates
// of that kind are only reported if the line also contains a secret-suggestive
// keyword.
func (m *EntropyMatcher) Match(content []byte, rule *Rule) []MatchResult {
	base := kindPolicy{threshold: defaultEntropyThreshold}
	if v, ok := rule.Metadata["entropy_threshold"]; ok {
		if parsed, err := strconv.ParseFloat(v, 64); err == nil {
			base.threshold = parsed
		}
	}
	base.requireContext = rule.Metadata["require_context"] == "true"

	wantKinds := parseCandidateKinds(rule)
	// Resolved once per rule rather than once per candidate.
	policies := map[candidateKind]kindPolicy{}
	for _, k := range []candidateKind{candidateQuoted, candidateAssignment, candidateBase64, candidateHex} {
		policies[k] = policyFor(rule, k, base)
	}
	// A rule whose kinds all demand context can still skip a context-free line
	// wholesale, which is what the line-level check used to do for every rule.
	allRequireContext := true
	for k, p := range policies {
		if (wantKinds == nil || wantKinds[k]) && !p.requireContext {
			allRequireContext = false
		}
	}

	lines := bytes.Split(content, []byte("\n"))
	var results []MatchResult

	for lineIdx, line := range lines {
		lineStr := string(line)

		// Determine whether this line has secret-suggestive context.
		boost := hasSecretContext(lineStr)

		// A line with no secret context is skipped wholesale only when every
		// kind this rule reports on demands context. Otherwise the requirement
		// is applied per candidate below, because one rule can now hold kinds
		// that differ on it.
		if allRequireContext && !boost {
			continue
		}

		// Collect unique candidates from all tokenizers, tracking their
		// column positions. Use a map keyed by "col:text" to deduplicate
		// overlapping extractions.
		type candidate struct {
			col   int
			text  string
			kinds map[candidateKind]bool
		}
		index := make(map[string]int)
		var candidates []candidate

		// collectAs returns an add function that records kind against the
		// (column, text) pair, unioning with any kind already recorded there.
		// Tokenizer order is therefore irrelevant.
		collectAs := func(kind candidateKind) func(int, string) {
			return func(col int, text string) {
				key := strconv.Itoa(col) + ":" + text
				if i, dup := index[key]; dup {
					candidates[i].kinds[kind] = true
					return
				}
				index[key] = len(candidates)
				candidates = append(candidates, candidate{
					col: col, text: text, kinds: map[candidateKind]bool{kind: true},
				})
			}
		}

		// Tokenizer 1: quoted strings (single and double quoted, >= minCandidateLen chars).
		extractQuoted(lineStr, collectAs(candidateQuoted))

		// Tokenizer 2: assignment RHS values.
		extractAssignmentRHS(lineStr, collectAs(candidateAssignment))

		// Tokenizer 3: base64 blobs (30+ chars).
		extractClassRuns(lineStr, base64Chars, 30, collectAs(candidateBase64))

		// Tokenizer 4: hex strings (32+ chars).
		extractClassRuns(lineStr, hexChars, 32, collectAs(candidateHex))

		beside := map[string]bool{} // reported beside a placeholder
		for _, c := range candidates {
			if !candidateMatchesKinds(c.kinds, wantKinds) {
				continue
			}
			// The lowest threshold among the kinds this rule accepts for this
			// candidate, skipping any kind whose context requirement the line
			// does not meet. A candidate genuinely belongs to several kinds —
			// `secret_key = "aF3..."` is an assignment RHS and a base64-shaped
			// blob at once — and reporting it if ANY accepted kind accepts it
			// is what the separate rules did between them.
			effective, ok := 0.0, false
			for k := range c.kinds {
				if wantKinds != nil && !wantKinds[k] {
					continue
				}
				p := policies[k]
				if p.requireContext && !boost {
					continue
				}
				t := p.threshold
				if boost {
					t -= contextBoostReduction
				}
				if !ok || t < effective {
					effective, ok = t, true
				}
			}
			if !ok {
				continue
			}
			if len(c.text) < minCandidateLen || len(c.text) > maxCandidateLen {
				continue
			}
			if looksHarmless(c.text) {
				continue
			}
			if containsTemplateBraces(c.text) {
				for _, p := range besidePlaceholders(c.text) {
					at := strconv.Itoa(c.col+p.at) + ":" + p.text
					if looksHarmless(p.text) || hasSRIPrefix(p.text) || ShannonEntropy(p.text) < effective {
						continue
					}
					beside[at] = true
					results = append(results, MatchResult{Line: lineIdx + 1, Column: c.col + p.at, MatchText: p.text})
				}
				continue
			}
			// Subresource Integrity (SRI) hashes — a base64 digest prefixed by
			// its algorithm (sha256-/sha384-/sha512-) in HTML/JSX/struct tags —
			// are public integrity values, not credentials. Skip a candidate
			// whose base64 body is immediately preceded by an SRI prefix.
			if isSRIIntegrityHash(lineStr, c.col) || hasSRIPrefix(c.text) {
				continue
			}
			entropy := ShannonEntropy(c.text)
			if entropy >= effective && !beside[strconv.Itoa(c.col)+":"+c.text] {
				results = append(results, MatchResult{
					Line:      lineIdx + 1, // 1-based
					Column:    c.col,
					MatchText: c.text,
				})
			}
		}
	}

	return results
}

// isMemberAccessChain reports whether an unquoted token is a member-access
// expression such as `process.env.API_KEY` rather than a literal value.
//
// Every dot-separated segment must be identifier-shaped, and none may be long
// enough to be a credential in its own right. That length bound is what keeps
// an unquoted JWT -- three base64url segments, the first typically 36 or more
// characters -- on the reporting side of the line, since a YAML or .env value
// is allowed to be an unquoted literal and a JWT is exactly that.
func isMemberAccessChain(token string) bool {
	const credentialSegment = 32
	segments := strings.Split(token, ".")
	if len(segments) < 2 {
		return false
	}
	for _, seg := range segments {
		if seg == "" || len(seg) >= credentialSegment {
			return false
		}
		if !isIdentifierSegment(seg) {
			return false
		}
	}
	return true
}

// isIdentifierSegment reports whether s is shaped like a program identifier:
// a leading letter or underscore, then letters, digits or underscores.
func isIdentifierSegment(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c == '_':
		case c >= '0' && c <= '9':
			if i == 0 {
				return false
			}
		default:
			return false
		}
	}
	return s != ""
}

// ShannonEntropy calculates the Shannon entropy of a string in bits per
// character. Higher values indicate more randomness. Exported for testing.
func ShannonEntropy(s string) float64 {
	if s == "" {
		return 0.0
	}
	freq := make(map[rune]float64)
	for _, c := range s {
		freq[c]++
	}
	length := float64(len([]rune(s)))
	var entropy float64
	for _, count := range freq {
		p := count / length
		if p > 0 {
			entropy -= p * math.Log2(p)
		}
	}
	return entropy
}

// hasSecretContext returns true if the line names something secret-suggestive.
// The line must already be lowercased.
//
// The hint has to be a WORD of an identifier, not a substring of the line.
// strings.Contains was the whole test, and it made the context boost fire on
// text that names nothing secret at all:
//
//	{"id":"msg_01DV…","monkey":1}          -> "key" inside "monkey"
//	{"id":"msg_01DV…","input_tokens":12}   -> "token" inside "input_tokens"
//
// The second is the one that mattered. `input_tokens` and `output_tokens` are
// in every Anthropic API response, so every recorded cassette line got its
// entropy threshold lowered from 5.0 to 4.5, and message IDs came through as
// possible secrets. That is the same defect the vendor rules had, where a
// vendor keyword matched inside opaque base64; a hint list is no more exempt
// from it than a keyword list.
//
// Words are split on the separators identifiers use, so `secret_key` still
// hints on both halves while `monkey` hints on nothing. Matching is exact, so
// `input_tokens` does not hint via the plural. That costs sensitivity on
// `access_tokens = …` -- the threshold stays at 5.0 instead of 4.5 -- and
// costs no detection, because the boost was never the thing that decided
// whether a real credential was reported.
func hasSecretContext(line string) bool {
	for _, word := range identifierWords(line) {
		for _, hint := range secretHints {
			if word == hint {
				return true
			}
		}
	}
	return false
}

// identifierWords splits a line into the words an identifier is built from,
// lowercased. It splits on punctuation AND on camelCase boundaries, because
// both spell the same name: `api_key`, `apiKey` and `API_KEY` all have to yield
// `api` and `key`, while `monkey` yields only `monkey`.
//
// Case is why this takes the raw line rather than a lowercased one. Lowercasing
// first turns `apiKey` into `apikey`, one word, and the hint is lost -- caught
// by TestARealHexKeyStillFires/json_field, which is exactly that spelling.
func identifierWords(line string) []string {
	var out []string
	var cur []rune
	flush := func() {
		if len(cur) > 0 {
			out = append(out, strings.ToLower(string(cur)))
			cur = cur[:0]
		}
	}
	prev := rune(0)
	for _, r := range line {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
			cur = append(cur, r)
		case r >= 'A' && r <= 'Z':
			// A capital starts a new word after a lowercase letter or a digit
			// (`apiKey`, `v2Token`), and continues a run of capitals (`API_KEY`).
			if prev >= 'a' && prev <= 'z' || prev >= '0' && prev <= '9' {
				flush()
			}
			cur = append(cur, r)
		default:
			flush()
		}
		prev = r
	}
	flush()
	return out
}

// extractQuoted finds single- and double-quoted strings in line that are
// at least minCandidateLen characters long (excluding quotes). It calls
// addFn with the 1-based column of the quoted value and the value itself.
func extractQuoted(line string, addFn func(col int, text string)) {
	for _, quote := range []byte{'"', '\''} {
		i := 0
		for i < len(line) {
			start := strings.IndexByte(line[i:], quote)
			if start == -1 {
				break
			}
			start += i // absolute position of opening quote
			end := strings.IndexByte(line[start+1:], quote)
			if end == -1 {
				break
			}
			end += start + 1 // absolute position of closing quote
			value := line[start+1 : end]
			if len(value) >= minCandidateLen && len(value) <= maxCandidateLen {
				addFn(start+2, value) // 1-based column of value start
			}
			i = end + 1
		}
	}
}

// extractAssignmentRHS finds values after =, :, or => operators. A
// candidate RHS is an alphanumeric+special-char token of at least 16
// characters.
func extractAssignmentRHS(line string, addFn func(col int, text string)) {
	// Find assignment operators and extract the RHS.
	for i := 0; i < len(line); i++ {
		// Detect =>, =, or : (but not ::)
		var rhsStart int
		switch {
		case i+1 < len(line) && line[i] == '=' && line[i+1] == '>':
			rhsStart = i + 2
		case line[i] == '=' && (i == 0 || line[i-1] != '!' && line[i-1] != '<' && line[i-1] != '>'):
			// Skip == comparisons.
			if i+1 < len(line) && line[i+1] == '=' {
				i++
				continue
			}
			rhsStart = i + 1
		case line[i] == ':' && (i+1 >= len(line) || line[i+1] != ':'):
			rhsStart = i + 1
		default:
			continue
		}

		// Skip whitespace after the operator.
		for rhsStart < len(line) && (line[rhsStart] == ' ' || line[rhsStart] == '\t') {
			rhsStart++
		}

		// Skip any opening quote on the RHS — quoted values are handled by
		// extractQuoted. We only want unquoted tokens here.
		if rhsStart < len(line) && (line[rhsStart] == '"' || line[rhsStart] == '\'') {
			i = rhsStart
			continue
		}

		// What stands behind ${prefix} is a value like any other (#1527).
		for strings.HasPrefix(line[rhsStart:], "${") {
			end := strings.IndexByte(line[rhsStart:min(len(line), rhsStart+maxPlaceholder)], '}')
			if end < 0 {
				break
			}
			rhsStart += end + 1
		}

		// Extract a contiguous token of alphanumeric + special chars.
		rhsEnd := rhsStart
		for rhsEnd < len(line) && isTokenChar(line[rhsEnd]) {
			rhsEnd++
		}

		token := line[rhsStart:rhsEnd]
		// A token immediately followed by '(' is a function or method call, not
		// a value. This matters because ':' is treated as an assignment operator
		// above, which is correct for YAML/JSON (`api_key: abc…`) but also fires
		// on a struct-literal field in Go, Rust or Swift:
		//
		//	Hook: domain.PrePush.ConfigKey(),
		//
		// There the "RHS" is the selector expression `domain.PrePush.ConfigKey`,
		// which has no value at scan time. A literal secret is never followed by
		// an open paren, so skipping calls costs no recall.
		if rhsEnd < len(line) && line[rhsEnd] == '(' {
			i = rhsEnd
			continue
		}
		// The same argument, one step further: a member-access chain has no
		// value at scan time either, with or without a trailing call.
		//
		//	const apiKey = process.env.ANTHROPIC_MICROSOFT_API_KEY;
		//	'x-api-key': sandboxEnvironment.ANTHROPIC_API_KEY,
		//
		// Both were reported as high-entropy secrets. They are the opposite:
		// they are the remediation this rule recommends -- "move high-entropy
		// values to environment variables" -- and the rule was flagging the
		// code that does it. Measured on the pinned corpus, 8 of SEC-161's 22
		// non-test findings were reads of an environment variable.
		//
		// What makes them references rather than values is syntax, not
		// likelihood: an unquoted dotted chain of identifier-shaped segments is
		// a selector in every language that writes one.
		if isMemberAccessChain(token) {
			i = rhsEnd
			continue
		}
		if len(token) >= 16 {
			addFn(rhsStart+1, token) // 1-based column
		}

		i = rhsEnd
	}
}

// isTokenChar returns true for characters that commonly appear in secret
// tokens: alphanumeric, +, /, =, -, _, .
func isTokenChar(c byte) bool {
	return (c >= 'a' && c <= 'z') ||
		(c >= 'A' && c <= 'Z') ||
		(c >= '0' && c <= '9') ||
		c == '+' || c == '/' || c == '=' ||
		c == '-' || c == '_' || c == '.'
}

// extractClassRuns passes addFn every maximal run of class bytes in line at
// least minLen long. These are exactly the matches of the regexp
// `[class]{minLen,}`: from the leftmost class byte a greedy match takes the
// whole run, a shorter run has no match and the next starts after it. Go's
// regexp tries a match from every byte, with no literal to skip ahead with;
// the scan reads each byte once. Byte-wise scanning is exact for an ASCII
// class: no byte of a multi-byte or invalid UTF-8 sequence is in it.
func extractClassRuns(line string, class *[256]bool, minLen int, addFn func(col int, text string)) {
	for i := 0; i < len(line); {
		if !class[line[i]] {
			i++
			continue
		}
		start := i
		for i < len(line) && class[line[i]] {
			i++
		}
		if i-start >= minLen {
			addFn(start+1, line[start:i]) // 1-based column
		}
	}
}

var (
	// pathAssignment is NAME=path, the path from the root, the home, this directory or
	// a shell variable. A key that only begins with a variable has no "/" behind it.
	pathAssignment = regexp.MustCompile(`^-{0,2}[A-Za-z_][\w.-]*=(?:~|\.{1,2}|\$\w+)?/[\w./-]+$`)
	// longWord is what a path of names does not hold and a key does.
	longWord = regexp.MustCompile(`[A-Za-z0-9]{16}`)
)

// isLikelyNotSecret returns true for strings that look like common
// non-secret values: URLs, all-lowercase dictionary-like words, UUIDs,
// git SHAs, Go import paths, file paths, camelCase identifiers, version
// strings, and other patterns that would cause false positives.
func isLikelyNotSecret(s string) bool {
	// A template: its placeholders are never raw credentials.
	return containsTemplateBraces(s) || looksHarmless(s)
}

// looksHarmless is isLikelyNotSecret for a candidate whose placeholders are looked at apart.
func looksHarmless(s string) bool {
	// Natural-language prose, SQL, error-message format strings, and prompt
	// templates contain internal whitespace; a compact secret token — API key,
	// token, hash, base64/hex blob — never does. This is the dominant
	// false-positive source for the generic entropy detectors on prose-heavy
	// codebases: a 120-char English sentence has high aggregate entropy but is
	// not a credential (#104). Real base64/hex secrets are still caught, because
	// the base64/hex tokenizers extract the token itself (no surrounding
	// whitespace) — only the whole-string quoted/assignment candidates carry
	// prose, and a real secret in a quoted string is the compact token anyway.
	if strings.ContainsAny(s, " \t") {
		return true
	}

	// Text in a script written without spaces is prose the whitespace test
	// above cannot see. Random CJK mock data scores far above any threshold,
	// because entropy counts runes and those alphabets have thousands; it was
	// 7,512 of SEC-161's 8,893 reports on the RealVuln benchmark. A generated
	// credential is printable ASCII in every encoding a token comes in, so a
	// candidate carrying any other character is not one. The candidate is the
	// test, not the line: an ASCII key beside a Japanese comment still counts.
	if !isASCII(s) {
		return true
	}

	// URLs starting with http:// or https://.
	lower := strings.ToLower(s)
	if strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://") {
		return true
	}

	// An OpenSSH public key is meant to be shared (#1537).
	if isSSHPublicKey(s) {
		return true
	}

	// All lowercase letters (likely a dictionary word or path).
	allLower := true
	for _, r := range s {
		if !unicode.IsLetter(r) {
			allLower = false
			break
		}
		if !unicode.IsLower(r) {
			allLower = false
			break
		}
	}
	if allLower {
		return true
	}

	// File paths and Go import paths (contains / or \ but not base64
	// special chars like + or =).
	if strings.ContainsAny(s, "/\\") && !strings.ContainsAny(s, "+=") {
		return true
	}

	// A name set to a path: "KEY=/keys/cosign.pub", "KEY=$dir/name.key".
	if pathAssignment.MatchString(s) && !longWord.MatchString(s[strings.IndexByte(s, '=')+1:]) {
		return true
	}

	// Git commit SHAs: exactly 40 hex characters.
	if len(s) == 40 && isAllHex(s) {
		return true
	}

	// Abbreviated git SHAs pinned in GitHub Actions: exactly 40 hex chars
	// is handled above; also skip longer hex-only strings that look like
	// checksums (e.g. SHA-256 = 64 hex chars, SHA-512 = 128 hex chars).
	if (len(s) == 64 || len(s) == 128) && isAllHex(s) {
		return true
	}

	// Version strings (e.g., "v1.2.3", "1.0.0-beta.1").
	if isVersionString(s) {
		return true
	}

	// camelCase or PascalCase identifiers: letters and digits only, with
	// at least one uppercase letter following a lowercase letter.
	if isCamelOrPascalCase(s) {
		return true
	}

	// Strings that are mostly digits (>70%) — likely numeric IDs, not secrets.
	if isMostlyDigits(s) {
		return true
	}

	// All uppercase letters only (likely a constant name like PRODUCTION).
	if isAllUpperAlpha(s) {
		return true
	}

	// SCREAMING_SNAKE_CASE constant names (e.g. DEFAULT_THREAD_ID_KEY).
	if isScreamingSnakeCase(s) {
		return true
	}

	// All-lowercase snake_case or dot-separated attribute access chains
	// (e.g. resolved_options.run_context_thread_id_key). Real secret tokens
	// never follow this pattern.
	if isLowercaseDotChain(s) {
		return true
	}

	// Character-set definitions — base32/58/62/64 alphabets — have high
	// entropy by construction, because every symbol appears once. Their shape
	// gives them away: long, and almost entirely consecutive code points.
	if isCharacterSetDefinition(s) {
		return true
	}

	return false
}

// isCharacterSetDefinition reports whether s is an alphabet definition: at
// least charsetMinLen long, with at least charsetMinSequential of its adjacent
// pairs one code point apart.
//
// Both bars are about recall. A single run of consecutive characters is NOT
// enough: machine-generated secrets essentially never contain one, but
// human-chosen ones do — a committed `Summer12345678!` is still a leaked
// password, and excusing it to silence an alphabet would be the wrong trade.
// What an alphabet has and a credential does not is consecutiveness across
// nearly its whole length:
//
//	base64       64 chars, 59/63 pairs sequential (94%)
//	base62       62 chars, 59/61 (97%)
//	base58       58 chars, 52/57 (91%)
//	base32       32 chars, 30/31 (97%)
//	crockford32  32 chars, 26/31 (84%)
//	deadbeef12345678   16 chars, 60% — still reported
//	Summer12345678!    15 chars, 50% — still reported
//
// Found on nox's own source: SEC-161 reported the base62 alphabet in the
// GitHub token checksum verifier as a possible secret.
const (
	charsetMinLen        = 32
	charsetMinSequential = 0.75
)

func isCharacterSetDefinition(s string) bool {
	if len(s) < charsetMinLen {
		return false
	}
	seq := 0
	for i := 1; i < len(s); i++ {
		if s[i] == s[i-1]+1 {
			seq++
		}
	}
	return float64(seq) >= charsetMinSequential*float64(len(s)-1)
}

// sriPrefixes are the algorithm labels that precede the base64 body of a
// Subresource Integrity hash, e.g. sha384-<base64>.
var sriPrefixes = []string{"sha256-", "sha384-", "sha512-"}

// sriWindow is how far before a candidate isSRIIntegrityHash needs to look: the
// longest prefix and the one character that must not continue a word.
const sriWindow = len("sha512-") + 1

// isSRIIntegrityHash reports whether the candidate string beginning at the
// given 1-based column in line is the base64 body of a Subresource Integrity
// (SRI) hash — i.e. immediately preceded by an SRI algorithm prefix such as
// "sha384-". Such hashes are public content digests, never secrets, so they
// must not fire the entropy detectors. The prefix must be a whole token: the
// character before it (if any) must not be alphanumeric, so "mysha384-…" (a
// coincidental substring) is not treated as SRI.
func isSRIIntegrityHash(line string, col int) bool {
	// col is 1-based; the candidate starts at byte index col-1.
	start := col - 1
	if start < 0 || start > len(line) {
		return false
	}
	// Only the bytes a prefix and the character before it can occupy decide
	// the answer. Lower-casing the whole line up to the candidate did the same
	// work for every candidate on the line: quadratic, and a scan of one
	// 12.7 MB line of mock data (RealVuln's jeecgboot) had not finished after
	// 15 minutes.
	from := max(start-sriWindow, 0)
	prefixRegion := strings.ToLower(line[from:start])
	for _, p := range sriPrefixes {
		if !strings.HasSuffix(prefixRegion, p) {
			continue
		}
		before := len(prefixRegion) - len(p)
		if before == 0 {
			// The prefix starts the window; it is a whole token only if it
			// also starts the line.
			return from == 0 || !isAlphaNum(line[from-1])
		}
		if b := prefixRegion[before-1]; !isAlphaNum(b) {
			return true
		}
	}
	return false
}

// hasSRIPrefix reports whether the candidate itself begins with an SRI
// algorithm label — the shape a quoted or assignment candidate takes when the
// whole `sha512-<base64>` value is the token, as in `"integrity": "sha512-…"`
// in every npm registry document and package manifest. isSRIIntegrityHash
// looks at the text before the candidate, which covers the base64 tokenizer
// (its candidate starts after the prefix) and the HTML attribute form; this
// covers the other tokenizers, whose candidate starts at the prefix. The label
// must be at the start of the token, as the SRI grammar defines it — a
// credential that merely contains "sha256-" is still a candidate.
func hasSRIPrefix(candidate string) bool {
	lower := strings.ToLower(candidate)
	for _, p := range sriPrefixes {
		if strings.HasPrefix(lower, p) && len(lower) > len(p) {
			return true
		}
	}
	return false
}

// isAlphaNum reports whether b is an ASCII letter or digit.
func isAlphaNum(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9')
}

// isAllHex returns true if every character in s is a hexadecimal digit.
func isAllHex(s string) bool {
	for _, c := range s {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') && (c < 'A' || c > 'F') {
			return false
		}
	}
	return s != ""
}

// isVersionString returns true if s looks like a semver or version string.
func isVersionString(s string) bool {
	if s == "" {
		return false
	}
	start := s
	if s[0] == 'v' || s[0] == 'V' {
		start = s[1:]
	}
	if start == "" {
		return false
	}
	// Must start with a digit and contain at least one dot.
	if start[0] < '0' || start[0] > '9' {
		return false
	}
	return strings.Contains(start, ".")
}

// isCamelOrPascalCase returns true if s is a camelCase or PascalCase
// identifier: only letters and digits, with at least one transition from
// lowercase to uppercase, and at most 20% digits (to distinguish real
// identifiers from random-looking secret tokens).
func isCamelOrPascalCase(s string) bool {
	if len(s) < 4 {
		return false
	}
	hasTransition := false
	prevLower := false
	letters := 0
	digits := 0
	for _, r := range s {
		if !unicode.IsLetter(r) && !unicode.IsDigit(r) {
			return false // non-alphanumeric chars disqualify
		}
		if unicode.IsDigit(r) {
			digits++
		} else {
			letters++
		}
		if prevLower && unicode.IsUpper(r) {
			hasTransition = true
		}
		prevLower = unicode.IsLower(r)
	}
	if !hasTransition {
		return false
	}
	// Real identifiers are mostly letters. Random tokens have lots of digits.
	total := letters + digits
	if total == 0 {
		return false
	}
	if float64(digits)/float64(total) > 0.2 {
		return false
	}
	// ...but "mostly letters" is not enough: a uniformly random base62 token
	// averages 16% digits and has case transitions everywhere, so the digit
	// bar alone classified 66-82% of random 16-40 character credentials as
	// identifiers, and the secret-shape filter dropped them. An identifier is
	// made of WORDS -- lowercase runs like "Invalid" and "Reporter" -- while
	// random text averages a lowercase run of ~1.7. At 2.5, random tokens
	// classified as identifiers fall to 4-9.5%, and of 39,026 camelCase
	// strings in this repository and the pinned corpus only 254 (0.65%) stop
	// being classified so, most of them base64 image data that the blob and
	// base64-image refiners handle. See shape_random_token_test.go.
	return meanLowercaseRun(s) >= 2.5
}

// meanLowercaseRun is the average length of the maximal runs of lowercase
// letters in s, or 0 when it has none.
func meanLowercaseRun(s string) float64 {
	runs, total, cur := 0, 0, 0
	for _, r := range s {
		if unicode.IsLower(r) {
			cur++
			continue
		}
		if cur > 0 {
			runs++
			total += cur
			cur = 0
		}
	}
	if cur > 0 {
		runs++
		total += cur
	}
	if runs == 0 {
		return 0
	}
	return float64(total) / float64(runs)
}

// isMostlyDigits returns true if more than 70% of the characters in s are
// digits.
func isMostlyDigits(s string) bool {
	if s == "" {
		return false
	}
	digits := 0
	total := 0
	for _, r := range s {
		total++
		if r >= '0' && r <= '9' {
			digits++
		}
	}
	return float64(digits)/float64(total) > 0.7
}

// isAllUpperAlpha returns true if every character in s is an uppercase ASCII
// letter.
func isAllUpperAlpha(s string) bool {
	if len(s) < 4 {
		return false
	}
	for _, r := range s {
		if !unicode.IsUpper(r) || !unicode.IsLetter(r) {
			return false
		}
	}
	return true
}

// isScreamingSnakeCase returns true if s consists only of uppercase ASCII
// letters, digits, and underscores with at least one underscore. These are
// constant names (e.g. DEFAULT_RUN_CONTEXT_THREAD_ID_KEY) and are never
// credentials.
func isScreamingSnakeCase(s string) bool {
	if len(s) < 4 {
		return false
	}
	hasUnderscore := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '_':
			hasUnderscore = true
		case c >= 'A' && c <= 'Z':
			// ok
		case c >= '0' && c <= '9':
			// ok
		default:
			return false
		}
	}
	return hasUnderscore
}

// isLowercaseDotChain returns true if s consists only of lowercase ASCII
// letters, digits, underscores, and dots with at least one underscore. These
// are snake_case variable names or attribute access chains
// (e.g. resolved_options.run_context_thread_id_key) and are never credentials.
func isLowercaseDotChain(s string) bool {
	if len(s) < 4 {
		return false
	}
	hasUnderscore := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '_':
			hasUnderscore = true
		case c == '.':
			// ok — dot-separated attribute access
		case c >= 'a' && c <= 'z':
			// ok
		case c >= '0' && c <= '9':
			// ok
		default:
			return false
		}
	}
	return hasUnderscore
}

// maxPlaceholder is the longest ${name} that is stepped over.
const maxPlaceholder = 200

// tokenPiece is what a credential is written in, and nothing else.
var tokenPiece = regexp.MustCompile(`^[\w+/=.~-]+$`)

type piece struct {
	at   int
	text string
}

// besidePlaceholders returns what stands beside the placeholders of a template and could
// be a credential: ${prefix}<key>. The placeholders themselves never are one (#1527).
func besidePlaceholders(s string) []piece {
	var out []piece
	add := func(from, to int) {
		if text := s[from:to]; tokenPiece.MatchString(text) {
			out = append(out, piece{from, text})
		}
	}
	depth, from := 0, 0
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '{':
			add(from, len(strings.TrimSuffix(s[:i], "$")))
			depth++
		case '}':
			depth--
			if depth < 0 {
				return nil // no template
			}
			from = i + 1
		}
	}
	add(from, len(s))
	return out
}

// containsTemplateBraces returns true if s contains both '{' and '}',
// indicating a template expression (Python f-strings, shell variable
// substitution, etc.).
func containsTemplateBraces(s string) bool {
	return strings.ContainsRune(s, '{') && strings.ContainsRune(s, '}')
}
