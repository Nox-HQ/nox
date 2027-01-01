// Package secrets implements pattern-based secret detection. It wraps the
// core/rules engine with a set of built-in rules that detect common secret
// patterns such as AWS keys, GitHub tokens, private key headers, and generic
// API key assignments in source files and configuration.
package secrets

import (
	"context"
	"fmt"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/nox-hq/nox-core/evidence"
	"github.com/nox-hq/nox/core/discovery"
	"github.com/nox-hq/nox/core/findings"
	"github.com/nox-hq/nox/core/lexctx"
	"github.com/nox-hq/nox/core/parallel"
	"github.com/nox-hq/nox/core/reasoning"
	"github.com/nox-hq/nox/core/rules"
	"github.com/nox-hq/nox/core/source"
	"github.com/nox-hq/nox/core/srcfile"
)

// isGeneratedSecretsPath reports whether a path is a lock file, checksum,
// minified bundle or tool-state file that the secrets analyzer should skip
// wholesale. It matches each glob in generatedFileIgnorePatterns against both
// the full (slash-normalised) path and its basename, mirroring the per-rule
// matching in core/rules/engine.go.
//
// # Directory patterns match at any depth
//
// A pattern of the form "dir/*" names a tool-state DIRECTORY, and the intent is
// that nothing inside it is scanned. filepath.Match cannot express that: its
// "*" does not cross a separator and the pattern is anchored at the start, so
// ".claude/*" matched .claude/settings.json and missed
// .claude/worktrees/agent-x/.nox/baseline.json entirely.
//
// That was not theoretical. Scanning a repository with git worktrees under
// .claude/ produced 107 high-severity "Cloudflare API Token" findings, every
// one of them a SHA-256 fingerprint inside nox's OWN baseline files — the tool
// reporting its own output as credentials, in the one directory the list
// already claimed to exclude. Every directory entry had the same hole:
// .nox, .claude, .roady, .cursor, .continue, .vex, testdata.
//
// So directory patterns are matched by path SEGMENT. Anything under a named
// directory is skipped wherever that directory sits.
func isGeneratedSecretsPath(path string) bool {
	norm := filepath.ToSlash(path)
	base := filepath.Base(norm)
	segments := strings.Split(norm, "/")

	for _, pattern := range generatedFileIgnorePatterns {
		if dir, ok := strings.CutSuffix(pattern, "/*"); ok {
			for _, seg := range segments[:max(0, len(segments)-1)] {
				if seg == dir {
					return true
				}
			}
			continue
		}
		if matched, _ := filepath.Match(pattern, norm); matched {
			return true
		}
		if matched, _ := filepath.Match(pattern, base); matched {
			return true
		}
	}
	return false
}

// Analyzer wraps a rules.Engine pre-loaded with secret detection rules.
type Analyzer struct {
	engine *rules.Engine
	// spec maps rule ID → specificity tier, used to collapse the
	// provider-rule-vs-generic-rule pileup on a single token (see dedup.go).
	// Built once at construction from the loaded rule set's structure.
	spec map[string]int
	// reasoning receives a refuting claim for every candidate this analyzer
	// drops. Nil by default and nil for every existing caller, which is what
	// keeps recording free when nobody asked for it: reasoning.Store is
	// nil-safe, so the call sites below are unconditional and there is no
	// second code path that could drift from the first.
	reasoning *reasoning.Store
}

// RecordReasoningTo directs this analyzer's refutations at store.
//
// It is a setter rather than a NewAnalyzer parameter because the reasoning
// store is scan-scoped while the analyzer is constructed in three places, one
// of them the rule catalog, which has no scan and wants no store.
func (a *Analyzer) RecordReasoningTo(store *reasoning.Store) { a.reasoning = store }

// EnableOptIn turns on the opt-in secret rules named in ids (scan.rules.enable).
func (a *Analyzer) EnableOptIn(ids []string) { a.engine.EnableOptIn(ids) }

// NewAnalyzer creates an Analyzer with built-in secret detection rules loaded
// programmatically. The rules use regex matching and apply to all file types.
func NewAnalyzer() *Analyzer {
	rs := rules.NewRuleSet()
	for _, r := range builtinSecretRules() {
		rs.Add(r)
	}
	return &Analyzer{
		engine: rules.NewEngine(rs),
		spec:   specificityByRule(rs.Rules()),
	}
}

// EntropyOverrides holds optional overrides for entropy-based rule thresholds.
// Zero values mean "keep rule defaults".
type EntropyOverrides struct {
	// Threshold overrides SEC-161 entropy_threshold.
	Threshold float64
	// HexThreshold overrides the hex-kind entropy threshold. SEC-163 carried
	// it until that rule was folded into SEC-161 as the `hex` kind; the
	// user-facing setting is unchanged and now writes the per-kind key.
	HexThreshold float64
	// Base64Threshold overrides SEC-162 entropy_threshold.
	Base64Threshold float64
	// RequireContext overrides the context requirement for the base64 kind
	// (SEC-162) and the hex kind (SEC-161's `hex` policy, formerly SEC-163).
	// nil means keep rule defaults.
	RequireContext *bool
}

// ApplyEntropyOverrides updates entropy rule metadata based on config
// overrides. This must be called before scanning.
func (a *Analyzer) ApplyEntropyOverrides(o EntropyOverrides) {
	rulesList := a.engine.Rules().Rules()
	for i := range rulesList {
		r := rulesList[i]
		if r.MatcherType != "entropy" {
			continue
		}
		if r.Metadata == nil {
			r.Metadata = make(map[string]string)
		}
		switch r.ID {
		case "SEC-161":
			if o.Threshold > 0 {
				r.Metadata["entropy_threshold"] = strconv.FormatFloat(o.Threshold, 'f', -1, 64)
			}
			// The hex settings live here since SEC-163 was folded in. They are
			// written to the PER-KIND keys, so raising the generic threshold
			// does not silently raise the hex one past its 4.0 ceiling.
			if o.HexThreshold > 0 {
				r.Metadata["entropy_threshold_hex"] = strconv.FormatFloat(o.HexThreshold, 'f', -1, 64)
			}
			if o.RequireContext != nil {
				r.Metadata["require_context_hex"] = strconv.FormatBool(*o.RequireContext)
			}
		case "SEC-162":
			if o.Base64Threshold > 0 {
				r.Metadata["entropy_threshold"] = strconv.FormatFloat(o.Base64Threshold, 'f', -1, 64)
			}
			if o.RequireContext != nil {
				r.Metadata["require_context"] = strconv.FormatBool(*o.RequireContext)
			}
		}
	}
}

// Rules returns the analyzer's RuleSet for catalog aggregation.
func (a *Analyzer) Rules() *rules.RuleSet { return a.engine.Rules() }

// ScanFile delegates to the underlying rules engine to scan the given file
// content and returns any secret-related findings.
func (a *Analyzer) ScanFile(path string, content []byte) ([]findings.Finding, error) {
	return a.engine.ScanFile(path, content)
}

// ScanArtifacts reads each artifact file from disk, scans it for secrets, and
// collects all findings into a deduplicated FindingSet. If any artifact cannot
// be read, scanning stops and the error is returned.
func (a *Analyzer) ScanArtifacts(ctx context.Context, artifacts []discovery.Artifact) (*findings.FindingSet, error) {
	// Files are independent, so they are scanned on every core; results come
	// back in artifact order, so the finding set is built exactly as the
	// sequential loop built it. parallel.Map also honours cancellation between
	// artifacts: a scan over a large tree can run for a long time, and nothing
	// inside a file's scan touches ctx.
	perFile, err := parallel.Map(ctx, len(artifacts), func(i int) ([]findings.Finding, error) {
		return a.scanArtifact(artifacts[i])
	})
	if err != nil {
		return nil, err
	}
	fs := findings.NewFindingSet()
	for _, found := range perFile {
		for i := range found {
			fs.Add(found[i])
		}
	}
	fs.Deduplicate()
	return fs, nil
}

// scanArtifact scans one file and returns the findings that survive the
// refiners, in the order they are to be added.
func (a *Analyzer) scanArtifact(artifact discovery.Artifact) ([]findings.Finding, error) {
	var files srcfile.Reader
	defer files.Close()
	var out []findings.Finding
	// Skip lock files, checksums, minified bundles and tool state dirs
	// wholesale: their content-addressed hashes match both the entropy
	// rules and the provider-key regexes, producing thousands of false
	// positives. This mirrors gitleaks / trufflehog / detect-secrets.
	if isGeneratedSecretsPath(artifact.Path) {
		return nil, nil
	}

	content, err := files.Next(artifact.AbsPath)
	if err != nil {
		return nil, fmt.Errorf("reading artifact %s: %w", artifact.Path, err)
	}
	if strings.EqualFold(filepath.Ext(artifact.Path), ".ipynb") {
		content = unescapeNotebookQuotes(content)
	}
	// Every line/column lookup and lexical classification below, in dedup
	// and the refiners, is answered from one index of this file rather than
	// a walk from its first byte; see lexctx.Pin.
	defer lexctx.Pin(content)()

	results, err := a.ScanFile(artifact.Path, content)
	if err != nil {
		return nil, fmt.Errorf("scanning artifact %s: %w", artifact.Path, err)
	}

	// Collapse the provider-rule-vs-generic-rule pileup: when several
	// secret rules match the SAME token span on a line, keep only the
	// most-specific (provider) finding and drop the generic entropy/keyword
	// duplicates. This is the dominant precision drag on real secrets — one
	// GitHub/Slack/Stripe token otherwise emits 5-8 findings.
	var deduped []suppression
	results, deduped = dedupBySpecificity(results, a.spec, content)
	a.recordSuppressions(artifact.Path, deduped)

	// Drop matches that fall inside an embedded data blob (a base64 SVG, a
	// data: URI) in a source file — a 32-char run inside such a blob is never
	// a real credential and is the dominant secret false-positive class. This
	// only fires on lexable source (Python/JS/TS); comments and ordinary
	// string literals (where a real hardcoded secret lives) are kept.
	//
	// Also drop obvious documentation placeholders ("your-api-key-here",
	// "changeme", "<...>", "postgres://USER:PASSWORD@host", all-x/all-zero
	// masks) — these are not live credentials and mirror the
	// gitleaks/trufflehog/detect-secrets example allowlists.
	lang := lexctx.LangFromPath(artifact.Path)
	// Computed once per file, and only for a file that is one: the marker
	// scan reads at most the first 64 KB and returns nil for everything
	// else, so a repository with no cassettes pays a substring search.
	var credentialSpans []byteSpan
	uriStarts := dataURIStarts(content)
	imageRuns := imageBase64Runs(content)
	isRecording := isHTTPRecording(artifact.Path, content)
	if isRecording {
		credentialSpans = credentialBearingSpans(content)
	}
	// Ciphertext a SOPS document or an age file holds by design; see sops.go.
	ciphertext := newCiphertextIndex(content)
	for i := range results {
		// Every drop below records WHY before it drops. The reason is known
		// only here, and a refiner that discards it produces a result
		// indistinguishable from one that had nothing to discard — which is
		// precisely the failure the refutation corpus exists to catch and
		// the reasoning store exists to make auditable.
		candidate := reasoning.Candidate(results[i].RuleID, artifact.Path,
			results[i].Location.StartLine, results[i].Location.StartColumn)

		// Almost all of a recorded HTTP exchange is traffic rather than
		// credential material: response headers and bodies, request
		// bodies, cookies in either direction. The part that is not is a
		// request header that authenticates the request, and the request
		// URI. So an ENTROPY rule — whose whole claim is that some bytes
		// are random, and a recording is full of random bytes that are not
		// credentials — is confined to those. Every rule that encodes a
		// vendor's credential format has established what it found and is
		// left to fire anywhere in the recording, including a request body,
		// which is where an OAuth client_secret would sit.
		if isRecording && entropyOnlyRules[results[i].RuleID] &&
			!inSpan(credentialSpans, lexctx.LineColToOffset(content,
				results[i].Location.StartLine, results[i].Location.StartColumn)) {
			a.refute(candidate, evidence.KindStatic,
				"the match is high-entropy bytes in a recorded HTTP exchange, outside the request headers and URI where a credential this repository holds would appear — recorded traffic is full of random bytes that are not credentials")
			continue
		}

		if source.IsTestPath(artifact.Path) && entropyOnlyRules[results[i].RuleID] &&
			isStructuredTestString(content, &results[i]) {
			a.refute(candidate, evidence.KindStatic,
				"the match in a test is a structured string: a text behind its own length, the name of a macOS temporary folder, or part of AWS's published example request")
			continue
		}

		// SOPS and age ciphertext is uniformly random by construction and is
		// what a repository commits INSTEAD of the secret (#1284). The match
		// must lie wholly inside it -- a value left in clear does not -- and
		// the rule must claim shape alone: a vendor format inside it is
		// still a credential. See sops.go.
		if a.refutableAsCiphertext(results[i].RuleID) && ciphertext.contains(content, &results[i]) {
			a.refute(candidate, evidence.KindStatic,
				"the match is high-entropy or loosely shaped bytes lying wholly inside verified encrypted content: a well-formed ENC[...] envelope or KMS data key of a SOPS document, or an armor that decodes to an age file, which is what a repository commits instead of the secret")
			continue
		}

		// A translation catalogue's password-named keys are form labels, and
		// their values are those labels in some language; see locale.go.
		if keyNamedRules[results[i].RuleID] && isLocaleCatalogue(artifact.Path) {
			a.refute(candidate, evidence.KindHeuristic,
				"the assignment is a message in a translation catalogue: the key names a form label and the value is that label's text, not a password")
			continue
		}

		// A rule that anchors a vendor's credential format has established
		// what it found, so the blob length heuristic does not overrule it --
		// the same reasoning the recorded-exchange refiner above applies. The
		// threshold's premise was that "96 bytes comfortably clears the longest
		// real credentials"; it does not. An Anthropic admin key is 110 bytes,
		// a Vault batch token 142+, a Slack configuration token 163+, a Google
		// OAuth access token typically 150-250, and those rules could never
		// report one written in a Python, JS or TS string. JWTs were exempted
		// in lexctx for the same reason; this is the general case. Loose and
		// entropy rules still defer to the heuristic, which is what it is for.
		//
		// The exemption covers a blob classified by LENGTH only. A data: URI
		// payload is a blob by a strong signal, and a format match inside a
		// base64 image is an accident, so it is still dropped.
		if inEmbeddedBlob(lang, content, &results[i]) &&
			(specificityOf(results[i].RuleID, a.spec) != specProviderDefault ||
				inDataURIPayloadAt(content, uriStarts, &results[i])) {
			a.refute(candidate, evidence.KindStatic,
				"the match lies inside an embedded data blob (base64 or data: URI) in lexable source, not in code or a string literal")
			continue
		}
		// inEmbeddedBlob consults lexctx, which reports LangUnknown for
		// markup and stylesheets — so an inline `data:` URI in .html/.css/.md
		// was never covered. The marker is unambiguous in raw bytes.
		if inDataURIPayloadAt(content, uriStarts, &results[i]) {
			a.refute(candidate, evidence.KindStatic,
				"the match lies inside a data: URI payload")
			continue
		}
		if inImageBase64Run(content, imageRuns, &results[i]) {
			a.refute(candidate, evidence.KindStatic,
				"the match lies inside a base64-encoded image")
			continue
		}
		if inModelCiphertext(content, &results[i]) {
			a.refute(candidate, evidence.KindStatic,
				"the match lies inside ciphertext a model API issued (a thinking signature or encrypted reasoning)")
			continue
		}
		// Drop a bare provider-prefix match with no token body — the literal
		// `"glpat-"` or the `sk_live_` inside a `// prefix (ghp_, sk_live_, …)`
		// comment that a pattern-vocabulary file must name. A live credential
		// always carries a 20+ char high-entropy body; a match that is only the
		// prefix is a reference, never a leaked secret. This is deliberately
		// narrower than dropping every comment/string match: a FULL token in a
		// comment (a genuinely leaked credential) is still kept, because its
		// matched value is more than the bare prefix.
		if isBareProviderPrefix(content, &results[i]) {
			a.refute(candidate, evidence.KindStatic,
				"the match is a bare provider prefix with no token body; a live credential always carries a 20+ character high-entropy body")
			continue
		}
		if results[i].RuleID == "SEC-351" && isFieldAccess(lang, content, &results[i]) {
			a.refute(candidate, evidence.KindStatic,
				"the match is a field read from a variable named s, in program code; a token there is written in a string")
			continue
		}
		// An Unsecured JWT (RFC 7519 §6) names alg "none": anyone can mint
		// one, so it authenticates nothing and is not a credential (#820).
		// That is a fact about the token, not about the rule that found it,
		// so it is decided here for every rule whose CLAIMED value (read by
		// the finding's shape, see claimed_value.go) lies in such a token.
		// A finding that claims something else on the same line -- a URL's
		// own userinfo password beside a token in its query -- is kept.
		if isUnsecuredJWTFinding(content, &results[i]) {
			a.refute(candidate, evidence.KindStatic,
				"the matched value is an Unsecured JWT (RFC 7519 §6): its header names alg \"none\", so anyone can mint it and it authenticates nothing, which makes it a token's shape rather than a credential")
			continue
		}
		if isPlaceholderFinding(content, &results[i]) {
			a.refute(candidate, evidence.KindStatic,
				"the matched VALUE is a documentation placeholder, read from the literal rather than inferred from the identifier")
			continue
		}
		// A reference to where the secret lives is what the remediation
		// for a hardcoded secret tells you to write. See reference.go for
		// why only a value that is ENTIRELY a reference qualifies.
		if isReferenceFinding(content, &results[i]) {
			a.refute(candidate, evidence.KindStatic,
				"the matched value is entirely a reference to where the secret is stored — a template variable, a secret-manager lookup or an environment interpolation with no literal fallback — not the secret itself")
			continue
		}
		// A service-account document whose own private_key field cannot
		// hold a key shows the file's shape. See service_account.go.
		if isKeylessServiceAccount(content, &results[i]) {
			a.refute(candidate, evidence.KindStatic,
				"the service-account document this line belongs to carries no key: its private_key field holds a value shorter than any private key, so this is a sample, a template or a redacted copy of the file, not the credential")
			continue
		}
		// A vendor-binding rule's value that runs on into a call, an
		// attribute or an index is a code identifier's prefix, not a
		// credential. See binding.go.
		if continuesAsIdentifier(content, &results[i]) {
			a.refute(candidate, evidence.KindStatic,
				"the matched value is the start of a code identifier that continues into a call, attribute or index; a credential ends where it is written")
			continue
		}
		// A secret shown inside a display-text HTML/JSX attribute
		// (`placeholder=`, `aria-label=`, `title=`) is the instruction
		// telling a user what to paste, not key material the repository
		// holds.
		if inDisplayTextAttribute(content, &results[i]) {
			a.refute(candidate, evidence.KindStatic,
				"the match sits in a display-text HTML/JSX attribute, so it is the instruction telling a user what to paste, not key material this repository holds")
			continue
		}
		// An assignment-shaped config-field rule that matched inside a
		// comment found prose describing a field, not a field being
		// assigned. Provider rules are untouched — a full token in a
		// comment is a real leak.
		// A hex value the document labels as a digest is a digest, and a
		// hex run inside a URL path is how that URL names something. See
		// hexlabel.go: between them they account for 121 of the 122
		// SEC-163 findings measured across the rule-diff corpus.
		if isPublishedAlphabet(content, &results[i]) {
			a.refute(candidate, evidence.KindStatic,
				"the value is a published encoding alphabet (bech32, base32, base58 and the like), printed in its specification; a secret drawn from it repeats characters and is never the alphabet itself")
			continue
		}
		if isLabelledDigest(content, &results[i]) {
			a.refute(candidate, evidence.KindStatic,
				"the value is labelled as a digest by the field or variable it sits under, so it is the output of a hash function rather than key material; entropy cannot tell the two apart because both are uniform over the same 16 symbols")
			continue
		}
		if inURLPath(content, &results[i]) {
			a.refute(candidate, evidence.KindStatic,
				"the hex run is a path segment of a URL, so it is how that URL names a resource rather than a credential the repository holds")
			continue
		}
		if dropConfigFieldRuleInComment(lang, content, &results[i]) {
			a.refute(candidate, evidence.KindStatic,
				"an assignment-shaped rule matched entirely within a comment region, so there is no assignment for it to have found")
			continue
		}
		// Everything above decides whether the finding is reported. This
		// decides what a reported finding claims, from the value itself.
		classifyValue(content, &results[i])
		a.corroborate(candidate, content, &results[i])
		out = append(out, results[i])
	}

	// Scan decoded base64/hex content for encoded secrets.
	//
	// A decoded finding does not go through the refiners above, and they
	// split into two kinds that must not be confused:
	//
	//   - The POSITIONAL ones (embedded blob, data: URI) must never apply.
	//     Every decoded finding sits inside an encoded segment by
	//     construction, so asking "is this inside a blob?" answers yes for
	//     all of them and would delete the decode feature outright.
	//     DecodeAndScan has its own blob check instead (decodedIsBlob),
	//     asked of the decoded bytes rather than their position.
	//
	//   - The VALUE ones (placeholder, bare provider prefix) ask about the
	//     matched value, which is answerable from the decoded plaintext —
	//     but only before relocation, since afterwards the location names
	//     base64 text. They are not applied, and that is an inconsistency:
	//     `AWS_SECRET_ACCESS_KEY = "xxxx…"` is refuted as a placeholder in
	//     plaintext and reported as SEC-002 CRITICAL when base64-wrapped.
	//
	// Measured 2026-09-26 across all 25 rule-diff corpus entries: the
	// decode path produces findings in exactly one place, crewAI's
	// cassettes (107), and the recording gate below drops every one. No
	// decoded finding reaches output anywhere in the corpus, and none is a
	// placeholder or a bare prefix. So the inconsistency is real on a
	// constructed input and inert on 25 real repositories, which is why it
	// is written down here rather than closed with a mechanism nothing
	// exercises. If a decoded placeholder is ever reported, the fix is to
	// ask isPlaceholderFinding and isBareProviderPrefix of the decoded
	// bytes inside DecodeAndScan, before relocateToSegment — no new
	// judgement, just the plaintext verdict extended to the same value.
	//
	// The recording gate IS applied, because it is the one filter that asks
	// a question the relocation preserves the answer to: the encoding
	// segment's position in the document is exactly what decides whether
	// this is a request header or recorded traffic.
	//
	// It found 107 findings the gate had otherwise missed on crewAI — base64
	// OpenTelemetry payloads in cassette request bodies, decoded, scanned,
	// and relocated back onto the body they came from.
	decodedResults := DecodeAndScan(content, artifact.Path, a.engine)
	decodedResults = appendNewRuleLines(decodedResults,
		scanDecodedSegments(ciphertext.agePayloadSegments(content), content, artifact.Path, a.engine))
	for i := range decodedResults {
		if isRecording && entropyOnlyRules[decodedResults[i].RuleID] &&
			!inSpan(credentialSpans, lexctx.LineColToOffset(content,
				decodedResults[i].Location.StartLine, decodedResults[i].Location.StartColumn)) {
			a.refute(reasoning.Candidate(decodedResults[i].RuleID, artifact.Path,
				decodedResults[i].Location.StartLine, decodedResults[i].Location.StartColumn),
				evidence.KindStatic,
				"the match is high-entropy bytes decoded out of a recorded HTTP exchange, outside the request headers and URI where a credential this repository holds would appear")
			continue
		}
		// Ciphertext is otherwise NOT a reason to drop a decoded finding
		// (see sops.go): a rule that matched decoded text found plaintext.
		// The one exception is a shape rule on the decoded header of a
		// verified age file, whose stanzas are key material in fixed shapes.
		if a.refutableAsCiphertext(decodedResults[i].RuleID) &&
			ciphertext.inAgeHeader(content, &decodedResults[i]) {
			a.refute(reasoning.Candidate(decodedResults[i].RuleID, artifact.Path,
				decodedResults[i].Location.StartLine, decodedResults[i].Location.StartColumn),
				evidence.KindStatic,
				"the match is high-entropy or loosely shaped text decoded out of the header of a verified age file: its recipient stanzas, which hold key material in the fixed shapes age writes")
			continue
		}
		out = append(out, decodedResults[i])
	}
	return out, nil
}

// isPlaceholderFinding reports whether a finding's matched value is an obvious
// documentation placeholder that should be dropped. The finding may carry the
// matched value in Metadata; otherwise we reconstruct it from content using the
// finding's byte offsets (start..end via the location's line/column).
func isPlaceholderFinding(content []byte, f *findings.Finding) bool {
	if f.Metadata != nil {
		if v, ok := f.Metadata["match"]; ok && v != "" {
			return isPlaceholderValue(v)
		}
	}
	start := lexctx.LineColToOffset(content, f.Location.StartLine, f.Location.StartColumn)
	end := lexctx.LineColToOffset(content, f.Location.EndLine, f.Location.EndColumn)
	if end <= start || end > len(content) {
		return false
	}
	if isPlaceholderValue(string(content[start:end])) {
		return true
	}
	// Credential-aware DSN rules (SEC-073/074/076 for postgres, mysql, mongodb,
	// redis URLs) match the userinfo span, so a placeholder signal — a
	// user:password template like `postgres://USER:PASSWORD@host` — can sit in
	// the rest of the line rather than the matched span. Inspect the whole source
	// line for a credentials-in-URL placeholder.
	if isURLCredentialPlaceholderLine(lineOf(content, f.Location.StartLine)) {
		return true
	}
	return false
}

// lineOf returns the 1-based source line (without the trailing newline) from
// content, or "" if the line number is out of range.
func lineOf(content []byte, line int) string {
	if line < 1 {
		return ""
	}
	start := lexctx.LineColToOffset(content, line, 1)
	end := lexctx.LineColToOffset(content, line+1, 1)
	if end <= start || end > len(content) {
		end = len(content)
	}
	return string(content[start:end])
}

// inEmbeddedBlob reports whether a finding's location sits inside a data-blob
// string literal in lexable source, using the finding's reported line/column.
func inEmbeddedBlob(lang lexctx.Lang, content []byte, f *findings.Finding) bool {
	if lang == lexctx.LangUnknown {
		return false
	}
	start := lexctx.LineColToOffset(content, f.Location.StartLine, f.Location.StartColumn)
	end := lexctx.LineColToOffset(content, f.Location.EndLine, f.Location.EndColumn)
	if end <= start {
		end = start + 1
	}
	return lexctx.InDataBlob(lang, content, start, end)
}

// refute records why a candidate was dropped.
//
// It exists so the six call sites above read as one line of intent each, and
// so the provenance is written once. A refiner that had to spell out its own
// source and tool at every drop would eventually spell one of them differently,
// and a claim attributed to a producer that does not exist is a claim no
// Authority can check.
func (a *Analyzer) refute(subject evidence.Subject, kind evidence.Kind, statement string) {
	a.reasoning.Refute(subject, kind, "nox-scan", "secrets", statement)
}

// recordSuppressions files what dedup removed, and what superseded it.
//
// Two things are recorded per drop, because they answer different questions and
// neither substitutes for the other:
//
//   - A WITHHELD claim on the dropped candidate. Its polarity is Unknown, so it
//     weighs nothing in either direction — which is the only honest weight. The
//     dropped finding was not refuted: an entropy rule that matched a real
//     GitHub token matched a real GitHub token, and it is gone because five
//     reports of one credential is noise, not because it was wrong. Filing it as
//     a refutation would make the ledger assert that five true detections of a
//     live credential were each evidence of nothing being there.
//   - A RELATION from the dropped candidate to the survivor. This is the edge
//     reasoning.Relate was built for and names dedup as the motivating case: the
//     store could say what it believed about a candidate but not which
//     candidates were about the same thing, so the relationship dedup knows
//     about was lost the moment it acted. With it, Concerning(survivor) answers
//     "how many candidates did this one secret account for?" — the Track F
//     question, asked of secrets instead of dataflow.
//
// A nil store discards both, like every other recording path here.
func (a *Analyzer) recordSuppressions(path string, drops []suppression) {
	for i := range drops {
		d := &drops[i]
		dropped := reasoning.Candidate(d.dropped.rule, path, d.dropped.line, d.dropped.column)
		survivor := reasoning.Candidate(d.survivor.rule, path, d.survivor.line, d.survivor.column)

		a.reasoning.Withheld(dropped, "nox-scan", "secrets", d.reason)
		if dropped == survivor {
			// A finding cannot supersede itself. Nothing in dedup produces
			// this, but a self-edge would be a cycle in the relation graph and
			// silently useless, so it is refused rather than trusted not to
			// arise.
			continue
		}
		a.reasoning.Relate(evidence.Relation{
			From: dropped,
			Kind: evidence.RelConcerns,
			To:   survivor,
		})
	}
}

// corroborate records what the analyzer actually VERIFIED about a value it is
// about to report.
//
// This is the positive counterpart of the refiners above, and it exists
// because of the same historical bug they do. ENRICH-004 matched the NAME of
// an assignment and never looked at the value; the refiners fixed that by
// dropping placeholders. But a finding that survives has ALSO been inspected —
// its value was read, it carried a recognised provider format, it was not a
// placeholder — and none of that was written down. The ledger could say why nox
// stopped believing something and never what it had actually checked before
// believing it.
//
// # What this deliberately does not do
//
// It does not raise confidence, and it was worth discovering that before
// claiming otherwise. Aggregation takes the STRONGEST supporting claim, and
// every claim recorded here is a heuristic: a regex matched a prefix, a value
// did not look like a placeholder. Three heuristics are still a heuristic, and
// the independence promotion cannot apply either, since all of these come from
// one producer — counting them as independent corroboration would be the "one
// project scanning itself a hundred times" fallacy with the numbers changed.
//
// So this improves EXPLANATION, not confidence. What would move confidence is
// evidence of a different kind: several providers encode a checksum in the
// token itself, and verifying one is deterministic rather than heuristic. That
// is a real and worthwhile next step, and it needs a verifiable test vector
// before it is written — shipping unverified checksum logic would put false
// deterministic claims in the ledger, which is worse than the silence it
// replaces.
func (a *Analyzer) corroborate(subject evidence.Subject, content []byte, f *findings.Finding) {
	if a.reasoning == nil {
		return
	}
	value := matchedValue(content, f)
	if value == "" {
		return
	}
	// A verified checksum is the one thing here that is not a heuristic. It is
	// recorded at KindStatic and everything else at KindHeuristic, and that
	// difference is the whole reason it is worth computing: it is the first
	// claim in this pipeline that can lift a finding off the floor honestly,
	// rather than by weighting a pattern match more heavily than a pattern
	// match deserves.
	//
	// A FAILED checksum is evidence too, and in the other direction: a
	// ghp_-prefixed string of exactly the right length whose CRC32 does not
	// agree is deterministically not a GitHub token. It is recorded and NOT
	// acted on — nothing is dropped here — because a refutation that changes
	// output must pass Gate A first.
	//
	// A value the check does not apply to produces no claim at all. "I cannot
	// check this" is not "I checked this and it failed".
	if consistent, applicable := verifyGitHubToken(value); applicable {
		if consistent {
			a.reasoning.Support(subject, evidence.KindStatic, "nox-scan", "secrets",
				"the token's embedded CRC32 checksum verifies, so the value is internally consistent as a credential of this provider", nil)
		} else {
			a.reasoning.Refute(subject, evidence.KindStatic, "nox-scan", "secrets",
				"the token carries a provider format and length but its embedded CRC32 checksum does not verify, so it is not a credential of that provider")
		}
	}

	// The second deterministic signal: a JWT's structure is offline-verifiable.
	// The header base64url-decodes to a JSON object naming a signing algorithm,
	// which no string that merely matches the loose eyJ....eyJ.... pattern will
	// do by accident. It establishes that this IS a JWT, never that its
	// signature is valid — that needs a key, and nox does not want one. A value
	// shaped like a JWT whose header does not decode is deterministically not
	// one, the same refutation the checksum makes for GitHub.
	if consistent, applicable := verifyJWT(value); applicable {
		if consistent {
			a.reasoning.Support(subject, evidence.KindStatic, "nox-scan", "secrets",
				"the value decodes as a JWT: its header is base64url-encoded JSON naming a signing algorithm, so it is a real token rather than a lookalike", nil)
		} else {
			a.reasoning.Refute(subject, evidence.KindStatic, "nox-scan", "secrets",
				"the value is shaped like a JWT but its header does not base64url-decode to a JSON object with an algorithm, so it is not one")
		}
	}

	// A Supabase project key's role is in its payload, and SEC-100/SEC-105
	// claim what they claim because of it (supabase.go). Recording the decoded
	// role is what lets a reader see why an anon key was reported as public
	// and a service_role key as critical, rather than taking the rule ID on
	// trust. It says nothing about whether the key is live.
	switch supabaseKeyRole(value) {
	case supabaseRoleAnon:
		a.reasoning.Support(subject, evidence.KindStatic, "nox-scan", "secrets",
			"the JWT payload decodes to a Supabase project key (iss \"supabase\", a project ref) with role \"anon\": the publishable key, which Supabase documents as safe to expose and which reaches only what Row Level Security allows", nil)
	case supabaseRoleServiceRole:
		a.reasoning.Support(subject, evidence.KindStatic, "nox-scan", "secrets",
			"the JWT payload decodes to a Supabase project key (iss \"supabase\", a project ref) with role \"service_role\", which bypasses every Row Level Security policy", nil)
	}

	// The third: an age identity's Bech32 checksum, which BIP-173 specifies
	// completely. A failed one is recorded and not acted on, like the others.
	if consistent, applicable := verifyAgeIdentity(value); applicable {
		if consistent {
			a.reasoning.Support(subject, evidence.KindStatic, "nox-scan", "secrets",
				"the identity's Bech32 checksum verifies, so the value is internally consistent as an age secret key", nil)
		} else {
			a.reasoning.Refute(subject, evidence.KindStatic, "nox-scan", "secrets",
				"the value carries an age identity prefix and length but its Bech32 checksum does not verify, so it is not an age secret key")
		}
	}

	if prefix, ok := recognisedProviderPrefix(strings.TrimLeft(value, `"'`)); ok {
		a.support(subject, "the value carries the recognised provider prefix "+prefix+
			" and a token body, so it is not a bare vocabulary reference")
	}
	if f.Metadata[findings.MetaValueClass] == findings.ValueClassLocalPlaceholder {
		a.support(subject, "the address holds a placeholder password for this machine or a name without a domain")
		return
	}
	// The value was READ, and it is not a placeholder. That is the precise
	// check ENRICH-004 never performed, so recording that it ran and passed is
	// what makes this finding's ledger different from that rule's.
	a.support(subject, "the matched value was inspected and is not a documentation placeholder")
}

// support records a corroborating claim about a candidate that survived.
func (a *Analyzer) support(subject evidence.Subject, statement string) {
	a.reasoning.Support(subject, evidence.KindHeuristic, "nox-scan", "secrets", statement, nil)
}
