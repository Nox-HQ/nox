package secrets

import (
	"regexp"
	"strconv"
	"strings"

	"github.com/nox-hq/nox/core/findings"
	"github.com/nox-hq/nox/core/lexctx"
)

// Structured strings a test writes down as an expected value read as random to
// the entropy rules. Only these exact forms are exempt: a shape that a random
// value can also take stays reported.
var (
	// A made-up identifier behind its own length, as netstrings and canonical
	// encodings write it: "key=19:", then "pk-" and sixteen characters counted
	// up. See countedID.
	lengthPrefixed = regexp.MustCompile(`^(?:[a-z_.]{1,16}=)?(\d{1,3}):([a-z]{2,8}[-_]([0-9a-z]{6,}))(?:\\n)?$`)
	// The name of a folder under macOS's temporary directory, as a path or with
	// its separators written as dashes: its id ends in "0000gn", and what
	// follows T is short lower-case words and numbers.
	macTempName = regexp.MustCompile(`^[-/](?:private[-/])?var[-/]folders[-/][a-z0-9_+]{2}[-/][a-z0-9_+]{20,32}0000gn[-/]T(?:[-/](?:[a-z]{1,16}|[0-9]{1,20}))*$`)
	// The credential scope of AWS's published example requests, whole or cut at
	// the region's first dash, where the base64 match ends.
	exampleScope = regexp.MustCompile(`^(?:Credential=)?` + exampleKey + `/\d{8}/(?:us|us(?:-[a-z]{4,9})-\d(?:/[a-z0-9]{1,16}/aws4_request)?)$`)
	exampleID    = regexp.MustCompile(`Credential=` + exampleKey + `/`)
	signature    = regexp.MustCompile(`^(?:Signature=)?[0-9a-f]{64}$`)
)

// exampleKey is the two access key ids AWS publishes as examples. The second is
// written in two parts, so that no scanner takes this line for a key.
const exampleKey = `(?:AKIDEXAMPLE|AKIA` + `IOSFODNN7EXAMPLE)`

// countedID reports a made-up identifier: after its readable prefix, each
// character follows the one before it, as in 0123456789abcdef.
func countedID(tail string) bool {
	const order = "0123456789abcdefghijklmnopqrstuvwxyz"
	return strings.Contains(order, tail)
}

// structuredLine bounds the line a structured string is looked for on: each
// finding of a line reads it once.
const structuredLine = 4000

// isStructuredTestString reports a match of an entropy rule that is, or lies in,
// one of those forms.
func isStructuredTestString(content []byte, f *findings.Finding) bool {
	line := lineOf(content, f.Location.StartLine)
	start := lexctx.LineColToOffset(content, f.Location.StartLine, f.Location.StartColumn)
	end := lexctx.LineColToOffset(content, f.Location.EndLine, f.Location.EndColumn)
	if len(line) > structuredLine || end <= start || end > len(content) {
		return false
	}
	match := string(content[start:end])
	if exampleScope.MatchString(match) {
		return true
	}
	// The signature stands on the line of the example id, or on the one after.
	// The value itself must be written as a signature.
	signed := strings.HasPrefix(match, "Signature=") || strings.HasSuffix(string(content[max(0, start-10):start]), "Signature=")
	if signed && signature.MatchString(match) && (exampleID.MatchString(line) || exampleID.MatchString(lineOf(content, f.Location.StartLine-1))) {
		return true
	}
	literal, ok := literalAround(line, f.Location.StartColumn-1)
	if !ok {
		return false
	}
	if macTempName.MatchString(literal) {
		return true
	}
	m := lengthPrefixed.FindStringSubmatch(literal)
	if m == nil {
		return false
	}
	n, err := strconv.Atoi(m[1])
	return err == nil && n == len(m[2]) && countedID(m[3])
}

// literalAround returns the inside of the quoted string on the line that holds
// the byte at.
func literalAround(line string, at int) (string, bool) {
	for i := 0; i < len(line); i++ {
		quote := line[i]
		if quote != '"' && quote != '\'' && quote != '`' {
			continue
		}
		j := i + 1
		for j < len(line) && line[j] != quote {
			if line[j] == '\\' {
				j++
			}
			j++
		}
		if j >= len(line) {
			continue
		}
		if at >= i && at <= j {
			return line[i+1 : j], true
		}
		i = j
	}
	return "", false
}
