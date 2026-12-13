package threatmodel

import (
	"github.com/nox-hq/nox-core/degrade"

	"github.com/nox-hq/nox/core/report"
)

// incompleteChecks counts the degradations that mean evidence is missing from
// the scan: a check the operator relies on did not run or did not finish.
//
// Two kinds of degradation do not:
//
//   - Advisory ones report capability the operator did not ask for.
//   - `suppression` ones are about waivers, not checks (#1260). A waiver that
//     matched no finding suppresses nothing, and a file whose inline waivers
//     could not be re-read has its findings reported unsuppressed. Either way
//     every check ran and nothing is missing; they are hygiene notes for the
//     scan output, not limits of the model.
func incompleteChecks(degs []report.Degradation) int {
	n := 0
	for _, d := range degs {
		if !d.Advisory && d.Kind != string(degrade.Suppression) {
			n++
		}
	}
	return n
}
