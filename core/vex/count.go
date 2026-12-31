package vex

import (
	"cmp"
	"fmt"
	"path"
	"slices"
	"strconv"
	"strings"

	"github.com/nox-hq/nox/core/findings"
)

// maxNamed is how many findings over the count one note names.
const maxNamed = 10

// sharing are the findings of one fingerprint, by line, and those of them over the count.
type sharing struct {
	at   []int
	over map[int]bool
}

// overCount finds the findings that the statements pinned to a fingerprint do not accept.
// A rule whose message is always the same gives all its findings in a file one
// fingerprint, so the statements accept only as many as they name:
//
//   - each different place in _nox_locations is one, over all statements for the
//     fingerprint; without a place they accept one finding together;
//   - a finding at a named place goes first, then the others by line;
//   - one that is hidden another way counts too, so that its place passes to no other.
func overCount(items []findings.Finding, pinned map[string][]candidate) map[string]sharing {
	byFP := map[string][]int{}
	for i := range items {
		for _, fp := range append([]string{items[i].Fingerprint}, items[i].AliasFingerprints...) {
			if at := byFP[fp]; len(pinned[fp]) > 0 && (len(at) == 0 || at[len(at)-1] != i) {
				byFP[fp] = append(byFP[fp], i)
			}
		}
	}
	shared := map[string]sharing{}
	for fp, at := range byFP {
		if len(at) < 2 {
			continue
		}
		slices.SortStableFunc(at, func(a, b int) int {
			x, y := items[a].Location, items[b].Location
			return cmp.Or(cmp.Compare(x.FilePath, y.FilePath), cmp.Compare(x.StartLine, y.StartLine), cmp.Compare(x.StartColumn, y.StartColumn))
		})
		places := namedPlaces(pinned[fp], items, at)
		left := max(1, len(places))
		var others []int
		for _, i := range at {
			if where := locationLine(&items[i]); places[where] {
				places[where] = false // one finding for each place
				left--
				continue
			}
			others = append(others, i)
		}
		if left < len(others) {
			over := map[int]bool{}
			for _, i := range others[left:] {
				over[i] = true
			}
			shared[fp] = sharing{at, over}
		}
	}
	return shared
}

// namedPlaces are the different places the hiding statements name in the files of the
// findings at, as locationLine writes them. A file without a line is a place only if no
// line of it is named: beside one, it names the same spot again.
func namedPlaces(statements []candidate, items []findings.Finding, at []int) map[string]bool {
	files := map[string]bool{}
	for _, i := range at {
		files[items[i].Location.FilePath] = true
	}
	places, whole, lined := map[string]bool{}, map[string]bool{}, map[string]bool{}
	for i := range statements {
		if !statements[i].hides() {
			continue
		}
		for _, where := range statements[i].NoxLocations {
			where = strings.TrimSpace(strings.ReplaceAll(where, `\`, "/"))
			if where == "" {
				continue
			}
			if file := path.Clean(where); files[file] {
				whole[file] = true
				continue
			}
			colon := strings.LastIndexByte(where, ':')
			if colon <= 0 {
				continue
			}
			line, err := strconv.Atoi(where[colon+1:])
			if file := path.Clean(where[:colon]); err == nil && line > 0 && files[file] {
				places[fmt.Sprintf("%s:%d", file, line)] = true
				lined[file] = true
			}
		}
	}
	for file := range whole {
		if !lined[file] {
			places[file] = true
		}
	}
	return places
}

// overNotes says which findings are over the count and stay visible, once for each
// fingerprint.
func overNotes(items []findings.Finding, shared map[string]sharing, open map[int]bool, pinned map[string][]candidate) []Note {
	var out []Note
	for fp, group := range shared {
		if !slices.ContainsFunc(pinned[fp], func(c candidate) bool { return c.hides() }) {
			continue
		}
		var where []string
		for _, i := range group.at {
			if group.over[i] && open[i] {
				where = append(where, locationLine(&items[i]))
			}
		}
		if len(where) == 0 {
			continue
		}
		more := ""
		if len(where) > maxNamed {
			more = fmt.Sprintf(" and %d more", len(where)-maxNamed)
			where = where[:maxNamed]
		}
		count := "1 finding"
		if n := len(group.at) - len(group.over); n != 1 {
			count = fmt.Sprintf("%d findings", n)
		}
		out = append(out, Note{
			fmt.Sprintf("the statements for one %s fingerprint accept %s, not %s%s", items[group.at[0]].RuleID, count, strings.Join(where, ", "), more),
			"These findings stay visible. Review each one. If it doesn't apply either, give it a statement of its own with its place in `_nox_locations`.",
		})
	}
	slices.SortFunc(out, func(a, b Note) int { return cmp.Compare(a.Detail, b.Detail) })
	return out
}
