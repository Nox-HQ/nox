package depimports

import (
	"regexp"
	"slices"

	"github.com/nox-hq/nox/core/internal/workcount"
)

// placesOf returns where each of names stands in the masked source m, outside the
// spans in skip and not as a property of something else. It reads m once:
// searching it for every import takes time with the square of the imports.
func placesOf(names map[string]bool, m string, skip [][2]int) map[string][]int {
	workcount.Add(workcount.UseScan, len(m))
	skip = slices.Clone(skip)
	slices.SortFunc(skip, func(a, b [2]int) int { return a[0] - b[0] })
	places := map[string][]int{}
	next, skipTo := 0, 0 // the next span, and the end of those begun
	for i := 0; i < len(m); {
		if !isIdentByte(m[i]) {
			i++
			continue
		}
		start := i
		for i < len(m) && isIdentByte(m[i]) {
			i++
		}
		for ; next < len(skip) && skip[next][0] <= start; next++ {
			skipTo = max(skipTo, skip[next][1])
		}
		if !names[m[start:i]] || start < skipTo || start > 0 && m[start-1] == '.' {
			continue
		}
		places[m[start:i]] = append(places[m[start:i]], start)
	}
	return places
}

var destructureRe = regexp.MustCompile(`(?:^|[^\w$.])(\{[^{}]*\})\s*=\s*([\w$]+)`)

// destructured returns the patterns each name is taken apart by: the span of
// { a, b } in { a, b } = name.
func destructured(m string) map[string][][2]int {
	workcount.Add(workcount.UseScan, len(m))
	patterns := map[string][][2]int{}
	for _, loc := range destructureRe.FindAllStringSubmatchIndex(m, -1) {
		name := m[loc[4]:loc[5]]
		patterns[name] = append(patterns[name], [2]int{loc[2], loc[3]})
	}
	return patterns
}
