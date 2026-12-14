// Package dockerstage answers which stages of a multi-stage Dockerfile can be
// the image a build produces. It is shared by the IaC analyzer (IAC-123,
// in_final_image) and the dependency analyzer (a build stage's packages), so
// the two never disagree about what ships.
package dockerstage

// Targets returns the stages a build can produce. `docker build --target`
// names one outside the Dockerfile, so every stage that no other stage builds
// FROM or copies from is a possible target, not only the last; the last is
// always one. uses[i] lists the stages stage i builds FROM or copies from
// (COPY/ADD --from); an index that is not an earlier stage is ignored.
func Targets(uses [][]int) []int {
	used := make([]bool, len(uses))
	for i, refs := range uses {
		for _, j := range refs {
			if j >= 0 && j < i {
				used[j] = true
			}
		}
	}
	var out []int
	for i := range uses {
		if !used[i] || i == len(uses)-1 {
			out = append(out, i)
		}
	}
	return out
}
