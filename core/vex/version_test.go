package vex

import "testing"

func TestNewer(t *testing.T) {
	// Each line is in rising order.
	for ecosystem, lines := range map[string][][]string{
		"alpine": {
			{"1.38.0-r9", "1.38.0-r10", "1.38.0-r13", "1.38.1-r0", "1.38.10-r0"},
			{"1.0_alpha2", "1.0_beta1", "1.0_rc1", "1.0_rc2", "1.0", "1.0_p1", "1.0a"},
			{"9.9", "10.0"},
		},
		"debian": {
			{"1.0~rc1-1", "1.0-1", "1.0-1+deb12u1", "1.0-1+deb12u2", "1.0-1+deb12u10", "1.0-2"},
			{"2.0-1", "1:0.9-1"},
			{"1.0-1~bpo12+1", "1.0-1"},
			{"5.2.15-2", "5.2.15-2+b1", "5.2.21-1"},
		},
		"npm": {{"1.9.0", "1.10.0", "2.0"}, {"v1.2.3", "1.2.4"}},
	} {
		for _, line := range lines {
			for i := range line {
				for j := range line {
					if got := newer(ecosystem, line[i], line[j]); got != (i > j) {
						t.Errorf("%s: newer(%q, %q) = %v", ecosystem, line[i], line[j], got)
					}
				}
			}
		}
	}
	// These can't be ordered for certain, in either direction.
	for _, tc := range [][3]string{
		{"npm", "1.2.3-beta.1", "1.2.2"}, {"npm", "latest", "1.0"}, {"alpine", "1.0-13", "1.0-r9"},
		{"alpine", "edge", "1.0-r9"}, {"debian", "stable", "1.0-1"}, {"rhel", "1.0-2.el9", "1.0-1.el9"},
		{"npm", "", "1.0"}, {"alpine", "1.0-r1", "1.00-r1"},
	} {
		if newer(tc[0], tc[1], tc[2]) || newer(tc[0], tc[2], tc[1]) {
			t.Errorf("%s: %q and %q were ordered", tc[0], tc[1], tc[2])
		}
	}
}
