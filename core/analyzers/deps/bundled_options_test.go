package deps

import "testing"

// dpkg and apt bundle short options, and an install written that way was not
// seen: the kernel it adds would be hidden.
func TestKernelSeverityStaysForBundledOptions(t *testing.T) {
	c := debImage("debian:12", deb("linux-libc-dev", "linux"))
	before := today(t, c, "linux", "99.0-1")
	for _, rest := range []string{
		"RUN dpkg -Ri /tmp/debs\n",
		"RUN dpkg -iR /tmp/debs\n",
		"RUN dpkg -iE /tmp/kernel.deb\n",
		"RUN dpkg -R --install /tmp/debs\n",
		"RUN dpkg --recursive --unpack /tmp/debs && dpkg --configure -a\n",
		"RUN dpkg --unpack /tmp/kernel.deb\nRUN dpkg --configure -a\n",
		"RUN sh -c 'dpkg -Ri /tmp/debs'\n",
		"RUN sh -c 'dpkg --unpack /tmp/kernel.deb && dpkg --configure -a'\n",
		"RUN apt-get -yt bookworm-backports install linux-image-amd64\n",
		"RUN apt-get -yqt bookworm-backports install linux-image-amd64\n",
		"RUN apt-get -yo Dpkg::Options::=--force-confold install linux-image-amd64\n",
		"RUN apt-get -yoDpkg::Options::=--force-confold install linux-image-amd64\n",
		"RUN apt-get install -yoDpkg::Options::=--force-confold linux-image-amd64\n",
		"RUN aptitude -t bookworm-backports install linux-image-amd64\n",
		"RUN apk -UX https://example.com/alpine add linux-virt\n",
	} {
		t.Run(rest, func(t *testing.T) {
			wantKept(t, kernelFinding(t, c, "linux", "99.0-1", rest), before)
		})
	}
}

// A bundle that simulates still installs nothing.
func TestKernelHeadersOnlyWithBundledSimulate(t *testing.T) {
	c := debImage("debian:12", deb("linux-libc-dev", "linux"))
	for _, rest := range []string{
		"RUN apt-get -sy install linux-image-amd64\n",
		"RUN apt-get -yoAPT::Get::Simulate=true install linux-image-amd64\n",
		"RUN dpkg --configure -a\n",
	} {
		t.Run(rest, func(t *testing.T) {
			wantDemoted(t, kernelFinding(t, c, "linux", "99.0-1", rest))
		})
	}
}

// A step that installs is named on the finding however its options are written.
func TestBundledInstallsAreNoted(t *testing.T) {
	c := debImage("debian:12", deb("linux-libc-dev", "linux"))
	for _, rest := range []string{"RUN dpkg -Ri /tmp/debs\n", "RUN aptitude -t bookworm-backports install jq\n"} {
		if f := kernelFinding(t, c, "linux", "99.0-1", rest); f.Metadata["image_changed_at_lines"] != "2" {
			t.Errorf("%q: changed at %q, want line 2: %s", rest, f.Metadata["image_changed_at_lines"], f.Message)
		}
	}
}
