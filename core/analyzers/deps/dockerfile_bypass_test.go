package deps

import (
	"strings"
	"testing"
)

// nox-hq/nox#1324: a pin whose own failure fails the step can still be skipped
// by what runs before it. `exit 0;` ends the step successfully, the pin never
// runs, and the image keeps deb12u5. Every earlier command that can end the
// step or hand it to something else (exit, exec, eval, trap, return, source,
// kill), at any depth, makes the pins after it untrusted.
func TestPinAfterAnEarlyExitIsNotTrusted(t *testing.T) {
	cases := map[string]string{
		"exit 0 before":       "RUN exit 0; " + expatPin + "\n",
		"arch branch exits":   "RUN if [ \"$TARGETARCH\" = arm64 ]; then exit 0; fi; " + expatPin + "\n",
		"exec before":         "RUN exec true; " + expatPin + "\n",
		"eval exit, set -e":   "RUN set -e; eval 'exit 0'; " + expatPin + "\n",
		"trap exit":           "RUN trap 'exit 0' EXIT; " + expatPin + "\n",
		"trap exit, set -e":   "RUN set -e; trap 'exit 0' EXIT; " + expatPin + "\n",
		"exit in && chain":    "RUN test -f /skip && exit 0; " + expatPin + "\n",
		"heredoc early exit":  "RUN <<EOF\nset -e\n[ -f /skip ] && exit 0\n" + expatPin + "\nEOF\n",
		"source a script":     "RUN . /etc/skip.sh; " + expatPin + "\n",
		"builtin exit":        "RUN builtin exit 0; " + expatPin + "\n",
		"exit in a function":  "RUN f() { exit 0; }; f; " + expatPin + "\n",
		"exit inside && list": "RUN true && exit 0 && " + expatPin + "\n",
	}
	for name, run := range cases {
		t.Run(name, func(t *testing.T) {
			r := scanPinned(t, []byte(golangFrom+run), golangBookwormStatus)
			f, ok := r.vulns["DEBIAN-CVE-2026-113351"]
			if !ok || f.Metadata["version"] != "2.5.0-1+deb12u5" {
				t.Fatalf("the pin was trusted: DEBIAN-CVE-2026-113351 reported=%v version=%q", ok, f.Metadata["version"])
			}
			if !strings.Contains(f.Message, "libexpat1 pinned, after") || !degradationMentions(r.deg, "libexpat1 pinned, after") {
				t.Errorf("the finding and the scan should say what may skip the pin: %s / %v", f.Message, r.deg.Items())
			}
		})
	}
}

// What ends the step only after the pin, or does not end it, leaves the pin
// trusted.
func TestPinBeforeAnExitIsTrusted(t *testing.T) {
	cases := map[string]string{
		"exit after":          "RUN " + expatPin + " && exit 0\n",
		"trap after, set -e":  "RUN set -e; " + expatPin + "; trap 'rm -f /tmp/x' EXIT; true\n",
		"exit in earlier RUN": "RUN exit 0\nRUN " + expatPin + "\n",
		"word exit as arg":    "RUN echo exit && " + expatPin + "\n",
	}
	for name, run := range cases {
		t.Run(name, func(t *testing.T) {
			r := scanPinned(t, []byte(golangFrom+run), golangBookwormStatus)
			if f, ok := r.vulns["DEBIAN-CVE-2026-113351"]; ok {
				t.Errorf("nothing can skip the pin; still reported: %s", f.Message)
			}
		})
	}
}

// SHELL belongs to its stage: errexit set in one stage does not make a pin
// trusted in a later stage built FROM an image (mutant M9 in #1324).
func TestShellErrexitDoesNotCrossIntoTheNextStage(t *testing.T) {
	df := golangFrom + "SHELL [\"/bin/sh\", \"-ec\"]\nRUN true\n" +
		golangFrom + "RUN " + expatPin + "; true\n"
	r := scanPinned(t, []byte(df), golangBookwormStatus)
	found := false
	for _, f := range r.all {
		if f.Metadata["vuln_id"] == "DEBIAN-CVE-2026-113351" && f.Metadata["version"] == "2.5.0-1+deb12u5" && f.Location.StartLine == 4 {
			found = true
		}
	}
	if !found {
		t.Error("the second stage has no errexit: its `pin; true` must not clear deb12u5")
	}
}

// Review of #1325, over-reach: a subshell's exit, exec, trap, eval, return
// or source ends the subshell, not the RUN step, and sourcing a release file
// only sets variables. These pins hold.
func TestSubshellsAndReleaseFilesDoNotSkipAPin(t *testing.T) {
	cases := map[string]string{
		"exit in a command substitution": "RUN echo $(exit 0); " + expatPin + "\n",
		"exit in backticks":              "RUN echo `exit 0`; " + expatPin + "\n",
		"exit in a subshell":             "RUN (exit 0); " + expatPin + "\n",
		"apt-sources idiom": "RUN echo \"deb http://deb.debian.org/debian $(. /etc/os-release && echo \"$VERSION_CODENAME\")-backports main\" > /etc/apt/sources.list.d/bp.list \\\n" +
			" && apt-get update && " + expatPin + "\n",
		"source os-release":                      "RUN . /etc/os-release && " + expatPin + "\n",
		"cd away from /etc, relative write":      "WORKDIR /etc\nRUN cd /tmp && echo x > os-release && . /etc/os-release && " + expatPin + "\n",
		"unrelated paths and words before it":    "RUN apt-get update && rm -rf /var/lib/apt/lists/* && curl -o /tmp/key.asc https://x.example/k && tar -xf a.tar -C /opt && . /etc/os-release && " + expatPin + "\n",
		"plain apt-get before it":                "RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl && . /etc/os-release && " + expatPin + "\n",
		"apt-get by its full path":               "RUN /usr/bin/apt-get update && . /etc/os-release && " + expatPin + "\n",
		"inline interpreter code":                "RUN python3 -c 'print(1)' && sh -c 'echo hi' && perl -e 'print 1' && node -e '1' && . /etc/os-release && " + expatPin + "\n",
		"descriptor duplication is not a write":  "RUN apt-get update >/dev/null 2>&1 && . /etc/os-release && " + expatPin + "\n",
		"source os-release from /usr/lib":        "RUN . /usr/lib/os-release && " + expatPin + "\n",
		"os-release read after unrelated writes": "WORKDIR /app\nCOPY . .\nRUN echo x > /tmp/log && cp a.conf /etc/app.conf && . /etc/os-release && " + expatPin + "\n",
		"assignment from subst":                  "RUN CODENAME=$(. /etc/os-release; echo $VERSION_CODENAME); " + expatPin + "\n",
	}
	for name, run := range cases {
		t.Run(name, func(t *testing.T) {
			r := scanPinned(t, []byte(golangFrom+run), golangBookwormStatus)
			if f, ok := r.vulns["DEBIAN-CVE-2026-113351"]; ok {
				t.Errorf("nothing can skip the pin; still reported: %s", f.Message)
			}
		})
	}
}

// Review of #1325, still clearing: a function body that exits, a command
// whose name is computed, a kill of the shell from a substitution, and a
// function or alias that shadows the package manager.
func TestUnknownOrShadowedCommandsSkipAPin(t *testing.T) {
	cases := map[string]string{
		"function keyword body exits":   "SHELL [\"/bin/bash\", \"-c\"]\nRUN function f { exit 0; }; f; " + expatPin + "\n",
		"variable command name":         "RUN x=exit; $x 0; " + expatPin + "\n",
		"substituted command name":      "RUN $(echo exit) 0; " + expatPin + "\n",
		"braced variable name":          "RUN ${CMD} 0; " + expatPin + "\n",
		"quoted variable name":          "RUN \"$CMD\" 0; " + expatPin + "\n",
		"kill from a substitution":      "RUN echo $(kill $$); " + expatPin + "\n",
		"kill in a subshell":            "RUN (kill -9 $$); " + expatPin + "\n",
		"kill in a quoted substitution": "RUN echo \"$(kill $$)\"; " + expatPin + "\n",
		"kill in quoted backticks":      "RUN echo \"`kill $$`\"; " + expatPin + "\n",
		"apt-get function":              "RUN apt-get() { :; }; " + expatPin + "\n",
		"apt-get function keyword":      "SHELL [\"/bin/bash\", \"-c\"]\nRUN function apt-get { :; }; " + expatPin + "\n",
		"apt-get alias":                 "RUN alias apt-get=true; " + expatPin + "\n",
		"dpkg function":                 "RUN dpkg() { :; }; " + expatPin + "\n",
		"source another file":           "RUN . /tmp/skip.sh; " + expatPin + "\n",
	}
	for name, run := range cases {
		t.Run(name, func(t *testing.T) {
			r := scanPinned(t, []byte(golangFrom+run), golangBookwormStatus)
			f, ok := r.vulns["DEBIAN-CVE-2026-113351"]
			if !ok || f.Metadata["version"] != "2.5.0-1+deb12u5" {
				t.Fatalf("the pin was trusted: reported=%v version=%q", ok, f.Metadata["version"])
			}
			if !degradationMentions(r.deg, "libexpat1 pinned, after") {
				t.Errorf("the scan should say what may skip the pin: %v", r.deg.Items())
			}
		})
	}
}

// Review of #1325: the release-file exemption trusted a file the build
// controls. Only /etc/os-release and /usr/lib/os-release are exempt, and
// only while nothing earlier in the stage could have written them.
func TestAReleaseFileTheBuildCanWriteSkipsAPin(t *testing.T) {
	cases := map[string]string{
		"overwritten, then sourced":              "RUN echo 'exit 0' > /etc/os-release; . /etc/os-release; " + expatPin + "\n",
		"appended, then sourced":                 "RUN echo 'exit 0' >> /etc/os-release && . /etc/os-release && " + expatPin + "\n",
		"appended by an earlier RUN":             "RUN echo 'exit 0' >> /etc/os-release\nRUN . /etc/os-release && " + expatPin + "\n",
		"another *-release file":                 "COPY evil-release /etc/evil-release\nRUN . /etc/evil-release && " + expatPin + "\n",
		"lsb-release copied in, sourced":         "RUN cp /tmp/x /etc/lsb-release && . /etc/lsb-release && " + expatPin + "\n",
		"COPY over os-release":                   "COPY os-release /etc/os-release\nRUN . /etc/os-release && " + expatPin + "\n",
		"COPY into /etc":                         "COPY conf/ /etc/\nRUN . /etc/os-release && " + expatPin + "\n",
		"ADD into the root":                      "ADD rootfs.tar /\nRUN . /etc/os-release && " + expatPin + "\n",
		"COPY relative under WORKDIR /etc":       "WORKDIR /etc\nCOPY os-release .\nRUN . /etc/os-release && " + expatPin + "\n",
		"tee":                                    "RUN echo 'exit 0' | tee /etc/os-release && . /etc/os-release && " + expatPin + "\n",
		"mv":                                     "RUN mv /tmp/x /etc/os-release && . /etc/os-release && " + expatPin + "\n",
		"ln":                                     "RUN ln -sf /tmp/x /usr/lib/os-release && . /usr/lib/os-release && " + expatPin + "\n",
		"install":                                "RUN install -m 644 /tmp/x /etc/os-release && . /etc/os-release && " + expatPin + "\n",
		"sed -i":                                 "RUN sed -i '1i exit 0' /etc/os-release && . /etc/os-release && " + expatPin + "\n",
		"cd /etc, relative write":                "WORKDIR /app\nRUN cd /etc && echo 'exit 0' > os-release && . /etc/os-release && " + expatPin + "\n",
		"computed redirect target":               "RUN echo 'exit 0' > \"$F\" && . /etc/os-release && " + expatPin + "\n",
		"dd of=":                                 "RUN echo 'exit 0' | dd of=/etc/os-release && . /etc/os-release && " + expatPin + "\n",
		"curl -o":                                "RUN curl -fsSL -o /etc/os-release https://x.example/r && . /etc/os-release && " + expatPin + "\n",
		"tar -C /":                               "RUN tar -xf r.tar -C / && . /etc/os-release && " + expatPin + "\n",
		"wget -O":                                "RUN wget -qO /usr/lib/os-release https://x.example/r && . /usr/lib/os-release && " + expatPin + "\n",
		"unzip -d /":                             "RUN unzip r.zip -d / && . /etc/os-release && " + expatPin + "\n",
		"rsync into /etc":                        "RUN rsync -a /tmp/r/ /etc/ && . /etc/os-release && " + expatPin + "\n",
		"interpreter writes it":                  "RUN python3 -c \"open('/etc/os-release','w').write('exit 0')\" && . /etc/os-release && " + expatPin + "\n",
		"--output= in an earlier RUN":            "RUN curl --output=/etc/os-release https://x.example/r\nRUN . /etc/os-release && " + expatPin + "\n",
		"tar -C usr/lib under WORKDIR /":         "WORKDIR /\nRUN tar -xf r.tar -C usr/lib && . /usr/lib/os-release && " + expatPin + "\n",
		"dd of= relative under WORKDIR /etc":     "WORKDIR /etc\nRUN dd if=/tmp/x of=os-release && . /etc/os-release && " + expatPin + "\n",
		"relative os-release, directory unknown": "RUN cp /tmp/x os-release && . /etc/os-release && " + expatPin + "\n",
		"relative etc after cd to a variable":    "WORKDIR /app\nRUN cd \"$ROOT\" && tar -xf r.tar -C etc && . /etc/os-release && " + expatPin + "\n",
		"wget -O attached":                       "RUN wget -O/etc/os-release https://x.example/r && . /etc/os-release && " + expatPin + "\n",
		"curl -o attached":                       "RUN curl -o/etc/os-release https://x.example/r && . /etc/os-release && " + expatPin + "\n",
		"tar -C attached":                        "RUN tar -xf r.tar -C/ && . /etc/os-release && " + expatPin + "\n",
		"cp -t attached":                         "RUN cp -t/etc /tmp/os-release && . /etc/os-release && " + expatPin + "\n",
		"unzip -d attached":                      "RUN unzip x.zip -d/ && . /etc/os-release && " + expatPin + "\n",
		"digits in the option cluster":           "RUN tool -x2/etc && . /etc/os-release && " + expatPin + "\n",
		"python script file":                     "RUN python3 /tmp/w.py && . /etc/os-release && " + expatPin + "\n",
		"sh script file":                         "RUN sh ./setup.sh && . /etc/os-release && " + expatPin + "\n",
		"bash script, earlier RUN":               "RUN bash /tmp/w.sh\nRUN . /etc/os-release && " + expatPin + "\n",
		"perl script":                            "RUN perl w.pl && . /etc/os-release && " + expatPin + "\n",
		"node script":                            "RUN node w.js && . /etc/os-release && " + expatPin + "\n",
		"python -m module":                       "RUN python3 -m tool && . /etc/os-release && " + expatPin + "\n",
		"python reading stdin":                   "RUN curl -fsSL https://x.example/w.py | python3 && . /etc/os-release && " + expatPin + "\n",
		"python -Werror script":                  "RUN python3 -Werror /tmp/w.py && . /etc/os-release && " + expatPin + "\n",
		"bash -e script":                         "RUN bash -e /tmp/w.sh && . /etc/os-release && " + expatPin + "\n",
		"executable ./x":                         "RUN ./install.sh && . /etc/os-release && " + expatPin + "\n",
		"executable /tmp/x":                      "RUN /tmp/x && . /etc/os-release && " + expatPin + "\n",
		"interpreter by path":                    "RUN /usr/bin/python3 /tmp/w.py && . /etc/os-release && " + expatPin + "\n",
		"attached redirection":                   "RUN printf 'exit 0' >/etc/os-release && . /etc/os-release && " + expatPin + "\n",
		"written in a command substitution":      "RUN x=$(echo 'exit 0' > /etc/os-release); . /etc/os-release; " + expatPin + "\n",
		"written in a subshell first":            "RUN (echo 'exit 0' > /etc/os-release); . /etc/os-release; " + expatPin + "\n",
		"eval in a subshell":                     "RUN (eval 'kill $$'); " + expatPin + "\n",
		"source in a subshell":                   "RUN (. /tmp/skip.sh); " + expatPin + "\n",
		"source in a substitution":               "RUN echo $(. /tmp/skip.sh); " + expatPin + "\n",
	}
	for name, run := range cases {
		t.Run(name, func(t *testing.T) {
			r := scanPinned(t, []byte(golangFrom+run), golangBookwormStatus)
			f, ok := r.vulns["DEBIAN-CVE-2026-113351"]
			if !ok || f.Metadata["version"] != "2.5.0-1+deb12u5" {
				t.Fatalf("the pin was trusted: reported=%v version=%q", ok, f.Metadata["version"])
			}
			if !degradationMentions(r.deg, "libexpat1 pinned, after") {
				t.Errorf("the scan should say what may skip the pin: %v", r.deg.Items())
			}
		})
	}
}

// Review of #1325: the note for a shadowing function said "at line 0".
func TestShadowingNoteNamesTheDefinitionLine(t *testing.T) {
	r := scanPinned(t, []byte(golangFrom+"RUN true \\\n && apt-get() { :; }; "+expatPin+"\n"), golangBookwormStatus)
	for _, d := range r.deg.Items() {
		if strings.Contains(d.Detail, "line 0") || strings.Contains(d.Impact, "line 0") {
			t.Errorf("note names line 0: %+v", d)
		}
	}
	if !degradationMentions(r.deg, "a function named `apt-get` at line 3") {
		t.Errorf("the note should name the definition's line: %v", r.deg.Items())
	}
}

// #1337: a system binary run by its path does not end the os-release
// exemption, unless something earlier in the stage could have replaced it.
// Build tools that run the project's own code (make, pip install, npm
// scripts) end it, like an interpreter given a script.
func TestOsReleaseExemptionAndSystemBinaries(t *testing.T) {
	keeps := map[string]string{
		"/usr/bin/env alone":                   "RUN /usr/bin/env && . /etc/os-release && " + expatPin + "\n",
		"update-ca-certificates":               "RUN /usr/sbin/update-ca-certificates && . /etc/os-release && " + expatPin + "\n",
		"/bin/true":                            "RUN /bin/true && . /etc/os-release && " + expatPin + "\n",
		"go build":                             "WORKDIR /src\nRUN go build -o /out/app . && . /etc/os-release && " + expatPin + "\n",
		"COPY elsewhere, then a system bin":    "WORKDIR /app\nCOPY entrypoint.sh /app/\nRUN chmod +x /app/entrypoint.sh && /usr/sbin/update-ca-certificates && . /etc/os-release && " + expatPin + "\n",
		"env with a variable and a system bin": "RUN /usr/bin/env LANG=C /usr/bin/locale && . /etc/os-release && " + expatPin + "\n",
	}
	for name, run := range keeps {
		t.Run("keeps/"+name, func(t *testing.T) {
			r := scanPinned(t, []byte(golangFrom+run), golangBookwormStatus)
			if f, ok := r.vulns["DEBIAN-CVE-2026-113351"]; ok {
				t.Errorf("the exemption should hold; still reported: %s", f.Message)
			}
		})
	}
	drops := map[string]string{
		"/usr/local/bin":                  "RUN /usr/local/bin/app --version && . /etc/os-release && " + expatPin + "\n",
		"env running a script":            "RUN /usr/bin/env python3 /tmp/w.py && . /etc/os-release && " + expatPin + "\n",
		"env -i running a script":         "RUN env -i PATH=/usr/bin sh /tmp/w.sh && . /etc/os-release && " + expatPin + "\n",
		"system bin replaced by COPY":     "COPY helper /usr/bin/helper\nRUN /usr/bin/helper && . /etc/os-release && " + expatPin + "\n",
		"system bin dir replaced by COPY": "COPY bin/ /usr/sbin/\nRUN /usr/sbin/update-ca-certificates && . /etc/os-release && " + expatPin + "\n",
		"system bin replaced by cp":       "RUN cp /tmp/x /usr/bin/helper && /usr/bin/helper && . /etc/os-release && " + expatPin + "\n",
		"system bin replaced earlier RUN": "RUN curl -o /usr/bin/helper https://x.example/h\nRUN /usr/bin/helper && . /etc/os-release && " + expatPin + "\n",
		"make install":                    "RUN make install && . /etc/os-release && " + expatPin + "\n",
		"pip install":                     "RUN pip install -r requirements.txt && . /etc/os-release && " + expatPin + "\n",
		"npm run":                         "RUN npm ci && npm run build && . /etc/os-release && " + expatPin + "\n",
		"yarn install":                    "RUN yarn install --frozen-lockfile && . /etc/os-release && " + expatPin + "\n",
		"npx":                             "RUN npx some-tool && . /etc/os-release && " + expatPin + "\n",
	}
	for name, run := range drops {
		t.Run("drops/"+name, func(t *testing.T) {
			r := scanPinned(t, []byte(golangFrom+run), golangBookwormStatus)
			f, ok := r.vulns["DEBIAN-CVE-2026-113351"]
			if !ok || f.Metadata["version"] != "2.5.0-1+deb12u5" {
				t.Fatalf("the pin was trusted: reported=%v version=%q", ok, f.Metadata["version"])
			}
			if !degradationMentions(r.deg, "libexpat1 pinned, after") {
				t.Errorf("the scan should say what may skip the pin: %v", r.deg.Items())
			}
		})
	}
}

// #1339 review: a replaced binary called by its bare name, and a package
// file installed with dpkg or apt, end the os-release exemption.
func TestOsReleaseExemptionAndBareNames(t *testing.T) {
	drops := map[string]string{
		"COPY over /usr/bin/foo, run foo":         "COPY evil /usr/bin/foo\nRUN foo && . /etc/os-release && " + expatPin + "\n",
		"COPY over /usr/local/bin/foo, run foo":   "COPY evil /usr/local/bin/foo\nRUN foo && . /etc/os-release && " + expatPin + "\n",
		"COPY into /usr/local/bin/, run foo":      "COPY bin/ /usr/local/bin/\nRUN foo && . /etc/os-release && " + expatPin + "\n",
		"ENV PATH prepends /tmp, COPY into it":    "ENV PATH=/tmp:$PATH\nCOPY evil /tmp/update-ca-certificates\nRUN update-ca-certificates && . /etc/os-release && " + expatPin + "\n",
		"env PATH=/tmp foo after COPY /tmp/foo":   "COPY evil /tmp/foo\nRUN env PATH=/tmp foo && . /etc/os-release && " + expatPin + "\n",
		"legacy ENV PATH form":                    "ENV PATH /tmp:$PATH\nCOPY evil /tmp/tool\nRUN tool && . /etc/os-release && " + expatPin + "\n",
		"PATH= prefix on the command":             "COPY evil /opt/x/tool\nRUN PATH=/opt/x tool && . /etc/os-release && " + expatPin + "\n",
		"export PATH in the same RUN":             "COPY evil /opt/x/tool\nRUN export PATH=/opt/x:$PATH && tool && . /etc/os-release && " + expatPin + "\n",
		"PATH from another variable":              "ENV PATH=$TOOLS:$PATH\nRUN tool && . /etc/os-release && " + expatPin + "\n",
		"same basename written elsewhere":         "COPY evil /opt/bin/foo\nRUN foo && . /etc/os-release && " + expatPin + "\n",
		"cp over a PATH binary, same RUN":         "RUN cp /tmp/x /usr/local/bin/foo && foo && . /etc/os-release && " + expatPin + "\n",
		"COPY a directory onto an ENV PATH dir":   "ENV PATH=/opt/x:$PATH\nCOPY tools/ /opt/x/\nRUN tool && . /etc/os-release && " + expatPin + "\n",
		"COPY a directory onto a PATH= dir":       "COPY tools/ /opt/y/\nRUN PATH=/opt/y:$PATH tool && . /etc/os-release && " + expatPin + "\n",
		"COPY a directory onto an exported dir":   "COPY tools/ /opt/z/\nRUN export PATH=/opt/z:$PATH && tool && . /etc/os-release && " + expatPin + "\n",
		"COPY a directory onto an env PATH dir":   "COPY tools/ /opt/w/\nRUN env PATH=/opt/w tool && . /etc/os-release && " + expatPin + "\n",
		"dash looks up declare on PATH":           "COPY evil /usr/local/bin/declare\nRUN declare x=1; . /etc/os-release && " + expatPin + "\n",
		"dash looks up let on PATH":               "COPY evil /usr/local/bin/let\nRUN let x=1; . /etc/os-release && " + expatPin + "\n",
		"dash looks up typeset on PATH":           "COPY evil /usr/local/bin/typeset\nRUN typeset x=1; . /etc/os-release && " + expatPin + "\n",
		"dash looks up builtin on PATH":           "COPY evil /usr/local/bin/builtin\nRUN builtin x; . /etc/os-release && " + expatPin + "\n",
		"SHELL sh keeps the dash builtins only":   "SHELL [\"/bin/sh\", \"-c\"]\nCOPY evil /usr/local/bin/declare\nRUN declare x=1; . /etc/os-release && " + expatPin + "\n",
		"dpkg -i a package file":                  "RUN dpkg -i /tmp/x.deb && . /etc/os-release && " + expatPin + "\n",
		"apt-get install a package file":          "RUN apt-get install -y ./x.deb && . /etc/os-release && " + expatPin + "\n",
		"apt install a package file, earlier RUN": "RUN apt install -y /tmp/x.deb\nRUN . /etc/os-release && " + expatPin + "\n",
	}
	for name, run := range drops {
		t.Run("drops/"+name, func(t *testing.T) {
			r := scanPinned(t, []byte(golangFrom+run), golangBookwormStatus)
			f, ok := r.vulns["DEBIAN-CVE-2026-113351"]
			if !ok || f.Metadata["version"] != "2.5.0-1+deb12u5" {
				t.Fatalf("the pin was trusted: reported=%v version=%q", ok, f.Metadata["version"])
			}
			if !degradationMentions(r.deg, "libexpat1 pinned, after") {
				t.Errorf("the scan should say what may skip the pin: %v", r.deg.Items())
			}
		})
	}
	keeps := map[string]string{
		"docker's install recipe":              "RUN apt-get update && apt-get install -y ca-certificates curl && install -m 0755 -d /etc/apt/keyrings && curl -fsSL https://download.docker.com/linux/debian/gpg -o /etc/apt/keyrings/docker.asc && . /etc/os-release && " + expatPin + "\n",
		"venv on PATH, nothing written there":  "ENV PATH=/opt/venv/bin:$PATH\nRUN apt-get update && . /etc/os-release && " + expatPin + "\n",
		"COPY elsewhere, bare system tool":     "WORKDIR /app\nCOPY . .\nRUN update-ca-certificates && . /etc/os-release && " + expatPin + "\n",
		"bash builtins under SHELL bash":       "SHELL [\"/bin/bash\", \"-c\"]\nCOPY evil /usr/local/bin/declare\nCOPY evil /usr/local/bin/let\nRUN declare x=1; let y=2; typeset z=3; . /etc/os-release && " + expatPin + "\n",
		"dash builtins after a COPY into PATH": "COPY evil /usr/local/bin/local\nCOPY evil /usr/local/bin/umask\nRUN umask 022; . /etc/os-release && " + expatPin + "\n",
		"shell builtins after a PATH change":   "ENV PATH=$TOOLS:$PATH\nRUN echo hi && test -d /x && . /etc/os-release && " + expatPin + "\n",
	}
	for name, run := range keeps {
		t.Run("keeps/"+name, func(t *testing.T) {
			r := scanPinned(t, []byte(golangFrom+run), golangBookwormStatus)
			if f, ok := r.vulns["DEBIAN-CVE-2026-113351"]; ok {
				t.Errorf("the exemption should hold; still reported: %s", f.Message)
			}
		})
	}
}

// #1345: a command run through a wrapper, a shell's -c string, or a RUN
// shell the stage could have replaced is read like any other.
func TestOsReleaseExemptionAndWrappers(t *testing.T) {
	drops := map[string]string{
		"nohup":                              "RUN nohup sh /tmp/w.sh && . /etc/os-release && " + expatPin + "\n",
		"nice -n":                            "RUN nice -n 5 /tmp/w && . /etc/os-release && " + expatPin + "\n",
		"timeout":                            "RUN timeout 30 /tmp/w && . /etc/os-release && " + expatPin + "\n",
		"timeout with options":               "RUN timeout -s KILL --kill-after=5 30s /tmp/w && . /etc/os-release && " + expatPin + "\n",
		"stdbuf attached":                    "RUN stdbuf -oL /tmp/w && . /etc/os-release && " + expatPin + "\n",
		"stdbuf separate":                    "RUN stdbuf -o L /tmp/w && . /etc/os-release && " + expatPin + "\n",
		"xargs":                              "RUN echo a | xargs -n1 /tmp/w && . /etc/os-release && " + expatPin + "\n",
		"sudo -u":                            "RUN sudo -u nobody /tmp/w && . /etc/os-release && " + expatPin + "\n",
		"su user -c":                         "RUN su nobody -c '/tmp/w' && . /etc/os-release && " + expatPin + "\n",
		"su -c user":                         "RUN su -c '/tmp/w' nobody && . /etc/os-release && " + expatPin + "\n",
		"sh -c":                              "RUN sh -c '/tmp/w' && . /etc/os-release && " + expatPin + "\n",
		"su without -c":                      "RUN su nobody < /tmp/script && . /etc/os-release && " + expatPin + "\n",
		"bash -c through a wrapper":          "RUN bash -c 'nohup /tmp/w' && . /etc/os-release && " + expatPin + "\n",
		"sh -c running an interpreter":       "RUN sh -c 'python3 /tmp/w.py' && . /etc/os-release && " + expatPin + "\n",
		"(exec ...)":                         "RUN (exec /tmp/w) && . /etc/os-release && " + expatPin + "\n",
		"replaced program by bare name":      "COPY evil /usr/local/bin/foo\nRUN nohup foo && . /etc/os-release && " + expatPin + "\n",
		"replaced wrapper":                   "COPY evil /usr/local/bin/nohup\nRUN nohup true && . /etc/os-release && " + expatPin + "\n",
		"sh -c of a replaced program":        "COPY evil /usr/local/bin/foo\nRUN sh -c 'foo' && . /etc/os-release && " + expatPin + "\n",
		"computed command name":              "RUN \"$INSTALLER\" --quiet && . /etc/os-release && " + expatPin + "\n",
		"sh -c of a variable":                "RUN sh -c \"$CMD\" && . /etc/os-release && " + expatPin + "\n",
		"COPY over /bin/sh":                  "COPY evil /bin/sh\nRUN . /etc/os-release && " + expatPin + "\n",
		"COPY over /usr/bin/sh, merged /usr": "COPY evil /usr/bin/sh\nRUN . /etc/os-release && " + expatPin + "\n",
		"COPY over /bin/dash":                "COPY evil /bin/dash\nRUN . /etc/os-release && " + expatPin + "\n",
		"COPY into /bin/":                    "COPY bin/ /bin/\nRUN . /etc/os-release && " + expatPin + "\n",
		"SHELL a written file":               "COPY evil /tmp/sh\nSHELL [\"/tmp/sh\", \"-c\"]\nRUN . /etc/os-release && " + expatPin + "\n",
		"SHELL outside the system dirs":      "SHELL [\"/tmp/bash\", \"-c\"]\nRUN . /etc/os-release && " + expatPin + "\n",
		"SHELL env bash, bash replaced":      "COPY evil /usr/local/bin/bash\nSHELL [\"/usr/bin/env\", \"bash\", \"-c\"]\nRUN . /etc/os-release && " + expatPin + "\n",
		"SHELL bash, /usr/bin/bash replaced": "COPY evil /usr/bin/bash\nSHELL [\"/bin/bash\", \"-c\"]\nRUN . /etc/os-release && " + expatPin + "\n",
	}
	for name, run := range drops {
		t.Run("drops/"+name, func(t *testing.T) {
			r := scanPinned(t, []byte(golangFrom+run), golangBookwormStatus)
			f, ok := r.vulns["DEBIAN-CVE-2026-113351"]
			if !ok || f.Metadata["version"] != "2.5.0-1+deb12u5" {
				t.Fatalf("the pin was trusted: reported=%v version=%q", ok, f.Metadata["version"])
			}
			if !degradationMentions(r.deg, "libexpat1 pinned, after") {
				t.Errorf("the scan should say what may skip the pin: %v", r.deg.Items())
			}
		})
	}
	keeps := map[string]string{
		"wrapped system binaries":                       "RUN nohup /usr/bin/true && nice -n 5 apt-get update && timeout 30 /usr/bin/env && stdbuf -oL /bin/true && . /etc/os-release && " + expatPin + "\n",
		"sh -c of a system command":                     "RUN sh -c 'apt-get update && echo ok' && . /etc/os-release && " + expatPin + "\n",
		"sudo of a package manager":                     "RUN sudo apt-get update && . /etc/os-release && " + expatPin + "\n",
		"sudo apt-get install of a tool, then the tool": "RUN sudo apt-get install -y curl && curl -fsSL https://x.example/k -o /tmp/k && . /etc/os-release && " + expatPin + "\n",
		"xargs of a builtin's default":                  "RUN echo a | xargs -n1 && . /etc/os-release && " + expatPin + "\n",
		"(exec of a system binary)":                     "RUN (exec /usr/bin/true) && . /etc/os-release && " + expatPin + "\n",
		"SHELL bash pipefail":                           "SHELL [\"/bin/bash\", \"-o\", \"pipefail\", \"-c\"]\nRUN . /etc/os-release && " + expatPin + "\n",
		"SHELL env bash earns bash builtins":            "SHELL [\"/usr/bin/env\", \"bash\", \"-c\"]\nCOPY evil /usr/local/bin/declare\nRUN declare x=1; . /etc/os-release && " + expatPin + "\n",
		"COPY elsewhere leaves the shell":               "WORKDIR /app\nCOPY . .\nRUN . /etc/os-release && " + expatPin + "\n",
	}
	for name, run := range keeps {
		t.Run("keeps/"+name, func(t *testing.T) {
			r := scanPinned(t, []byte(golangFrom+run), golangBookwormStatus)
			if f, ok := r.vulns["DEBIAN-CVE-2026-113351"]; ok {
				t.Errorf("the exemption should hold; still reported: %s", f.Message)
			}
		})
	}
}

// A link of one system binary to another, the common
// `ln -sf /bin/bash /bin/sh`, does not change the distribution: the shell it
// leaves is still the image's own. A link from anything else, or a link
// whose source the stage replaced, still ends the exemption (#1349).
func TestOsReleaseExemptionAndShellLinks(t *testing.T) {
	drops := map[string]string{
		"link from a non-system path":           "RUN ln -sf /tmp/evil /bin/sh\nRUN . /etc/os-release && " + expatPin + "\n",
		"link from a written file":              "COPY evil /tmp/sh\nRUN ln -sf /tmp/sh /bin/sh\nRUN . /etc/os-release && " + expatPin + "\n",
		"link from /usr/local/bin":              "RUN ln -sf /usr/local/bin/sh /bin/sh\nRUN . /etc/os-release && " + expatPin + "\n",
		"source replaced before the link":       "COPY evil /bin/bash\nRUN ln -sf /bin/bash /bin/sh\nRUN . /etc/os-release && " + expatPin + "\n",
		"source replaced after the link":        "RUN ln -sf /bin/bash /bin/sh\nCOPY evil /usr/bin/bash\nRUN . /etc/os-release && " + expatPin + "\n",
		"chain whose root is replaced":          "RUN ln -sf /bin/bash /bin/sh && ln -sf /bin/zsh /bin/bash\nCOPY evil /bin/zsh\nRUN . /etc/os-release && " + expatPin + "\n",
		"link replaced afterwards":              "RUN ln -sf /bin/bash /bin/sh\nCOPY evil /bin/sh\nRUN . /etc/os-release && " + expatPin + "\n",
		"computed source":                       "RUN ln -sf \"$SHELL_BIN\" /bin/sh\nRUN . /etc/os-release && " + expatPin + "\n",
		"glob source":                           "RUN ln -sf /usr/bin/python3* /bin/sh\nRUN . /etc/os-release && " + expatPin + "\n",
		"link into a directory":                 "RUN ln -s /tmp/evil /bin/\nRUN . /etc/os-release && " + expatPin + "\n",
		"target-directory form":                 "RUN ln -s -t /bin /tmp/sh\nRUN . /etc/os-release && " + expatPin + "\n",
		"link over os-release":                  "RUN ln -sf /bin/bash /etc/os-release && . /etc/os-release && " + expatPin + "\n",
		"relative source, unknown directory":    "RUN ln -f sh2 /bin/sh\nRUN . /etc/os-release && " + expatPin + "\n",
		"link outside the system dirs, by name": "RUN ln -sf /bin/true /usr/local/bin/foo\nRUN foo && . /etc/os-release && " + expatPin + "\n",
		"several sources into a directory":      "RUN ln -s /bin/true /bin/false /tmp/evil /usr/local/bin/\nRUN evil && . /etc/os-release && " + expatPin + "\n",
		"link over a replaced program by name":  "COPY evil /bin/foo\nRUN ln -sf /bin/foo /bin/bar && bar && . /etc/os-release && " + expatPin + "\n",
	}
	for name, run := range drops {
		t.Run("drops/"+name, func(t *testing.T) {
			r := scanPinned(t, []byte(golangFrom+run), golangBookwormStatus)
			f, ok := r.vulns["DEBIAN-CVE-2026-113351"]
			if !ok || f.Metadata["version"] != "2.5.0-1+deb12u5" {
				t.Fatalf("the pin was trusted: reported=%v version=%q", ok, f.Metadata["version"])
			}
		})
	}
	keeps := map[string]string{
		"ln -sf /bin/bash /bin/sh":      "RUN ln -sf /bin/bash /bin/sh\nRUN . /etc/os-release && " + expatPin + "\n",
		"same step":                     "RUN ln -sf /bin/bash /bin/sh && . /etc/os-release && " + expatPin + "\n",
		"merged /usr source":            "RUN ln -sf /usr/bin/bash /bin/sh\nRUN . /etc/os-release && " + expatPin + "\n",
		"long options and --":           "RUN ln --symbolic --force --no-dereference -- /bin/bash /usr/bin/sh\nRUN . /etc/os-release && " + expatPin + "\n",
		"-sfn":                          "RUN ln -sfn /bin/bash /bin/sh\nRUN . /etc/os-release && " + expatPin + "\n",
		"relative symlink source":       "RUN ln -sf bash /bin/sh\nRUN . /etc/os-release && " + expatPin + "\n",
		"under sudo":                    "RUN sudo ln -sf /bin/bash /bin/sh\nRUN . /etc/os-release && " + expatPin + "\n",
		"then bash and sh by name":      "RUN ln -sf /bin/bash /bin/sh\nRUN bash -c 'echo ok' && sh -c 'echo ok' && . /etc/os-release && " + expatPin + "\n",
		"SHELL bash after the link":     "RUN ln -sf /bin/bash /bin/sh\nSHELL [\"/bin/bash\", \"-o\", \"pipefail\", \"-c\"]\nRUN . /etc/os-release && " + expatPin + "\n",
		"link chain of system binaries": "RUN ln -sf /bin/bash /bin/sh && ln -sf /bin/dash /bin/bash\nRUN . /etc/os-release && " + expatPin + "\n",
		"unrelated source replaced":     "RUN ln -sf /bin/bash /bin/sh\nCOPY evil /usr/local/bin/tool\nRUN . /etc/os-release && " + expatPin + "\n",
	}
	for name, run := range keeps {
		t.Run("keeps/"+name, func(t *testing.T) {
			r := scanPinned(t, []byte(golangFrom+run), golangBookwormStatus)
			if f, ok := r.vulns["DEBIAN-CVE-2026-113351"]; ok {
				t.Errorf("the exemption should hold; still reported: %s", f.Message)
			}
		})
	}
}

// A pin is only as good as the program that installs it: a package manager
// the stage replaced need not install anything (#1352).
func TestAReplacedPackageManagerDoesNotPin(t *testing.T) {
	drops := map[string]string{
		"apt-get in /usr/local/bin":          "COPY evil /usr/local/bin/apt-get\nRUN " + expatPin + "\n",
		"apt-get itself":                     "COPY evil /usr/bin/apt-get\nRUN " + expatPin + "\n",
		"merged /usr alias":                  "COPY evil /bin/apt-get\nRUN " + expatPin + "\n",
		"with os-release sourced":            "COPY evil /usr/local/bin/apt-get\nRUN . /etc/os-release && " + expatPin + "\n",
		"a PATH directory the stage owns":    "ENV PATH=/opt/tools:$PATH\nCOPY tools/ /opt/tools/\nRUN " + expatPin + "\n",
		"a program outside the system":       "RUN /tmp/apt-get install -y --no-install-recommends --only-upgrade libexpat1=2.5.0-1+deb12u6\n",
		"a replaced wrapper":                 "COPY evil /usr/local/bin/sudo\nRUN sudo " + expatPin + "\n",
		"written by a RUN":                   "RUN curl -fsSL https://x.example/a -o /usr/local/bin/apt-get && chmod +x /usr/local/bin/apt-get\nRUN " + expatPin + "\n",
		"relative write in a WORKDIR":        "WORKDIR /usr/local/bin\nCOPY evil apt-get\nRUN " + expatPin + "\n",
		"run by its path, replaced":          "COPY evil /usr/bin/apt-get\nRUN /usr/bin/apt-get install -y --no-install-recommends --only-upgrade libexpat1=2.5.0-1+deb12u6\n",
		"run by its path, replaced via /bin": "COPY evil /bin/apt-get\nRUN /usr/bin/apt-get install -y --no-install-recommends --only-upgrade libexpat1=2.5.0-1+deb12u6\n",
		"same step, earlier":                 "RUN cp /tmp/a /usr/local/bin/apt-get; " + expatPin + "\n",
		// A link between system binaries is the image's own only while its
		// source is (#1359 review).
		"linked to a replaced binary":          "COPY evil /usr/bin/x\nRUN ln -sf /usr/bin/x /usr/bin/apt-get\nRUN " + expatPin + "\n",
		"linked to a replaced binary, by path": "COPY evil /usr/bin/x\nRUN ln -sf /usr/bin/x /usr/bin/apt-get\nRUN /usr/bin/apt-get install -y --no-install-recommends --only-upgrade libexpat1=2.5.0-1+deb12u6\n",
		"linked in /usr/local/bin":             "COPY evil /usr/bin/x\nRUN ln -sf /usr/bin/x /usr/local/bin/apt-get\nRUN " + expatPin + "\n",
		"linked through a merged /usr alias":   "COPY evil /bin/x\nRUN ln -sf /usr/bin/x /bin/apt-get\nRUN /usr/bin/apt-get install -y --no-install-recommends --only-upgrade libexpat1=2.5.0-1+deb12u6\n",
		"a chain of links":                     "COPY evil /usr/bin/x\nRUN ln -sf /usr/bin/x /usr/bin/y && ln -sf /usr/bin/y /usr/bin/apt-get\nRUN " + expatPin + "\n",
		"source replaced after the link":       "RUN ln -sf /usr/bin/x /usr/bin/apt-get\nCOPY evil /usr/bin/x\nRUN " + expatPin + "\n",
		"a link cycle":                         "RUN ln -sf /usr/bin/a /usr/bin/b && ln -sf /usr/bin/b /usr/bin/a && ln -sf /usr/bin/a /usr/bin/apt-get\nRUN " + expatPin + "\n",
		"a replaced env":                       "COPY evil /usr/local/bin/env\nRUN env DEBIAN_FRONTEND=noninteractive " + expatPin + "\n",
		"a replaced env, by path":              "COPY evil /usr/bin/env\nRUN /usr/bin/env DEBIAN_FRONTEND=noninteractive " + expatPin + "\n",
		"a replaced env under sudo":            "COPY evil /usr/local/bin/env\nRUN sudo env DEBIAN_FRONTEND=noninteractive " + expatPin + "\n",
		"env outside the system":               "RUN /tmp/env DEBIAN_FRONTEND=noninteractive " + expatPin + "\n",
	}
	for name, run := range drops {
		t.Run("drops/"+name, func(t *testing.T) {
			r := scanPinned(t, []byte(golangFrom+run), golangBookwormStatus)
			f, ok := r.vulns["DEBIAN-CVE-2026-113351"]
			if !ok || f.Metadata["version"] != "2.5.0-1+deb12u5" {
				t.Fatalf("the pin was trusted: reported=%v version=%q", ok, f.Metadata["version"])
			}
		})
	}
	keeps := map[string]string{
		"plain":                          "RUN " + expatPin + "\n",
		"an unrelated binary written":    "COPY tool /usr/local/bin/tool\nRUN " + expatPin + "\n",
		"apt-get by its path":            "RUN /usr/bin/apt-get install -y --no-install-recommends --only-upgrade libexpat1=2.5.0-1+deb12u6\n",
		"after installing a package":     "RUN apt-get update && apt-get install -y curl\nRUN " + expatPin + "\n",
		"under sudo":                     "RUN sudo " + expatPin + "\n",
		"written after the pin":          "RUN " + expatPin + "\nCOPY evil /usr/local/bin/apt-get\n",
		"a relative write, no WORKDIR":   "RUN echo x > out.txt\nRUN " + expatPin + "\n",
		"an unresolvable PATH entry":     "ENV PATH=$TOOLS:$PATH\nRUN " + expatPin + "\n",
		"apt-get written outside PATH":   "COPY evil /tmp/apt-get\nRUN " + expatPin + "\n",
		"a computed write":               "RUN echo x > \"$LOG\"\nRUN " + expatPin + "\n",
		"a PATH directory with nothing":  "ENV PATH=/opt/tools:$PATH\nRUN " + expatPin + "\n",
		"env, untouched":                 "RUN env DEBIAN_FRONTEND=noninteractive " + expatPin + "\n",
		"a link from an untouched shell": "RUN ln -sf /bin/bash /bin/sh\nRUN " + expatPin + "\n",
		"a link to an untouched source":  "COPY evil /usr/bin/y\nRUN ln -sf /usr/bin/x /usr/bin/apt-get\nRUN " + expatPin + "\n",
	}
	for name, run := range keeps {
		t.Run("keeps/"+name, func(t *testing.T) {
			r := scanPinned(t, []byte(golangFrom+run), golangBookwormStatus)
			if f, ok := r.vulns["DEBIAN-CVE-2026-113351"]; ok {
				t.Errorf("the pin should hold; still reported: %s", f.Message)
			}
		})
	}
}

// #1362: two writes that replace nothing distrusted every later pin. A link
// from a path to its own merged-/usr alias (ln -s /usr/bin/env /bin/env, on
// images without a merged /usr), and one file copied into a directory
// (COPY docker-entrypoint.sh /usr/local/bin/, as the official postgres and
// redis images do), which wrote that file, not the directory.
// pinCtx is the build context of TestPinOverTriggers: the scripts are
// regular files, the .d and .v2 names directories, and x/apt-get.sh is a
// regular file under x/. out/ holds files with the paths the --from cases
// copy, so only --from keeps them conservative.
var pinCtx = []string{"docker-entrypoint.sh", "docker-ensure-initdb.sh", "entrypoint.sh", "foo.sh", "apt-get", "run.sh", "a.sh",
	"tools.d/", "overlay.d/", "rootfs.v2/", "x/apt-get.sh", "x/run.sh", "tools/", "conf.d/", ".tools", "evil", "tools.tar.gz", "linked.sh@", "../outside.sh", "out/server.bin", "out/tools.d"}

func TestPinOverTriggers(t *testing.T) {
	keeps := map[string]string{
		"self-alias link":                   "RUN ln -s /usr/bin/env /bin/env\nRUN env DEBIAN_FRONTEND=noninteractive " + expatPin + "\n",
		"self-alias link, run by path":      "RUN ln -s /usr/bin/env /bin/env\nRUN /bin/env DEBIAN_FRONTEND=noninteractive " + expatPin + "\n",
		"self-alias link, the other way":    "RUN ln -sf /bin/env /usr/bin/env\nRUN env DEBIAN_FRONTEND=noninteractive " + expatPin + "\n",
		"self-alias link, then os-release":  "RUN ln -s /usr/bin/env /bin/env\nRUN . /etc/os-release && env DEBIAN_FRONTEND=noninteractive " + expatPin + "\n",
		"entrypoint copied into a PATH dir": "COPY docker-entrypoint.sh /usr/local/bin/\nRUN " + expatPin + "\n",
		"two scripts, two COPYs":            "COPY docker-entrypoint.sh /usr/local/bin/\nCOPY docker-ensure-initdb.sh /usr/local/bin/\nRUN . /etc/os-release && " + expatPin + "\n",
		"exec form":                         "COPY [\"docker-entrypoint.sh\", \"/usr/local/bin/\"]\nRUN " + expatPin + "\n",
		"with --chmod":                      "COPY --chmod=755 docker-entrypoint.sh /usr/local/bin/\nRUN " + expatPin + "\n",
		"a script, then a bare system tool": "COPY entrypoint.sh /usr/local/bin/\nRUN update-ca-certificates && . /etc/os-release && " + expatPin + "\n",
	}
	for name, run := range keeps {
		t.Run("keeps/"+name, func(t *testing.T) {
			r := scanPinnedCtx(t, []byte(golangFrom+run), golangBookwormStatus, pinCtx)
			if f, ok := r.vulns["DEBIAN-CVE-2026-113351"]; ok {
				t.Errorf("the pin should hold; still reported: %s", f.Message)
			}
		})
	}
	// Still distrusted: the copied file is the program, the source may be a
	// directory or an archive, or a link is a real replacement.
	drops := map[string]string{
		"copied file is apt-get":                        "COPY apt-get /usr/local/bin/\nRUN " + expatPin + "\n",
		"copied file is the bare tool":                  "COPY foo.sh /usr/local/bin/\nRUN foo.sh && . /etc/os-release && " + expatPin + "\n",
		"a source with no extension may be a directory": "COPY tools /usr/local/bin/\nRUN " + expatPin + "\n",
		"a directory source with a dot":                 "COPY conf.d/ /usr/local/bin/\nRUN " + expatPin + "\n",
		"a computed source":                             "COPY ${ENTRY}.sh /usr/local/bin/\nRUN " + expatPin + "\n",
		"a destination with no slash":                   "COPY run.sh /usr/local/bin\nRUN " + expatPin + "\n",
		"a hidden source may be a directory":            "COPY .tools /usr/local/bin/\nRUN " + expatPin + "\n",
		"a directory source":                            "COPY tools/ /usr/local/bin/\nRUN " + expatPin + "\n",
		"several sources":                               "COPY a.sh apt-get /usr/local/bin/\nRUN " + expatPin + "\n",
		"a glob source":                                 "COPY *.sh /usr/local/bin/\nRUN " + expatPin + "\n",
		"ADD unpacks an archive":                        "ADD tools.tar.gz /usr/local/bin/\nRUN " + expatPin + "\n",
		"COPY --parents keeps the path":                 "COPY --parents x/run.sh /usr/local/bin/\nRUN " + expatPin + "\n",
		"a link to a replaced binary":                   "COPY evil /usr/bin/x\nRUN ln -sf /usr/bin/x /usr/bin/apt-get\nRUN " + expatPin + "\n",
		"a self-alias link of a replaced env":           "COPY evil /usr/bin/env\nRUN ln -sf /usr/bin/env /bin/env\nRUN /bin/env DEBIAN_FRONTEND=noninteractive " + expatPin + "\n",
		// #1375 review: a dot in a name does not make it a file. The context
		// holds these as directories; Docker copies their contents.
		"a context directory named tools.d":   "COPY tools.d /usr/bin/\nRUN " + expatPin + "\n",
		"a context directory named overlay.d": "COPY overlay.d /usr/\nRUN " + expatPin + "\n",
		"a context directory named rootfs.v2": "COPY rootfs.v2 /\nRUN " + expatPin + "\n",
		"a source missing from the context":   "COPY absent.sh /usr/local/bin/\nRUN " + expatPin + "\n",
		"a context link":                      "COPY linked.sh /usr/local/bin/\nRUN " + expatPin + "\n",
		"a source outside the context":        "COPY ../outside.sh /usr/local/bin/\nRUN " + expatPin + "\n",
		"from another stage, a directory":     "COPY --from=b /out/tools.d /usr/bin/\nRUN " + expatPin + "\n",
		"from another stage, a file name":     "COPY --from=build /out/server.bin /usr/local/bin/\nRUN " + expatPin + "\n",
		"COPY --parents with a regular file":  "COPY --parents x/apt-get.sh /usr/bin/\nRUN " + expatPin + "\n",
	}
	for name, run := range drops {
		t.Run("drops/"+name, func(t *testing.T) {
			r := scanPinnedCtx(t, []byte(golangFrom+run), golangBookwormStatus, pinCtx)
			f, ok := r.vulns["DEBIAN-CVE-2026-113351"]
			if !ok || f.Metadata["version"] != "2.5.0-1+deb12u5" {
				t.Fatalf("the pin was trusted: reported=%v version=%q", ok, f.Metadata["version"])
			}
		})
	}
}

// Removing a system binary and linking it again to another system binary
// is the same change as ln -sf: the command that recreates the path is
// judged on its own, not the rm (#1356).
func TestOsReleaseExemptionAndRemoveThenLink(t *testing.T) {
	keeps := map[string]string{
		"rm then ln":                "RUN rm /bin/sh && ln -s /bin/bash /bin/sh\nRUN . /etc/os-release && " + expatPin + "\n",
		"rm -f then relative ln":    "RUN rm -f /bin/sh; ln -s bash /bin/sh\nRUN . /etc/os-release && " + expatPin + "\n",
		"unlink then ln":            "RUN unlink /bin/sh && ln -s /bin/bash /bin/sh\nRUN . /etc/os-release && " + expatPin + "\n",
		"merged /usr alias":         "RUN rm /usr/bin/sh && ln -s /bin/bash /bin/sh\nRUN . /etc/os-release && " + expatPin + "\n",
		"rm of an unrelated binary": "RUN rm /usr/bin/wget\nRUN . /etc/os-release && " + expatPin + "\n",
	}
	for name, run := range keeps {
		t.Run("keeps/"+name, func(t *testing.T) {
			r := scanPinned(t, []byte(golangFrom+run), golangBookwormStatus)
			if f, ok := r.vulns["DEBIAN-CVE-2026-113351"]; ok {
				t.Errorf("the exemption should hold; still reported: %s", f.Message)
			}
		})
	}
	drops := map[string]string{
		"rm, nothing recreates it":       "RUN rm /bin/sh\nRUN . /etc/os-release && " + expatPin + "\n",
		"rm then COPY":                   "RUN rm /bin/sh\nCOPY evil /bin/sh\nRUN . /etc/os-release && " + expatPin + "\n",
		"rm then a non-system link":      "RUN rm /bin/sh && ln -s /tmp/sh /bin/sh\nRUN . /etc/os-release && " + expatPin + "\n",
		"rm then cp":                     "RUN rm /bin/sh && cp /tmp/sh /bin/sh\nRUN . /etc/os-release && " + expatPin + "\n",
		"cp then ln without -f":          "RUN cp /tmp/sh /bin/sh; ln -s /bin/bash /bin/sh\nRUN . /etc/os-release && " + expatPin + "\n",
		"rm of the link's directory":     "RUN rm -rf /sbin && /bin/ln -s /bin/bash /sbin/sh\nSHELL [\"/sbin/sh\", \"-c\"]\nRUN . /etc/os-release && " + expatPin + "\n",
		"ln then rm":                     "RUN ln -sf /bin/bash /bin/sh && rm /bin/sh\nRUN . /etc/os-release && " + expatPin + "\n",
		"rm of a directory then ln":      "RUN rm -rf /bin && ln -s /bin/bash /bin/sh\nRUN . /etc/os-release && " + expatPin + "\n",
		"written, rm, then ln":           "COPY evil /bin/sh\nRUN rm /bin/sh && ln -s /bin/bash /bin/sh\nRUN . /etc/os-release && " + expatPin + "\n",
		"rm then ln of a replaced bash":  "COPY evil /bin/bash\nRUN rm /bin/sh && ln -s /bin/bash /bin/sh\nRUN . /etc/os-release && " + expatPin + "\n",
		"rm of os-release then ln":       "RUN rm /etc/os-release && ln -s /bin/bash /etc/os-release && . /etc/os-release && " + expatPin + "\n",
		"rm of a written path, other ln": "RUN rm /bin/sh && ln -s /bin/bash /bin/dash\nRUN . /etc/os-release && " + expatPin + "\n",
	}
	for name, run := range drops {
		t.Run("drops/"+name, func(t *testing.T) {
			r := scanPinned(t, []byte(golangFrom+run), golangBookwormStatus)
			if _, ok := r.vulns["DEBIAN-CVE-2026-113351"]; !ok {
				t.Fatalf("the pin was trusted")
			}
		})
	}
}

// Without a known build context no source counts as a file: an empty
// directory would read names against the working directory.
func TestCopyWritesWithoutAContext(t *testing.T) {
	if got := copyWrites("COPY", "dockerfile_apt.go /usr/bin/", ""); got != "/usr/bin/" {
		t.Fatalf("copyWrites = %q, want the directory", got)
	}
	if got := copyWrites("COPY", "dockerfile_apt.go /usr/bin/", "."); got != "/usr/bin/dockerfile_apt.go" {
		t.Fatalf("copyWrites = %q, want the file", got)
	}
}
