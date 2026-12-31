package engine

import (
	"regexp"
	"strings"
)

// exec replaces the shell with a program. An argument in double quotes reaches it as
// one word that no shell reads again, so `exec "$dir/tool" "$@"` runs what the script
// says (#1457). That holds for a program the script names, unless its arguments decide
// what runs: those of a shell, of env, of ssh.

// execDelegates are programs that take what to run from their arguments, or that run a
// command, or a script, one of their options names: git -c core.sshCommand, tar
// --checkpoint-action, rsync -e. A name stands here without its version: sqlite3 is sqlite.
var execDelegates = map[string]bool{
	"eval": true, "exec": true, "source": true, "su": true, "ssh": true, "xargs": true, "find": true,
	"parallel": true, "watch": true, "busybox": true, "doas": true, "runuser": true, "setpriv": true,
	"chroot": true, "unshare": true, "nsenter": true, "setsid": true, "stdbuf": true, "ionice": true,
	"taskset": true, "chrt": true, "flock": true, "script": true, "strace": true, "ltrace": true, "gdb": true,
	"tini": true, "dumb-init": true, "gosu": true, "su-exec": true, "docker": true, "podman": true,
	"nerdctl": true, "kubectl": true, "npx": true, "tmux": true, "screen": true, "awk": true, "gawk": true, "sed": true,
	"start-stop-daemon": true, "systemd-run": true, "osascript": true, "expect": true, "tclsh": true, "make": true,
	"xvfb-run": true, "dbus-run-session": true, "dbus-launch": true, "caffeinate": true, "unbuffer": true,
	"sshpass": true, "torsocks": true, "proxychains": true, "firejail": true, "bwrap": true, "fakeroot": true,
	"faketime": true, "mpirun": true, "srun": true, "bundle": true, "uv": true, "uvx": true, "pipx": true,
	"poetry": true, "pipenv": true, "npm": true, "pnpm": true, "yarn": true, "bunx": true, "direnv": true, "mise": true,

	"git": true, "hg": true, "svn": true, "tar": true, "bsdtar": true, "gtar": true, "cpio": true, "zip": true,
	"rsync": true, "scp": true, "sftp": true, "socat": true, "nc": true, "ncat": true, "nmap": true, "tcpdump": true,
	"go": true, "cargo": true, "dotnet": true, "gradle": true, "gradlew": true, "mvn": true, "mvnw": true, "ant": true,
	"sbt": true, "bazel": true, "cmake": true, "ninja": true, "just": true, "rake": true, "pip": true, "gem": true,
	"vim": true, "vi": true, "nvim": true, "view": true, "ex": true, "ed": true, "emacs": true, "less": true, "more": true, "man": true,
	"mysql": true, "mariadb": true, "psql": true, "sqlite": true, "mongo": true, "mongosh": true,
	"sort": true, "split": true, "crontab": true, "apt": true, "apt-get": true, "dpkg": true, "ansible": true, "ansible-playbook": true,
	// wget --use-askpass runs a program. curl runs none, but it fetches what its
	// arguments say, and behind exec TAINT-006 does not see it.
	"wget": true, "curl": true,
}

// execInterpreters run the script their first argument names, or code given with a flag.
var execInterpreters = map[string]bool{
	"sh": true, "bash": true, "dash": true, "zsh": true, "ksh": true, "ash": true, "fish": true,
	"python": true, "pypy": true, "perl": true, "ruby": true, "node": true, "nodejs": true, "bun": true,
	"deno": true, "php": true, "lua": true, "Rscript": true,
}

var (
	shFixedName = regexp.MustCompile(`^[A-Za-z_][\w.+-]*$`)
	// shHarmlessFlag is a flag of an interpreter after which the script, or the module, is
	// next. After others comes code or a value.
	shHarmlessFlag = regexp.MustCompile(`^-[uxm]+$`)
	// shSplitFlag makes env read a program from the text that follows.
	shSplitFlag = regexp.MustCompile(`^-\w*S|^--split`)
)

// execPlainArgs returns which arguments of exec the program gets as plain words.
func execPlainArgs(args []shellArg) []bool {
	plain := make([]bool, len(args))
	i := execProgramArgs(args)
	for ; i >= 0 && i < len(args) && !endsShellCommand(args[i].raw); i++ {
		plain[i] = inDoubleQuotes(args[i].raw)
	}
	return plain
}

// execProgramArgs returns where the arguments of a program with a fixed name begin,
// or -1.
func execProgramArgs(args []shellArg) int {
	i := 0
	for {
		if i >= len(args) {
			return -1
		}
		name := fixedProgram(args[i].raw)
		i++
		if name == "" || execDelegates[name] {
			return -1
		}
		if name == "java" {
			// Before -jar, an argument could name another program or an agent.
			for ; i+1 < len(args); i++ {
				if args[i].raw == "-jar" && fixedProgram(args[i+1].raw) != "" {
					return i + 2
				}
			}
			return -1
		}
		if execInterpreters[name] {
			for ; i < len(args); i++ {
				if w := args[i].raw; !shHarmlessFlag.MatchString(w) {
					if fixedProgram(w) == "" {
						return -1
					}
					return i + 1
				}
			}
			return -1
		}
		valued, wraps := shellWrapperFlags[name]
		if !wraps {
			return i
		}
		// sudo, env, timeout: the program comes after their own words.
		for duration := name == "timeout"; i < len(args); i++ {
			w := args[i].raw
			if k, _, ok := strings.Cut(w, "="); ok && isSimpleIdent(k) {
				continue
			}
			if shSplitFlag.MatchString(w) {
				return -1
			}
			if strings.HasPrefix(w, "-") {
				if valued[w] {
					i++
				}
				continue
			}
			if !duration {
				break
			}
			duration = false
		}
	}
}

// fixedProgram returns the name a word ends in without a version, or "" if a variable
// decides it: "$dir/tool" is tool, "$dir/$tool" nothing.
func fixedProgram(word string) string {
	word = strings.Trim(word, `"'`)
	word = word[strings.LastIndexByte(word, '/')+1:]
	if !shFixedName.MatchString(word) {
		return ""
	}
	return strings.TrimRight(word, "0123456789.-")
}

// inDoubleQuotes reports whether each expansion of the word stands in double quotes,
// and none runs a command.
func inDoubleQuotes(word string) bool {
	quoted := false
	for i := 0; i < len(word); i++ {
		switch word[i] {
		case '\\':
			i++
		case '"':
			quoted = !quoted
		case '`':
			return false
		case '$':
			if !quoted || i+1 < len(word) && word[i+1] == '(' {
				return false
			}
		}
	}
	return !quoted
}

// endsShellCommand reports whether the word holds what ends a command, or a redirection.
func endsShellCommand(word string) bool {
	quote := byte(0)
	for i := 0; i < len(word); i++ {
		switch c := word[i]; {
		case c == '\\' && quote != '\'':
			i++
		case quote != 0:
			if c == quote {
				quote = 0
			}
		case c == '"' || c == '\'':
			quote = c
		case strings.IndexByte(";&|<>()`", c) >= 0:
			return true
		}
	}
	return false
}
