package mcpconfig

import (
	"net/url"
	"regexp"
	"slices"
	"strings"
)

// Hidden stands in a report for a part of a launch that isn't recognised as harmless.
const Hidden = "<hidden>"

// Shown is the launch as it may stand in a report, argument by argument. A command line
// carries keys in more ways than can be listed -- after an option, inside an address, in
// a header, on their own -- so it is the harmless forms that are listed: names of options,
// the package or image that is launched, paths, hosts, references to variables. The rest
// is Hidden. A report gets uploaded and passed on; a configuration does not.
func (l Launch) Shown() Launch {
	out := Launch{Command: shownCommand(l.Command), URL: ShownURL(l.URL)}
	target := targetOf(l)
	valueOf := "" // the option whose value may come next
	for i, a := range l.Args {
		switch {
		case i == target:
			out.Args = append(out.Args, shownTarget(a))
			valueOf = ""
		case len(a) > 1 && a[0] == '-':
			var s string
			s, valueOf = shownOption(a)
			out.Args = append(out.Args, s)
		default:
			out.Args = append(out.Args, shownValue(valueOf, a))
			valueOf = ""
		}
	}
	return out
}

var (
	optionRe   = regexp.MustCompile(`^--?[A-Za-z][A-Za-z0-9._-]*$`)
	variableRe = regexp.MustCompile(`^(?:\$[A-Z_][A-Z0-9_]*|\$?\{\{?\s*[A-Za-z_][A-Za-z0-9_.:]*\s*\}?\}|%[A-Za-z_][A-Za-z0-9_]*%)$`)
	assignedRe = regexp.MustCompile(`^(?:[A-Z][A-Z0-9_]*|[a-z][a-z0-9_]*)$`)
	// packageRe is a registry name with a version, packageRe's docker form an image.
	packageRe = regexp.MustCompile(`^(?:@[\w.-]+/)?[\w.-]+(?:\[[\w,-]+\])?(?:(?:@|==)[\w.^~*+-]+)?$`)
	imageRe   = regexp.MustCompile(`^[\w.-]+(?::\d+)?(?:/[\w.-]+)*(?::[\w.-]+)?(?:@sha256:[0-9a-f]+)?$`)
	pathRe    = regexp.MustCompile(`^(?:~|\.{1,2}|[A-Za-z]:)?[/\\][\w.@ /\\~-]*$`)
	toolRe    = regexp.MustCompile(`^(?:\*|[a-z][a-z0-9_]*)$`)
	digestRe  = regexp.MustCompile(`@sha256:[0-9a-f]{64}$`)
)

// noValue are options after which an argument stands for itself.
var noValue = map[string]bool{
	"-y": true, "--yes": true, "-q": true, "--quiet": true, "--silent": true, "-i": true, "-t": true, "-it": true, "-ti": true,
	"--rm": true, "--init": true, "--interactive": true, "--tty": true, "--stdio": true, "--isolated": true, "--no-cache": true, "--": true,
	"--privileged": true, "--read-only": true, "-d": true, "--detach": true, "--offline": true, "--prefer-offline": true, "--no-install": true,
}

// takesValue are options of the launchers whose next argument is their value.
var takesValue = map[string]bool{
	"-e": true, "--env": true, "--env-file": true, "-v": true, "--volume": true, "--mount": true, "--name": true, "--network": true,
	"--publish": true, "-w": true, "--workdir": true, "-u": true, "--user": true, "--platform": true, "--entrypoint": true,
	"--add-host": true, "-l": true, "--label": true, "--with": true, "--directory": true, "--project": true, "--python": true,
	"--registry": true, "--index-url": true, "--cwd": true, "-C": true, "--dir": true, "--prefix": true, "--loader": true, "-r": true,
}

// words are subcommands and transports.
var words = map[string]bool{
	"run": true, "exec": true, "dlx": true, "tool": true, "x": true, "start": true, "serve": true, "server": true, "mcp": true,
	"stdio": true, "sse": true, "http": true, "streamable-http": true, "compose": true, "up": true,
}

// launchers run the program, package or image an argument names.
var launchers = map[string]bool{
	"npm": true, "pnpm": true, "yarn": true, "bun": true, "uv": true, "docker": true, "podman": true, "node": true, "deno": true,
	"python": true, "python3": true, "ruby": true, "php": true, "tsx": true, "ts-node": true, "go": true, "dotnet": true,
}

// targetOf returns the index of the argument that names what is launched, or -1. Also
// -1 behind an option it doesn't know: the next argument may be its value or the target,
// and the one after that anything.
func targetOf(l Launch) int {
	runner, _, isRunner := RunnerOf(l.Command)
	if !isRunner && !launchers[runner] {
		return -1
	}
	for i := 0; i < len(l.Args); i++ {
		a := l.Args[i]
		switch {
		case isRunner && packageFlagsWithValue[a] || !isRunner && a == "-m":
			if i+1 < len(l.Args) {
				return i + 1
			}
			return -1
		case takesValue[a] || a == "-p":
			i++
		case noValue[a] || words[a] || a != "" && a[0] == '-' && strings.Contains(a, "="):
		case a != "" && a[0] == '-':
			return -1
		default:
			return i
		}
	}
	return -1
}

// shownCommand also takes a whole command line, which some clients accept as command.
func shownCommand(command string) string {
	if command == "" || isPath(command) || packageRe.MatchString(command) && !opaque(command) || variableRe.MatchString(command) {
		return command
	}
	fields := strings.Fields(command)
	if len(fields) < 2 {
		return Hidden
	}
	rest := Launch{Command: fields[0], Args: fields[1:]}.Shown()
	return rest.Command + " " + strings.Join(rest.Args, " ")
}

// isPath reports whether a is a path. Behind a blank it has to go on as one: `C:\Program
// Files\nodejs\npx.cmd`, not `/bin/server word`.
func isPath(a string) bool {
	if !pathRe.MatchString(a) || opaque(a) {
		return false
	}
	for _, rest := range strings.Split(a, " ")[1:] {
		if rest == "" || rest[0] == '-' || !strings.ContainsAny(rest, `/\`) {
			return false
		}
	}
	return true
}

func shownTarget(a string) string {
	if strings.Contains(a, "://") {
		return ShownURL(a)
	}
	bare := digestRe.ReplaceAllString(a, "")
	if isPath(a) || (packageRe.MatchString(a) || imageRe.MatchString(a)) && !opaque(bare) || variableRe.MatchString(a) {
		return a
	}
	return Hidden
}

// shownOption returns an option without its value, and its name if the next argument may
// be its value.
func shownOption(a string) (shown, valueOf string) {
	name, value, joined := strings.Cut(a, "=")
	switch {
	case a == "--":
		return a, ""
	case !optionRe.MatchString(name) || opaque(name):
		return Hidden, ""
	case !strings.HasPrefix(name, "--") && len(name) > 3 && name != "-jar":
		return name[:2] + Hidden, "" // -pVALUE
	case joined:
		if packageFlagsWithValue[name] {
			return name + "=" + shownTarget(value), ""
		}
		return name + "=" + shownValue(name, value), ""
	case noValue[name]:
		return a, ""
	}
	return a, name
}

// shownValue returns the value of option, or an argument of its own when option is "".
func shownValue(option, a string) string {
	switch {
	case a == "/" || variableRe.MatchString(a) || words[a] && (option == "" || strings.HasSuffix(option, "transport")):
		return a
	case strings.Contains(a, "://"):
		return ShownURL(a)
	case strings.HasSuffix(option, "tool") || strings.HasSuffix(option, "tools"):
		if names := strings.Split(a, ","); !slices.ContainsFunc(names, func(n string) bool { return !toolRe.MatchString(n) || opaque(n) }) {
			return a
		}
		return Hidden
	}
	if name, value, ok := strings.Cut(a, "="); ok && assignedRe.MatchString(name) && !opaque(name) && strings.Trim(value, "=") != "" {
		if variableRe.MatchString(value) {
			return a
		}
		return name + "=" + Hidden
	}
	if option == "" && isPath(a) {
		return a
	}
	return Hidden
}

// ShownURL is an address as it may stand in a report: scheme and host, and the parts of
// the path that are words. Some services put the key into the path.
func ShownURL(raw string) string {
	if raw == "" {
		return ""
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || strings.ContainsAny(u.Host, "$%{}") {
		return Hidden
	}
	parts := strings.Split(u.Path, "/")
	for i, p := range parts {
		if p != "" && !urlWordRe.MatchString(p) {
			parts[i] = Hidden
		}
	}
	host := u.Host
	if opaque(host) {
		host = Hidden
	}
	return u.Scheme + "://" + host + strings.Join(parts, "/")
}

var urlWordRe = regexp.MustCompile(`^(?:v\d{1,2}(?:beta\d?|alpha\d?)?|[a-z]{1,12}(?:[-_][a-z]{1,12}){0,2})$`)

var pieceRe = regexp.MustCompile(`[A-Za-z0-9]+`)

// opaque reports whether a part of text looks made up rather than written: long, and of
// letters mixed with digits or of both cases without a word's shape.
func opaque(text string) bool {
	for _, p := range pieceRe.FindAllString(text, -1) {
		digits, upper, lower := 0, 0, 0
		for i := range len(p) {
			switch c := p[i]; {
			case c >= '0' && c <= '9':
				digits++
			case c >= 'A' && c <= 'Z':
				upper++
			default:
				lower++
			}
		}
		letters := upper + lower
		if len(p) >= 12 && digits > 0 && letters > 0 || len(p) >= 20 && (letters == 0 || upper > 0 && lower > 0) || len(p) >= 32 {
			return true
		}
	}
	return false
}
