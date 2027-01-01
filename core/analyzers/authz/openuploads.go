package authz

import (
	"fmt"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/nox-hq/nox/core/findings"
	"github.com/nox-hq/nox/core/internal/workcount"
	"github.com/nox-hq/nox/core/lexctx"
)

// OpenUploadRuleID is AUTHZ-004: a folder of files is served to anyone, while a
// download beside it checks access before it reads the same folder.
//
// WHAT IT READS: express.static, a Fastify static plugin or FastAPI's StaticFiles
// on a folder named for uploads, media, attachments or documents,
// and Django's static() for MEDIA_ROOT (which serves only while DEBUG is on), and
// downloads in JavaScript, TypeScript and Python of the same project, within 80
// lines after a check in the same handler. Two expressions are the same folder
// when their paths end alike, or both are one upload constant.
const OpenUploadRuleID = "AUTHZ-004"

var (
	upManifests = map[string]bool{"package.json": true, "manage.py": true, "requirements.txt": true, "pyproject.toml": true}
	upStaticJS  = regexp.MustCompile(`\.use\(\s*(?:['"][^'"]*['"]\s*,\s*)?(?:express|serveStatic)\.static\(\s*`)
	upPlugin    = regexp.MustCompile(`register\(\s*\w*[Ss]tatic\w*\s*,\s*`) // then the options
	upRoot      = regexp.MustCompile(`\broot:\s*`)
	upUse       = regexp.MustCompile(`\.use\(\s*['"]([^'"]*)['"]\s*,\s*`)
	upURL       = regexp.MustCompile(`^\.use\(\s*['"]([^'"]*)['"]`)
	upStaticPy  = regexp.MustCompile(`\.mount\(\s*['"][^'"]*['"]\s*,\s*StaticFiles\(\s*directory\s*=\s*`)
	upDjango    = regexp.MustCompile(`\bstatic\(\s*settings\.MEDIA_URL\s*,\s*document_root\s*=\s*settings\.MEDIA_ROOT`)
	upEarlier   = regexp.MustCompile(`(?i)\.use\(\s*(?:['"]/?(?:uploads[^'"]*)?['"]\s*,\s*)?\w*(?:auth|protect)\w*\s*[,)(]|addHook\(\s*['"](?:onRequest|preHandler)['"]\s*,\s*\w*auth`)
	upRoutes    = regexp.MustCompile(`(?i)(?:router|routes)\s*[,)(]$`) // mounts routes: no sign-in
	upHooked    = regexp.MustCompile(`serve:\s*false|preHandler|onRequest`)

	upDebug = regexp.MustCompile(`(?m)^DEBUG\s*=.*$`)
	// DEBUG = True, or an environment read whose default is on, compared with
	// that default if it is compared at all. A membership test is neither.
	upDebugOnRe = regexp.MustCompile(`^DEBUG\s*=\s*(?:True|[\w.]+\(\s*['"]\w*DEBUG['"]\s*,\s*(?:default\s*=\s*)?(True|['"](?:1|True|true|yes|on)['"])` +
		`(?:\s*,\s*cast\s*=\s*bool)?\s*\)(?:\.lower\(\))?(?:\s*==\s*(['"]\w+['"]))?)\s*$`)
	upDebugOff = regexp.MustCompile(`(?m)^\s*DEBUG\s*=\s*(?:False\b|[\w.]+\([^\n]*,\s*(?:default\s*=\s*)?(?:False\b|['"](?:0|False|false|no|off)['"])\s*[,)])`)
	upStorage  = regexp.MustCompile(`(?:FileField|ImageField)\([^)]*\bstorage\s*=|(?m)^(?:DEFAULT_FILE_STORAGE|STORAGES)\s*=`)

	upReadJS    = regexp.MustCompile(`(?:res\.download|(?:res|reply)\.sendFile|createReadStream)\(\s*`)
	upReadPy    = regexp.MustCompile(`(?:FileResponse|send_file)\(\s*(?:path\s*=\s*)?`)
	upFieldRead = regexp.MustCompile(`^[\w.]+\.\w+\.(?:open\(|path\b)`)
	upHandlerJS = regexp.MustCompile(`^\s*(?:(?:router|app|fastify|server|api)\.\w+\(|[\w$]+\.(?:get|post|put|patch|delete|all|route|use)\(\s*(?:['"\x60]/|$)|(?:export\s+)?(?:default\s+)?(?:async\s+)?function\b|` +
		// a const, only where a function follows the bracket or the line leaves it open
		`(?:export\s+)?const\s+\w+\s*=\s*(?:\w+\()?\s*(?:async\s*)?(?:\(\s*)?function\b|` +
		`(?:export\s+)?const\s+\w+\s*=\s*(?:\w+\()?\s*(?:async\s*)?\((?:(?:[^()]|\([^()]*\))*\)\s*(?::[^=]*)?=>|[^()]*$)|` +
		`(?:public\s+|private\s+)?async\s+\w+\s*\()`)
	upHandlerPy = regexp.MustCompile(`^\s*(?:async\s+)?def\s`)
	upGuard     = regexp.MustCompile(`\b40[13]\b|Forbidden|PermissionDenied|Unauthorized|Http404|HTTP_40[13]|@login_required|@permission_required|LoginRequiredMixin|Depends\(\s*(?:get_current|require)|\b(?:authenticate|requireAuth|requireRole|verifyToken|isAuthenticated)\b|preHandler|request\.user`)
	upRouterUse = regexp.MustCompile(`(?i)router\.use\(\s*\w*auth\w*\s*[,)(]?`)

	upDefine  = regexp.MustCompile(`(?m)^\s*(?:export\s+)?(?:const\s+|let\s+)?([A-Za-z_]\w*)\s*(?::\s*\w+\s*)?=\s*([^=\n][^\n]*)`)
	upToken   = regexp.MustCompile(`['"]([\w./-]*)['"]|[A-Za-z_]\w*`)
	upSymbol  = regexp.MustCompile(`^[A-Z][A-Z0-9_]*(?:DIR|ROOT|PATH)$|(?i:upload|media)\w*(?i:dir|root|path|folder)$`)
	upUploads = regexp.MustCompile(`(?i)upload|media|attachment|document`)
)

// upFolder names a folder: the segments of its path, where a constant the file
// does not define stands as itself, and the upload constant the whole path was,
// if it was one with nothing below it.
type upFolder struct {
	path  []string
	alias string
}

// uploads reports a folder named as one that holds what users sent.
func (f upFolder) uploads() bool {
	return upUploads.MatchString(f.alias) || slices.ContainsFunc(f.path, upUploads.MatchString)
}

type upPlace struct {
	file   string
	line   int
	folder upFolder
	django bool
}

// openUploads collects, one pass over the files, what is served and what is
// read behind a check; findings matches the two once the project is known.
type openUploads struct {
	roots            map[string]bool
	mounts, reads    []upPlace
	debugOn, storage []string // files
	debugOff         []string
}

// debugOn reports a DEBUG line that leaves Django's DEBUG on.
func debugOn(line string) bool {
	m := upDebugOnRe.FindStringSubmatch(strings.TrimRight(line, " \t\r"))
	if m == nil {
		return false
	}
	unquoted := func(v string) string { return strings.Trim(v, `'"`) }
	return m[2] == "" || strings.EqualFold(unquoted(m[1]), unquoted(m[2]))
}

// note records where a manifest marks a project.
func (u *openUploads) note(file string) {
	if upManifests[path.Base(file)] {
		u.roots[path.Dir(file)] = true
	}
}

// upLongest bounds a line that is read, upWindow how many lines after a check
// a download still stands behind it, and upDecorators a run of decorators.
const upLongest, upWindow, upDecorators = 2000, 80, 20

// upSegments bounds the segments of a path that are kept, the last ones, and
// upParts the names and segments one expression follows.
const upSegments, upParts = 16, 256

// upFileParts bounds what all expressions of one file follow together.
const upFileParts = 1 << 18

// firstSignIn is the first match that signs in: one that only mounts routes
// asks nothing of the caller.
func firstSignIn(use *regexp.Regexp, src string) []int {
	for _, m := range use.FindAllStringIndex(src, -1) {
		if !upRoutes.MatchString(src[m[0]:m[1]]) {
			return m
		}
	}
	return nil
}

// read takes one JavaScript or Python file.
func (u *openUploads) read(file string, py bool, raw []byte) {
	lang, mounts, reads := lexctx.LangJavaScript, []*regexp.Regexp{upStaticJS, upPlugin}, upReadJS
	if py {
		lang, mounts, reads = lexctx.LangPython, []*regexp.Regexp{upStaticPy, upDjango}, upReadPy
	}
	src := withoutComments(lang, raw)
	if py {
		if slices.ContainsFunc(upDebug.FindAllString(src, -1), debugOn) {
			u.debugOn = append(u.debugOn, file)
		}
		if upDebugOff.MatchString(src) {
			u.debugOff = append(u.debugOff, file)
		}
		if upStorage.MatchString(src) {
			u.storage = append(u.storage, file)
		}
	}
	var defs map[string]*upDefinition // what the file defines, read once
	followed := 0                     // against upFileParts
	folder := func(local map[string]*upDefinition, expr string) upFolder {
		if defs == nil {
			defs = definitions(src)
		}
		return folderOf(local, defs, expr, &followed)
	}
	var starts []int // where each line begins, read once
	line := func(at int) int {
		if starts == nil {
			workcount.Add(workcount.Rescan, len(src))
			starts = computeLineStarts([]byte(src))
		}
		return lineAt(starts, at)
	}
	earlier := firstSignIn(upEarlier, src) // the first sign-in in front
	var guarded map[string]int             // URL to where something is first put in front of it
	behind := func(at int) bool {
		if guarded == nil {
			guarded = map[string]int{}
			for _, m := range upUse.FindAllStringSubmatchIndex(src, -1) {
				url := urlOf(src[m[2]:m[3]])
				if _, ok := guarded[url]; !ok && !strings.HasPrefix(src[m[1]:], "express.static") && !strings.HasPrefix(src[m[1]:], "serveStatic") {
					guarded[url] = m[0]
				}
			}
		}
		u := upURL.FindStringSubmatch(src[at:])
		if u == nil {
			return false
		}
		// The mount's own URL and what it lies below; "/" is the whole
		// application, which the sign-in above speaks for.
		for url, n := urlOf(u[1]), 0; n < upSegments; url, n = path.Dir(url), n+1 {
			if first, ok := guarded[url]; ok && first < at {
				return true
			}
			if path.Dir(url) == "/" || url == "/" {
				return false
			}
		}
		return false
	}
	for _, re := range mounts {
		for _, m := range re.FindAllStringIndex(src, -1) {
			p := upPlace{file: file, line: line(m[0]), django: re == upDjango}
			if u := upURL.FindStringSubmatch(src[m[0]:]); re == upStaticJS && u != nil && len(u[1]) > upLongest {
				continue
			}
			if len(earlier) > 0 && earlier[1] <= m[0] || re == upStaticJS && behind(m[0]) {
				continue
			}
			if !p.django {
				rest := src[m[1]:min(len(src), m[1]+upLongest)]
				if re == upPlugin {
					options := firstArgument(rest)
					root := upRoot.FindStringIndex(options)
					if root == nil || upHooked.MatchString(options) {
						continue
					}
					rest = options[root[1]:]
				}
				rest, _, _ = strings.Cut(rest, "\n")
				if p.folder = folder(nil, firstArgument(rest)); !p.folder.uploads() {
					continue // a front-end bundle or other files meant to be read
				}
			}
			u.mounts = append(u.mounts, p)
		}
	}
	found := reads.FindAllStringIndex(src, -1)
	if found == nil {
		return
	}
	// One pass over the lines: where the handler of each begins, what it has
	// defined by then, and the last line that checks access.
	head := upHandlerJS
	if py {
		head = upHandlerPy
	}
	routed := firstSignIn(upRouterUse, src) // speaks for the routes after it
	local := map[string]*upDefinition{}
	start, decorators, guard, at := 0, -1, -1, 0
	workcount.Add(workcount.Rescan, len(src))
	for n, text := range strings.Split(src, "\n") {
		if len(text) <= upLongest { // a longer line is generated or minified
			trimmed := strings.TrimSpace(text)
			switch {
			case strings.HasPrefix(trimmed, "@"):
				if decorators < 0 || n-decorators >= upDecorators {
					decorators = n
				}
			case head.MatchString(text):
				if start, local = n, map[string]*upDefinition{}; decorators >= 0 {
					start = decorators
				}
				decorators = -1
			case trimmed != "":
				decorators = -1
			}
			for _, m := range upDefine.FindAllStringSubmatch(text, -1) {
				local[m[1]] = &upDefinition{text: m[2]}
			}
			if upGuard.MatchString(text) {
				guard = n
			}
		}
		for ; at < len(found) && line(found[at][0])-1 == n; at++ {
			if (len(routed) == 0 || routed[1] > found[at][0]) && (guard < start || n-guard > upWindow) {
				continue
			}
			from := found[at][1]
			arg := firstArgument(strings.TrimSpace(src[from:min(len(src), from+200)]))
			if strings.Contains(arg, "req.file") {
				continue // an import reading what was just sent
			}
			u.reads = append(u.reads, upPlace{
				file: file, line: n + 1, django: py && upFieldRead.MatchString(arg),
				folder: folder(local, arg),
			})
		}
	}
}

// urlOf is a mount's URL without a trailing slash or wildcard.
func urlOf(s string) string { return path.Clean("/" + strings.TrimSuffix(s, "*")) }

// firstArgument is the text up to the first comma or closing bracket that
// belongs to the call itself.
func firstArgument(s string) string {
	depth := 0
	for i, c := range s {
		switch c {
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			if depth == 0 {
				return s[:i]
			}
			depth--
		case ',':
			if depth == 0 {
				return s[:i]
			}
		}
	}
	return s
}

// upDefinition is what a name is set to, taken apart when first asked.
type upDefinition struct {
	text  string
	parts []upPart
	apart bool
}

// upPart is a name, or the path segments of a string literal.
type upPart struct {
	name     string
	segments []string
}

func (d *upDefinition) takeApart() []upPart {
	if !d.apart {
		d.parts, d.apart = partsOfPath(d.text), true
	}
	return d.parts
}

// partsOfPath returns the literals and names of an expression that can say
// where a path leads: not what a member is taken of, and not a function.
func partsOfPath(expr string) []upPart {
	workcount.Add(workcount.UseScan, len(expr))
	var out []upPart
	for _, m := range upToken.FindAllStringSubmatchIndex(expr, -1) {
		if m[2] >= 0 { // split once, and only the last segments kept
			var segments []string
			for _, segment := range strings.Split(expr[m[2]:m[3]], "/") {
				if segment != "" && segment != "." && segment != ".." {
					segments = append(segments, segment)
				}
			}
			out = append(out, upPart{segments: segments[max(0, len(segments)-upSegments):]})
			continue
		}
		if rest := expr[m[1]:]; !strings.HasPrefix(rest, ".") && !strings.HasPrefix(rest, "(") {
			out = append(out, upPart{name: expr[m[0]:m[1]]})
		}
	}
	return out
}

// definitions maps each name the text defines to what it is set to. A longer
// line is not read.
func definitions(text string) map[string]*upDefinition {
	defs := map[string]*upDefinition{}
	for _, line := range strings.Split(text, "\n") {
		if len(line) > upLongest {
			continue
		}
		for _, m := range upDefine.FindAllStringSubmatch(line, -1) {
			defs[m[1]] = &upDefinition{text: m[2]}
		}
	}
	return defs
}

// folderOf names the folder of an expression, putting in place what a name
// stands for, a few steps at most: the handler's own names first, then the
// file's.
func folderOf(local, file map[string]*upDefinition, expr string, followedInFile *int) upFolder {
	var f upFolder
	followed := map[string]bool{}
	left := upParts
	var walk func(parts []upPart, depth int)
	walk = func(parts []upPart, depth int) {
		for _, p := range parts {
			left -= 1 + len(p.segments)
			*followedInFile += 1 + len(p.segments)
			if left < 0 || *followedInFile > upFileParts {
				return
			}
			workcount.Add(workcount.NameLookup, 1)
			if p.name == "" {
				for _, segment := range p.segments {
					f.path, f.alias = append(f.path, segment), ""
				}
				if len(f.path) > 2*upSegments {
					f.path = f.path[len(f.path)-upSegments:]
				}
				continue
			}
			def := local[p.name]
			if def == nil {
				def = file[p.name]
			}
			before := len(f.path)
			if def != nil && !followed[p.name] && depth < 3 {
				followed[p.name] = true // each name once, so the walk stays short
				walk(def.takeApart(), depth+1)
			}
			if upSymbol.MatchString(p.name) {
				if len(f.path) == before {
					f.path = append(f.path, "$"+p.name)
				}
				f.alias = p.name
			}
		}
	}
	walk(partsOfPath(expr), 0)
	// A trailing literal that names a file is not part of the folder.
	if n := len(f.path); n > 1 && strings.Contains(strings.TrimPrefix(f.path[n-1], "."), ".") {
		f.path = f.path[:n-1]
	}
	if n := len(f.path); n > upSegments {
		f.path = f.path[n-upSegments:]
	}
	return f
}

// project is the nearest directory above file that holds a manifest.
func (u *openUploads) project(file string) string {
	for dir := path.Dir(file); ; dir = path.Dir(dir) {
		if u.roots[dir] || dir == "." || dir == "/" {
			return dir
		}
	}
}

func (u *openUploads) findings() []findings.Finding {
	projects := map[string]string{}
	project := func(file string) string {
		root, ok := projects[file]
		if !ok {
			root = u.project(file)
			projects[file] = root
		}
		return root
	}
	within := func(files []string) map[string]bool {
		roots := map[string]bool{}
		for _, f := range files {
			roots[project(f)] = true
		}
		return roots
	}
	debugOn, debugOff, storage := within(u.debugOn), within(u.debugOff), within(u.storage)
	index := u.index(project)
	var out []findings.Finding
	for _, m := range u.mounts {
		root := project(m.file)
		if m.django && (!debugOn[root] || debugOff[root] || storage[root]) {
			continue
		}
		i, found := index.first(root, m)
		if !found {
			continue
		}
		served := "is served to anyone by this static mount"
		if m.django {
			served = "is served to anyone while DEBUG is on"
		}
		out = append(out, findings.Finding{
			RuleID:     OpenUploadRuleID,
			Severity:   findings.SeverityMedium,
			Confidence: findings.ConfidenceMedium,
			Message:    "A folder of files " + served + ", while a download of the same project checks access before it reads that folder",
			Location:   findings.Location{FilePath: m.file, StartLine: m.line, EndLine: m.line},
			Metadata:   map[string]string{"cwe": "CWE-862", "download": fmt.Sprintf("%s:%d", u.reads[i].file, u.reads[i].line)},
		})
	}
	return out
}

// upKey is one way a read is found: as Django's media, by its whole path, by an
// end of its path, or by the constant it is.
type upKey struct{ root, by, path string }

type upIndex map[upKey]int

// index holds the first read found each way, so that a mount asks and does not
// search.
func (u *openUploads) index(project func(string) string) upIndex {
	index := upIndex{}
	for i, r := range u.reads {
		root := project(r.file)
		add := func(by, p string) {
			workcount.Add(workcount.NameLookup, 1)
			if _, ok := index[upKey{root, by, p}]; !ok {
				index[upKey{root, by, p}] = i
			}
		}
		if r.django {
			add("django", "")
		}
		segments := r.folder.path
		if len(segments) == 0 {
			continue
		}
		add("whole", strings.Join(segments, "/"))
		for s := range segments {
			add("end", strings.Join(segments[s:], "/"))
		}
		if r.folder.alias != "" {
			add("constant", r.folder.alias)
		}
	}
	return index
}

// first returns the first read of the folder a mount serves. Two folders are
// the same when one path ends in the other, or both are one upload constant.
func (x upIndex) first(root string, m upPlace) (int, bool) {
	best, found := 0, false
	ask := func(by, p string) {
		workcount.Add(workcount.NameLookup, 1)
		if i, ok := x[upKey{root, by, p}]; ok && (!found || i < best) {
			best, found = i, true
		}
	}
	segments := m.folder.path
	switch {
	case m.django:
		ask("django", "")
	case len(segments) > 0:
		ask("end", strings.Join(segments, "/"))
		for s := range segments {
			ask("whole", strings.Join(segments[s:], "/"))
		}
		if m.folder.alias != "" {
			ask("constant", m.folder.alias)
		}
	}
	return best, found
}
