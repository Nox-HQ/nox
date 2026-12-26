// Package pathjoin reports a file read from a path joined onto a base
// directory with a value the code does not confine (PATH-001, CWE-22).
//
// TAINT-004 reports path traversal when it traces a request value to a file
// call. The RealVuln development split showed what it misses: 52 CWE-22
// labels, most of them one shape -- a service method that receives a name
// (a template, an article, a document reference, a format) from a controller
// in another file, joins it onto a directory, and reads the result:
//
//	const templatePath = path.join(TEMPLATE_DIR, `${templateName}.md`);
//	return fs.readFileSync(templatePath, 'utf8');
//
// No request value reaches the read in the same flow, so a taint engine
// cannot see it. This reader states the read: a file read, stat or listing
// whose path is built -- inline or in the 20 lines above -- from a base and a
// value that is not a constant, with no containment check between the build
// and the read (startsWith on the resolved path, a basename, an allowlist, a
// pattern match). Writes are not reported: on the dev split they were
// overwhelmingly uploads stored under server-generated names (10 labels for
// 167 unlabelled). A value the server generated (a UUID, a timestamp) or
// stored itself (a record's filePath) is not reported, nor one from
// configuration or the environment.
package pathjoin

import (
	"context"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/nox-hq/nox/core/consteval"
	"github.com/nox-hq/nox/core/discovery"
	"github.com/nox-hq/nox/core/findings"
	"github.com/nox-hq/nox/core/lexctx"
	"github.com/nox-hq/nox/core/rules"
	"github.com/nox-hq/nox/core/source"
	"github.com/nox-hq/nox/core/srcfile"
)

// RuleID is PATH-001.
const RuleID = "PATH-001"

// Analyzer reports reads of joined paths.
type Analyzer struct{}

// NewAnalyzer constructs the analyzer.
func NewAnalyzer() *Analyzer { return &Analyzer{} }

// Rules returns the rule this analyzer can emit.
func (a *Analyzer) Rules() *rules.RuleSet {
	rs := rules.NewRuleSet()
	rs.Add(&rules.Rule{
		ID:      RuleID,
		Version: "1.0",
		Description: "File read from a path joined onto a base directory with a value that is not confined: a name, reference or format " +
			"is joined into the path and the file is read with no check that the result stays inside the directory, so `../` in the " +
			"value reads any file the process can (CWE-22)",
		Severity: findings.SeverityHigh,
		// Medium: the join and the missing check are read from the code;
		// where the value comes from is not.
		Confidence: findings.ConfidenceMedium,
		Tags:       []string{"path-traversal", "file-read", "cwe-22", "owasp-a01"},
		Remediation: "Confine the path before reading it: resolve the joined path and check that it starts with the resolved base " +
			"directory plus a separator (path.resolve + startsWith, Path.normalize().startsWith(base), os.path.realpath + commonpath, " +
			"filepath.Rel), or reduce the value to a basename, or map the name through an allowlist of known files.",
		References: []string{
			"https://cwe.mitre.org/data/definitions/22.html",
			"https://owasp.org/www-community/attacks/Path_Traversal",
		},
		Metadata: map[string]string{"cwe": "CWE-22"},
	})
	return rs
}

// ScanArtifacts reports reads of joined paths, in a project that serves
// requests. A command-line tool that reads a path built from its own
// arguments crosses no trust boundary: nox itself, warden and certbot gave 47
// such reads and no traversal.
func (a *Analyzer) ScanArtifacts(ctx context.Context, artifacts []discovery.Artifact) (*findings.FindingSet, error) {
	return a.ScanArtifactsInContext(ctx, artifacts, artifacts)
}

// ScanArtifactsInContext reports reads of joined paths, judged against the
// constants declared anywhere in tree. A constant declared in another file of
// the package is a constant this file cannot see, and the honest answer for it
// is undetermined rather than "not constant" — see consteval. The two differ
// in a scoped scan (--changed-since): the diff decides which files are
// reported on, but the constant naming a file is usually not one of them.
func (a *Analyzer) ScanArtifactsInContext(ctx context.Context, artifacts, tree []discovery.Artifact) (*findings.FindingSet, error) {
	fs := findings.NewFindingSet()
	if !ServesRequests(tree) {
		return fs, nil
	}
	var files srcfile.Reader
	defer files.Close()
	consts := crossFileConstants(tree, &files)
	for _, art := range artifacts {
		if err := ctx.Err(); err != nil {
			return fs, err
		}
		lang := lexctx.LangFromPath(art.Path)
		if langs[lang] == nil || skipped(art.Path, lang) {
			continue
		}
		content, err := files.Next(art.AbsPath)
		if err != nil || source.IsGenerated(content) {
			continue
		}
		for _, f := range ScanFile(art.Path, lang, content) {
			if pending, ok := f.Metadata["pending"]; ok && pending != "" {
				if allPendingConstant(consts, art.Path, pending) {
					continue
				}
			}
			fs.Add(f)
		}
	}
	return fs, nil
}

// fileConstants returns the names this file binds immutably, as a set, so
// ScanFile can ask the question once per file instead of once per piece.
// Go is answered by the AST; every other language by consteval's recognizer.
func fileConstants(lang lexctx.Lang, content []byte) map[string]bool {
	if !consteval.Supported(lang) {
		return nil
	}
	return consteval.ConstantBindingNames(lang, content)
}

// crossFileConstants collects, per directory, the names a file in that
// directory binds as constants: Go `const` declarations, and the immutable
// bindings of the other languages consteval answers for. A name is collected
// only when the file that declares it is in the tree; a name declared in a
// file the tree does not hold stays pending, and the finding stays reported.
func crossFileConstants(tree []discovery.Artifact, files *srcfile.Reader) map[string]map[string]bool {
	out := map[string]map[string]bool{}
	for _, art := range tree {
		lang := lexctx.LangFromPath(art.Path)
		if !consteval.Supported(lang) {
			continue
		}
		content, err := files.Next(art.AbsPath)
		if err != nil {
			continue
		}
		for name := range consteval.ConstantBindingNames(lang, content) {
			addConst(out, art.Path, name)
		}
	}
	return out
}

func addConst(out map[string]map[string]bool, path, name string) {
	dir := filepath.ToSlash(filepath.Dir(path))
	if out[dir] == nil {
		out[dir] = map[string]bool{}
	}
	out[dir][name] = true
}

// allPendingConstant reports whether every pending name in a finding's
// metadata resolves to a constant declared in the same directory as the
// finding's file. A pending name that does not resolve keeps the finding:
// "I could not tell" is not "it is a constant".
func allPendingConstant(consts map[string]map[string]bool, path, pending string) bool {
	dir := filepath.ToSlash(filepath.Dir(path))
	names := strings.Split(pending, ";")
	if len(names) == 0 {
		return false
	}
	for _, name := range names {
		if !consts[dir][name] {
			return false
		}
	}
	return true
}

// webManifest names a server framework in a dependency manifest.
var webManifest = regexp.MustCompile(`"(?:express|fastify|@nestjs/core|next|koa|@hapi/hapi|hono|@remix-run/node|nuxt|@sveltejs/kit)"\s*:|` +
	`(?im)^\s*["']?(?:flask|django|djangorestframework|fastapi|tornado|starlette|bottle|pyramid|aiohttp|sanic|quart|falcon)\b|` +
	`spring-boot-starter-web|spring-webmvc|spring-webflux|micronaut-http|jakarta\.servlet|javax\.servlet|quarkus-rest|quarkus-resteasy|` +
	`vaadin|jakarta\.ws\.rs|jersey|io\.javalin|ktor-server|gin-gonic/gin|labstack/echo|gofiber/fiber|go-chi/chi|gorilla/mux|` +
	`laravel/framework|symfony/http-kernel|slim/slim|^\s*gem\s+["'](?:rails|sinatra|hanami|grape)["']|Microsoft\.AspNetCore|Sdk\.Web`)

// webSource is a server in a project with no dependency manifest at all:
// Python's http.server, a Node http server, a bare servlet. A project with a
// manifest is judged by its manifest -- certbot's ACME challenge responder is
// a BaseHTTPRequestHandler, and certbot serves no one's files.
var webSource = regexp.MustCompile(`BaseHTTPRequestHandler|tornado\.web|http\.createServer\(|@WebServlet|extends HttpServlet`)

func manifestFile(path string) bool {
	base := strings.ToLower(path[strings.LastIndexAny(path, "/\\")+1:])
	switch {
	case base == "package.json", base == "pyproject.toml", base == "pipfile", base == "setup.py", base == "setup.cfg",
		base == "pom.xml", base == "build.gradle", base == "build.gradle.kts", base == "go.mod", base == "composer.json",
		base == "gemfile", strings.HasPrefix(base, "requirements") && strings.HasSuffix(base, ".txt"), strings.HasSuffix(base, ".csproj"):
		return true
	}
	return false
}

// ServesRequests reports whether the project serves requests: a manifest
// names a server framework, or -- with no manifest at all -- a source file
// declares a server. Example, test and vendored code is not the project.
func ServesRequests(artifacts []discovery.Artifact) bool {
	var sources []discovery.Artifact
	manifests := 0
	for _, art := range artifacts {
		if skipped(art.Path, lexctx.LangFromPath(art.Path)) {
			continue
		}
		if manifestFile(art.Path) {
			manifests++
			if b, err := os.ReadFile(art.AbsPath); err == nil && webManifest.Match(b) {
				return true
			}
			continue
		}
		if l := lexctx.LangFromPath(art.Path); l == lexctx.LangPython || l == lexctx.LangJavaScript || l == lexctx.LangJava {
			sources = append(sources, art)
		}
	}
	if manifests > 0 {
		return false
	}
	for _, art := range sources {
		if b, err := os.ReadFile(art.AbsPath); err == nil && webSource.Match(b) {
			return true
		}
	}
	return false
}

var operatorDirs = map[string]bool{
	"cmd": true, "scripts": true, "script": true, "tools": true, "bin": true, "examples": true, "example": true,
	"docs": true, "migrations": true, "seeds": true, "seed": true, "test": true, "tests": true, "testdata": true,
	"fixtures": true, "__tests__": true, "e2e": true, "site-packages": true, ".venv": true, "venv": true,
	"node_modules": true, "vendor": true, "third_party": true, "mocks": true, "mock": true,
	"frontend": true, "client": true, "ui": true, "browser": true, "build": true, "dist": true,
	"public": true, "static": true, "assets": true, "wwwroot": true, "bower_components": true,
}

// component is a front-end component file: .tsx, .jsx or .vue outside a
// server directory.
func component(path string) bool {
	p := strings.ToLower(strings.ReplaceAll(path, "\\", "/"))
	if !strings.HasSuffix(p, ".tsx") && !strings.HasSuffix(p, ".jsx") && !strings.HasSuffix(p, ".vue") {
		return false
	}
	for _, s := range strings.Split(p, "/") {
		switch s {
		case "api", "server", "routes", "controllers", "route", "handlers", "backend":
			return false
		}
	}
	return true
}

func skipped(path string, lang lexctx.Lang) bool {
	// upload.ClientSide reads any JS under lib/ as browser code; Next.js and
	// Express keep their server services in src/lib/, so only its .tsx/.jsx/
	// .vue outside server directories and the browser directories are skipped.
	if strings.HasSuffix(path, ".d.ts") || strings.HasSuffix(path, ".min.js") || source.IsTestPath(path) || component(path) {
		return true
	}
	segs := strings.Split(strings.ToLower(strings.ReplaceAll(path, "\\", "/")), "/")
	for _, s := range segs[:len(segs)-1] {
		if operatorDirs[s] || strings.HasSuffix(s, "-mocks") {
			return true
		}
	}
	base := segs[len(segs)-1]
	return base == "setup.py" || base == "conftest.py" || strings.HasPrefix(base, "gulpfile") || strings.HasPrefix(base, "gruntfile")
}

// langSpec is one language's reads and path builders.
type langSpec struct {
	// reads match a read, stat or listing call and end at its opening
	// parenthesis; the path is the first argument.
	reads *regexp.Regexp
	// receiverReads match a read made as a method of the path
	// (parcel_path.read_text()); group 1 is the receiver.
	receiverReads *regexp.Regexp
	// builder matches an expression that builds a path from pieces.
	builder *regexp.Regexp
}

var langs = map[lexctx.Lang]*langSpec{
	lexctx.LangJavaScript: {
		reads:   regexp.MustCompile(`(?:^|[^\w$.]|\b(?:fs|fsp|promises|fsPromises|fse)\.)(?:readFile|readFileSync|createReadStream|readdir|readdirSync|stat|statSync|lstat|lstatSync|access|accessSync|opendir)\s*\(|\b(?:res|reply|response)\.(?:sendFile|download)\s*\(`),
		builder: regexp.MustCompile(`\b(?:path\.)?(?:join|resolve)\s*\(|` + "`" + `[^` + "`" + `]*\$\{|\+`),
	},
	lexctx.LangPython: {
		reads:         regexp.MustCompile(`(?:^|[^\w.])(?:open|send_file|send_from_directory|FileResponse|io\.open|codecs\.open)\s*\(|\bos\.(?:listdir|scandir|stat)\s*\(`),
		receiverReads: regexp.MustCompile(`\b([A-Za-z_]\w*)\.(?:read_text|read_bytes|open|iterdir|stat)\s*\(`),
		builder:       regexp.MustCompile(`\bos\.path\.join\s*\(|\bPath\s*\(|\bf["'][^"'\n]*\{|["'][^"'\n]*\{\}[^"'\n]*["']\.format\(|\s/\s|\+`),
	},
	lexctx.LangJava:   javaSpec,
	lexctx.LangKotlin: javaSpec,
	lexctx.LangGo: {
		reads:   regexp.MustCompile(`\bos\.(?:ReadFile|Open|Stat|Lstat|ReadDir)\s*\(|\bhttp\.ServeFile\s*\(\s*\w+\s*,\s*\w+\s*,`),
		builder: regexp.MustCompile(`\b(?:filepath|path)\.Join\s*\(|\+|fmt\.Sprintf\s*\(`),
	},
	lexctx.LangCSharp: {
		reads:   regexp.MustCompile(`\bFile\.(?:ReadAllText|ReadAllBytes|ReadAllLines|OpenRead|Open|ReadLines|Exists)\s*\(|\bDirectory\.(?:GetFiles|EnumerateFiles)\s*\(|\bPhysicalFile\s*\(`),
		builder: regexp.MustCompile(`\bPath\.(?:Combine|Join)\s*\(|\$"[^"\n]*\{|\+`),
	},
	lexctx.LangPHP: {
		reads:   regexp.MustCompile(`(?:^|[^\w>])(?:file_get_contents|fopen|readfile|file|scandir|is_file|file_exists)\s*\(`),
		builder: regexp.MustCompile(`\.\s*\$|\$\w+\s*\.|"[^"\n]*\$`),
	},
	lexctx.LangRuby: {
		reads:   regexp.MustCompile(`\bFile\.(?:read|open|readlines|foreach|binread)\s*\(|\bsend_file\s*\(|\bDir\.(?:entries|glob|children)\s*\(`),
		builder: regexp.MustCompile(`\bFile\.join\s*\(|\bRails\.root\.join\s*\(|"[^"\n]*#\{|\+`),
	},
}

var javaSpec = &langSpec{
	reads: regexp.MustCompile(`\bFiles\.(?:readString|readAllBytes|readAllLines|newInputStream|newBufferedReader|readAttributes|list|walk|lines|size|exists)\s*\(|` +
		`\bnew\s+(?:java\.io\.)?(?:FileInputStream|FileReader|RandomAccessFile)\s*\(|\bnew\s+(?:FileSystemResource|UrlResource)\s*\(`),
	builder: regexp.MustCompile(`\b(?:Path\.of|Paths\.get)\s*\(|\.resolve\s*\(|\bnew\s+(?:java\.io\.)?File\s*\(|\+`),
}

// constPiece is a piece of a path that the code, not a caller, decides: a
// literal, a constant-style name, a base directory, configuration.
var constPiece = regexp.MustCompile(`^(?:[A-Z][A-Z0-9_]*|__dirname|__filename|process\.cwd\(\)|os\.tmpdir\(\)|tmpdir\(\)|` +
	`["'` + "`" + `][^"'` + "`" + `$#{]*["'` + "`" + `]|\d+|` +
	`(?:this|self)\.\w*(?:[Dd]ir|[Rr]oot|[Bb]ase|[Pp]ath|[Ff]older)\w*(?:\(\))?|` +
	`(?:[\w$]+\.)+\w*(?:[Dd]ir|[Rr]oot|[Bb]ase|[Pp]ath|[Ff]older)\w*(?:\(\))?|` +
	`(?:settings|config|cfg|conf|options|props|properties|env)\.[\w.]+(?:\(\))?|process\.env\.\w+.*|os\.environ.*|os\.getenv.*|System\.getenv.*|` +
	`app\.root_path|os\.path\.dirname\(.*\)|Path\(__file__\).*|path\.dirname\(.*\)|\w+\.getParent\(\)|\w+\.getParentFile\(\)|` +
	`\w*(?:[Dd]ir|DIR|[Rr]oot|ROOT|[Bb]ase|BASE|[Ff]older|FOLDER)\w*(?:\(\))?|` +
	`[\w.]*\b(?:workDir|tmpDir|tempDir|tmpdir|outDir|outputDir|uploadDir|storageDir|baseDir|rootDir)\w*(?:\(\))?|` +
	`Rails\.root|Dir\.pwd|__DIR__|\$_SERVER\[.DOCUMENT_ROOT.\]|AppContext\.BaseDirectory|Environment\.CurrentDirectory)$`)


// generatedPiece is a value the server made: a random or time-based name.
var generatedPiece = regexp.MustCompile(`(?i)date\.now|uuid|random|crypto\.|timestamp|now\(|nanoTime|currentTimeMillis|hex\(|secrets\.token|tempfile|mkdtemp|createTemp`)

// storedPiece is a path the application stored itself, on a record: the
// path field of a document or upload row, set when the server saved it.
var storedPiece = regexp.MustCompile(`^(?:[a-z]\w*\.)+(?:filePath|file_path|filepath|storagePath|storage_path|storedName|stored_name|storageKey|storage_key|diskPath|disk_path|savedPath|path)(?:\(\))?$|^(?:entry|dirent|f|file|child|p)\.name$`)

// confined is a containment check, a reduction to a basename, an allowlist or
// a pattern match on the value -- any of which bounds where the path can go.
var confined = regexp.MustCompile(`(?i)\.startsWith\s*\(|\.starts_with\s*\(|\.startswith\s*\(|is_relative_to|relative_to\(|commonpath|path\.relative\s*\(|filepath\.Rel\s*\(|` +
	`realpath|basename\s*\(|getFileName\s*\(|Path\.GetFileName|File\.basename|secure_filename|sanitiz|safe_?(?:join|path|name|file)|` +
	`isSafe|allow(?:ed|list)|whitelist|\.includes\s*\(|\.has\s*\(|\bin\s+(?:ALLOWED|VALID|\{)|containsKey\s*\(|\.contains\s*\(|` +
	`\.matches\s*\(|\.MatchString\s*\(|/[gimsuy]*\.test\s*\(|re\.(?:fullmatch|match)\s*\(|/\^\[|Pattern\.compile|preg_match|\.\.\W|validate\w*(?:Path|Name|File)|assert\w*(?:Path|Inside|Within)|` +
	`isInside|isWithin|within\w*\(|normalize\(\)\.startsWith|getCanonicalPath`)

// ScanFile returns the findings in one source file.
func ScanFile(path string, lang lexctx.Lang, content []byte) []findings.Finding {
	spec := langs[lang]
	if spec == nil || skipped(path, lang) {
		return nil
	}
	mask := lexctx.MaskNonCode(lang, content)
	text := string(content)
	// The constant set is computed once for the file: asking consteval per
	// piece would re-parse the file for every piece of every finding.
	consts := fileConstants(lang, content)
	seen := map[int]bool{}
	var out []findings.Finding
	report := func(at int, expr string, pieces []string, pending []string) {
		line := lexctx.LineForOffset(content, at)
		if seen[line] {
			return
		}
		seen[line] = true
		meta := map[string]string{"cwe": "CWE-22", "language": lang.String()}
		if len(pending) > 0 {
			meta["pending"] = strings.Join(pending, ";")
		}
		out = append(out, findings.Finding{
			RuleID:     RuleID,
			Severity:   findings.SeverityHigh,
			Confidence: findings.ConfidenceMedium,
			Message: "File read from a path joined with a value that is not confined: " + strings.Join(pieces, ", ") +
				" is joined into " + clip(expr, 60) + " and read with no check that the path stays inside its directory (CWE-22)",
			Location: findings.Location{FilePath: path, StartLine: line, EndLine: line},
			Metadata: meta,
		})
	}
	for _, m := range spec.reads.FindAllIndex(mask, -1) {
		open := m[1] - 1
		if mask[open] != '(' {
			if i := strings.IndexByte(string(mask[m[0]:m[1]]), '('); i >= 0 {
				open = m[0] + i
			}
		}
		end := matchClose(mask, open)
		if end < 0 {
			continue
		}
		args := splitTop(mask, text, open+1, end)
		if len(args) == 0 {
			continue
		}
		arg := strings.TrimSpace(args[0])
		if lang == lexctx.LangGo && strings.HasPrefix(string(mask[m[0]:m[1]]), "http.ServeFile") && len(args) > 2 {
			arg = strings.TrimSpace(args[2])
		}
		if pieces, expr, pending, ok := unconfined(spec, text, mask, m[0], arg, lang, consts); ok {
			report(m[0], expr, pieces, pending)
		}
	}
	if spec.receiverReads != nil {
		for _, m := range spec.receiverReads.FindAllSubmatchIndex(mask, -1) {
			name := text[m[2]:m[3]]
			if open := m[1] - 1; writeMode(text, mask, open) {
				continue // path.open(mode="wb"): a write, which this rule does not report
			}
			if pieces, expr, pending, ok := unconfined(spec, text, mask, m[0], name, lang, consts); ok {
				report(m[0], expr, pieces, pending)
			}
		}
	}
	return out
}

// unconfined decides one read's path argument: the expression that builds it
// (inline, or at the variable's binding in the 20 lines above), its pieces
// that a caller could decide, and whether anything confines them before the
// read. A piece that is a constant in this file is dropped here; a piece
// that is a constant only in another file of the package is pending, and
// ScanArtifactsInContext drops the finding when the tree proves it.
func unconfined(spec *langSpec, text string, mask []byte, at int, arg string, lang lexctx.Lang, consts map[string]bool) (pieces []string, expr string, pending []string, ok bool) {
	expr, from := arg, at
	if ident.MatchString(arg) {
		if constPiece.MatchString(arg) {
			return nil, "", nil, false
		}
		b, off := binding(text, mask, at, strings.TrimPrefix(arg, "$"))
		if b == "" {
			return nil, "", nil, false
		}
		expr, from = b, off
	}
	if !spec.builder.MatchString(expr) {
		return nil, "", nil, false
	}
	if singleArgumentBuild(expr) {
		return nil, "", nil, false // Paths.get(x): nothing is joined onto a base
	}
	pieces, pending = variablePieces(expr, consts)
	pieces = injectedConfig(text, pieces)
	for _, p := range pieces {
		if generatedPiece.MatchString(p) {
			return nil, "", nil, false
		}
	}
	// No pieces, or only stored paths, leaves nothing a caller decides.
	allStored := true
	for _, p := range pieces {
		if !storedPiece.MatchString(p) {
			allStored = false
		}
	}
	if allStored {
		return nil, "", nil, false
	}
	lineEnd := strings.IndexByte(text[at:], '\n')
	if lineEnd < 0 {
		lineEnd = len(text) - at
	}
	// The check may precede the build (an allowlist test on the name), so
	// the window opens ten lines above it.
	window := text[linesAbove(text, from, 10) : at+lineEnd]
	// A listing usually opens the loop that reads its entries, further up the
	// function than a check on the name, so it gets a wider window -- and it
	// counts only for a piece that iterates over it.
	if confined.MatchString(window) || fromListing(text[linesAbove(text, from, 40):at+lineEnd], pieces) {
		return nil, "", nil, false
	}
	return pieces, expr, pending, true
}

// singleArgumentBuild reports whether expr is only a path call with one
// argument (Paths.get(p), Path(p), new File(p)): a value used as the whole
// path, not joined onto a base -- a taint flow's question, not this rule's.
func singleArgumentBuild(expr string) bool {
	loc := callArgs.FindStringIndex(expr)
	if len(loc) < 2 || !qualifier.MatchString(expr[:loc[0]]) {
		return false // anyio.Path(p), pathlib.Path(p): a module may qualify the call
	}
	end := closeIn(expr, loc[1]-1)
	return end == len(expr)-1 && len(splitPlain(expr[loc[1]:end])) == 1
}

// injectedConfig drops pieces that name a field the framework fills from
// configuration: @Value("${...}"), @ConfigProperty, @Property.
func injectedConfig(text string, pieces []string) []string {
	if !strings.Contains(text, "@Value") && !strings.Contains(text, "@ConfigProperty") && !strings.Contains(text, "@Property") {
		return pieces
	}
	var out []string
	for _, p := range pieces {
		name := strings.TrimPrefix(strings.TrimSuffix(p, "()"), "this.")
		if ident.MatchString(name) && regexp.MustCompile(`@(?:Value|ConfigProperty|Property)\s*\([^)]*\)\s*(?:(?:private|protected|public|final|static|lateinit|var|val)\s+)*(?:[\w<>\[\].?]+\s+)?`+srcfile.Quote(name)+`\b`).MatchString(text) {
			continue
		}
		out = append(out, p)
	}
	return out
}

// listed is a directory listing: a name read from the directory it is
// joined back onto cannot hold a separator or "..".
var listed = regexp.MustCompile(`\b(?:readdirSync|readdir|opendir|listdir|scandir|iterdir|ReadDir|GetFiles|EnumerateFiles)\s*\(|\bFiles\.(?:list|walk|newDirectoryStream)\s*\(|\bDir\.(?:entries|children|glob)\b`)

// listingResult is a name bound to a directory listing.
var listingResult = regexp.MustCompile(`([A-Za-z_$][\w$]*)\s*(?::[^=\n]+)?=\s*(?:await\s+)?[^;=]{0,80}?(?:` + listed.String() + `)`)

// fromListing reports whether every piece iterates over a directory listing
// in the window: for (const f of entries), entries.forEach((f) =>, for f in
// os.listdir(d). A name read from the directory it is joined back onto holds
// no separator or "..".
func fromListing(window string, pieces []string) bool {
	if !listed.MatchString(window) {
		return false
	}
	sources := []string{`(?:` + listed.String() + `)`}
	for _, m := range listingResult.FindAllStringSubmatch(window, -1) {
		sources = append(sources, srcfile.Quote(m[1])+`\b`)
	}
	over := strings.Join(sources, "|")
	for _, p := range pieces {
		root := srcfile.Quote(leadName.FindString(strings.TrimPrefix(p, "$")))
		if root == "" {
			return false
		}
		loop := regexp.MustCompile(`\bfor\s*\(?\s*(?:const|let|var|final\s+\w+|[\w<>]+)?\s*` + root + `\s+(?:of|in|:)\s+[^\n]*?(?:` + over + `)|` +
			`(?:` + over + `)[^\n]{0,40}?\.\s*(?:forEach|map|reduce|filter|flatMap|some|every)\s*\(\s*(?:async\s*)?\(?\s*(?:[\w$]+\s*,\s*)?` + root + `\b`)
		if !loop.MatchString(window) {
			return false
		}
	}
	return true
}

var leadName = regexp.MustCompile(`^[A-Za-z_$][\w$]*`)

// writeMode reports whether the call whose parenthesis opens at open is given
// a write or append mode: open("w"), open(mode="ab").
func writeMode(text string, mask []byte, open int) bool {
	end := matchClose(mask, open)
	if end < 0 {
		return false
	}
	return openForWrite.MatchString(text[open:end])
}

var openForWrite = regexp.MustCompile(`["'][wax]\+?b?["']|mode\s*=\s*["'][wax]`)

// qualifier is a module that qualifies a path call (anyio.Path, os.path.join,
// java.nio.file.Paths.get) -- not a receiver: root.resolve(ref) joins ref
// onto root, so it is a join with one argument.
var qualifier = regexp.MustCompile(`^(?:(?:path|os\.path|posixpath|ntpath|filepath|anyio|pathlib|java\.nio\.file|java\.io|io)\.)?$`)

var ident = regexp.MustCompile(`^\$?[A-Za-z_]\w*$`)

// binding is the expression last assigned to name in the 20 lines before at,
// and the offset where that assignment starts.
func binding(text string, mask []byte, at int, name string) (expr string, offset int) {
	start := at
	for i := 0; i < 20 && start > 0; i++ {
		start = strings.LastIndexByte(text[:start], '\n')
		if start < 0 {
			start = 0
		}
	}
	assign := regexp.MustCompile(`(?:^|[^\w$.])\$?` + srcfile.Quote(name) + `\s*(?::\s*[\w<>\[\]?.]+\s*)?(?::=|=)(?:[^=>]|$)`)
	window := string(mask[start:at])
	locs := assign.FindAllStringIndex(window, -1)
	if len(locs) == 0 {
		return "", 0
	}
	off := start + locs[len(locs)-1][1] - 1
	if text[off] != '=' {
		off = start + locs[len(locs)-1][1]
	}
	rest := text[off:at]
	if i := strings.IndexByte(rest, '='); i >= 0 && i < 3 {
		rest = rest[i+1:]
	}
	end := statementEnd(rest)
	return strings.TrimSpace(rest[:end]), start + locs[len(locs)-1][0]
}

// statementEnd is where the assignment's expression ends: a semicolon or a
// newline outside brackets.
func statementEnd(s string) int {
	depth := 0
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			depth--
		case ';':
			if depth <= 0 {
				return i
			}
		case '\n':
			if depth <= 0 {
				return i
			}
		}
	}
	return len(s)
}

// linesAbove is the offset of the start of the line n lines above at.
func linesAbove(text string, at, n int) int {
	start := at
	for i := 0; i <= n; i++ {
		j := strings.LastIndexByte(text[:start], '\n')
		if j < 0 {
			return 0
		}
		start = j
	}
	return start + 1
}

var (
	interp     = regexp.MustCompile(`\$\{([^}]*)\}|#\{([^}]*)\}|\{([A-Za-z_][^{}:]*)\}`)
	callArgs   = regexp.MustCompile(`(?:\bjoin|\bresolve|\bPath\.of|\bPaths\.get|\bPath|\bnew\s+(?:java\.io\.)?File|\bCombine|\bJoin|\bformat|\bSprintf)\s*\(`)
	concatOps  = regexp.MustCompile(`\s*(?:\+|\s/\s)\s*`)
	phpVar     = regexp.MustCompile(`\$[A-Za-z_][\w\[\]'"\->]*`)
	pieceClean = regexp.MustCompile(`^[\s(]+|[\s)]+$`)
)

// variablePieces are the parts of a path expression that the code does not
// decide: interpolations, path-builder arguments and concatenation operands
// that are not constants or base directories.
func variablePieces(expr string, consts map[string]bool) (pieces []string, pending []string) {
	var raw []string
	for _, m := range interp.FindAllStringSubmatch(expr, -1) {
		for _, g := range m[1:] {
			if g != "" {
				raw = append(raw, g)
			}
		}
	}
	for _, loc := range callArgs.FindAllStringIndex(expr, -1) {
		open := loc[1] - 1
		end := closeIn(expr, open)
		if end < 0 {
			continue
		}
		raw = append(raw, splitPlain(expr[open+1:end])...)
	}
	if !strings.ContainsAny(expr, "(`{") || strings.Contains(expr, "+") {
		raw = append(raw, concatOps.Split(stripStrings(expr), -1)...)
	}
	if strings.Contains(expr, "$") && !strings.Contains(expr, "${") {
		raw = append(raw, phpVar.FindAllString(expr, -1)...)
	}
	var split []string
	for _, p := range raw {
		split = append(split, concatOps.Split(stripStrings(p), -1)...)
	}
	seen := map[string]bool{}
	var out []string
	var pend []string
	for _, p := range split {
		p = strings.TrimSpace(p)
		deref := strings.HasPrefix(p, "*")
		p = strings.TrimPrefix(p, "*")
		p = strings.TrimSuffix(strings.TrimSuffix(p, ".trim()"), ".strip()")
		p = trimOuterParens(p)
		if p == "" || seen[p] || constPiece.MatchString(p) || strings.ContainsAny(p, "`") || callArgs.MatchString(p) ||
			strings.HasPrefix(p, "\"") || strings.HasPrefix(p, "'") || strings.HasPrefix(p, "f\"") || strings.HasPrefix(p, "f'") {
			continue
		}
		if !leadIdent.MatchString(p) {
			continue
		}
		// Only a bare (non-dereferenced) identifier can resolve to a
		// constant in this file or another file of the package. Selectors,
		// calls, and pointer dereferences (*flagName) are never constants.
		isBare := !deref && ident.MatchString(p)
		if isBare && consts[p] {
			continue
		}
		seen[p] = true
		out = append(out, p)
		if isBare {
			pend = append(pend, p)
		}
	}
	return out, pend
}

var leadIdent = regexp.MustCompile(`^\$?[A-Za-z_][\w$]*(?:\.[A-Za-z_][\w$]*|\[[^\]]*\]|\(\)|->\w+|\([^)]*\))*$`)

// trimOuterParens strips the parentheses a split left around a piece
// (`(name)` from a parenthesised argument), but only when they are extras:
// a piece that ends in a call (`req.URL.Query().Get("file")`) keeps its
// closing paren, because stripping it would leave the call unbalanced
// and the piece unrecognisable.
func trimOuterParens(p string) string {
	for strings.HasPrefix(p, "(") && strings.HasSuffix(p, ")") {
		// Count parens outside strings: a leading ( and trailing ) are
		// extras only when the piece inside them is balanced.
		inner := p[1 : len(p)-1]
		if strings.Count(inner, "(") == strings.Count(inner, ")") {
			p = inner
			continue
		}
		break
	}
	return p
}

// stripStrings removes string literals, so a concatenation splits on its own
// operators and not on a "/" inside a literal.
func stripStrings(s string) string {
	var b strings.Builder
	var q byte
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case q != 0:
			switch c {
			case '\\':
				i++
			case q:
				q = 0
				b.WriteString(`""`)
			}
		case c == '"' || c == '\'' || c == '`':
			q = c
		default:
			b.WriteByte(c)
		}
	}
	return b.String()
}

func closeIn(s string, open int) int {
	depth := 0
	var q byte
	for i := open; i < len(s); i++ {
		c := s[i]
		if q != 0 {
			switch c {
			case '\\':
				i++
			case q:
				q = 0
			}
			continue
		}
		switch c {
		case '"', '\'', '`':
			q = c
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			depth--
			if depth == 0 {
				return i
			}
		}
	}
	return -1
}

func splitPlain(s string) []string {
	var out []string
	depth, start := 0, 0
	var q byte
	for i := 0; i < len(s); i++ {
		c := s[i]
		if q != 0 {
			switch c {
			case '\\':
				i++
			case q:
				q = 0
			}
			continue
		}
		switch c {
		case '"', '\'', '`':
			q = c
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			depth--
		case ',':
			if depth == 0 {
				out = append(out, s[start:i])
				start = i + 1
			}
		}
	}
	return append(out, s[start:])
}

func matchClose(mask []byte, open int) int {
	depth := 0
	for i := open; i < len(mask) && i < open+4000; i++ {
		switch mask[i] {
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			depth--
			if depth == 0 {
				return i
			}
		}
	}
	return -1
}

func splitTop(mask []byte, text string, from, to int) []string {
	var out []string
	depth, start := 0, from
	for i := from; i < to; i++ {
		switch mask[i] {
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			depth--
		case ',':
			if depth == 0 {
				out = append(out, text[start:i])
				start = i + 1
			}
		}
	}
	if s := text[start:to]; strings.TrimSpace(s) != "" {
		out = append(out, s)
	}
	return out
}

func clip(s string, n int) string {
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > n {
		return s[:n] + "..."
	}
	return s
}
