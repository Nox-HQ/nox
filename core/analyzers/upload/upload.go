// Package upload reports unrestricted file upload (CWE-434) in Python,
// JavaScript/TypeScript and Java.
//
// THE PROPOSITION. UPLOAD-001 claims:
//
//	Inside one function, a file the client uploaded -- or bytes read from it,
//	or the raw request body -- is written to the server's filesystem, and
//	nothing in that function checks the file's type: not its extension, not
//	its MIME/content type, not its magic bytes, not an allowlist.
//
// A file that lands on disk under a name or type the client chose can be a
// script, a server-side template, an HTML page or an archive; served from the
// web root, or later opened by the application, it becomes code execution or
// stored XSS.
//
// WHAT COUNTS AS AN UPLOAD. A name bound in the function to one of:
//
//	Python: request.files[...] / .get / .getlist, request.FILES likewise, a
//	        loop over them, a parameter annotated UploadFile (or a list of
//	        it), `await request.body()`, request.body / request.data /
//	        request.get_data(), and a Django form built with request.FILES
//	        (its .save( is then the write).
//	JS/TS:  req.file, req.files (direct, or bound), formData.get(...) used as
//	        a File, a NestJS @UploadedFile() parameter, and a value of
//	        req.body decoded from base64 into a Buffer.
//	Java:   a MultipartFile (or array/list of it) parameter, Micronaut's
//	        CompletedFileUpload and StreamingFileUpload, a Part bound from
//	        request.getPart(s).
//
// Names derived from an upload are uploads too: `y = x.read()`,
// `await x.arrayBuffer()`, `Buffer.from(await x.arrayBuffer())`,
// `x.getBytes()`, `x.getInputStream()`, `x.buffer`, `x.stream()`, `x.file`,
// `x.chunks()`, and plain re-assignment. Metadata of the upload (its name,
// content type, size) is not the upload.
//
// WHAT COUNTS AS A WRITE (reported at the write line). A save/transferTo/mv/
// write called on the upload; a storage `.save(name, x)` taking the upload as
// an argument; Files.copy/Files.write, FileOutputStream and the commons-io
// copy helpers; fs.writeFile and friends, stream pipes into
// createWriteStream; write_bytes, a file opened for writing, shutil
// .copyfileobj; and a Django form bound to request.FILES calling .save(.
//
// WHAT IS NOT REPORTED. A function that checks the type anywhere in its body:
// an allowlist (ALLOWED_EXTENSIONS, allowedTypes, a set of MIME strings), an
// endswith/endsWith on the name, an extension taken from splitext/extname and
// compared, a content type or mimetype compared, magic-byte sniffing (imghdr,
// magic, filetype, file-type), multer's fileFilter, Django's
// FileExtensionValidator, a clean_<field> method, or a validate_file/isImage
// helper. A MIME string is a check only where something is compared against
// it: a fallback content type (`.orElse("application/octet-stream")`, `or`,
// `||`, `??`) or a declared one (`mimetype=`) checks nothing. A write whose
// receiver or argument is not an upload (a model's .save(), a repository's
// .save(entity), PIL's image.save(buffer)). Client
// code (static/, public/, assets/, wwwroot/, vendored lib/ and vendor/,
// *.min.js, React/Vue components outside api/server/routes/controllers), test
// paths and generated files.
package upload

import (
	"context"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/nox-hq/nox/core/discovery"
	"github.com/nox-hq/nox/core/findings"
	"github.com/nox-hq/nox/core/lexctx"
	"github.com/nox-hq/nox/core/rules"
	"github.com/nox-hq/nox/core/source"
	"github.com/nox-hq/nox/core/srcfile"
)

// RuleID is UPLOAD-001.
const RuleID = "UPLOAD-001"

// Analyzer reports uploaded files written to disk with no type check.
type Analyzer struct{}

// NewAnalyzer constructs the analyzer.
func NewAnalyzer() *Analyzer { return &Analyzer{} }

// Rules returns the rule this analyzer can emit, for the rule catalogue.
func (a *Analyzer) Rules() *rules.RuleSet {
	rs := rules.NewRuleSet()
	rs.Add(&rules.Rule{
		ID:          RuleID,
		Version:     "1.0",
		Description: "Unrestricted file upload: an uploaded file (or bytes read from it, or the raw request body) is written to the server's filesystem and nothing in the function checks its type by extension, content type, magic bytes or an allowlist (CWE-434)",
		Severity:    findings.SeverityMedium,
		// Medium: the upload, the write and the absence of a check are read
		// from one function; a check made by the caller, a filter, a proxy or
		// a validator declared elsewhere is not visible.
		Confidence: findings.ConfidenceMedium,
		Tags:       []string{"file-upload", "cwe-434", "owasp-a04"},
		Remediation: "Check the extension AND the content against an allowlist before writing: compare the lower-cased extension to a fixed set " +
			"(`ALLOWED_EXTENSIONS`), then confirm the bytes are that type by magic number (`python-magic`, `file-type`, Tika, `ImageIO.read`). " +
			"Store the file under a server-generated name (a UUID plus the allowed extension) in a directory outside the web root, " +
			"cap its size, and never serve it back with the content type the client declared.",
		References: []string{
			"https://cwe.mitre.org/data/definitions/434.html",
			"https://cheatsheetseries.owasp.org/cheatsheets/File_Upload_Cheat_Sheet.html",
		},
		Metadata: map[string]string{"cwe": "CWE-434"},
	})
	return rs
}

var jsExts = map[string]bool{".js": true, ".mjs": true, ".cjs": true, ".jsx": true, ".ts": true, ".mts": true, ".cts": true, ".tsx": true}

// ScanArtifacts reports uploads written without a type check.
func (a *Analyzer) ScanArtifacts(ctx context.Context, artifacts []discovery.Artifact) (*findings.FindingSet, error) {
	fs := findings.NewFindingSet()
	var files srcfile.Reader
	defer files.Close()
	for _, art := range artifacts {
		if err := ctx.Err(); err != nil {
			return fs, err
		}
		ext := strings.ToLower(filepath.Ext(art.Path))
		var lang lexctx.Lang
		switch {
		case jsExts[ext] && !strings.HasSuffix(art.Path, ".d.ts"):
			lang = lexctx.LangJavaScript
		case ext == ".py":
			lang = lexctx.LangPython
		case ext == ".java":
			lang = lexctx.LangJava
		default:
			continue
		}
		if source.IsTestPath(art.Path) || clientSide(art.Path, lang) {
			continue
		}
		content, err := files.Next(art.AbsPath)
		if err != nil || source.IsGenerated(content) {
			continue
		}
		for _, f := range ScanFile(art.Path, lang, content) {
			fs.Add(f)
		}
	}
	return fs, nil
}

// clientSide reports whether a path is browser code or vendored code, where
// an upload is made, not received.
func clientSide(path string, lang lexctx.Lang) bool {
	p := strings.ToLower(strings.ReplaceAll(path, "\\", "/"))
	if strings.HasSuffix(p, ".min.js") {
		return true
	}
	segs := strings.Split(p, "/")
	dirs := segs[:len(segs)-1]
	serverDir := false
	for _, s := range dirs {
		switch s {
		case "static", "public", "assets", "wwwroot", "vendor", "vendors", "node_modules", "third_party", "bower_components":
			return true
		case "lib":
			if lang == lexctx.LangJavaScript {
				return true
			}
		case "api", "server", "routes", "controllers", "route", "handlers", "backend":
			serverDir = true
		}
	}
	ext := filepath.Ext(p)
	return (ext == ".tsx" || ext == ".jsx" || ext == ".vue") && !serverDir
}

// mayUpload is a cheap prefilter: a file with no upload source cannot match.
var mayUpload = regexp.MustCompile(`files|FILES|\.file\b|UploadFile|request\.(?:body|data|get_data)|MultipartFile|CompletedFileUpload|StreamingFileUpload|getPart|formData|[fF]orm\.get|UploadedFile|Multer|req\.body|\.formData\(|\}\s*=\s*(?:req|request)\b`)

// ScanFile returns the findings in one source file.
func ScanFile(path string, lang lexctx.Lang, content []byte) []findings.Finding {
	if clientSide(path, lang) || !mayUpload.Match(content) {
		return nil
	}
	v := newView(lang, content)
	var regions []region
	switch lang {
	case lexctx.LangPython:
		regions = pyRegions(v)
	case lexctx.LangJavaScript:
		regions = jsRegions(v)
	case lexctx.LangJava:
		regions = javaRegions(v)
	}
	fileLevel := fileLevelCheck.MatchString(v.text)
	var offs []int
	for _, r := range outermost(regions) {
		offs = append(offs, analyze(v, r, fileLevel)...)
	}
	sort.Ints(offs)
	var out []findings.Finding
	seen := map[int]bool{}
	for _, at := range offs {
		line := lexctx.LineForOffset(content, at)
		if seen[line] {
			continue
		}
		seen[line] = true
		out = append(out, findings.Finding{
			RuleID:     RuleID,
			Severity:   findings.SeverityMedium,
			Confidence: findings.ConfidenceMedium,
			Message:    "Unrestricted file upload: an uploaded file is written to the server's filesystem and nothing in this function checks its type (CWE-434)",
			Location:   findings.Location{FilePath: path, StartLine: line, EndLine: line},
			Metadata:   map[string]string{"cwe": "CWE-434", "language": lang.String()},
		})
	}
	return out
}

// view is one file two ways, offsets kept: code has strings and comments
// blanked (for structure), text has only comments blanked (for what a string
// carries: a mode "wb", a MIME type, an extension regex).
type view struct {
	lang lexctx.Lang
	code string
	text string
}

func newView(lang lexctx.Lang, content []byte) view {
	code := []byte(string(content))
	text := []byte(string(content))
	for _, r := range lexctx.Classify(lang, content) {
		if r.Kind == lexctx.KindCode {
			continue
		}
		for i := r.Start; i < r.End && i < len(code); i++ {
			if code[i] == '\n' {
				continue
			}
			code[i] = ' '
			if r.Kind == lexctx.KindComment {
				text[i] = ' '
			}
		}
	}
	return view{lang: lang, code: string(code), text: string(text)}
}

// region is one function: the header (so parameters are seen) and the body.
type region struct{ start, end int }

// outermost drops each region nested inside another: a callback inside a
// route handler is part of the handler.
func outermost(rs []region) []region {
	sort.Slice(rs, func(i, j int) bool {
		if rs[i].start != rs[j].start {
			return rs[i].start < rs[j].start
		}
		return rs[i].end > rs[j].end
	})
	var out []region
	last := -1
	for _, r := range rs {
		if r.start < last {
			continue
		}
		out = append(out, r)
		last = r.end
	}
	return out
}

// matchClose returns the index of the bracket closing the one at open.
func matchClose(s string, open int, o, c byte) int {
	depth := 0
	for i := open; i < len(s); i++ {
		switch s[i] {
		case o:
			depth++
		case c:
			depth--
			if depth == 0 {
				return i
			}
		}
	}
	return -1
}

// ClientSide reports whether a path is browser or vendored code, where a
// password is typed, not received. Other analyzers share it so that one path
// is not server code to one rule and browser code to another.
func ClientSide(path string, lang lexctx.Lang) bool { return clientSide(path, lang) }
