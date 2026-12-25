package upload

import (
	"regexp"
	"sort"
	"strings"

	"github.com/nox-hq/nox/core/lexctx"
	"github.com/nox-hq/nox/core/srcfile"
)

func (f *fn) seed() {
	switch f.lang {
	case lexctx.LangPython:
		f.seedPython()
	case lexctx.LangJavaScript:
		f.seedJS()
	case lexctx.LangJava:
		f.seedJava()
	}
}

func (f *fn) assigns() []assign {
	switch f.lang {
	case lexctx.LangPython:
		return f.pyAssigns()
	case lexctx.LangJavaScript:
		return f.jsAssigns()
	case lexctx.LangJava:
		return f.javaAssigns()
	}
	return nil
}

func (f *fn) sinks() []int {
	switch f.lang {
	case lexctx.LangPython:
		return f.pySinks()
	case lexctx.LangJavaScript:
		return f.jsSinks()
	case lexctx.LangJava:
		return f.javaSinks()
	}
	return nil
}

// The checks. A function that does any of these has looked at what it is
// about to write; UPLOAD-001 claims nothing did.
var (
	// An allowlist by name: ALLOWED_EXTENSIONS, allowed_ext, allowedTypes,
	// ALLOWED_MIME_TYPES, extension_whitelist.
	allowlistRe = regexp.MustCompile(`(?i)\b(?:allowed|allow|whitelist|permitted|accepted|valid|supported|safe|approved)\w*(?:ext|extension|type|mime|format)s?\b|\b\w*(?:ext|extension|type|mime|format)s?_?(?:allowlist|whitelist|allowed|whitelisted)\b|\ballow_?list\b|\bwhite_?list\b|\bALLOWED_\w+`)
	// A set of MIME strings. Only the types an upload is checked against:
	// "application/json" and "text/html" are what a response declares.
	mimeLiteralRe = regexp.MustCompile(`data:(?:image|video|audio|application)/[\w.+-]+|['"](?:image/[\w.+*-]+|video/[\w.+*-]+|audio/[\w.+*-]+|application/(?:pdf|zip|octet-stream|msword|x-[\w-]+|vnd\.[\w.+-]+)|text/(?:plain|csv))['"]`)
	endsWithRe    = regexp.MustCompile(`\.\s*(?:endswith|endsWith)\s*\(`)
	// Magic-byte sniffing, image decoding, and framework validators.
	sniffRe = regexp.MustCompile(`\b(?:imghdr|magic|filetype|puremagic|fileTypeFrom\w*|file-type|Tika|guessContentType|probeContentType|FileExtensionValidator|validate_image_file_extension|fileFilter|isImage\w*|is_image\w*|FileType)\b|\bImageIO\s*\.\s*read\b|\.\s*verify\s*\(\s*\)|\bMediaType\s*\.\s*(?:IMAGE|APPLICATION_PDF)\w*`)
	// A validation helper called in the function.
	helperRe = regexp.MustCompile(`(?i)\b(?:clean_\w+|validate_?(?:file|upload|image|extension|type|mime)\w*|is_?(?:allowed|valid_?file|valid_?ext|valid_?type|valid_?upload|valid_?image)\w*|allowed_?file\w*|check_?file_?type\w*|file_?allowed\w*|\w*file_?filter\w*|verify_?(?:file|upload|image)\w*)\b`)
	// An extension regex: /\.(png|jpe?g)$/i.
	extLiteralRe = regexp.MustCompile(`\\\.\(?\s*(?:jpe?g|png|gif|pdf|docx?|txt|csv|webp|zip|svg)\b`)

	extFromRe = regexp.MustCompile(`([A-Za-z_$][\w$]*)\s*=[^=][^\n;]*?(?:splitext|extname|getExtension|getFilenameExtension|\.suffix\b|rsplit\s*\(\s*['"]\.|lastIndexOf\s*\(\s*['"]\.)`)
	// An extension taken and compared on the spot.
	extInlineRe = regexp.MustCompile(`(?:splitext|extname|getExtension|getFilenameExtension|rsplit|\.suffix\b|lastIndexOf)[^\n]*?(?:\bin\b|===?|!==?|!=|\.equals|\.equalsIgnoreCase|\.includes|\.has\b|\.contains)|\.\s*(?:includes|has|contains|indexOf|test)\s*\(\s*[^)\n]*(?:extname|splitext|getExtension|rsplit)`)

	// fileLevelCheck: validation declared once for the file, outside the
	// function that writes: a Django form's clean_<field>, a validator list,
	// multer's fileFilter.
	fileLevelCheck = regexp.MustCompile(`\bdef\s+clean_\w+|\bfileFilter\b|FileExtensionValidator|validate_image_file_extension|\bvalidators\s*=`)
)

// mimeAsValue is what precedes a MIME literal, on its line, when the literal
// is a value and not something the upload is checked against: a fallback
// (`.orElse(`, `requireNonNullElse(`, `getOrDefault(k, `, `.get(k, `, `||`,
// `??`, `or`) or a declared type
// (`mimetype=`, `contentType:`, `setContentType(`).
var mimeAsValue = regexp.MustCompile(`(?i)(?:\b(?:orElse|orElseGet|getOrDefault|or_else|requireNonNullElse|defaultIfBlank|defaultIfEmpty|defaultString|firstNonNull|coalesce)\s*\(` + mimeArgs + `|\bget\s*\(` + mimeArgs + `,|\|\||\?\?|\bor\b|\b(?:content_?type|mime_?type|type)\s*[:=]|\bsetContentType\s*\()\s*$`)

// mimeArgs is the arguments before the literal, one level of calls allowed:
// requireNonNullElse(file.getContentType(), "application/octet-stream").
const mimeArgs = `[^()\n]*(?:\([^()\n]*\)[^()\n]*)*`

// mimeChecked reports whether a MIME literal appears anywhere but as a value:
// in a set, a comparison, a startswith. A fallback content type is not a check.
func mimeChecked(text string) bool {
	for _, m := range mimeLiteralRe.FindAllStringIndex(text, -1) {
		ls := strings.LastIndexByte(text[:m[0]], '\n') + 1
		if !mimeAsValue.MatchString(text[ls:m[0]]) {
			return true
		}
	}
	return false
}

const ctWords = `(?:content_?type|getContentType\s*\(\s*\)|mime_?type|\bmime\b`

// hasCheck reports whether the function checks the type of what it writes.
func (f *fn) hasCheck() bool {
	t := f.text
	for _, re := range []*regexp.Regexp{allowlistRe, endsWithRe, sniffRe, helperRe, extLiteralRe, extInlineRe} {
		if re.MatchString(t) {
			return true
		}
	}
	if mimeChecked(t) {
		return true
	}
	for _, m := range extFromRe.FindAllStringSubmatch(t, -1) {
		if extCompared(t, m[1]) {
			return true
		}
	}
	return contentTypeCompared(t, f.names)
}

// extCompared reports whether the extension held in v is compared or looked
// up in a set.
func extCompared(text, v string) bool {
	q := srcfile.Quote(v)
	re := regexp.MustCompile(`\b` + q + `\b(?:\s*\.\s*\w+\s*\(\s*\))*\s*(?:not\s+in\b|\bin\b|===?|!==?|!=|\.\s*equals|\.\s*equalsIgnoreCase)|(?:\bnot\s+in\b|\bin\b|===?|!==?|!=)\s*\(?\s*` + q + `\b|\.\s*(?:includes|has|contains|indexOf|containsKey|equals|equalsIgnoreCase)\s*\(\s*` + q + `\b`)
	return re.MatchString(text)
}

// contentTypeCompared reports whether a content type or mimetype is compared
// or looked up: `file.content_type in ALLOWED`, `mimetype.startsWith('image/')`.
func contentTypeCompared(text string, names map[string]bool) bool {
	words := ctWords
	if len(names) > 0 {
		var ns []string
		for n := range names {
			ns = append(ns, srcfile.Quote(n))
		}
		sort.Strings(ns)
		words += `|\b(?:` + strings.Join(ns, "|") + `)\.type\b`
	}
	words += `)`
	ops := `(?:\bnot\s+in\b|\bin\b|===?|!==?|!=|\.\s*startswith|\.\s*startsWith|\.\s*equals|\.\s*equalsIgnoreCase|\.\s*match|\.\s*includes|\.\s*contains|\.\s*has\b|\.\s*test)`
	call := `(?:includes|has|contains|indexOf|in_array|match|equals|equalsIgnoreCase|startsWith|startswith|test|containsKey)`
	re := regexp.MustCompile(`(?i)` + words + `[^\n]{0,80}?` + ops +
		`|` + call + `\s*\([^)\n]*` + words +
		`|(?:\bin\b|===?|!==?|!=)\s*[^\n]{0,40}?` + words)
	return re.MatchString(text)
}
