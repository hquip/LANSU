// Package sourceleak audits supplied artifacts without fetching or extracting files.
package sourceleak

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	MaxInputBytes = 16 << 20
	maxFileBytes  = 2 << 20
	maxFileCount  = 2048
	maxAuditBytes = 32 << 20
	maxSignals    = 8
	maxSourcePath = 1024
)

type Secret struct {
	Kind   string `json:"kind"`
	Masked string `json:"masked"`
}

type File struct {
	Path       string   `json:"path"`
	UnsafePath bool     `json:"unsafe_path,omitempty"`
	Sensitive  bool     `json:"sensitive,omitempty"`
	Recovered  bool     `json:"recovered"`
	SHA256     string   `json:"sha256,omitempty"`
	BlobSHA    string   `json:"blob_sha,omitempty"`
	Note       string   `json:"note,omitempty"`
	Secrets    []Secret `json:"secrets,omitempty"`
	Endpoints  []string `json:"internal_endpoints,omitempty"`
	sourceBase string
}

type Report struct {
	Kind               string   `json:"kind"`
	SHA256             string   `json:"sha256"`
	Files              []File   `json:"files"`
	Head               string   `json:"head,omitempty"`
	References         []Ref    `json:"refs,omitempty"`
	Remotes            []Remote `json:"remotes,omitempty"`
	Encrypted          bool     `json:"encrypted,omitempty"`
	Note               string   `json:"note,omitempty"`
	UnresolvedSections int      `json:"unresolved_sections,omitempty"`
}

type Ref struct {
	Name string `json:"name"`
	SHA  string `json:"sha"`
}

type Remote struct {
	Name string `json:"name"`
	URL  string `json:"url"`
}

// Audit accepts a Git artifact manifest, a v3 source map, or an unencrypted
// wxapkg. Recovered content is hashed and inspected in memory, never returned.
func Audit(kind string, data []byte) (Report, error) {
	if len(data) == 0 || len(data) > MaxInputBytes {
		return Report{}, errors.New("artifact is empty or exceeds 16 MiB")
	}
	report := Report{Kind: kind, SHA256: digest(data), Files: []File{}}
	var err error
	switch kind {
	case "git":
		err = gitAudit(&report, data)
	case "sourcemap":
		err = mapAudit(&report, data)
	case "wxapkg":
		err = wxAudit(&report, data)
	default:
		err = errors.New("kind must be git, sourcemap, or wxapkg")
	}
	if err != nil {
		return Report{}, err
	}
	return report, nil
}

func (r Report) SensitiveContent() bool {
	for _, f := range r.Files {
		if f.Recovered && (f.Sensitive || len(f.Secrets) != 0) {
			return true
		}
	}
	return false
}

func digest(body []byte) string {
	sum := sha256.Sum256(body)
	return hex.EncodeToString(sum[:])
}

var drivePath = regexp.MustCompile(`^[a-zA-Z]:`)
var sourceScheme = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9+.-]*:`)

func fileEntry(raw string) File {
	name, unsafe, _ := normalizeSourcePath(raw, "_unnamed_")
	return sourceFile(name, unsafe)
}

func normalizeSourcePath(raw, unnamed string) (string, bool, bool) {
	name := strings.ReplaceAll(raw, "\\", "/")
	isURL := func(s string) bool {
		return !drivePath.MatchString(s) && (strings.HasPrefix(s, "//") || sourceScheme.MatchString(s))
	}
	rawURL := isURL(name)
	if !rawURL {
		if decoded, err := url.PathUnescape(name); err == nil {
			name = strings.ReplaceAll(decoded, "\\", "/")
		}
	}
	drive := drivePath.MatchString(name)
	urlName := rawURL || isURL(name)
	rooted := urlName || drive || strings.HasPrefix(name, "/")
	unsafe := name == "" || len(name) > maxSourcePath || rooted ||
		slices.Contains(strings.Split(name, "/"), "..") || strings.ContainsAny(name, "\x00\r\n")
	if urlName {
		u, _ := url.Parse(name)
		name = ""
		if u != nil && (rawURL || !strings.Contains(u.Path, "@")) {
			name = u.Path
		}
	}
	name = strings.TrimPrefix(drivePath.ReplaceAllString(name, ""), "/")
	if i := strings.IndexAny(name, "?#"); i >= 0 {
		name = name[:i]
	}
	parts := strings.Split(name, "/")
	for i, part := range parts {
		if part == ".." {
			parts[i] = "_parent_"
		}
	}
	name = strings.TrimPrefix(path.Clean(strings.Join(parts, "/")), "/")
	if name == "." || name == "" {
		name = unnamed
	}
	return name, unsafe, rooted
}

func sourceFile(name string, unsafe bool) File {
	return File{Path: SafeLabel(name), Sensitive: sensitive(name), UnsafePath: unsafe, sourceBase: strings.ToLower(path.Base(name))}
}

func sensitive(name string) bool {
	name = strings.ToLower(name)
	base := path.Base(name)
	return base == ".env" || strings.HasPrefix(base, ".env.") || strings.HasSuffix(base, ".pem") ||
		base == "id_rsa" || base == "settings.py" ||
		(strings.HasPrefix(base, "application") && strings.HasSuffix(base, ".properties")) ||
		(strings.Contains("/"+name, "/config/") && (strings.HasSuffix(base, ".yml") || strings.HasSuffix(base, ".yaml")))
}

var (
	namedKey         = `(?:[a-z0-9_-]*[-_])?(?:password|secret|token|api[-_]?key|private[-_]?key|access[-_]?key)(?:[-_][a-z0-9_-]+)?`
	named            = regexp.MustCompile(`(?im)\b(` + namedKey + `)["']?[ \t]*[:=][ \t]*(?:"((?:\\.|[^"\\\r\n])+)"|'((?:\\.|[^'\\\r\n])+)'|` + "`" + `((?:\\.|[^` + "`" + `\\\r\n])+)` + "`" + `|(\$\{[^\r\n}]*\}|\{\{[^\r\n}]*\}\}|[^\s"'` + "`" + `<>&;,#}]+))`)
	shellLiteral     = regexp.MustCompile(`(?im)^[ \t]*(?:(?:export|readonly)[ \t]+)?(` + namedKey + `)=([a-z0-9_./:@%+,!={}*#-]+)(?:[ \t]+#[^\r\n]*)?[ \t]*\r?$`)
	placeholderValue = regexp.MustCompile(`^(?:\$\{[^{}]+\}|\{\{[^{}]+\}\}|\*+)$`)
	bareVariable     = regexp.MustCompile(`^\$[A-Za-z_][A-Za-z0-9_]*$`)
	awsKey           = regexp.MustCompile(`\bAKIA[0-9A-Z]{16}\b`)
	bearerToken      = regexp.MustCompile(`(?i)\bbearer[ \t]+([a-z0-9._~+/=-]{8,})`)
	privateKey       = regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY-----`)
	opaqueValue      = regexp.MustCompile(`[a-zA-Z0-9+_=\-]{32,}`)
	httpURL          = regexp.MustCompile(`https?://[^\s"'<>` + "`" + `\\)]+\b`)
)

var namedConfig = regexp.MustCompile(strings.Replace(named.String(), `"'`+"`"+`<`, `"'<`, 1))

func mask(value string) string {
	runes := []rune(value)
	if len(runes) <= 4 {
		return "****"
	}
	return "****" + string(runes[len(runes)-4:])
}

// SafeLabel redacts and bounds identifiers used as provenance, not source text.
func SafeLabel(label string) string {
	label = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return '_'
		}
		return r
	}, label)
	label = named.ReplaceAllStringFunc(label, func(value string) string {
		m := named.FindStringSubmatch(value)
		return m[1] + "=" + mask(matchValue(m[2:]))
	})
	label = opaqueValue.ReplaceAllStringFunc(awsKey.ReplaceAllStringFunc(label, mask), mask)
	if len(label) > 384 {
		label = strings.ToValidUTF8(label[:384], "") + "…"
	}
	return label
}

func matchValue(values []string) string {
	for _, value := range values {
		if value != "" {
			return value
		}
	}
	return ""
}

func allowsBareCredential(base string) bool {
	if base == ".env" || strings.HasPrefix(base, ".env.") {
		return true
	}
	switch path.Ext(base) {
	case ".env", ".conf", ".cfg", ".ini", ".properties", ".yaml", ".yml", ".toml":
		return true
	}
	return false
}

func hasExpansion(value, marker string) bool {
	for i := 0; i < len(value); i++ {
		if value[i] == '\\' {
			i++
		} else if strings.HasPrefix(value[i:], marker) {
			return true
		}
	}
	return false
}

func hasShellExpansion(value string) bool {
	for i := 0; i < len(value); i++ {
		switch value[i] {
		case '\\':
			i++
		case '`':
			return true
		case '$':
			if i+1 < len(value) && strings.ContainsRune("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_{`([*@#?-$!", rune(value[i+1])) {
				return true
			}
		}
	}
	return false
}

func endsTemplateValue(tail string) bool {
	lineBreak := false
	for {
		tail = strings.TrimLeftFunc(tail, func(r rune) bool {
			lineBreak = lineBreak || strings.ContainsRune("\r\n\u2028\u2029", r)
			return unicode.IsSpace(r)
		})
		switch {
		case strings.HasPrefix(tail, "//"):
			i := strings.IndexAny(tail, "\r\n\u2028\u2029")
			if i < 0 {
				return true
			}
			tail = tail[i:]
		case strings.HasPrefix(tail, "/*"):
			comment, rest, ok := strings.Cut(tail[2:], "*/")
			if !ok {
				return false
			}
			lineBreak = lineBreak || strings.ContainsAny(comment, "\r\n\u2028\u2029")
			tail = rest
		default:
			if tail == "" || strings.ContainsRune(";,}])", rune(tail[0])) {
				return true
			}
			if !lineBreak {
				return false
			}
			isIdent := func(r rune) bool { return unicode.IsLetter(r) || r == '_' || r == '$' }
			first, _ := utf8.DecodeRuneInString(tail)
			if !isIdent(first) {
				return false
			}
			end := strings.IndexFunc(tail, func(r rune) bool { return !isIdent(r) && !unicode.IsDigit(r) })
			if end < 0 {
				end = len(tail)
			}
			switch tail[:end] {
			case "in", "instanceof", "as", "satisfies":
				return false
			}
			return true
		}
	}
}

func templateTokenStarts(text string) map[int]bool {
	starts := make(map[int]bool)
	var interpolation []int
	template, operand := false, true
	for i := 0; i < len(text); i++ {
		c := text[i]
		if template {
			switch {
			case c == '\\':
				i++
			case c == '`':
				template, operand = false, false
			case strings.HasPrefix(text[i:], "${"):
				interpolation = append(interpolation, 1)
				template, operand = false, true
				i++
			}
			continue
		}
		switch c {
		case ' ', '\t', '\r', '\n', '\v', '\f':
		case '`':
			starts[i], template = true, true
		case '\'', '"':
			for i++; i < len(text) && text[i] != c; i++ {
				if text[i] == '\\' {
					i++
					if strings.HasPrefix(text[min(i, len(text)):], "\r\n") {
						i++
					}
				}
			}
			operand = false
		case '/':
			switch {
			case strings.HasPrefix(text[i:], "//"):
				end := strings.IndexAny(text[i+2:], "\r\n\u2028\u2029")
				if end < 0 {
					return starts
				}
				i += end + 1
			case strings.HasPrefix(text[i:], "/*"):
				end := strings.Index(text[i+2:], "*/")
				if end < 0 {
					return starts
				}
				i += end + 3
			default:
				if operand {
					if end := scriptRegexEnd(text, i); end >= 0 {
						i, operand = end, false
						continue
					}
				}
				operand = true
			}
		case '{':
			if n := len(interpolation); n != 0 {
				interpolation[n-1]++
			}
			operand = true
		case '}':
			if n := len(interpolation); n != 0 {
				interpolation[n-1]--
				if interpolation[n-1] == 0 {
					interpolation, template = interpolation[:n-1], true
				}
			}
			operand = false
		case ')', ']', '.':
			operand = false
		default:
			if !scriptWordByte(c) {
				operand = true
				continue
			}
			start := i
			for i+1 < len(text) && scriptWordByte(text[i+1]) {
				i++
			}
			switch text[start : i+1] {
			case "await", "case", "delete", "in", "instanceof", "new", "of", "return", "throw", "typeof", "void", "yield":
				operand = true
			default:
				operand = false
			}
		}
	}
	return starts
}

func scriptWordByte(c byte) bool {
	return c == '$' || c == '_' || c >= utf8.RuneSelf ||
		c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
}

func scriptRegexEnd(text string, start int) int {
	class := false
	for i := start + 1; i < len(text); i++ {
		switch text[i] {
		case '\\':
			i++
		case '\r', '\n':
			return -1
		case '[':
			class = true
		case ']':
			class = false
		case '/':
			if !class {
				return i
			}
		}
	}
	return -1
}

func isCredentialLiteral(value string) bool {
	switch strings.ToLower(value) {
	case "changeme", "example", "redacted", "<redacted>", "password", "undefined", "null", "process.env", "os.getenv":
		return false
	}
	return len(value) >= 6 && !placeholderValue.MatchString(value)
}

func auditFile(f *File, body []byte, remaining *int, scan bool) {
	f.Recovered, f.SHA256 = true, digest(body)
	if !scan || !utf8.Valid(body) || strings.ContainsRune(string(body), 0) {
		return
	}
	if len(body) > maxFileBytes || len(body) > *remaining {
		f.Note = "content exceeds the inspection budget"
		return
	}
	*remaining -= len(body)
	text := string(body)
	add := func(kind, masked string) {
		s := Secret{kind, masked}
		if len(f.Secrets) < maxSignals && !slices.Contains(f.Secrets, s) {
			f.Secrets = append(f.Secrets, s)
		}
	}
	if privateKey.MatchString(text) {
		add("private_key", "****")
	}
	for _, key := range awsKey.FindAllString(text, maxSignals) {
		add("aws_access_key", mask(key))
	}
	for _, m := range bearerToken.FindAllStringSubmatch(text, maxSignals) {
		add("bearer_token", mask(m[1]))
	}
	ext := path.Ext(f.sourceBase)
	shell := ext == ".sh" || ext == ".bash" || ext == ".zsh"
	pattern := named
	if allowsBareCredential(f.sourceBase) {
		pattern = namedConfig
	}
	var templates map[int]bool
	for _, idx := range pattern.FindAllStringSubmatchIndex(text, maxSignals*4) {
		m := pattern.FindStringSubmatch(text[idx[0]:idx[1]])
		bare := m[5] != ""
		if bare && !allowsBareCredential(f.sourceBase) {
			continue
		}
		if m[4] != "" {
			switch ext {
			case ".js", ".mjs", ".cjs", ".jsx", ".ts", ".mts", ".cts", ".tsx":
				if templates == nil {
					templates = templateTokenStarts(text)
				}
				if !templates[idx[8]-1] || hasExpansion(m[4], "${") || !endsTemplateValue(text[idx[1]:]) {
					continue
				}
			default:
				continue
			}
		}
		if shell && m[2] != "" && hasShellExpansion(m[2]) {
			continue
		}
		value := matchValue(m[2:])
		trimmed := strings.TrimSpace(value)
		if bare && (ext == ".yaml" || ext == ".yml") && strings.HasPrefix(trimmed, "*") {
			continue
		}
		if isCredentialLiteral(trimmed) &&
			!(bare && (bareVariable.MatchString(trimmed) || strings.HasPrefix(trimmed, "process.env."))) {
			add("named_credential", mask(value))
		}
	}
	if shell {
		for _, m := range shellLiteral.FindAllStringSubmatch(text, maxSignals*4) {
			if isCredentialLiteral(m[2]) {
				add("named_credential", mask(m[2]))
			}
		}
	}
	for _, item := range httpURL.FindAllString(text, maxSignals*8) {
		u, err := url.Parse(item)
		if err != nil || !isInternal(u.Hostname()) {
			continue
		}
		origin := u.Scheme + "://" + SafeLabel(u.Host)
		if !slices.Contains(f.Endpoints, origin) {
			f.Endpoints = append(f.Endpoints, origin)
		}
		if len(f.Endpoints) >= maxSignals {
			break
		}
	}
}

func isInternal(host string) bool {
	if ip := net.ParseIP(host); ip != nil {
		return ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast()
	}
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	return host == "localhost" || strings.HasSuffix(host, ".localhost") || strings.HasSuffix(host, ".internal") ||
		strings.HasSuffix(host, ".local") || strings.HasSuffix(host, ".svc")
}
