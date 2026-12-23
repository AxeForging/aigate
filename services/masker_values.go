package services

import (
	"bytes"
	"regexp"
	"slices"
	"strings"
)

// This file holds the two presets a regular expression can't judge alone:
// passwords in addresses and values after a secret-looking name. Masking
// rewrites what a person reads, so both decide by the value's shape too, and
// leave references ($TOKEN, <your-key>, getToken()) and plain words alone.

var addressRe = regexp.MustCompile("://[^\\s/?#:@\"'`<>\\\\]*:([^\\s/?#\"'`<>\\\\]+)@")

// findURLPasswords finds PASSWORD in scheme://user:PASSWORD@host.
func findURLPasswords(line []byte) []maskSpan {
	var spans []maskSpan
	for _, m := range addressRe.FindAllSubmatchIndex(line, -1) {
		digest := line[m[1]:]
		if bytes.HasPrefix(digest, []byte("sha256:")) || bytes.HasPrefix(digest, []byte("sha512:")) {
			continue // docker://image:tag@sha256:…
		}
		if isPlaceholder(string(line[m[2]:m[3]]), false) {
			continue
		}
		spans = append(spans, maskSpan{start: m[0], end: m[1], hide: m[2], hideEnd: m[3]})
	}
	return spans
}

// findNamedSecrets finds VALUE in --api-key VALUE, --token=VALUE,
// API_KEY=VALUE, "password": "VALUE" and the like. It walks the line once,
// looking at each word's ending, so a long line costs no more than its length.
func findNamedSecrets(line []byte) []maskSpan {
	var spans []maskSpan
	for i := 0; i < len(line); {
		if !isNameByte(line[i]) {
			i++
			continue
		}
		start := i
		for i < len(line) && isNameByte(line[i]) {
			i++
		}
		kind := classifyName(line[start:i])
		if kind == notSecret {
			continue
		}
		if s, ok := valueAfterName(line, start, i, kind); ok {
			spans = append(spans, s)
			i = s.hideEnd
		}
	}
	return spans
}

func isNameByte(b byte) bool {
	return b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b >= '0' && b <= '9' || b == '_' || b == '-'
}

type nameKind int

const (
	notSecret  nameKind = iota
	secretName          // token, api_key, client_secret …
	passwordName
)

var (
	passwordNames = []string{"password", "passwd", "passphrase"}
	// Whole words only: PWD and "pass:" are not passwords.
	shortPasswordNames = []string{"_pass", "-pass", "_pwd", "-pwd"}
	secretNames        = []string{"token", "secret", "credential", "credentials", "secretkeybase", "apikey", "accesskey", "secretkey",
		"privatekey", "authkey", "accountkey", "signingkey", "encryptionkey", "masterkey", "rolekey"}
	// Page markers and model settings, not secrets.
	harmlessNames = []string{"nexttoken", "pagetoken", "continuationtoken", "synctoken", "maxtoken"}
)

var dashes = strings.NewReplacer("_", "", "-", "")

// classifyName judges a word by its ending: api_key is a secret's name,
// token_limit and password-file are not.
func classifyName(word []byte) nameKind {
	if i := bytes.LastIndexByte(word, '_'); i > 0 && len(word)-i <= 3 && allDigits(word[i+1:]) {
		word = word[:i] // API_KEY_2
	}
	if len(word) == 0 || !strings.ContainsRune("dstnlyeDSTNLYE", rune(word[len(word)-1])) {
		return notSecret // cheap way out for most words
	}
	const longest = 24
	low := strings.ToLower(string(word[max(0, len(word)-longest):]))
	if hasAnySuffix(low, shortPasswordNames) {
		return passwordName
	}
	joined := dashes.Replace(low)
	switch {
	case hasAnySuffix(joined, passwordNames):
		return passwordName
	case hasAnySuffix(joined, secretNames) && !hasAnySuffix(joined, harmlessNames):
		return secretName
	}
	return notSecret
}

func hasAnySuffix(s string, suffixes []string) bool {
	for _, x := range suffixes {
		if strings.HasSuffix(s, x) {
			return true
		}
	}
	return false
}

// valueAfterName reads what follows the name line[start:end] and reports the
// span to hide when it is a secret.
func valueAfterName(line []byte, start, end int, kind nameKind) (maskSpan, bool) {
	name := line[start:end]
	flag := name[0] == '-'
	env := !flag && bytes.Equal(name, bytes.ToUpper(name)) ||
		flag && name[len(name)-1] < 'a' && bytes.Equal(name, bytes.ToUpper(name)) // "-API_KEY=" in a diff

	pos := end + quoteLen(line[end:])
	inQuotes := pos > end
	if inQuotes && pos < len(line) && line[pos] == ']' { // os.environ["API_KEY"] =
		pos++
	}
	sep := skipBlanks(line, pos)
	spaced := sep > pos
	rest := line[sep:]
	switch {
	case hasAnyPrefix(rest, "==", "=~", "::"): // comparison, C++ scope
		return maskSpan{}, false
	case hasAnyPrefix(rest, "=>", ":="):
		pos, spaced = sep+2, true
	case hasAnyPrefix(rest, "=", ":"):
		pos = sep + 1
		spaced = spaced || rest[0] == ':'
	case flag && !inQuotes && spaced:
		pos = sep
	default:
		return maskSpan{}, false
	}
	flagWord := pos == sep // --api-key VALUE
	from := skipBlanks(line, pos)
	spaced = spaced || from > pos

	if !inQuotes && start > 0 && from < len(line) && isQuote(line[from]) && line[from] == line[start-1] {
		return maskSpan{}, false // the quote closes: write `PASSWORD=` before it
	}
	next := from
	for next < len(line) && next-from < 32 && isNameByte(line[next]) {
		next++
	}
	if next < len(line) && line[next] == '=' && classifyName(line[from:next]) != notSecret {
		return maskSpan{}, false // token=token=…: the next name decides
	}
	head := line[:min(len(line), from+judgedBytes)]
	v := readValue(head, from)
	if v.start == v.end {
		return maskSpan{}, false
	}
	c := valueContext{
		password: kind == passwordName,
		quoted:   v.quote != "",
		literal:  !spaced && (env || flag),
		flag:     flagWord,
		open:     !spaced,
	}
	if !c.isSecret(string(line[v.start:v.end])) {
		return maskSpan{}, false
	}
	if len(head) < len(line) {
		v = readValue(line, from)
	}
	more := isUnquotedByte
	if v.quote != "" {
		q := v.quote[len(v.quote)-1]
		more = func(b byte) bool { return b != q && b >= ' ' }
	}
	return maskSpan{start: start, end: v.end, hide: v.start, hideEnd: v.end, more: more}, true
}

func hasAnyPrefix(b []byte, prefixes ...string) bool {
	for _, p := range prefixes {
		if bytes.HasPrefix(b, []byte(p)) {
			return true
		}
	}
	return false
}

func skipBlanks(line []byte, i int) int {
	for i < len(line) && (line[i] == ' ' || line[i] == '\t') {
		i++
	}
	return i
}

// quoteLen is the size of the quote b starts with: ", ', ` or, in JSON inside
// JSON, \".
func quoteLen(b []byte) int {
	if len(b) > 1 && b[0] == '\\' && isQuote(b[1]) {
		return 2
	}
	if len(b) > 0 && isQuote(b[0]) {
		return 1
	}
	return 0
}

func isQuote(b byte) bool { return b == '"' || b == '\'' || b == '`' }

// judgedBytes is how much of a value decides whether it is a secret. Without a
// limit, a long run such as token=token=token=… would be read once per name.
const judgedBytes = 256

type rawValue struct {
	start, end int
	quote      string // the opening quote, "" for a bare word
}

func isUnquotedByte(b byte) bool { return b > ' ' && b != 0x7f && !isQuote(b) && b != '<' && b != '>' }

var nextPairRe = regexp.MustCompile(`^[,;&][A-Za-z_][A-Za-z0-9_.-]*[=:]`)

func readValue(line []byte, from int) rawValue {
	if n := quoteLen(line[from:]); n > 0 {
		quote := line[from : from+n]
		i := from + n
		for i < len(line) && line[i] >= ' ' && !bytes.HasPrefix(line[i:], quote) {
			if line[i] == '\\' && n == 1 && i+1 < len(line) && line[i+1] >= ' ' {
				i++
			}
			i++
		}
		return rawValue{from + n, i, string(quote)}
	}
	i := from
	for i < len(line) && isUnquotedByte(line[i]) && !hasAnyPrefix(line[i:], `\"`, `\n`) {
		if (line[i] == ',' || line[i] == ';' || line[i] == '&') && nextPairRe.Match(line[i:min(len(line), i+64)]) {
			break // token=…&page=2
		}
		i++
	}
	for i > from && strings.IndexByte(",;.)]}", line[i-1]) >= 0 {
		i--
	}
	return rawValue{start: from, end: i}
}

// valueContext is how a value was written, which decides how sure its shape
// must make us.
type valueContext struct {
	password bool
	quoted   bool
	literal  bool // API_KEY=x, --token=x: always a value, even a plain word
	flag     bool // --token x: in help text x is a type or the next word
	open     bool // name=x without spaces
}

func (c valueContext) isSecret(v string) bool {
	if len(v) < 4 || isPlaceholder(v, !c.quoted) || isLocation(v) {
		return false
	}
	if !c.quoted && (isCode(v) || shortHexRe.MatchString(v)) {
		return false
	}
	if allDigits([]byte(v)) {
		return c.password && len(v) >= 6
	}
	if strings.ContainsAny(v, " \t") { // only a quoted value has them: prose, unless it was typed as a password
		return c.password && (c.literal || c.flag)
	}
	if c.literal {
		return true
	}
	if classifyName([]byte(v)) != notSecret {
		return false // named after a secret: PrivateKey: testRSA2048PrivateKey
	}
	if !c.quoted && !c.password && strings.ContainsAny(v, "(){}") {
		return false // code in minified scripts
	}
	if c.password {
		return len(v) >= 6 && (hasDigitAndLetter(v) || strings.ContainsAny(v[1:len(v)-1], "!@#$%^&*~+"))
	}
	if c.quoted || c.flag || c.open {
		return len(v) >= 8 && looksGenerated(v)
	}
	return len(v) >= 16 && looksGenerated(v)
}

// secretWords are the words documentation uses where a value goes.
var secretWords = wordSet(`a an the my your our some this that new old
	access api app auth bearer client service private public secret shared signing master admin user root db database
	key keys token tokens secret secrets password passwd pass passphrase credential credentials id name value
	here placeholder example sample dummy fake test change changeme me replace insert enter with todo tbd redacted hidden masked
	string str text int integer number bool boolean bytes object any type
	true false yes no on off none null nil undefined empty optional required auto default unset disabled enabled`)

func wordSet(words string) map[string]bool {
	set := map[string]bool{}
	for _, w := range strings.Fields(words) {
		set[w] = true
	}
	return set
}

var (
	// $NAME, $NAME/x, $env:NAME, %NAME%, %s, %[1]s
	referenceRe = regexp.MustCompile(`^(?:\$(?:env:)?[A-Za-z_]\w*(?:/.*)?|%\w+%|%[-+#0-9.]*[a-zA-Z]|%\[\d+\][a-z].*)$`)
	wordRe      = regexp.MustCompile(`[A-Z]+[a-z0-9]*|[a-z0-9]+`)
)

// isPlaceholder reports values that stand for a secret instead of being one:
// $TOKEN, ${{ secrets.X }}, <your-key>, xxxx, sk-***, your-api-key-here.
func isPlaceholder(v string, bare bool) bool {
	if strings.Contains(v, "${") || strings.Contains(v, "$(") || strings.Contains(v, "{{") || strings.HasPrefix(v, "...") || strings.HasPrefix(v, "&lt;") {
		return true
	}
	if v[0] == '<' || (v[0] == '{' || v[0] == '[') && (bare || v[len(v)-1] == v[0]+2) || referenceRe.MatchString(v) {
		return true
	}
	if strings.Trim(v, v[:1]) == "" && strings.Contains("xX*.•-_", v[:1]) {
		return true
	}
	if strings.HasSuffix(v, "***") && len(v) <= 12 {
		return true // another preset was here first
	}
	rest, words := v, 0
	for loc := wordRe.FindStringIndex(rest); loc != nil && words < 16; loc = wordRe.FindStringIndex(rest) {
		if !secretWords[strings.ToLower(rest[loc[0]:loc[1]])] {
			return false
		}
		rest, words = rest[loc[1]:], words+1
	}
	return words > 0
}

var (
	fileRe = regexp.MustCompile(`\.[a-z]{1,5}\d?$`)
	dateRe = regexp.MustCompile(`^\d{4}-\d\d-\d\d`)
)

// isLocation reports paths, addresses and dates.
func isLocation(v string) bool {
	if strings.Contains(v, "://") || strings.HasPrefix(v, "arn:") || dateRe.MatchString(v) {
		return true
	}
	if strings.HasPrefix(v, "~/") || strings.HasPrefix(v, "./") || strings.HasPrefix(v, "../") || len(v) > 2 && v[1:3] == `:\` {
		return true
	}
	if v[0] == '/' { // base64 may start with a slash too
		return !looksGenerated(v)
	}
	return fileRe.MatchString(v) && isWordy(v)
}

// settings.API_KEY, self.token, tokens[0], getToken(), hmac.New(…
var codeRe = regexp.MustCompile(`^[&*!]?([A-Za-z_]\w*(?:(?:\.|::|->|\?\.)\w+)*)(\W?)`)

func isCode(v string) bool {
	m := codeRe.FindStringSubmatch(v)
	if m == nil || slices.ContainsFunc(strings.FieldsFunc(m[1], func(r rune) bool { return strings.ContainsRune(".:>?", r) }), looksGenerated) {
		return false
	}
	return m[2] != "" && strings.Contains("([{", m[2]) || len(m[0]) == len(v) && strings.ContainsAny(v, ".:>&*!")
}

// isWordy reports text made of words and small numbers: my-app-v2, k8s_node,
// db-creds-20240101.
func isWordy(v string) bool {
	for _, part := range strings.FieldsFunc(v, func(r rune) bool { return r < 0x80 && (!isNameByte(byte(r)) || r == '-' || r == '_') }) {
		if d := countDigits(part); d > 2 && d < len(part) {
			return false
		}
	}
	return !manyCaseChanges(v)
}

// looksGenerated reports values no person would write as words.
func looksGenerated(v string) bool {
	v = codedByteRe.ReplaceAllString(v, " ")
	return manyCaseChanges(v) || !isWordy(v) && hasDigitAndLetter(v)
}

var (
	codedByteRe = regexp.MustCompile(`%[0-9A-Fa-f]{2}`)
	shortHexRe  = regexp.MustCompile(`^0x[0-9A-Fa-f]{1,8}$`)
)

// manyCaseChanges spots random mixed-case text with few digits: words keep one
// kind of character for longer than random text does.
func manyCaseChanges(v string) bool {
	const (
		other = iota
		lower
		upper
		digit
	)
	runs, count, digits, last := 0, 0, 0, other
	for i := 0; i < len(v); i++ {
		kind := other
		switch b := v[i]; {
		case b >= 'a' && b <= 'z':
			kind = lower
		case b >= 'A' && b <= 'Z':
			kind = upper
		case b >= '0' && b <= '9':
			kind = digit
			digits++
		}
		if kind != other {
			count++
			if kind != last && (last != upper || kind != lower) { // "Get" is one run
				runs++
			}
		}
		last = kind
	}
	longest := 30 // average run, in tenths of a character
	if digits > 0 || count >= 32 {
		longest = 40
	}
	return count >= 16 && count*10 <= runs*longest
}

func countDigits(s string) (n int) {
	for i := 0; i < len(s); i++ {
		if s[i] >= '0' && s[i] <= '9' {
			n++
		}
	}
	return n
}

func allDigits(b []byte) bool { return len(b) > 0 && countDigits(string(b)) == len(b) }

func hasDigitAndLetter(v string) bool {
	return countDigits(v) > 0 && strings.ContainsFunc(v, func(r rune) bool { return r|0x20 >= 'a' && r|0x20 <= 'z' })
}
