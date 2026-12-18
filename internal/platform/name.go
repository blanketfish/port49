package platform

import (
	"cmp"
	"crypto/x509"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/blanketfish/port49/internal/printsafe"
)

// Quoted is outside text, such as a platform's name or a certificate's
// subject, as a line prints it: every secret the built-in patterns know
// hidden, then cut to limit bytes, then quoted. The quotes are what lets
// LineRedactor read it again with a policy's own patterns. Hidden
// first, so a pattern reads the text as it was written and no cut decides
// what it sees (spec §5.8).
func Quoted(s string, limit int) string {
	shown := printsafe.Line(HideSecrets(s), limit)
	printedNames.Store(shown, struct{}{})
	return strconv.Quote(shown)
}

// UnknownName begins every line about a platform port49 has no adapter for, with how many devices are on it.
func UnknownName(name string, devices int) string {
	noun := "devices"
	if devices == 1 {
		noun = "device"
	}
	return fmt.Sprintf("platform %s (%d %s) is unknown, so port49 ", Quoted(name, 100), devices, noun)
}

// Unknown is UnknownName and what such a device gets under a policy, from Generic. port49d and the inventory service
// both begin with it.
func Unknown(name string, devices int) string {
	return UnknownName(name, devices) + "sends no privilege level and answers only the shell service. Some logins fail. "
}

// printedNames is every text Quoted has printed: a later pass over the line
// (RedactQuoted, LineRedactor) reads it as a name again, not as a command
// that can shorten a keyword to one letter. It grows with each distinct name
// of more than one word.
var printedNames sync.Map

// Name is a device's, subject's or other name an operator chose: as written
// when it is letters, digits and `.`, `_`, `-`, `@`, and Quoted otherwise. A
// secret pasted into a name has a space or a separator before it.
func Name(s string) string {
	if len(s) <= nameLimit && oneWord(s) {
		return s
	}
	return Quoted(s, nameLimit)
}

const nameLimit = 200

// oneWord reports whether s has nothing a keyword and its value could be
// parted by.
func oneWord(s string) bool {
	return !strings.ContainsFunc(s, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("._-@", r))
	})
}

// Subject is a certificate's subject as a line prints it, which is its CA's
// text: Quoted.
func Subject(c *x509.Certificate) string { return Quoted(c.Subject.String(), nameLimit) }

// NameList is each of names as Name prints it, joined with a comma.
func NameList(names []string) string {
	out := make([]string, len(names))
	for i, n := range names {
		out[i] = Name(n)
	}
	return strings.Join(out, ", ")
}

// HideSecrets is one value with every secret the built-in patterns know
// hidden, for a record's field; text they do not touch is returned as it is.
// It reads text as a name (nameWords). A reader of the log that looks a
// device up by its name compares HideSecrets of both: it changes nothing in
// what it returned.
func HideSecrets(s string) string {
	if oneWord(s) {
		return s // every record's device and platform come here
	}
	shown, _ := redactValueBy(nameWords, append(AllRedactions(), shortForms...), s)
	return shown
}

// shortForms are what people write before a secret and no device's command
// does, so they are read in a name alone. Each counts whole: the start of one
// is an ordinary word, `API` or `Bear`. `pw` is left out: `PW 100 to core2` is
// a pseudowire.
var shortForms = func() []Redaction {
	var out []Redaction
	for _, w := range []string{"passwd", "pwd", "psk", "apikey", "api_key", "api-key", "auth-key", "bearer"} {
		out = append(out, Redaction{Match: []string{"**"}, After: w, whole: true})
	}
	return out
}()

// FileSecrets is the text of the files a process runs from that holds a
// secret: a line that prints such a value hides it, quoted or not. Its zero
// value is ready, and it only grows, with each distinct such value.
type FileSecrets struct {
	mu    sync.RWMutex
	shown map[string]string // a value as a line may hold it -> what is printed
	order []string          // shown's keys, the longest first
}

// Add takes values in, those that hold a secret. Only text with a space or
// an `=` in it can be a pasted command: a path or a URL is not read as one,
// or /etc/key/server.pem would lose its end.
func (h *FileSecrets) Add(values []string) {
	for _, v := range values {
		if !strings.ContainsAny(v, " \t=") {
			continue
		}
		shown := HideSecrets(v)
		if shown == v {
			continue
		}
		h.mu.Lock()
		for _, form := range []string{v, strings.TrimSuffix(strings.TrimPrefix(strconv.Quote(v), `"`), `"`)} {
			if _, ok := h.shown[form]; ok {
				continue
			}
			if h.shown == nil {
				h.shown = map[string]string{}
			}
			h.shown[form] = shown
			at, _ := slices.BinarySearchFunc(h.order, form, func(a, b string) int { return cmp.Compare(len(b), len(a)) })
			h.order = slices.Insert(h.order, at, form)
		}
		h.mu.Unlock()
	}
}

func (h *FileSecrets) hide(line string) string {
	h.mu.RLock()
	defer h.mu.RUnlock()
	for _, v := range h.order {
		if strings.Contains(line, v) {
			line = replaceWords(line, v, h.shown[v])
		}
		line = hideCut(line, v)
	}
	return line
}

// replaceWords is line with each v in it that no letter, digit or `_` goes on
// from, at either end, replaced by shown.
func replaceWords(line, v, shown string) string {
	var b strings.Builder
	last := 0
	for at := 0; ; {
		i := strings.Index(line[at:], v)
		if i < 0 {
			b.WriteString(line[last:])
			return b.String()
		}
		from, to := at+i, at+i+len(v)
		if inWord(line, from) || inWord(line, to) {
			at = from + 1
			continue
		}
		b.WriteString(line[last:from] + shown)
		last, at = to, to
	}
}

// inWord reports whether a word runs across line[i].
func inWord(line string, i int) bool {
	return i > 0 && i < len(line) && wordByte(line[i-1]) && wordByte(line[i])
}

// cutMark is what printsafe.Line ends a cut text with, and printsafe.Tail
// starts one with.
const cutMark = "…"

// minPiece is the shortest piece of a value hideCut takes for one: fewer
// bytes are in many an ordinary word.
const minPiece = 6

// hideCut hides a piece of v a cut left in line: its start before a cutMark,
// or its end after one, where the word a pattern reads is gone.
func hideCut(line, v string) string {
	for from := 0; ; {
		i := strings.Index(line[from:], cutMark)
		if i < 0 {
			return line
		}
		before, after := line[:from+i], line[from+i+len(cutMark):]
		for n := len(v) - 1; n >= minPiece; n-- {
			if strings.HasSuffix(before, v[:n]) && !inWord(before, len(before)-n) {
				before = before[:len(before)-n] + HideSecrets(v[:n])
				break
			}
		}
		for n := len(v) - 1; n >= minPiece; n-- {
			if strings.HasPrefix(after, v[len(v)-n:]) && !inWord(after, n) {
				after = Redacted + after[n:]
				break
			}
		}
		line, from = before+cutMark+after, len(before)+len(cutMark)
	}
}

// plainPath is an absolute path of ordinary names, which a pattern would read
// as a keyword and its value where a directory is called key or secret.
var plainPath = regexp.MustCompile(`^(/[A-Za-z0-9._-]+)+$`)

// LineRedactor is w with every line through it redacted: the one place an
// operator's line leaves the process, so a new line is redacted without being
// asked to be. What a line quotes is read with rules (RedactQuoted), and what
// it holds of values is hidden quoted or not. Each Write must hold whole
// lines, as fmt.Fprintf's and log.Logger's do.
type LineRedactor struct {
	w      io.Writer
	rules  func() []Redaction
	values *FileSecrets
}

// NewLineRedactor is w behind rules, read at each write, and values.
func NewLineRedactor(w io.Writer, rules func() []Redaction, values *FileSecrets) *LineRedactor {
	return &LineRedactor{w: w, rules: rules, values: values}
}

func (l *LineRedactor) Write(p []byte) (int, error) {
	rules := l.rules()
	lines := strings.SplitAfter(string(p), "\n")
	for i, line := range lines {
		lines[i] = redactQuoted(rules, l.values.hide(line), plainPath.MatchString)
	}
	if _, err := io.WriteString(l.w, strings.Join(lines, "")); err != nil {
		return 0, err
	}
	return len(p), nil
}
