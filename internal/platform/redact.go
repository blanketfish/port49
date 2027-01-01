package platform

import (
	"bytes"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"

	"github.com/blanketfish/port49/internal/yamlfault"
	"gopkg.in/yaml.v3"

	"github.com/blanketfish/port49/platforms"
)

// Redacted is what a removed word becomes (spec §5.8): the vector keeps its
// shape and length, so the reconciliation join still lines up.
const Redacted = "«redacted»"

// Redaction is one `redact:` pattern (spec §5.8): a command it matches loses
// every word after the first word equal to After, or every word from position
// From on. Match is words, `*` for one word and `**` for any number, anchored
// at both ends as a rule is.
type Redaction struct {
	Match []string `yaml:"match" json:"match"`
	After string   `yaml:"after,omitempty" json:"after,omitempty"`
	From  *int     `yaml:"from,omitempty" json:"from,omitempty"`
	// literal is set on a site's word for the list that decides what a device
	// is sent (RuleSite): a leading `*` is then a character of the word, as v0.1.0
	// read it.
	literal bool
	// whole is After with no abbreviation of it taken for it (shortForms).
	whole bool
	// kept is the commands the pattern reads by whole words (keptCommands).
	kept [][]string
}

// check refuses a pattern that could not do what it says, or could remove the
// command word the join needs.
func (r Redaction) check() error { return r.checkWith(true) }

// checkSite is check for a site's own pattern. It does not refuse an ending
// word v0.1.0 loaded (`*`, `a*`); such a word hides nothing, NoEffect says so,
// and an update never stops a start.
func (r Redaction) checkSite() error { return r.checkWith(false) }

func (r Redaction) checkWith(endings bool) error {
	stars := 0
	// An error names a word by its position, never quotes it (spec §5.8).
	for i, w := range r.Match {
		switch {
		case w == "**":
			stars++
		case w == "*":
		case w == "" || strings.ContainsAny(w, " \t/@"):
			return fmt.Errorf("match word #%d: a pattern is words, * and **, with no regex or class", i+1)
		}
	}
	switch {
	case len(r.Match) == 0:
		return errors.New("match is required: the command the pattern applies to")
	case stars > 2:
		return errors.New("match has more than two **; split it into two patterns")
	case (r.After == "") == (r.From == nil):
		return errors.New("give after or from, one of the two")
	case r.After != "" && strings.ContainsAny(r.After, " \t"):
		return errors.New("after is one word")
	case endings && r.checkEnding() != nil:
		return r.checkEnding()
	case r.From != nil && *r.From == 0:
		return errors.New("from: 0 is the command word, which the reconciliation join needs; the first argument is 1")
	case r.From != nil && !slices.ContainsFunc(r.Match, func(w string) bool { return w != "*" && w != "**" }):
		// A match of wildcards alone is every command, and `from` then
		// blanks the arguments of every record: the audit trail, not a
		// secret. Name the word the secret follows, with after.
		return errors.New("a match of * and ** alone matches every command, and from would remove the arguments of " +
			"every record; name the command's words, or use after with the word the secret follows")
	}
	return nil
}

// The built-in table, platforms/redact.yaml, is parsed once. It has two
// lists. The patterns at the top are what v0.1.0 shipped, and they decide
// whether a Junos rule holds a secret and is withheld from the device (spec
// §8). The `log_only` block holds the words added since: they change what a
// log or a message shows and never what a device is sent, so an upgrade of
// port49 alone takes no right away from anyone. An embedded file that does
// not load is a build defect: TestBuiltInRedactionsLoad keeps it from
// reaching a binary.
var redactions, logOnly = mustLoadRedactions(platforms.Redact)

func mustLoadRedactions(raw []byte) (rules, extra map[string][]Redaction) {
	rules, extra, err := loadTable(raw)
	if err != nil {
		panic("platform: the built-in redactions do not load: " + err.Error())
	}
	return rules, extra
}

// LoadRedactions reads a redaction table: platform name, or `default`, to its
// patterns. A `log_only` block is read and checked and is not in the result.
func LoadRedactions(raw []byte) (map[string][]Redaction, error) {
	rules, _, err := loadTable(raw)
	return rules, err
}

func loadTable(raw []byte) (rules, extra map[string][]Redaction, err error) {
	var file struct {
		LogOnly map[string][]Redaction `yaml:"log_only"`
		Rules   map[string][]Redaction `yaml:",inline"`
	}
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)
	if err := dec.Decode(&file); err != nil {
		return nil, nil, err
	}
	if err := yamlfault.OneDocument(dec); err != nil {
		return nil, nil, fmt.Errorf("the redaction table %w", err)
	}
	if len(file.Rules["default"]) == 0 {
		return nil, nil, errors.New("the redaction table has no default list")
	}
	for label, table := range map[string]map[string][]Redaction{"": file.Rules, "log_only.": file.LogOnly} {
		for _, name := range sortedKeys(table) {
			for i, r := range table[name] {
				if err := r.check(); err != nil {
					return nil, nil, fmt.Errorf("%s%s[%d]: %w", label, name, i, err)
				}
			}
		}
	}
	return file.Rules, file.LogOnly, nil
}

// Redactor says which patterns apply to a platform's records. The daemon's
// handlers take one, so a policy's `platforms:` blocks reach them (spec §5.8).
type Redactor func(platformName string) []Redaction

// BuiltInRedactor is the Redactor with no policy in force: the built-in
// patterns alone.
func BuiltInRedactor(platformName string) []Redaction { return Redactions(platformName) }

// Redactions is a platform's built-in patterns for what is logged and shown,
// copied: the default list, and the platform's own after it, then the words
// added since v0.1.0 (log_only). A platform's list adds and never replaces,
// so a word the default removes is removed on every platform.
func Redactions(platformName string) []Redaction {
	return builtIn(platformName, true)
}

// RuleRedactions is the list that decides whether a rule holds a secret: the
// patterns v0.1.0 shipped, with none of the log_only words (spec §8).
func RuleRedactions(platformName string) []Redaction {
	return builtIn(platformName, false)
}

func builtIn(platformName string, withLogOnly bool) []Redaction {
	list := slices.Clone(redactions["default"])
	if platformName != "default" {
		list = append(list, redactions[platformName]...)
	}
	if withLogOnly {
		list = append(list, logOnly["default"]...)
		if platformName != "default" {
			list = append(list, logOnly[platformName]...)
		}
	}
	if kept := keptCommands[platformName]; kept != nil {
		for i := range list {
			list[i].kept = kept
		}
	}
	return list
}

// keptNumber stands in a kept command for one to five digits.
const keptNumber = "<number>"

// keptCommands are the commands a platform's built-in patterns read by whole
// words, so that no abbreviation hides anything in them (spec §5.8; §13,
// decision 72). On Junos `cli` begins `client-secret`, and these three hold
// no secret: the words are fixed and the number is five digits at most. A
// policy's own patterns carry no such list, and no other platform's records
// are read with it.
var keptCommands = map[string][][]string{
	"juniper_junos": {
		{"set", "cli", "screen-length", keptNumber},
		{"set", "cli", "screen-width", keptNumber},
		{"show", "cli", "authorization"},
	},
}

// isKept reports whether elements are exactly one of kept: its words in lower
// case and written out, one space between two words of an element and none
// around them, and nothing after but the `<cr>` Junos ends a record with.
// Anything else is not kept, and hides as it did.
func isKept(kept [][]string, elements []string) bool {
	var words []string
	for _, e := range elements {
		of := strings.Split(e, " ")
		if e == "" || slices.Contains(of, "") || strings.ContainsFunc(e, func(r rune) bool { return r != ' ' && unicode.IsSpace(r) }) {
			return false
		}
		words = append(words, of...)
	}
	if n := len(words); n > 0 && words[n-1] == "<cr>" {
		words = words[:n-1]
	}
	return slices.ContainsFunc(kept, func(form []string) bool {
		return slices.EqualFunc(form, words, func(want, got string) bool {
			if want != keptNumber {
				return want == got
			}
			return len(got) >= 1 && len(got) <= 5 && strings.Trim(got, "0123456789") == ""
		})
	})
}

// wholeWords reads a kept command: a word is a pattern's only written whole.
var wholeWords = matcher{word: strings.EqualFold, keyword: strings.EqualFold}

// Redact applies rules to a command's elements — a vector, or the values of
// a record's cmd and cmd-arg pairs — and returns them with every removed word
// replaced by Redacted, and whether any was. Each element is split into words,
// because Junos sends a whole command line as one `cmd`. A pattern's word also
// matches any abbreviation of it — `sec` for `secret` — on every platform,
// whatever expands_abbreviations says: L21 measured expansion for interactive
// SSH only, and a flag that is wrong here leaks a secret into a log that
// cannot take it back, where matching an abbreviation only removes more
// (task 10 review I1). A URL's password is replaced whatever the patterns
// say (redactURL). An element nothing touches comes back as it was.
func Redact(rules []Redaction, elements []string) ([]string, bool) {
	return redactBy(commandWords, rules, elements)
}

// matcher says whether a word sent is a pattern's: one its match lists, and
// the keyword its after names.
type matcher struct {
	word, keyword func(pattern, sent string) bool
}

var (
	// commandWords reads a device's command or a policy's rule, where one
	// letter can be a keyword.
	commandWords = matcher{word: sameWord, keyword: sameWord}
	// nameWords reads a name (HideSecrets), where `K` in `Building K` is not
	// `key`: a word counts whole, or from three letters of it, and an
	// abbreviation of a keyword with a hyphen counts past its first part, so
	// `Auth` is not `authentication-key` and `Encrypt` is not
	// `encrypted-password`.
	nameWords = matcher{word: nameWord, keyword: func(pattern, sent string) bool {
		return nameWord(pattern, sent) && (len(sent) == len(pattern) || strings.Contains(sent, "-") ||
			!strings.Contains(pattern, "-"))
	}}
)

func nameWord(pattern, sent string) bool {
	return sameWord(pattern, sent) && (len(sent) == len(pattern) || len(sent) >= 3)
}

func redactBy(m matcher, rules []Redaction, elements []string) ([]string, bool) {
	out, first := redact(m, rules, elements, glueFirst)
	// A value glued to its keyword with `,` `;` `+` `|` or `/` is read the
	// same way, by a second pass that splits a word at every one of them
	// (issue 19). It is a second pass, run over the first's output, so a
	// word with such a character keeps its place in the first pass's
	// pattern positions, `Gi0/1` as one argument, and only ever loses more.
	out, second := redact(m, rules, out, glueAll)
	if !first && !second {
		return elements, false
	}
	return out, true
}

// How a word is split where a value is glued to its keyword: at the first
// `=` or `:`, or at every separator the printer and the devices accept.
const (
	glueFirst = "=:"
	glueAll   = "=:,;+|/"
)

func redact(m matcher, rules []Redaction, elements []string, seps string) ([]string, bool) {
	var words []string
	var owner []int
	for i, e := range elements {
		for _, w := range strings.Fields(e) {
			words, owner = append(words, w), append(owner, i)
		}
	}
	hide := make([]bool, len(words))
	redacted := false
	rewritten := make([]bool, len(words))
	for i, w := range words {
		if u, ok := redactURL(w); ok {
			words[i], rewritten[i], redacted = u, true, true
		}
	}
	// A value glued to its keyword, `key=X` or `password:X`, is the word
	// after the keyword: each such word is matched as the two, and a keyword
	// ending in the separator, `password:`, as the keyword (task 15 review
	// I4). A URL is left whole: redactURL read it. A keyword's leading `-`
	// or `/` is an option's, not the keyword's, so `--password=X` is the
	// password (task 15 re-review N1).
	var split []glued
	for i, w := range words {
		// With glueAll a leading separator is not the keyword's: `/password,X`
		// and `,password=X` are the keyword and a value (round 3 of issue 19).
		base := 0
		if seps == glueAll {
			base = len(w) - len(strings.TrimLeft(w, seps))
		}
		body := w[base:]
		j := strings.IndexAny(body, seps)
		if rewritten[i] || body == "" || j == 0 || strings.Contains(w, "://") {
			lead, text := option(w)
			split = append(split, glued{word: i, lead: lead, text: text})
			continue
		}
		if j < 0 {
			// No separator after the leading ones: the word is its keyword.
			lead, text := option(body)
			split = append(split, glued{word: i, lead: lead, text: text})
			continue
		}
		lead, text := option(body[:j])
		split = append(split, glued{word: i, lead: lead, text: text, sep: body[j : j+1], part: seps == glueAll})
		// The first separator splits the word in two; with glueAll every
		// one splits the rest too, and a hidden part hides the word's tail.
		rest, at := body[j+1:], base+j+1
		for len(rest) > 0 {
			end := len(rest)
			if seps == glueAll {
				if k := strings.IndexAny(rest, seps); k >= 0 {
					end = k
				}
			}
			if end > 0 {
				split = append(split, glued{word: i, text: rest[:end], value: true, offset: at, part: seps == glueAll})
			}
			if end == len(rest) {
				break
			}
			rest, at = rest[end+1:], at+end+1
		}
	}
	matched := make([]string, len(split))
	for k, g := range split {
		matched[k] = g.text
	}
	hideSplit := make([]bool, len(split))
	// The command word: the first, or the one after a leading `do`, which is
	// itself read as a command word.
	command := 0
	if len(matched) > 1 && strings.EqualFold(matched[0], "do") {
		command = 1
	}
	for _, r := range rules {
		m := m
		if r.kept != nil && isKept(r.kept, elements) {
			m = wholeWords
		}
		if !matchWords(m, r.Match, matched) {
			continue
		}
		start := len(matched)
		switch {
		case r.After != "":
			// From the command word itself: in a submode the secret's
			// keyword is the command, `key-string X` in a key chain or
			// `pre-shared-key local X` in an IKEv2 keyring. The command
			// word is still never removed.
			keyword := m.keyword
			if r.whole {
				keyword = strings.EqualFold
			}
			// `after: "*-password"` is a word read by its ending, whole: no
			// abbreviation of it counts, so a short word such as `default`
			// or `local` is never taken for `default-password`.
			if tail, ok := strings.CutPrefix(r.After, "*"); ok && !r.literal && r.checkEnding() == nil {
				keyword = func(_, sent string) bool {
					return len(sent) >= len(tail) && strings.EqualFold(sent[len(sent)-len(tail):], tail)
				}
			}
			for k := 0; k < len(matched); k++ {
				if keyword(r.After, matched[k]) && (!split[k].part || keywordPart(r.After, matched[k])) && (k > command || keywordShaped(r.After, matched, k)) {
					start = k + 1
					break
				}
			}
		case *r.From > 0:
			start = *r.From
		default:
			start = len(matched) + *r.From
		}
		for k := max(start, 1); k < len(matched); k++ {
			hideSplit[k], redacted = true, true
		}
	}
	if !redacted {
		return elements, false
	}
	// A hidden keyword part hides its whole word; a hidden value part keeps
	// the keyword and its separator, `key=«redacted»`.
	for k, g := range split {
		switch {
		case !hideSplit[k]:
		case g.value && !hide[g.word] && !rewritten[g.word]:
			words[g.word], rewritten[g.word] = words[g.word][:g.offset]+Redacted, true
		case g.value && !hide[g.word]:
			// An earlier part already hid this part with the tail.
		default:
			hide[g.word] = true
		}
	}
	out := slices.Clone(elements)
	touched := map[int]bool{}
	for i, h := range hide {
		if h || rewritten[i] {
			touched[owner[i]] = true
		}
	}
	for e := range touched {
		var rebuilt []string
		for i, w := range words {
			if owner[i] != e {
				continue
			}
			if hide[i] {
				w = Redacted
			}
			rebuilt = append(rebuilt, w)
		}
		out[e] = strings.Join(rebuilt, " ")
	}
	return out, true
}

// keywordShaped reports whether words[k], the command word, abbreviating
// keyword, reads as the keyword (spec §5.8): the keyword whole, three
// characters or more, one character (`k X` in a key chain), or two followed by
// a bare digit, an encryption type (`sh 7 X` in an EOS IPsec profile). An
// exec `sh ip int br` or `sh run` is not read as `shared-key`; an argument
// matches every abbreviation.
func keywordShaped(keyword string, words []string, k int) bool {
	w := words[k]
	switch {
	case strings.EqualFold(w, keyword), len(w) >= 3, len(w) == 1:
		return true
	case len(w) == 2:
		return k+1 < len(words) && len(words[k+1]) == 1 && words[k+1][0] >= '0' && words[k+1][0] <= '9'
	}
	return false
}

// keywordPart reports whether text, a part of a word split at the glue
// separators, reads as keyword: whole, or at three characters or more. A
// shorter part is a letter of an IPv6 literal or a slash-joined name, `a` in
// `2001:db8:a::1`, and no hex string of three or more characters abbreviates
// a keyword (round 3 of issue 19).
func keywordPart(keyword, text string) bool {
	return strings.EqualFold(keyword, text) || len(text) >= 3
}

// glued is one word as Redact matches it: a whole word, or the keyword or
// the value part of one glued with sep, with an option's leading `-` or `/`
// as lead.
type glued struct {
	word  int
	lead  string
	text  string
	sep   string
	value bool
	// offset is where a value part begins in its word.
	offset int
	// part is set on every part of a word split at the glue separators.
	part bool
}

// option splits an option's leading `-` and `/` from w; a word of nothing
// else is left whole.
func option(w string) (lead, text string) {
	text = strings.TrimLeft(w, "-/")
	if text == "" {
		return "", w
	}
	return w[:len(w)-len(text)], text
}

// AllRedactions is every built-in pattern, the default list and every
// platform's: what redacts text that belongs to no one platform, such as a
// line quoting a policy the daemon refused. Such text may quote a rule for
// any platform, so a command some platform keeps is read whole here too
// (keptCommands): its words are the same whichever device the rule is for.
func AllRedactions() []Redaction { return allRedactions(true) }

// AllRuleRedactions is AllRedactions with the patterns v0.1.0 shipped alone:
// what decides a rule's secret where no one platform is named.
func AllRuleRedactions() []Redaction { return allRedactions(false) }

func allRedactions(withLogOnly bool) []Redaction {
	var all []Redaction
	for _, name := range sortedKeys(redactions) {
		all = append(all, redactions[name]...)
	}
	if withLogOnly {
		for _, name := range sortedKeys(logOnly) {
			all = append(all, logOnly[name]...)
		}
	}
	var kept [][]string
	for _, name := range sortedKeys(keptCommands) {
		kept = append(kept, keptCommands[name]...)
	}
	for i := range all {
		all[i].kept = kept
	}
	return all
}

// RedactQuoted is line with every quoted value in it — "…" as %q writes one,
// or `…` — redacted as prose is (RedactProse): word by word as a rule is,
// split by whitespace and then by punctuation and a regex's operators, so
// the `^snmp-server community X` a diff prints of a config check is read as
// its words (final review I3). A rule's wildcards keep their places, and the
// rest of the line is left as it was. A value some built-in set ships as
// adapter text is lab text and prints as written (ShippedText), as platform
// show prints it. A line that quotes policy text, an error or a report, goes
// to a log like any other (spec §5.8).
func RedactQuoted(rules []Redaction, line string) string {
	return redactQuoted(rules, line, func(string) bool { return false })
}

// redactQuoted is RedactQuoted, with a quoted value keep says yes to printed
// as written.
func redactQuoted(rules []Redaction, line string, keep func(value string) bool) string {
	var out strings.Builder
	for i := 0; i < len(line); {
		var quoted, value string
		switch line[i] {
		case '"':
			q, err := strconv.QuotedPrefix(line[i:])
			if err != nil {
				break
			}
			quoted = q
			value, _ = strconv.Unquote(q)
		case '`':
			if end := strings.IndexByte(line[i+1:], '`'); end >= 0 {
				quoted = line[i : i+end+2]
				value = quoted[1 : len(quoted)-1]
			}
		}
		if quoted == "" {
			out.WriteByte(line[i])
			i++
			continue
		}
		shown, redacted := value, false
		if !keep(value) {
			shown, redacted = redactQuotedValue(rules, value)
		}
		switch {
		case !redacted:
			out.WriteString(quoted)
		case quoted[0] == '"':
			out.WriteString(strconv.Quote(shown))
		default:
			out.WriteString("`" + shown + "`")
		}
		i += len(quoted)
	}
	return out.String()
}

// redactQuotedValue is one quoted value as RedactQuoted prints it, and
// whether redaction changed it: read as a command, or as a name where Quoted
// made it.
func redactQuotedValue(rules []Redaction, value string) (string, bool) {
	if _, name := printedNames.Load(value); name {
		return redactValueBy(nameWords, rules, value)
	}
	return redactValueBy(commandWords, rules, value)
}

func redactValueBy(m matcher, rules []Redaction, value string) (string, bool) {
	if ShippedText(value) || isRendered(value) {
		return value, false
	}
	marked, restore := markAddresses(value)
	shown := restore(redactProse(m, rules, marked))
	if shown == strings.Join(strings.Fields(value), " ") {
		return value, false
	}
	return shown, true
}

// rendered holds the text a writer registered with Rendered.
var rendered sync.Map

// Rendered registers text port49 itself rendered, so RedactQuoted prints it
// as written: the class line and reply a projection hands an operator to
// paste into a device. The word-level patterns match a regex's pieces by
// accident, `cli` as an abbreviation of `client-secret`, and hid the words
// after them (issue 17). It guarantees no word the rules passed in hide, the
// platform's own and a block's extras as the secret check applies them, not
// every word the printer, which holds every platform's rules, would hide.
// port49d registers too, as it projects at runtime; the registry is
// append-only for the life of the process, so it grows with each distinct
// reply across reloads.
//
// The rule that makes the exemption safe: text is registered only when every
// word the printer's word-level pass (RedactProse) would hide is regex
// syntax, a word with no letter or digit in it such as `.`, or a word of
// proven, the rule words the projection proved against the shipped keyword
// tree, and the whitespace pass hides nothing. A hidden word is one prose
// word, so a proven word matches it only when the keyword has no separator
// in it. Anything else, a keyword glued to a literal as `community,X`, a
// word proven nowhere, prints redacted as it would unregistered. Rendered
// reports whether it registered text. Only exact text is exempt.
func Rendered(rules []Redaction, text string, proven []string) bool {
	if _, hid := RedactRule(rules, strings.Fields(text)); hid {
		return false
	}
	var words []string
	for _, sp := range proseWord.FindAllStringIndex(text, -1) {
		if text[sp[0]] != '\\' {
			words = append(words, text[sp[0]:sp[1]])
		}
	}
	out, hid := RedactRule(rules, words)
	for i, w := range words {
		if !hid || out[i] == w || !strings.ContainsFunc(w, func(r rune) bool { return unicode.IsLetter(r) || unicode.IsDigit(r) }) {
			continue
		}
		if !slices.ContainsFunc(proven, func(p string) bool { return strings.EqualFold(p, w) }) {
			return false
		}
	}
	rendered.Store(text, struct{}{})
	return true
}

func isRendered(text string) bool {
	_, ok := rendered.Load(text)
	return ok
}

// RedactRecord applies rules to a record's raw pairs and its vector, which are
// two spellings of one command: the raw pairs keep a pipeline the engine's
// vector drops, and drop a `<cr>` a vector may keep. Each pattern is judged
// on its own against both forms as sent. Where it removes words from one form
// and matches nothing in the other, the other loses every argument — removing
// more rather than leaving the secret in the form the pattern missed — and
// that holds whatever another pattern did to either form (spec §5.8). The
// results of every pattern are merged: a word any of them removed is removed.
func RedactRecord(rules []Redaction, raw, vector []string) ([]string, []string, bool) {
	at, elements := rawElements(raw)
	// A URL's password is removed wherever it is, pattern or none; what each
	// pattern adds is judged against that.
	baseRaw, urlRaw := Redact(nil, elements)
	baseVector, urlVector := Redact(nil, vector)
	raws, vectors := [][]string{baseRaw}, [][]string{baseVector}
	// Every argument: the rule check refuses this pattern in a file, where it
	// would blank every record; here it applies to one record already found
	// to carry a secret.
	one := 1
	everything := []Redaction{{Match: []string{"**"}, From: &one}}
	redacted := urlRaw || urlVector
	for _, rule := range rules {
		r, _ := Redact([]Redaction{rule}, elements)
		v, _ := Redact([]Redaction{rule}, vector)
		inRaw, inVector := !slices.Equal(r, baseRaw), !slices.Equal(v, baseVector)
		switch {
		case inRaw && !inVector:
			v, _ = Redact(everything, vector)
		case inVector && !inRaw:
			r, _ = Redact(everything, elements)
		case !inRaw:
			continue
		}
		raws, vectors, redacted = append(raws, r), append(vectors, v), true
	}
	if !redacted {
		return raw, vector, false
	}
	out := slices.Clone(raw)
	for k, e := range merge(elements, raws) {
		j := strings.IndexAny(out[at[k]], "=*")
		out[at[k]] = out[at[k]][:j+1] + e
	}
	return out, merge(vector, vectors), true
}

// merge is elements with every word any of outs changed taken from an out
// that changed it. Redact rebuilds an element it touches from its words, one
// for one, so the words of an element line up across every out.
func merge(elements []string, outs [][]string) []string {
	merged := slices.Clone(elements)
	for e, orig := range elements {
		var words []string
		for _, out := range outs {
			if out[e] == orig {
				continue
			}
			if words == nil {
				words = strings.Fields(orig)
			}
			for i, w := range strings.Fields(out[e]) {
				if w != strings.Fields(orig)[i] {
					words[i] = w
				}
			}
		}
		if words != nil {
			merged[e] = strings.Join(words, " ")
		}
	}
	return merged
}

// RedactRule applies rules to a policy rule's words wherever the rule is
// echoed — a record's matched rules, a denial's server_msg — because a rule
// written with a literal secret in it is no safer in a log than a typed one.
// A wildcard, `*` or `**`, is not a secret and keeps its place, so a rule such
// as `username * secret **` is echoed as written.
func RedactRule(rules []Redaction, words []string) ([]string, bool) {
	return redactRule(commandWords, rules, words)
}

// HidingKeyword is the keyword of the first pattern, built in or a site's own, that makes
// RedactRule hide something in words, `client-secret` for `set cli X`, or ""
// where none does, the pattern names a position, or what is hidden is a
// password in a URL, which needs no keyword. The word is the table's and
// never one of words, so a message may print it.
func HidingKeyword(platformName string, words []string, site ...Redaction) string {
	if _, hidden := RedactRule(nil, words); hidden {
		return ""
	}
	for _, r := range append(RuleRedactions(platformName), site...) {
		if r.After == "" {
			continue
		}
		if _, hidden := RedactRule([]Redaction{r}, words); hidden {
			return r.After
		}
	}
	return ""
}

func redactRule(m matcher, rules []Redaction, words []string) ([]string, bool) {
	out, redacted := redactBy(m, rules, words)
	if !redacted {
		return words, false
	}
	redacted = false
	for i, w := range words {
		if w == "*" || w == "**" || isAddressMark(w) {
			out[i] = w
		}
		redacted = redacted || out[i] != w
	}
	if !redacted {
		return words, false
	}
	return out, true
}

// rawElements is where in raw the command's elements are, and their values:
// the cmd and cmd-arg pairs, a trailing `<cr>` aside.
func rawElements(raw []string) (at []int, elements []string) {
	for i, a := range raw {
		j := strings.IndexAny(a, "=*")
		if j < 0 || (a[:j] != "cmd" && a[:j] != "cmd-arg") {
			continue
		}
		at, elements = append(at, i), append(elements, a[j+1:])
	}
	if n := len(elements); n > 0 && elements[n-1] == "<cr>" {
		at, elements = at[:n-1], elements[:n-1]
	}
	return at, elements
}

// matchWords reports whether pattern matches every word, anchored at both
// ends: a word matches itself or an abbreviation of it (m.word), `*` one
// word, `**` any number.
func matchWords(m matcher, pattern, words []string) bool {
	if len(pattern) == 0 {
		return len(words) == 0
	}
	switch pattern[0] {
	case "**":
		for i := 0; i <= len(words); i++ {
			if matchWords(m, pattern[1:], words[i:]) {
				return true
			}
		}
		return false
	case "*":
		return len(words) > 0 && matchWords(m, pattern[1:], words[1:])
	}
	return len(words) > 0 && m.word(pattern[0], words[0]) && matchWords(m, pattern[1:], words[1:])
}

// sameWord reports whether word, as a pattern writes it, is the word sent:
// equal ignoring case, or a shorter prefix of it, as an abbreviation is.
func sameWord(word, sent string) bool {
	if strings.EqualFold(word, sent) {
		return true
	}
	return sent != "" && len(sent) < len(word) && strings.EqualFold(word[:len(sent)], sent)
}

// redactURL replaces the password in a URL's userinfo,
// `scheme://user:password@host...` in any scheme, and keeps the scheme, user
// and host, so the audit still shows where a configuration was copied (task 10
// re-review C3). No `after:` pattern can hide part of a word. The userinfo
// ends at the last `@`, so a password holding one, or a path after it,
// removes more rather than less. A credential in the query string, a
// presigned `X-Amz-Signature` or an `access_token` (queryCredentials), is
// replaced the same way, its name kept (task 10 re-review, parked).
func redactURL(word string) (string, bool) {
	i := strings.Index(word, "://")
	if i < 0 {
		return word, false
	}
	out, redacted := word, false
	rest := word[i+3:]
	if at := strings.LastIndex(rest, "@"); at >= 0 {
		if colon := strings.Index(rest[:at], ":"); colon >= 0 {
			out, redacted = word[:i+3]+rest[:colon+1]+Redacted+rest[at:], true
		}
	}
	q := strings.Index(out, "?")
	if q < 0 {
		return out, redacted
	}
	query := out[q+1:]
	var b strings.Builder
	for len(query) > 0 {
		end := strings.IndexAny(query, "&;")
		param, sep := query, ""
		if end >= 0 {
			param, sep, query = query[:end], query[end:end+1], query[end+1:]
		} else {
			query = ""
		}
		if eq := strings.Index(param, "="); eq > 0 && slices.Contains(queryCredentials, strings.ToLower(param[:eq])) {
			param, redacted = param[:eq+1]+Redacted, true
		}
		b.WriteString(param + sep)
	}
	return out[:q+1] + b.String(), redacted
}

// queryCredentials are the query parameters whose value is a credential,
// compared ignoring case: the AWS presigned-URL signature, credential and
// session token, a generic signature and token, and a password or key.
var queryCredentials = []string{"x-amz-signature", "x-amz-credential", "x-amz-security-token", "sig", "signature",
	"token", "access_token", "password", "passwd", "key", "secret"}

// proseWord is a word of prose as redaction reads it: punctuation separates
// words as whitespace does, so a value glued to `community)` or `community:`
// is still the word after `community` (spec §5.8). A regex's anchors and
// operators, `^`, `$`, `|`, `\`, `*` and `+`, separate too, so a block's
// config check match `^snmp-server community X` is read as its words, and an
// escape, `\s` or `\S`, is one separator, never the word `s`, which would
// read as `secret`'s abbreviation (task 15 re-review 2, R1). An escaped
// backslash, `\\`, is one separator too, taken first, so the letter after
// it starts a word rather than an escape: `password\\SEKRIT` is not read as
// `password`, `\S`, `EKRIT` (task 15 re-review 3, S1). The pattern's first
// two alternatives find the escapes, which RedactProse skips.
// Over-redaction is the accepted cost.
var proseWord = regexp.MustCompile("\\\\\\\\|\\\\[A-Za-z]|[^\\s()\\[\\]{}<>,;:!?\"'=`^$|\\\\*+]+")

// RedactProse is text redacted as a rule is, first by whitespace, which is
// where a URL's password is found whole, and then by proseWord, with the
// text's punctuation kept where it was: what a report prints of text a
// `platforms:` block wrote, a fallback note or a config check's says.
func RedactProse(patterns []Redaction, text string) string {
	return redactProse(commandWords, patterns, text)
}

func redactProse(m matcher, patterns []Redaction, text string) string {
	words, _ := redactRule(m, patterns, strings.Fields(text))
	text = strings.Join(words, " ")
	var spans [][]int
	for _, sp := range proseWord.FindAllStringIndex(text, -1) {
		if text[sp[0]] != '\\' {
			spans = append(spans, sp)
		}
	}
	words = make([]string, len(spans))
	for i, sp := range spans {
		words[i] = text[sp[0]:sp[1]]
	}
	out, ok := redactRule(m, patterns, words)
	if !ok {
		return text
	}
	var b strings.Builder
	last := 0
	for i, sp := range spans {
		b.WriteString(text[last:sp[0]])
		b.WriteString(out[i])
		last = sp[1]
	}
	b.WriteString(text[last:])
	return b.String()
}

// RedactProseElements reports, for each span of text (byte offsets, one per
// element a caller joined into text), whether RedactProse would hide a word
// that overlaps it: the same two passes, whitespace words and then proseWord
// words, with each hidden word mapped back to the text it came from. A
// caller that prints the elements one by one hides every element RedactProse
// would have hidden had it read the whole text.
func RedactProseElements(patterns []Redaction, text string, spans [][2]int) []bool {
	hidden := make([]bool, len(spans))
	mark := func(from, to int) {
		for i, sp := range spans {
			if from < sp[1] && sp[0] < to {
				hidden[i] = true
			}
		}
	}
	// Split as strings.Fields does, which RedactProse uses: on Unicode
	// space, NBSP and \v included.
	var fields [][]int
	start := -1
	for i, r := range text {
		switch {
		case unicode.IsSpace(r) && start >= 0:
			fields, start = append(fields, []int{start, i}), -1
		case !unicode.IsSpace(r) && start < 0:
			start = i
		}
	}
	if start >= 0 {
		fields = append(fields, []int{start, len(text)})
	}
	words := make([]string, len(fields))
	for i, f := range fields {
		words[i] = text[f[0]:f[1]]
	}
	out, _ := RedactRule(patterns, words)
	// joined is the text as the second pass reads it; at[i] is where field i
	// begins in it, and an unchanged field keeps its offsets.
	var joined strings.Builder
	at := make([]int, len(fields))
	for i, w := range out {
		if i > 0 {
			joined.WriteByte(' ')
		}
		at[i] = joined.Len()
		joined.WriteString(w)
		if w != words[i] {
			mark(fields[i][0], fields[i][1])
		}
	}
	t := joined.String()
	var found [][]int
	for _, sp := range proseWord.FindAllStringIndex(t, -1) {
		if t[sp[0]] != '\\' {
			found = append(found, sp)
		}
	}
	pw := make([]string, len(found))
	for i, sp := range found {
		pw[i] = t[sp[0]:sp[1]]
	}
	out2, _ := RedactRule(patterns, pw)
	for i, sp := range found {
		if out2[i] == pw[i] {
			continue
		}
		j := 0
		for j+1 < len(fields) && at[j+1] <= sp[0] {
			j++
		}
		if out[j] != words[j] {
			continue
		}
		start := fields[j][0] + sp[0] - at[j]
		mark(start, start+sp[1]-sp[0])
	}
	return hidden
}

// HiddenValues are the values RedactRule hides in a rule's words: each word
// it changed, less what it kept of the word, so `key=X` gives `X`. A writer
// that knows them can redact a value wherever a line prints it, not only in
// a quoted rule (RedactValues).
func HiddenValues(rules []Redaction, words []string) []string {
	out, ok := RedactRule(rules, words)
	if !ok || len(out) != len(words) {
		return nil
	}
	var values []string
	for i, w := range words {
		o := out[i]
		if o == w {
			continue
		}
		pre := 0
		for pre < len(w) && pre < len(o) && w[pre] == o[pre] {
			pre++
		}
		suf := 0
		for suf < len(w)-pre && suf < len(o)-pre && w[len(w)-1-suf] == o[len(o)-1-suf] {
			suf++
		}
		if v := w[pre : len(w)-suf]; v != "" {
			values = append(values, v)
		}
	}
	return values
}

// RedactValues is line with every occurrence of each value that stands as a
// word of its own, bounded by anything but a letter, a digit or `_`, and in
// any letter case by Unicode case folding, replaced by Redacted: a report that derives text from a
// secret-bearing rule, a word it names, prints no more of the secret than
// the rule's own quoted form does (spec §5.8). A value is matched as %q and
// QuoteToASCII write it too, so a `"` or `\` escaped in a quoted rule does
// not carry it past (task 12b review I1). A value split or otherwise
// rewritten is past it, and is left out where the text is made (QuoteShown).
func RedactValues(values []string, line string) string {
	for _, v := range values {
		if v == "" || v == Redacted {
			continue
		}
		// QuoteToASCII writes a non-ASCII letter as its code point, which
		// folding cannot match across case: each case is its own form.
		forms := []string{v}
		for _, q := range []string{strconv.Quote(v), strconv.QuoteToASCII(v), strconv.QuoteToASCII(strings.ToLower(v)),
			strconv.QuoteToASCII(strings.ToUpper(v))} {
			if f := q[1 : len(q)-1]; !slices.Contains(forms, f) {
				forms = append(forms, f)
			}
		}
		for _, f := range forms {
			line = redactValue(f, line)
		}
	}
	return line
}

// redactValue is line with every occurrence of v that stands as a word of
// its own, in any letter case by Unicode case folding, replaced by Redacted:
// a folded occurrence may differ from v in bytes, `ſ` for `s`.
func redactValue(v, line string) string {
	var b strings.Builder
	last := 0
	for i := 0; i < len(line); {
		end, ok := foldPrefix(line[i:], v)
		if ok && !(i > 0 && wordByte(line[i-1])) && !(i+end < len(line) && wordByte(line[i+end])) {
			b.WriteString(line[last:i])
			b.WriteString(Redacted)
			i += end
			last = i
			continue
		}
		_, size := utf8.DecodeRuneInString(line[i:])
		i += size
	}
	b.WriteString(line[last:])
	return b.String()
}

// foldPrefix reports whether s begins with v under Unicode simple case
// folding, as strings.EqualFold compares, and how many bytes of s that is.
func foldPrefix(s, v string) (int, bool) {
	n := 0
	for _, want := range v {
		if n >= len(s) {
			return 0, false
		}
		got, size := utf8.DecodeRuneInString(s[n:])
		if !strings.EqualFold(string(got), string(want)) {
			return 0, false
		}
		n += size
	}
	return n, n > 0
}

// RegexShown is a reply attribute's regex as a report prints it: whole, or
// Redacted where it carries one of values in any form the regex writes a
// word, a letter as `[hH]` or a character escaped, which no writer's pass
// recognizes (spec §5.8; task 12b review I1).
func RegexShown(values []string, re string) string {
	plain := regexLetter.ReplaceAllStringFunc(re, func(m string) string {
		if strings.EqualFold(m[1:2], m[2:3]) {
			return m[1:2]
		}
		return m
	})
	plain = regexEscape.ReplaceAllString(plain, "$1")
	if RedactValues(values, plain) != plain {
		return Redacted
	}
	return re
}

var (
	regexLetter = regexp.MustCompile(`\[[a-zA-Z][a-zA-Z]\]`)
	regexEscape = regexp.MustCompile(`\\(.)`)
)

// QuoteShown is s quoted as %q quotes it, with every value in values
// redacted first (RedactValues): how a report quotes text derived from a
// rule, so a value %q would escape, one with a `"` or `\`, never reaches a
// line in its escaped form (spec §5.8; task 12b review I1).
func QuoteShown(values []string, s string) string {
	return strconv.Quote(RedactValues(values, s))
}

func wordByte(c byte) bool {
	return c == '_' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

// NoEffect reports whether a site's own `after` word begins with `*` in a form
// that v0.1.0 loaded and that hides nothing: `*` alone, or a `*` anywhere but
// the start, or fewer than three characters behind it. It loads and stays
// inert, and a notice says so.
func (r Redaction) NoEffect() bool {
	return r.After != "" && strings.Contains(r.After, "*") && r.checkEnding() != nil
}

// RuleSite is a site's own patterns as v0.1.0 read them, for what decides what
// a device is sent: a word that begins with `*` is a literal word there, and
// it hid nothing.
func RuleSite(site []Redaction) []Redaction {
	out := slices.Clone(site)
	for i := range out {
		if strings.Contains(out[i].After, "*") {
			out[i].literal = true
		}
	}
	return out
}

// checkEnding refuses an `after` that uses `*` other than as the start of a
// word read by its ending with three characters behind it.
func (r Redaction) checkEnding() error {
	if strings.Contains(strings.TrimPrefix(r.After, "*"), "*") || strings.HasPrefix(r.After, "*") && len(r.After) < 4 {
		return errors.New("after: a * may only stand at the start, with at least three characters of the end of " +
			"a word behind it, for example *-password")
	}
	return nil
}
