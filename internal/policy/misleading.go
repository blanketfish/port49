package policy

import (
	"fmt"
	"slices"
	"strings"
	"unicode"
)

// Two rules tell a word that reads as another from an honest one (spec §12).
//
// Text typed for a device (a rule, a regex, a test's command) is judged
// strictly, word by word, because a device sends ASCII: every invisible
// character fails, and so does anything that reads as an ASCII character and
// is not one. A word that mixes ASCII letters with letters of Cyrillic, Greek,
// Armenian, Cherokee, Lisu or Coptic fails too. Zürich, 東京DC1 and Москва pass.
//
// A name (a site, a group, a key, the name of a role, a scope or a subject) is
// judged mildly, because the inventory and the directory spell them in any
// language: only a look-alike letter inside a word with ASCII letters fails
// (netоps), and invisible characters where the script does not need them. A
// name written wholly in look-alikes (Сура, ＴＯＫＹＯ) cannot be told from an
// ASCII one: it is a note that does not fail. Two names that read the same fail.

// typedOffenders are the characters that make a word of text typed for a
// device mislead, once each.
func typedOffenders(text string) []rune {
	var out []rune
	add := func(rs ...rune) {
		for _, r := range rs {
			if !slices.Contains(out, r) {
				out = append(out, r)
			}
		}
	}
	var last rune
	for _, r := range text {
		if r == dotAbove && (last == 'i' || last == 'j') {
			add(r)
		}
		last = r
	}
	for _, run := range strings.FieldsFunc(text, func(r rune) bool {
		_, c := typedConfusable(r)
		return !unicode.IsLetter(r) && !c && !invisible(r)
	}) {
		var ascii, other bool
		var looks, foreign []rune
		for _, r := range run {
			_, c := typedConfusable(r)
			switch {
			case invisible(r):
				add(r)
			case c:
				looks = append(looks, r)
			case r < 0x80:
				ascii = true
			default:
				other = true
			}
			if unicode.IsLetter(r) && r >= 0x80 && mixes(r) {
				foreign = append(foreign, r)
			}
		}
		if len(looks) > 0 && (ascii || !other) {
			add(looks...)
		}
		if ascii && len(foreign) > 0 {
			add(foreign...)
		}
	}
	return out
}

// misleading is whether text typed for a device misleads.
func misleading(text string) bool { return len(typedOffenders(text)) > 0 }

// nameOffenders are the characters that make a name mislead, once each, and
// whether the name is written wholly in look-alikes, so that it cannot be told
// from an ASCII one.
func nameOffenders(text string) (bad []rune, lookAlike bool) {
	add := func(r rune) {
		if !slices.Contains(bad, r) {
			bad = append(bad, r)
		}
	}
	rs := []rune(text)
	rtl := slices.ContainsFunc(rs, func(r rune) bool {
		return unicode.In(r, unicode.Hebrew, unicode.Arabic, unicode.Syriac, unicode.Thaana, unicode.Nko)
	})
	for i, r := range rs {
		if invisible(r) && !neededInvisible(rs, i, rtl) {
			add(r)
		}
	}
	var honest, wholly, mixed bool
	for _, run := range strings.FieldsFunc(text, func(r rune) bool { return !unicode.IsLetter(r) && !invisible(r) }) {
		var ascii, other, own bool // own: a letter of the alphabet of the look-alikes, that no ASCII letter is like
		var looks []rune
		for _, r := range run {
			_, c := confusable(r)
			switch {
			case invisible(r):
			case c && unicode.IsLetter(r):
				looks = append(looks, r)
			case r < 0x80:
				ascii = true
			default:
				other = true
				own = own || !unicode.Is(unicode.Latin, r)
			}
		}
		honest = honest || other
		switch {
		case len(looks) > 0 && ascii && own:
			mixed = true // spelled as the inventory has it, in two alphabets
		case len(looks) > 0 && ascii:
			for _, r := range looks {
				add(r)
			}
		case len(looks) > 0 && !other:
			wholly = true
		}
	}
	return bad, (mixed || wholly && !honest) && len(bad) == 0
}

// neededInvisible is an invisible character that honest text has: a joiner
// between two characters outside ASCII (Persian, Hindi, a joined emoji), a
// direction mark in right-to-left text, a variation selector after a
// character outside ASCII.
func neededInvisible(rs []rune, i int, rtl bool) bool {
	r := rs[i]
	beyond := func(j int) bool {
		return j >= 0 && j < len(rs) && rs[j] >= 0x80 && !invisible(rs[j]) && !isLookAlikeLetter(rs[j])
	}
	switch {
	case r == '\u200c' || r == '\u200d':
		return beyond(i-1) && beyond(i+1)
	case r == '\u200e' || r == '\u200f' || r == '\u061c':
		return rtl
	case r == '\ufe0e' || r == '\ufe0f':
		return i > 0 && rs[i-1] >= 0x80
	}
	return false
}

func isLookAlikeLetter(r rune) bool {
	_, c := confusable(r)
	return c && unicode.IsLetter(r)
}

// skeleton is text with every look-alike written as the ASCII character it
// reads as and the invisible characters taken out: two names with one
// skeleton read the same.
func skeleton(text string) string {
	var b strings.Builder
	for _, r := range text {
		if to, ok := confusable(r); ok {
			r = to
		} else if invisible(r) {
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

// mixes is a letter of an alphabet whose letters pass for ASCII ones.
func mixes(r rune) bool {
	return unicode.In(r, unicode.Cyrillic, unicode.Greek, unicode.Armenian, unicode.Cherokee, unicode.Lisu, unicode.Coptic)
}

// invisible is a character nobody can see: the format characters (zero
// width, joiners, the soft hyphen, direction marks, overrides), the line and
// paragraph separators, the selectors and fillers that draw nothing.
func invisible(r rune) bool {
	switch {
	case r == '\u2028', r == '\u2029', r == '\u034f', r == '\u115f', r == '\u1160', r == '\u3164', r == '\uffa0', r == '\u17b4',
		r == '\u17b5', r == '\u2800', r >= '\u180b' && r <= '\u180d', r >= '\ufe00' && r <= '\ufe0f', r >= 0xe0100 && r <= 0xe01ef:
		return true
	}
	return unicode.Is(unicode.Cf, r)
}

// confusable is the ASCII character a character outside ASCII reads as.
func confusable(r rune) (rune, bool) {
	switch {
	case r < 0x80:
		return 0, false
	case r >= 0xff01 && r <= 0xff5e: // the full-width forms
		return r - 0xfee0, true
	case r >= 0x1d400 && r <= 0x1d6a3: // the mathematical letters
		if i := (r - 0x1d400) % 52; i < 26 {
			return 'A' + i, true
		} else {
			return 'a' + i - 26, true
		}
	case r >= 0x1d7ce && r <= 0x1d7ff:
		return '0' + (r-0x1d7ce)%10, true
	}
	to, ok := lookAlikes[r]
	return to, ok
}

// lookAlikes are characters of other alphabets, and the dashes, slashes and
// numerals that read as an ASCII character and are not one.
var lookAlikes = map[rune]rune{
	// Cyrillic
	'\u0430': 'a', '\u0441': 'c', '\u0435': 'e', '\u043e': 'o', '\u0440': 'p', '\u0445': 'x', '\u0443': 'y', '\u0456': 'i',
	'\u0458': 'j', '\u04bb': 'h', '\u0455': 's', '\u0501': 'd', '\u051b': 'q', '\u051d': 'w', '\u0475': 'v', '\u043a': 'k',
	'\u0410': 'A', '\u0412': 'B', '\u0421': 'C', '\u0415': 'E', '\u041d': 'H', '\u0406': 'I', '\u0408': 'J', '\u041a': 'K',
	'\u041c': 'M', '\u041e': 'O', '\u0420': 'P', '\u0405': 'S', '\u0422': 'T', '\u0425': 'X', '\u0423': 'Y',
	// Greek
	'\u03bf': 'o', '\u03b9': 'i', '\u03bd': 'v', '\u03c1': 'p', '\u03b1': 'a', '\u0391': 'A', '\u0392': 'B', '\u0395': 'E',
	'\u0396': 'Z', '\u0397': 'H', '\u0399': 'I', '\u039a': 'K', '\u039c': 'M', '\u039d': 'N', '\u039f': 'O', '\u03a1': 'P',
	'\u03a4': 'T', '\u03a5': 'Y', '\u03a7': 'X',
	// Armenian
	'\u0585': 'o', '\u0578': 'n', '\u057d': 'u', '\u0570': 'h', '\u0581': 'g', '\u054d': 'U', '\u0555': 'O',
	// Cherokee
	'\u13aa': 'A', '\u13f4': 'B', '\u13df': 'C', '\u13a0': 'D', '\u13ac': 'E', '\u13bb': 'H', '\u13e6': 'K', '\u13b7': 'M',
	'\u13e2': 'P', '\u13da': 'S', '\u13a2': 'T', '\u13d9': 'V', '\u13b3': 'W', '\u13c3': 'Z',
	// Lisu
	'\ua4d0': 'B', '\ua4d1': 'P', '\ua4d3': 'D', '\ua4da': 'C', '\ua4dc': 'Z', '\ua4df': 'M', '\ua4e2': 'S', '\ua4e3': 'R',
	'\ua4e7': 'H', '\ua4d4': 'T', '\ua4d6': 'G', '\ua4d7': 'K',
	// Coptic
	'\u2c80': 'A', '\u2c82': 'B', '\u2c88': 'E', '\u2c8e': 'H', '\u2c92': 'I', '\u2c94': 'K', '\u2c98': 'M', '\u2c9a': 'N',
	'\u2c9e': 'O', '\u2c9f': 'o', '\u2ca2': 'P', '\u2ca4': 'C', '\u2ca6': 'T', '\u2ca8': 'Y', '\u2cac': 'X',
	// Roman numerals
	'\u2160': 'I', '\u2164': 'V', '\u2169': 'X', '\u216c': 'L', '\u216d': 'C', '\u216e': 'D', '\u216f': 'M', '\u2170': 'i',
	'\u2174': 'v', '\u2179': 'x', '\u217c': 'l', '\u217d': 'c', '\u217e': 'd', '\u217f': 'm',
	// Hyphens and dashes, slashes and dots
	'\u2010': '-', '\u2011': '-', '\u2012': '-', '\u2013': '-', '\u2014': '-', '\u2015': '-', '\u2212': '-', '\ufe58': '-',
	'\ufe63': '-', '\u2043': '-', '\u2215': '/', '\u2044': '/', '\u2024': '.',
}

// typedOnly are Latin letters that are no ASCII letter and pass for one. Only text typed for a device is judged by
// them: a Turkish name has a dotless i.
var typedOnly = map[rune]rune{'\u0131': 'i', '\u0261': 'g', '\u1d00': 'a', '\u01c0': 'l', '\u0130': 'I', '\u2217': '*',
	'\u2018': '\'', '\u2019': '\'', '\u201c': '"', '\u201d': '"', '\u201e': '"', '\u30fc': '-', '\uff70': '-'}

// ligatures are two or three ASCII letters in one character, as text copied from a PDF has them.
var ligatures = map[rune]string{'\ufb00': "ff", '\ufb01': "fi", '\ufb02': "fl", '\ufb03': "ffi", '\ufb04': "ffl", '\ufb05': "st", '\ufb06': "st"}

// dotAbove is the combining dot that makes an ASCII i or j read as another letter.
const dotAbove = '\u0307'

// typedSkeleton is text as it was meant to be typed.
func typedSkeleton(text string) string {
	var b strings.Builder
	var last rune
	for _, r := range text {
		switch l, lig := ligatures[r]; {
		case lig:
			b.WriteString(l)
		case r == dotAbove && (last == 'i' || last == 'j'):
			continue
		default:
			if to, ok := typedConfusable(r); ok {
				r = to
			} else if invisible(r) {
				continue
			}
			b.WriteRune(r)
		}
		last = r
	}
	return b.String()
}

// typedConfusable is confusable, and the letters of typedOnly.
func typedConfusable(r rune) (rune, bool) {
	if to, ok := confusable(r); ok {
		return to, true
	}
	if l, ok := ligatures[r]; ok {
		return rune(l[0]), true
	}
	to, ok := typedOnly[r]
	return to, ok
}

// describeRune says what the character is, in words a reader of the file can
// act on, never the character itself.
func describeRune(r rune) string {
	code := fmt.Sprintf("U+%04X", r)
	switch {
	case r == '\r':
		return "a carriage return with no line feed after it (" + code + ")"
	case isBreak(r):
		return "a line break that many editors do not show (" + code + ")"
	case reorders(r):
		return "a character that changes the reading direction (" + code + ")"
	case invisible(r):
		return "a character that cannot be seen (" + code + ")"
	}
	to, ok := typedConfusable(r)
	switch {
	case r == dotAbove:
		return "a dot above a letter that a keyboard does not type (" + code + ")"
	case ok && unicode.IsLetter(r):
		return fmt.Sprintf("a letter that looks like `%c` but isn't one (%s)", to, code)
	case ok && to == '-':
		return "a character that looks like a hyphen but isn't one (" + code + ")"
	case ok:
		return fmt.Sprintf("a character that looks like `%c` but isn't one (%s)", to, code)
	case mixes(r):
		return "a letter of another alphabet inside a word of ASCII letters (" + code + ")"
	}
	return "a character that is not on a US keyboard (" + code + ")"
}
