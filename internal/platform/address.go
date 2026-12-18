package platform

import (
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// addressShaped is text that may hold an IP address: alone, with a prefix
// length or with a port. markAddresses parses it.
var addressShaped = regexp.MustCompile(`\[[0-9A-Fa-f:.]+\]:[0-9]{1,5}|[0-9A-Fa-f:.]*[:.][0-9A-Fa-f:.]*(?:/[0-9]{1,3})?`)

// addressMax is the longest text taken for an address: one of 45 bytes, in
// brackets, with a port.
const addressMax = 64

// markAddresses is text with each IP address in it a mark, a word of its own
// that no pattern reads as a keyword and that is never hidden, and what puts
// the addresses back. Without it the `a` of `2001:db8:a::1` is a keyword's
// abbreviation and the rest of the address its value.
func markAddresses(text string) (string, func(string) string) {
	same := func(s string) string { return s }
	if strings.Contains(text, "\x00") || !strings.ContainsAny(text, ":.") {
		return text, same
	}
	var b strings.Builder
	var marks, addresses []string
	last := 0
	for _, sp := range addressShaped.FindAllStringIndex(text, -1) {
		from, to, ok := addressIn(text, sp[0], sp[1])
		if !ok {
			continue
		}
		mark := "\x00" + strconv.Itoa(len(marks)) + "\x00"
		// A space parts the mark from what it was glued to, so
		// `password=10.0.0.1` is the keyword and then the mark.
		if r, _ := utf8.DecodeLastRuneInString(text[:from]); from > 0 && !unicode.IsSpace(r) {
			mark = " " + mark
		}
		if strings.HasPrefix(text[to:], "%") {
			to++ // a zone is a word after it
		}
		if r, _ := utf8.DecodeRuneInString(text[to:]); to < len(text) && !unicode.IsSpace(r) {
			mark += " "
		}
		b.WriteString(text[last:from] + mark)
		marks, addresses, last = append(marks, mark), append(addresses, text[from:to]), to
	}
	if len(marks) == 0 {
		return text, same
	}
	b.WriteString(text[last:])
	return b.String(), func(s string) string {
		for i, mark := range marks {
			s = strings.Replace(s, mark, addresses[i], 1)
		}
		return s
	}
}

func isAddressMark(word string) bool { return strings.HasPrefix(word, "\x00") }

// addressIn is where in text[from:to] an address is: not a piece of a longer
// word, and less the punctuation around it.
func addressIn(text string, from, to int) (int, int, bool) {
	if to-from > addressMax {
		return 0, 0, false
	}
	ends := []int{to}
	if i := strings.LastIndexByte(text[from:to], '/'); i >= 0 {
		ends = append(ends, from+i)
	}
	for end := ends[len(ends)-1]; end > from && strings.IndexByte(":.", text[end-1]) >= 0; {
		end--
		ends = append(ends, end)
	}
	for start := from; ; {
		if start == 0 || !wordByte(text[start-1]) {
			for _, end := range ends {
				if end > start && (end == len(text) || !wordByte(text[end])) && isAddress(text[start:end]) {
					return start, end, true
				}
			}
		}
		i := strings.IndexByte(text[start:to], ':')
		if i < 0 {
			return 0, 0, false
		}
		start += i + 1
	}
}

func isAddress(s string) bool {
	if _, err := netip.ParseAddr(s); err == nil {
		return true
	}
	if _, err := netip.ParsePrefix(s); err == nil {
		return true
	}
	_, err := netip.ParseAddrPort(s)
	return err == nil
}
