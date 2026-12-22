package docgen

import (
	"strings"
	"unicode"
)

// A paragraph on a reference page is at most about sixty words, so a reader can take it in at once. Text
// that is longer is cut after a sentence, never in the middle of one, and no word is dropped. A sentence
// that is longer than the limit stays whole.

// maxParagraphWords is the length above which a paragraph is cut.
const maxParagraphWords = 60

// abbreviations end in a full stop and do not end a sentence.
var abbreviations = []string{"e.g.", "i.e.", "etc.", "vs.", "approx."}

// sentences cuts one paragraph of prose after each sentence. A full stop, question mark or exclamation mark
// ends one when a space follows and the next thing is a capital letter, a code span, a link or a bracket. A
// stop inside a code span or a link target does not.
func sentences(p string) []string {
	var out []string
	rs := []rune(p)
	start, inCode, depth := 0, false, 0
	for i, r := range rs {
		switch {
		case r == '`':
			inCode = !inCode
		case inCode:
		case r == '(' && i > 0 && rs[i-1] == ']':
			depth++
		case r == ')' && depth > 0:
			depth--
		case (r == '.' || r == '?' || r == '!') && depth == 0 && i+2 < len(rs) && rs[i+1] == ' ':
			next := rs[i+2]
			if !(unicode.IsUpper(next) || next == '`' || next == '[' || next == '*' || next == '(') {
				continue
			}
			text := string(rs[start : i+1])
			ends := false
			for _, a := range abbreviations {
				ends = ends || strings.HasSuffix(text, a)
			}
			if ends {
				continue
			}
			out = append(out, strings.TrimSpace(text))
			start = i + 1
		}
	}
	if tail := strings.TrimSpace(string(rs[start:])); tail != "" {
		out = append(out, tail)
	}
	return out
}

func words(s string) int { return len(strings.Fields(s)) }

// splitParagraph is p as paragraphs of at most maxParagraphWords where its sentences allow.
func splitParagraph(p string) []string {
	p = oneLine(p)
	if words(p) <= maxParagraphWords {
		return []string{p}
	}
	var out []string
	cur := ""
	for _, s := range sentences(p) {
		if cur != "" && words(cur)+words(s) > maxParagraphWords {
			out = append(out, cur)
			cur = ""
		}
		if cur != "" {
			cur += " "
		}
		cur += s
	}
	if cur != "" {
		out = append(out, cur)
	}
	return out
}

// isProse is whether a block of markdown is a plain paragraph: not a heading, list, table, code, quote, box or html.
func isProse(block string) bool {
	t := strings.TrimLeft(block, " ")
	if t == "" || len(block)-len(t) >= 4 {
		return false
	}
	for _, p := range []string{"#", "- ", "* ", "|", "```", ">", "!!!", "???", "<", "=== ", "---", "1. "} {
		if strings.HasPrefix(t, p) {
			return false
		}
	}
	return !strings.Contains(block, "\n- ") && !strings.Contains(block, "\n* ") && !strings.Contains(block, "\n|") &&
		!strings.Contains(block, "\n   ") && !strings.Contains(block, "\n    ")
}

// proseBlocks is markdown with each long plain paragraph cut after a sentence. Lists, tables, code and boxes
// are left as they are, and so are paragraphs inside a code fence.
func proseBlocks(md string) string {
	var out []string
	fence := false
	for _, block := range strings.Split(md, "\n\n") {
		if n := strings.Count(block, "```"); n%2 == 1 {
			fence = !fence
			out = append(out, block)
			continue
		} else if fence || n > 0 || !isProse(block) {
			out = append(out, block)
			continue
		}
		out = append(out, strings.Join(splitParagraph(block), "\n\n"))
	}
	return strings.Join(out, "\n\n")
}

// cellText is s for one table cell: each paragraph on one line, a long one cut after a sentence, and the
// paragraphs separated by a line break. A pipe is escaped.
func cellText(s string) string {
	var paras []string
	for _, block := range strings.Split(strings.TrimSpace(s), "\n\n") {
		paras = append(paras, splitParagraph(block)...)
	}
	return strings.ReplaceAll(strings.Join(paras, "<br><br>"), "|", `\|`)
}
