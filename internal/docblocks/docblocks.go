// Package docblocks reads the fenced code blocks of a documentation page, for the tests that run or check the
// commands a page gives.
//
// A page's fence may be indented, because it sits in a tab or a box, and may carry a title after the language:
//
//	```sh title="On the port49d server"
//
// A check that looked for a bare "```sh" line would skip every titled block without a word. Every check reads
// blocks through this package instead, and fails when it finds none where it expects one.
package docblocks

import "strings"

// A Block is one fenced code block.
type Block struct {
	Lang  string // the first word after the fence: sh, yaml, text; empty for a plain fence
	Title string // the title="..." text; empty if there is none
	Line  int    // the 1-based line of the opening fence
	Body  string // the lines between the fences, with the fence's indent taken off, each ending in a newline
}

// Blocks returns every fenced block of text, in order. An unclosed block at the end of text is dropped.
func Blocks(text string) []Block {
	var out []Block
	var cur *Block
	var indent string
	var body strings.Builder
	for i, line := range strings.Split(text, "\n") {
		trim := strings.TrimSpace(line)
		switch {
		case cur == nil && strings.HasPrefix(trim, "```") && !strings.HasPrefix(trim, "````"):
			indent = line[:len(line)-len(strings.TrimLeft(line, " \t"))]
			lang, title := info(strings.TrimPrefix(trim, "```"))
			cur = &Block{Lang: lang, Title: title, Line: i + 1}
			body.Reset()
		case cur != nil && trim == "```":
			cur.Body = body.String()
			out = append(out, *cur)
			cur = nil
		case cur != nil:
			body.WriteString(strings.TrimPrefix(line, indent))
			body.WriteString("\n")
		}
	}
	return out
}

// info splits what follows the opening fence into the language and the title.
func info(s string) (lang, title string) {
	lang, rest, _ := strings.Cut(strings.TrimSpace(s), " ")
	if _, after, ok := strings.Cut(rest, `title="`); ok {
		title, _, _ = strings.Cut(after, `"`)
	}
	return lang, title
}

// Lang returns the blocks of text written in lang, such as "sh".
func Lang(text, lang string) []Block {
	var out []Block
	for _, b := range Blocks(text) {
		if b.Lang == lang {
			out = append(out, b)
		}
	}
	return out
}

// After returns the text that follows the first occurrence of marker, and false if marker is not there. A check
// uses it to look only at the part of a page below a heading or an anchor.
func After(text, marker string) (string, bool) {
	_, after, ok := strings.Cut(text, marker)
	return after, ok
}

// Tabs returns the text of every tab of text that is named name, one after the other, and false when there is none. A tab starts at a line
// `=== "name"`, at any indent, and holds the lines after it that are blank or indented deeper than it: a step with two places for its commands has
// two such tabs.
func Tabs(text, name string) (string, bool) {
	lines := strings.Split(text, "\n")
	var all []string
	found := false
	for i, l := range lines {
		if strings.TrimSpace(l) != `=== "`+name+`"` {
			continue
		}
		found = true
		indent := len(l) - len(strings.TrimLeft(l, " "))
		for _, m := range lines[i+1:] {
			if strings.TrimSpace(m) != "" && len(m)-len(strings.TrimLeft(m, " ")) <= indent {
				break
			}
			all = append(all, m)
		}
	}
	return strings.Join(all, "\n"), found
}
