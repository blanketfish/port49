package docgen

import (
	"strings"
	"testing"
)

func sentence(n int, mark string) string {
	return mark + " " + strings.TrimSpace(strings.Repeat("word ", n-1)) + "."
}

// A paragraph over the limit is cut after a sentence, no word is lost, and a full stop inside a code span,
// a link or "e.g." does not end a sentence.
func TestLongParagraphsAreCutAfterASentence(t *testing.T) {
	long := sentence(30, "One") + " " + sentence(30, "Two") + " See `a. B` and [x](y.md#z. Q), e.g. Three. " + sentence(30, "Four")
	got := splitParagraph(long)
	if len(got) < 2 {
		t.Fatalf("a %d word paragraph was not cut: %q", words(long), got)
	}
	for _, p := range got {
		if words(p) > maxParagraphWords {
			t.Errorf("a piece has %d words: %q", words(p), p)
		}
	}
	if strings.Join(got, " ") != oneLine(long) {
		t.Errorf("words were lost or changed:\n%q\n%q", strings.Join(got, " "), oneLine(long))
	}
	for _, p := range got {
		if strings.HasPrefix(p, "B`") || strings.HasPrefix(p, "Q)") || strings.HasPrefix(p, "Three") {
			t.Errorf("cut inside a code span, a link or after e.g.: %q", p)
		}
	}
	if short := "A short one. Two sentences."; len(splitParagraph(short)) != 1 {
		t.Error("a short paragraph was cut")
	}
	if one := sentence(80, "Only"); len(splitParagraph(one)) != 1 {
		t.Error("a single long sentence was cut inside")
	}
}

func TestCellTextBreaksBetweenParagraphsAndEscapesPipes(t *testing.T) {
	got := cellText("First a|b.\n\nSecond.\n")
	if got != `First a\|b.<br><br>Second.` {
		t.Errorf("cellText = %q", got)
	}
	long := cellText(sentence(40, "A") + " " + sentence(40, "B"))
	if strings.Count(long, "<br><br>") != 1 {
		t.Errorf("a long cell was not cut once: %q", long)
	}
}

// proseBlocks cuts a plain paragraph and leaves a list, a table, a box and a code block as they are.
func TestProseBlocksLeavesStructureAlone(t *testing.T) {
	long := sentence(40, "A") + " " + sentence(40, "B")
	md := long + "\n\n- " + long + "\n\n| a | b |\n|---|---|\n| " + long + " | x |\n\n!!! warning\n    " + long +
		"\n\n```sh\n" + long + "\n\nsecond block of the fence\n```\n\n" + long + "\n"
	got := proseBlocks(md)
	if strings.Count(got, "\n\nB ") != 2 {
		t.Errorf("want the two plain paragraphs cut, got:\n%s", got)
	}
	for _, keep := range []string{"- " + long + "\n", "| " + long + " | x |", "    " + long + "\n", "second block of the fence\n```"} {
		if !strings.Contains(got, keep) {
			t.Errorf("structure was changed, lost %.50q", keep)
		}
	}
}

func TestSentencesEndOnlyWhereASentenceEnds(t *testing.T) {
	got := sentences("See `a. B` and [x](y.md#z. Q), e.g. Three. Next one? Yes! Last.")
	want := []string{"See `a. B` and [x](y.md#z. Q), e.g. Three.", "Next one?", "Yes!", "Last."}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Errorf("sentences = %q, want %q", got, want)
	}
}
