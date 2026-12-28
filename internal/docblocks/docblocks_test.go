package docblocks

import (
	"strings"
	"testing"
)

const page = "text\n```sh\nuntitled\n```\n\n=== \"Helm\"\n\n    ```sh title=\"Where you run kubectl and helm\"\n    one \\\n      two\n    ```\n\n" +
	"```yaml title=\"/etc/port49/port49d.yaml\"\nlisten: \":49\"\n```\n\n```text\nout\n```\n\n```sh\nunclosed\n"

func TestBlocksFindsUntitledTitledAndIndentedBlocks(t *testing.T) {
	got := Blocks(page)
	if len(got) != 4 {
		t.Fatalf("got %d blocks, want 4: %+v", len(got), got)
	}
	want := []Block{
		{"sh", "", 2, "untitled\n"},
		{"sh", "Where you run kubectl and helm", 8, "one \\\n  two\n"},
		{"yaml", "/etc/port49/port49d.yaml", 13, "listen: \":49\"\n"},
		{"text", "", 17, "out\n"},
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("block %d = %+v, want %+v", i, got[i], want[i])
		}
	}
}

func TestLangKeepsOnlyThatLanguageWhateverTheTitle(t *testing.T) {
	if got := Lang(page, "sh"); len(got) != 2 || got[1].Title == "" {
		t.Fatalf("Lang(sh) = %+v: it must return the titled block too", got)
	}
	if got := Lang(page, "ruby"); len(got) != 0 {
		t.Errorf("Lang(ruby) = %+v", got)
	}
}

func TestAfterSaysWhenTheMarkerIsMissing(t *testing.T) {
	if _, ok := After(page, "no such heading"); ok {
		t.Error("After found a marker that is not there")
	}
	if rest, ok := After(page, "=== \"Helm\""); !ok || len(Lang(rest, "sh")) != 1 {
		t.Errorf("After lost the block below the marker: %q", rest)
	}
}

func TestTabsReadNestedTabsAndStopWhereTheIndentDoes(t *testing.T) {
	text := "1. Step:\n\n    === \"systemd\"\n\n        ```sh\n        one\n        ```\n\n    === \"Helm\"\n\n        helm text\n\n2. Next\n\n=== \"systemd\"\n\n    two\n"
	got, ok := Tabs(text, "systemd")
	if !ok || !strings.Contains(got, "one") || !strings.Contains(got, "two") || strings.Contains(got, "helm text") || strings.Contains(got, "Next") {
		t.Fatalf("Tabs = %q, %v: want the text of both systemd tabs and nothing else", got, ok)
	}
	if _, ok := Tabs(text, "Containers"); ok {
		t.Error("Tabs found a tab that is not there")
	}
}
