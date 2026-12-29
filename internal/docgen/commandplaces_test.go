package docgen

import "testing"

// A command with two places says them as two sentences when a bracket would repeat itself.
func TestKeysStatusSaysItsTwoPlacesAsTwoSentences(t *testing.T) {
	want := "Run it on: your computer. With log files, run it in your policy folder."
	if got := runItOn("port49 keys status"); got != want {
		t.Fatalf("got %q", got)
	}
	if got := runItOn("port49 keys show"); got != "Run it on: your computer, in your policy folder." {
		t.Fatalf("another command changed: %q", got)
	}
}
