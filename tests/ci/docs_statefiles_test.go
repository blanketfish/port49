package ci

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The state files table on the requirements page names each file the code writes, under the name the code
// gives it, so a renamed file or a new one cannot leave the table behind.
func TestTheStateFilesTableNamesTheFilesTheCodeWrites(t *testing.T) {
	read := func(p string) string {
		b, err := os.ReadFile(filepath.Join("..", "..", filepath.FromSlash(p)))
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	page := read("docs/site/reference/requirements.md")
	for _, f := range []struct{ name, source, constant string }{
		{"restore.json", "internal/port49d/restorefloor.go", `".restore.json"`},
		{"marks.json", "internal/port49d/statedir_linux.go", `"marks.json"`},
		{"witness.json", "internal/port49d/statedir_linux.go", `"witness.json"`},
	} {
		if !strings.Contains(read(f.source), f.constant) {
			t.Errorf("%s no longer names %s: change the state files table", f.source, f.name)
		}
		if !strings.Contains(page, "| `"+f.name+"` |") {
			t.Errorf("the requirements page has no row for %s", f.name)
		}
	}
}
