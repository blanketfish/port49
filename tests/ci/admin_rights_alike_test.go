package ci

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// An admin set up as the docs, the examples or a starter policy show has every admin right: whoever has the other admin rights of a list
// in a shipped file has sync_inventory and read_key_status too. A narrower list, one without reset_second_factor, is left alone.
func TestAFullAdminListHasSyncInventory(t *testing.T) {
	list := regexp.MustCompile(`api:\s*\[([^\]]*)\]`)
	var checked int
	for _, root := range []string{"../../docs/site", "../../deploy", "../../examples", "../../cmd", "../../internal/port49d"} {
		_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || strings.HasSuffix(p, "_test.go") || strings.Contains(p, "/reference/") {
				return nil
			}
			b, err := os.ReadFile(p)
			if err != nil {
				return nil
			}
			for _, m := range list.FindAllStringSubmatch(string(b), -1) {
				if strings.Contains(m[1], "reset_second_factor") {
					checked++
					for _, right := range []string{"sync_inventory", "read_key_status"} {
						if !strings.Contains(m[1], right) {
							t.Errorf("%s: an admin list with reset_second_factor has no %s: %s", p, right, m[0])
						}
					}
				}
			}
			return nil
		})
	}
	if checked == 0 {
		t.Fatal("no full admin list was found: the check looks in the wrong place")
	}
}
