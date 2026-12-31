//go:build packages

package packages

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Every archive has its list of components, and the list names what is in the binaries: Go itself and a package that port49 uses.
func TestEveryArchiveHasItsListOfComponents(t *testing.T) {
	archives, err := filepath.Glob(filepath.Join("..", "..", "dist", "*.tar.gz"))
	if err != nil || len(archives) != 6 {
		t.Fatalf("dist has %d archives, want 6: run `make packages` first (%v)", len(archives), err)
	}
	sums, err := os.ReadFile(filepath.Join("..", "..", "dist", "SHA256SUMS"))
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range archives {
		raw, err := os.ReadFile(a + ".spdx.json")
		if err != nil {
			t.Error(err)
			continue
		}
		var doc struct {
			Packages []struct{ Name, VersionInfo string }
		}
		if err := json.Unmarshal(raw, &doc); err != nil {
			t.Errorf("%s.spdx.json: %v", a, err)
			continue
		}
		version := map[string]string{}
		for _, p := range doc.Packages {
			version[p.Name] = p.VersionInfo
		}
		for _, name := range []string{"stdlib", "golang.org/x/net"} {
			if version[name] == "" {
				t.Errorf("%s.spdx.json doesn't give a version for %s", a, name)
			}
		}
		if !strings.Contains(string(sums), filepath.Base(a)+".spdx.json") {
			t.Errorf("SHA256SUMS leaves out %s.spdx.json", filepath.Base(a))
		}
	}
}
