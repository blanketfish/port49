//go:build linux

package inventory

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/blanketfish/port49/internal/testpki"
)

// CheckClient says what NewClient says for every input fault it checks: the URL's shape, the CA file, the
// key pair's files.
func TestCheckClientSaysWhatNewClientSays(t *testing.T) {
	rig := newAPIRig(t)
	leaf := testpki.Leaf{CommonName: "alice", Emails: []string{"alice@example.com"}}
	ca, cert, key := rig.clientFiles(t, leaf)
	missing := filepath.Join(t.TempDir(), "gone.pem")
	empty := filepath.Join(t.TempDir(), "empty.pem")
	writeFile(t, empty, nil, 0o644)
	wide := filepath.Join(filepath.Dir(key), "wide.pem")
	writeFile(t, wide, []byte("not-a-real-key"), 0o644)
	if err := os.Chmod(wide, 0o644); err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct{ url, ca, cert, key string }{
		"good":             {rig.srv.URL, ca, cert, key},
		"http":             {"http://inv.example:8443", ca, cert, key},
		"user information": {"https://ops:SECRET@inv.example:8443", ca, cert, key},
		"query":            {"https://inv.example:8443/?SECRET", ca, cert, key},
		"no ca":            {rig.srv.URL, "", cert, key},
		"missing ca":       {rig.srv.URL, missing, cert, key},
		"empty ca":         {rig.srv.URL, empty, cert, key},
		"missing cert":     {rig.srv.URL, ca, missing, key},
		"missing key":      {rig.srv.URL, ca, cert, missing},
		"world-readable":   {rig.srv.URL, ca, cert, wide},
	} {
		_, nerr := NewClient(c.url, c.ca, c.cert, c.key)
		cerr := CheckClient(c.url, c.ca, c.cert, c.key)
		if fmt.Sprint(nerr) != fmt.Sprint(cerr) {
			t.Errorf("%s: NewClient %v, CheckClient %v", name, nerr, cerr)
		}
	}
}
