package userconfig

import (
	"strings"
	"testing"
)

// An old key or value of config.yaml says its new name and the line, and nothing is read from the file.
func TestAnOldClientKeyOrValueSaysTheNewOne(t *testing.T) {
	for _, c := range []struct{ file, want string }{
		{"issued_key: pkcs11:id=%01\n", "`issued_key` is now called `sign_in_key`"},
		{"issued_key_store: file\n", "`issued_key_store` is now called `sign_in_key_store`"},
		{"method: x509\n", "`x509` is now called `certificate`"},
		{"method: directory\n", "`directory` is now called `directory_password`"},
	} {
		p := private(t, "config.yaml", c.file)
		if _, _, err := Load(p); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%q: got %v, want %q", c.file, err, c.want)
		}
	}
	// the new names load
	p := private(t, "config.yaml", "method: directory_password\nsign_in_key_store: file\n")
	if f, ok, err := Load(p); err != nil || !ok || f.Method != "directory_password" || f.IssuedKeyStore != "file" {
		t.Errorf("the new names: %+v %v %v", f, ok, err)
	}
}
