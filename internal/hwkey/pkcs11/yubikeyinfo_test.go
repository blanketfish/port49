//go:build hwkey_dlopen

package pkcs11

import "testing"

// Only a token that names itself a YubiKey is taken to report its tries after a wrong PIN, so only it is
// asked a PIN a second time.
func TestOnlyAYubiKeyIsKnownToReportItsTries(t *testing.T) {
	set := func(dst []byte, s string) {
		for i := range dst {
			dst[i] = ' '
		}
		copy(dst, s)
	}
	for name, c := range map[string]struct {
		manufacturer, label, model string
		want                       bool
	}{
		"a YubiKey by its label":        {"piv_II", "YubiKey PIV #1", "YubiKey YK5", true},
		"a YubiKey by its manufacturer": {"Yubico (www.yubico.com)", "x", "y", true},
		"SoftHSM":                       {"SoftHSM project", "test token", "SoftHSM v2", false},
		"a nameless token":              {"", "", "", false},
	} {
		var ti ckTokenInfo
		set(ti.manufacturer[:], c.manufacturer)
		set(ti.label[:], c.label)
		set(ti.model[:], c.model)
		if got := isYubiKeyInfo(&ti); got != c.want {
			t.Errorf("%s: %v, want %v", name, got, c.want)
		}
	}
}
