package pkcs11

import "errors"

// ErrNoKey is what Open wraps when the module listed the objects of every token the URI names, with no PIN, and
// none shows a key, public key or certificate with the URI's id. It is never wrapped for a failed listing, a
// token that is absent or blank, or a module that was not asked: only a clean "nothing there" is this.
var ErrNoKey = errors.New("pkcs11: nothing is listed in that slot")

// Token is one token a module shows in a slot, as Tokens lists it: what
// `port49 hwkey` needs to let a user pick one without the serial. Label is the
// raw label, which can carry the serial ("YubiKey PIV #<serial>"): it exists
// only to build the token= attribute of the URI that setup writes, and is never
// printed. MaskedLabel and MaskedSerial are what is printed.
type Token struct {
	Slot                      uint
	Label, MaskedLabel, Model string
	MaskedSerial              string
	// Firmware is CK_TOKEN_INFO.firmwareVersion and Library is CK_INFO.libraryVersion (major, minor), {0, 0} when
	// not read. Neither is secret.
	Firmware, Library [2]int
}
