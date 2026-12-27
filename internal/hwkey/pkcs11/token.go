package pkcs11

import "errors"

// ErrNoKey is what Open wraps when the module listed the objects of every token the URI names, with no PIN, and
// none shows an object of any class with the URI's id. It says only what port49 sees: libykcs11 does not always
// list a key (its listing is no proof that a slot is empty), so ykman has the last word. It is never wrapped for a
// failed search, a token that is absent or blank, or an object that is listed but not a usable key.
var ErrNoKey = errors.New("pkcs11: port49 sees no key in that slot, but it cannot see every key; ykman checks")

// Token is one token a module shows in a slot, as Tokens lists it: what
// `port49 hwkey` needs to let a user pick one without the serial. Label is the
// raw label, which can carry the serial ("YubiKey PIV #<serial>"): it exists
// only to build the token= attribute of the URI that setup writes, and is never
// printed. MaskedLabel and MaskedSerial are what is printed.
type Token struct {
	Slot                      uint
	Label, MaskedLabel, Model string
	// Manufacturer is CK_TOKEN_INFO.manufacturerID ("Yubico (www.yubico.com)" for a YubiKey).
	Manufacturer string
	MaskedSerial string
	// Firmware is CK_TOKEN_INFO.firmwareVersion, {major, minor} as libykcs11 packs it: minor and patch in one
	// number (ykcs11/token.c get_token_version: minor = 10 * minor + patch), so firmware 5.4.3 is {5, 43}. {0, 0}
	// when not read. It is not secret.
	Firmware [2]int
}
