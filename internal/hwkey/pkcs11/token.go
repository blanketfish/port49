package pkcs11

import "errors"

// ErrNoKey is what Open wraps when the module listed the objects of every token the URI names, with no PIN, and
// none shows an object of any class with the URI's id, and each listing shows the YubiKey's f9 attestation
// certificate (libykcs11 reads it last, so the listing was not cut short). It is never wrapped for a failed
// search, a token that is absent or blank, an object that is listed but not a usable key, or a listing with no
// f9: only a clean "nothing there" is this.
var ErrNoKey = errors.New("pkcs11: nothing is listed in that slot")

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
	// Firmware is CK_TOKEN_INFO.firmwareVersion and Library is CK_INFO.libraryVersion, {major, minor} as libykcs11
	// packs them: minor and patch in one number (ykcs11/token.c get_token_version: minor = 10 * minor + patch), so
	// firmware 5.4.3 is {5, 43} and library 2.7.2 is {2, 72}. {0, 0} when not read. Neither is secret.
	Firmware, Library [2]int
}
