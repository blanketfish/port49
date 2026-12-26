//go:build hwkey_dlopen

package pkcs11

import "strings"

// PINBlocked is whether the token says its user PIN is blocked
// (CKF_USER_PIN_LOCKED): no PIN is taken until the token's own unblock
// procedure (its PUK) has run. False when the token cannot be asked. It
// satisfies hwkey.Blocker, so a refused PIN is reported as a blocked one
// whether the token answered CKR_PIN_LOCKED or the try that failed was the
// last.
func (s *Signer) PINBlocked() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return false
	}
	ti, err := s.m.tokenInfo(s.slot)
	return err == nil && ti.flags&ckfUserPINLocked != 0
}

// PINTries is the token's tries-left flags as the module reports them (libykcs11 can keep a stored count): few left, and the
// last one. Known is false when the token cannot be asked, and for a token that is not a YubiKey. It satisfies
// hwkey.TryCounter, which `port49 login` reads before every ask of the PIN.
func (s *Signer) PINTries() (low, final, known bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return false, false, false
	}
	ti, err := s.m.tokenInfo(s.slot)
	if err != nil {
		return false, false, false
	}
	return ti.flags&ckfPINCountLow != 0, ti.flags&ckfPINFinalTry != 0, isYubiKeyInfo(ti)
}

// isYubiKeyInfo is whether the token info names a YubiKey (its manufacturer or its label): the one token whose
// tries-left flags port49 has seen set after a wrong PIN (L60), so the only one asked a second time.
func isYubiKeyInfo(ti *ckTokenInfo) bool {
	for _, f := range [][]byte{ti.manufacturer[:], ti.label[:], ti.model[:]} {
		if strings.Contains(strings.ToLower(trimField(f)), "yubi") {
			return true
		}
	}
	return false
}
