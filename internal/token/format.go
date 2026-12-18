// Package token defines the device token: a keyed device tag followed by a
// random secret (design §8 "Device binding"), and the Minter that issues them.
package token

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"io"
	"math/big"
	"slices"
	"strings"
	"unicode"

	"github.com/blanketfish/port49/internal/secretref"
	"github.com/blanketfish/port49/internal/username"
)

// TagLen, SecretLen, and Len are the fixed sizes of the token format: a
// device tag followed by a random secret, with no separator and no prefix.
const (
	TagLen    = 6
	SecretLen = 24
	Len       = TagLen + SecretLen
)

const alphabet = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"

// TagKey derives the tag key from the current encryption-at-rest key so no new
// secret has to be distributed (design §8: "the same place the RFC 8907 shared
// keys already live"). It is derived rather than reused so that a compromise of
// one does not hand over the other in usable form.
func TagKey(currentEncryptionKey []byte) []byte {
	m := hmac.New(sha256.New, currentEncryptionKey)
	m.Write([]byte("port49/tag"))
	return m.Sum(nil)
}

// TagWindow is the set of tag keys a daemon accepts a token under: one per
// encryption key in the store's read window, newest first.
//
// It exists because the tag key is derived from an encryption key and the
// encryption keys rotate. A daemon that computed the tag from `current` alone
// would, the instant an operator rotated, answer `device_mismatch` — "this
// token was minted for another device" — to every operator on every device at
// once, while every one of those tokens' store records still opened perfectly
// under `previous`. Mirroring the crypt window means a tag stops being accepted
// when its key leaves that window and not one moment before, which is the same
// rule, said once, for the record and for the tag on it.
//
// Mints use the current key alone (Minter): the window is what a daemon
// accepts, never what it issues.
//
// The keys are held as secretref.Secret, so a TagWindow reached through an
// unexported field, where fmt cannot call a method, prints addresses and never
// a derived key.
type TagWindow struct {
	keys []secretref.Secret
}

// NewTagWindow builds the window from tag keys already derived with TagKey,
// current first. A window with no keys accepts no tag at all, which is the
// failure a daemon started without an encryption key would deserve; config.Load
// refuses that config, so it is unreachable rather than tolerated.
func NewTagWindow(tagKeys ...[]byte) TagWindow {
	w := TagWindow{}
	for _, k := range tagKeys {
		if len(k) > 0 {
			w.keys = append(w.keys, secretref.Of(k))
		}
	}
	return w
}

// Matches reports whether tag is the tag of deviceName under any key in the
// window.
//
// Every key is compared and none is skipped: returning early on the first
// match would make "matched the current key" and "matched the previous key"
// take measurably different times, which is a free oracle for which key a
// device's tokens were minted under. The comparison itself is constant-time
// for the same reason the tag is compared with subtle at all.
func (w TagWindow) Matches(tag, deviceName string) bool {
	got := 0
	for _, k := range w.keys {
		got |= subtle.ConstantTimeCompare([]byte(tag), []byte(Tag(k.Bytes(), deviceName)))
	}
	return got == 1
}

// Tag is the first six characters of every token minted for deviceName. A
// daemon computes its own once and compares it before any store access, so a
// token cut for another device is recognized rather than merely absent.
func Tag(tagKey []byte, deviceName string) string {
	m := hmac.New(sha256.New, tagKey)
	m.Write([]byte(deviceName))
	return Base62(m.Sum(nil))[:TagLen]
}

// New mints a token: the device's tag followed by SecretLen random characters.
func New(r io.Reader, tagKey []byte, deviceName string) (string, error) {
	secret := make([]byte, SecretLen)
	for i := range secret {
		n, err := randInt(r, len(alphabet))
		if err != nil {
			return "", err
		}
		secret[i] = alphabet[n]
	}
	return Tag(tagKey, deviceName) + string(secret), nil
}

// Parse returns the tag of a presented credential if it has the token shape.
// A credential that is not token-shaped — a mistyped password — returns false
// and is never reported as a wrong device.
func Parse(presented []byte) (string, bool) {
	if len(presented) != Len {
		return "", false
	}
	for _, c := range presented {
		if !isAlphabet(c) {
			return "", false
		}
	}
	return string(presented[:TagLen]), true
}

// isAlphabet reports whether c is one of the base62 alphabet characters.
func isAlphabet(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')
}

// Base62 encodes bytes as a big-endian integer in the alphabet. Not
// length-preserving; used for tags, where only the prefix matters.
func Base62(b []byte) string {
	n := new(big.Int).SetBytes(b)
	if n.Sign() == 0 {
		return "0"
	}
	base := big.NewInt(int64(len(alphabet)))
	var out []byte
	mod := new(big.Int)
	for n.Sign() > 0 {
		n.DivMod(n, base, mod)
		out = append([]byte{alphabet[mod.Int64()]}, out...)
	}
	return string(out)
}

// randInt returns a uniform integer in [0, n) by rejection sampling: a plain
// modulo would bias the alphabet, and 143 bits of secret is the only thing
// standing between a guess and a device.
func randInt(r io.Reader, n int) (int, error) {
	limit := 256 - 256%n
	var b [1]byte
	for {
		if _, err := io.ReadFull(r, b[:]); err != nil {
			return 0, err
		}
		if int(b[0]) < limit {
			return int(b[0]) % n, nil
		}
	}
}

// LoggedUsername is the username as the decision log may carry it. A user who
// pastes a token into the username prompt would otherwise put it in the log, so
// a token-shaped name is dropped and reported as redacted. Control characters
// are removed before the check, because a pasted token often arrives with a
// trailing space, CR or NUL. The canonical form is checked too, since it is what
// would be logged and strips a `domain\` prefix and an `@suffix` that can wrap a
// token. A near-token shape is redacted as well (nearToken): a truncated or
// over-long paste still holds most of a live secret. Only the log is redacted:
// lookups keep using the canonical name.
func LoggedUsername(raw string) (name string, redacted bool) {
	clean := strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, raw)
	canonical := username.Canonical(raw)
	for _, s := range []string{strings.TrimSpace(clean), username.Canonical(clean), canonical} {
		if _, ok := Parse([]byte(s)); ok {
			return "", true
		}
	}
	if nearToken(clean) {
		return "", true
	}
	return canonical, false
}

// HoldsToken reports whether free text holds a token or most of one, as
// LoggedUsername judges a username. Control characters and every character
// outside ASCII, which no token has, are left out first, so one inside a token
// does not hide it. It is for a log line only, where hiding too much costs a
// label: it decides nothing.
func HoldsToken(text string) bool {
	clean := strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || r > unicode.MaxASCII {
			return -1
		}
		return r
	}, text)
	if nearToken(text) || nearToken(clean) {
		return true
	}
	return slices.ContainsFunc(strings.Fields(clean), func(word string) bool {
		_, ok := Parse([]byte(word))
		return ok
	})
}

// nearTokenRun is the shortest run of base62 characters that nearToken treats
// as part of a pasted token.
const nearTokenRun = 20

// nearTokenDigitlessRun is the shortest run that needs no digit. About 0.6% of
// tokens have none in their first 29 characters, so a truncated paste of one
// would pass the digit rule; at this length both letter cases are enough.
const nearTokenDigitlessRun = 24

// nearToken reports whether s holds a run of at least nearTokenRun base62
// characters containing a digit, an uppercase and a lowercase letter, or a run
// of at least nearTokenDigitlessRun with both letter cases. A real username
// almost never has either shape; when one does, the cost is a redacted name in
// the log and nothing else.
func nearToken(s string) bool {
	run, digit, upper, lower := 0, false, false, false
	for i := 0; i <= len(s); i++ {
		if i < len(s) && isAlphabet(s[i]) {
			run++
			c := s[i]
			digit = digit || (c >= '0' && c <= '9')
			upper = upper || (c >= 'A' && c <= 'Z')
			lower = lower || (c >= 'a' && c <= 'z')
			continue
		}
		if upper && lower && (run >= nearTokenDigitlessRun || run >= nearTokenRun && digit) {
			return true
		}
		run, digit, upper, lower = 0, false, false, false
	}
	return false
}
