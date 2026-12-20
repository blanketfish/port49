//go:build lab

package lab

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"strings"
	"unicode"
)

// Secrets in L100. Every credential a cell types (break-glass's password, a port49 user's token or password, a wrong password
// made for the run) is registered where it is made, by v.secret. Nothing the console prints after one is sent is kept as free
// text, a typed line is masked by what it is and not by the prompt that was seen, and the note and every kept file are looked at
// last, with all whitespace taken out, so a value broken over two lines is found too.

// secret registers a value made for the run: the note masks it, the evidence step checks captures against it, and the guards
// below look for it.
func (v *l100Env) secret(s string) {
	if s == "" {
		return
	}
	v.n.addSecret(s)
	addRunSecret(s)
}

// l100Pool is every secret the run knows, break-glass's password included.
func l100Pool() []string {
	pool := runExtraSecrets()
	found := false
	for _, s := range pool {
		found = found || s == breakglassPassword
	}
	if !found {
		pool = append(pool, breakglassPassword)
	}
	return pool
}

// l100StripSpace is s with every whitespace character and control character taken out.
func l100StripSpace(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsSpace(r) || unicode.IsControl(r) {
			return -1
		}
		return r
	}, s)
}

// l100MaskPool replaces every whole occurrence of a secret in s.
func l100MaskPool(s string) string {
	for _, sec := range l100Pool() {
		if len(sec) >= 4 {
			s = strings.ReplaceAll(s, sec, "<secret>")
		}
	}
	return s
}

// l100Leaks says whether any secret is in s, whole or broken by whitespace. It never says which.
func l100Leaks(s string) bool {
	flat := l100StripSpace(s)
	for _, sec := range l100Pool() {
		if len(sec) >= 4 && strings.Contains(flat, l100StripSpace(sec)) {
			return true
		}
	}
	return false
}

// l100KeepGuard masks a kept file and refuses to write one that still holds a secret.
func l100KeepGuard(name string, data []byte) ([]byte, error) {
	data = []byte(l100MaskPool(string(data)))
	if l100Leaks(string(data)) {
		return nil, fmt.Errorf("a registered secret is still in it after masking (not written)")
	}
	return data, nil
}

// checkNoSecrets is the last look before the note is written: the rendered note must hold no secret. A hit is INVALID and does
// not say which value.
func (v *l100Env) checkNoSecrets() {
	out, err := v.n.render()
	if err != nil {
		return
	}
	if l100Leaks(out) {
		v.t.Fatalf("INVALID: a registered secret is in the note (whole or broken over lines); the note was not written")
	}
}

// l100ConKnown are the words a console prints that a note may keep after a credential was sent.
var l100ConKnown = []string{
	"User Access Verification",
	"% Authentication failed",
	"is now available",
	"Press RETURN to get started",
	"port49: authentication failed, mint a new token with `port49 token`",
	"Login incorrect",
	"not authorized to start an EXEC shell",
	"% Authorization failed",
	"Username:",
	"Password:",
	"login:",
}

// l100KnownWords is what of a console's text a note may keep once a credential has been sent: the known phrases, in the order
// they came, and where the console stands now (kind) with the last prompt line. Any other free text is dropped, since a
// credential typed at the wrong prompt is echoed in it.
func (v *l100Env) l100KnownWords(text, kind string) string {
	flat := strings.Join(strings.Fields(l96Clean(l100StripLog(text))), " ")
	type hit struct {
		at   int
		what string
	}
	var hits []hit
	for _, k := range l100ConKnown {
		if i := strings.Index(flat, k); i >= 0 {
			hits = append(hits, hit{i, k})
		}
	}
	for i := 1; i < len(hits); i++ {
		for j := i; j > 0 && hits[j].at < hits[j-1].at; j-- {
			hits[j], hits[j-1] = hits[j-1], hits[j]
		}
	}
	var out []string
	for _, h := range hits {
		out = append(out, h.what)
	}
	if kind == "prompt" || kind == "config" {
		lines := strings.Split(strings.ReplaceAll(l96Clean(l100StripLog(text)), "\r", ""), "\n")
		for i := len(lines) - 1; i >= 0; i-- {
			if t := strings.TrimSpace(lines[i]); t != "" {
				out = append(out, t)
				break
			}
		}
	}
	if len(out) == 0 {
		return "(the console's text is not kept after a credential was sent)"
	}
	return strings.Join(out, " ")
}

// l100RandomHex is n random bytes as hex, made at run time: a password made for the run is never a literal in the source.
func l100RandomHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}
