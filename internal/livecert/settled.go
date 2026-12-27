package livecert

import "crypto/sha256"

// Settled reports content once two looks in a row saw the same bytes, and once for each change. A file that can't prove
// itself (a password, a keytab, a token) is used only when it has stopped changing, since a writer may be half through it.
// It keeps a SHA-256 of what it saw, never the bytes. One caller at a time.
type Settled struct {
	used    [sha256.Size]byte // what is in use, or was reported last
	pending [sha256.Size]byte // what the last look saw, when it was not the one in use
	waiting bool
}

// NewSettled is a Settled for a file whose content inUse is in use now.
func NewSettled(inUse []byte) *Settled { return &Settled{used: sha256.Sum256(inUse)} }

// Seen takes what a look read, and reports whether it is new and has settled.
func (s *Settled) Seen(b []byte) (use bool) {
	h := sha256.Sum256(b)
	switch {
	case h == s.used:
		s.waiting = false
	case s.waiting && h == s.pending:
		s.used, s.waiting = h, false
		return true
	default:
		s.pending, s.waiting = h, true
	}
	return false
}
