package issuer

import (
	"bytes"
	"errors"
	"fmt"
	"github.com/blanketfish/port49/internal/advice"
	"time"
)

// Set is the CA's files by name (CertFile, KeyFile, NextCertFile, NextKeyFile, PreviousCertFile), as the
// values of a Kubernetes Secret or of a secret in a secrets manager are. The steps below change a copy: they
// never change their argument, and a refusal returns no Set. Names that are not the CA's are kept as they are.
//
// A rotation is three steps, and a restart of every broker after each:
//
//	Stage:  adds the next pair. Every broker trusts it, and still signs with the current one.
//	Switch: the next pair becomes the current one, the old certificate is kept as the previous, the old key is gone.
//	Finish: the previous is dropped, once no certificate that the old CA signed is left.
//
// Each step is a whole change of a set, so an interrupted one is never half done, and one that is run twice
// says it is done already instead of going on to the next step.
type Set map[string][]byte

// NewSet is a new issuing CA: the current certificate and key.
func NewSet(now time.Time) (Set, error) {
	cert, key, err := New(now)
	if err != nil {
		return nil, err
	}
	return Set{CertFile: cert, KeyFile: key}, nil
}

func (s Set) has(name string) bool { return len(s[name]) > 0 }

func (s Set) copy() Set {
	c := make(Set, len(s))
	for k, v := range s {
		c[k] = bytes.Clone(v)
	}
	return c
}

// pair loads the certificate and key at the two names as a CA, whose faults are returned without a file's content.
// A certificate outside its validity is a fault only when allowExpired is false.
func (s Set) pair(certName, keyName string, now time.Time, allowExpired bool) (*CA, error) {
	ca, _ := Load(Mem(map[string][]byte{CertFile: s[certName], KeyFile: s[keyName]}), now)
	if ca.Unavailable != nil && !(allowExpired && ca.NotValidNow) {
		return nil, fmt.Errorf("the pair %s and %s is not usable: %v", certName, keyName,
			errors.New(trimNames(ca.Unavailable.Error(), certName, keyName)))
	}
	return ca, nil
}

// trimNames words a load error for the pair that was read under the current names.
func trimNames(msg, certName, keyName string) string {
	msg = replaceName(msg, CertFile, certName)
	return replaceName(msg, KeyFile, keyName)
}

func replaceName(msg, from, to string) string {
	if from == to {
		return msg
	}
	return string(bytes.ReplaceAll([]byte(msg), []byte(from), []byte(to)))
}

// AlreadyDone is the error of a step whose result the files hold already, for a run that was cut after the Secret changed and is run again. The
// caller says so, changes nothing and goes on, so that the restart that follows the step is not skipped. Done is what to tell.
type AlreadyDone struct{ Done string }

func (a AlreadyDone) Error() string { return a.Done }

func unfinished() error {
	return fmt.Errorf("the last rotation isn't finished: %s is still there. Restart every broker "+advice.StoreFirst+", wait until no "+
		"certificate the old CA signed is left (certificate_lifetime after the restart), then run finish, then run stage again. If that CA leaked, "+
		"don't wait: run finish now, restart every broker, then run stage again", PreviousCertFile)
}

// signs is the CA that signs now, for a message: its fingerprint and the day it was made. A certificate is public, so this is safe to print.
func (s Set) signs() string {
	c, _ := readCA(Mem(s), CertFile) // the pair was checked; an expired or not yet valid one still reads
	if c == nil {
		return "no certificate"
	}
	return fmt.Sprintf("%s (valid from %s)", Fingerprint(c), c.NotBefore.UTC().Format("2006-01-02"))
}

func (s Set) signsFP() string {
	c, _ := readCA(Mem(s), CertFile)
	if c == nil {
		return ""
	}
	return Fingerprint(c)
}

// Stage adds the next pair. It needs a current pair that belongs together; an expired one is fine, since
// replacing it is what a rotation is for.
func (s Set) Stage(now time.Time) (Set, error) {
	if _, err := s.pair(CertFile, KeyFile, now, true); err != nil {
		return nil, fmt.Errorf("can't stage: the current issuing CA %v", err)
	}
	switch {
	case s.has(NextCertFile) || s.has(NextKeyFile):
		if _, err := s.pair(NextCertFile, NextKeyFile, now, false); err == nil && !s.has(PreviousCertFile) {
			c, _ := readCA(Mem(s), NextCertFile)
			return s, AlreadyDone{fmt.Sprintf("already staged (%s). The CA that signs now is %s. If the CA's key leaked, this staged key was in the same "+
				"Secret and leaked too: remove both staged files, then run stage again", Fingerprint(c), s.signs())}
		}
		return nil, errors.New("a staged pair is incomplete or can't be used, and a previous CA may be left: the files are in a state this tool did not leave")
	case s.has(PreviousCertFile):
		return nil, unfinished()
	}
	cert, key, err := New(now)
	if err != nil {
		return nil, err
	}
	out := s.copy()
	out[NextCertFile], out[NextKeyFile] = cert, key
	return out, nil
}

// Switch makes the staged pair the current one. The old certificate stays, as the previous, so what it signed is
// still trusted; the old key is dropped.
func (s Set) Switch(now time.Time) (Set, error) {
	if _, err := s.pair(CertFile, KeyFile, now, true); err != nil && !s.has(NextCertFile) {
		return nil, fmt.Errorf("can't switch: the current issuing CA %v", err)
	}
	switch {
	case !s.has(NextCertFile) && !s.has(NextKeyFile) && s.has(PreviousCertFile):
		_, err := s.pair(CertFile, KeyFile, now, true)
		if err != nil {
			return nil, fmt.Errorf("can't switch: the current issuing CA %v", err)
		}
		prev, err := readCA(Mem(s), PreviousCertFile)
		if err != nil || prev == nil {
			return nil, fmt.Errorf("nothing is staged, and %s can't be read as a certificate: run finish, then stage", PreviousCertFile)
		}
		return s, AlreadyDone{fmt.Sprintf("already switched: %s signs. It replaced %s, which is kept until finish. "+
			"If %s is the CA that leaked, it was not replaced: run finish, then stage", s.signs(), Fingerprint(prev), s.signsFP())}
	case !s.has(NextCertFile) && !s.has(NextKeyFile):
		return nil, errors.New("nothing is staged. Run stage first")
	case s.has(PreviousCertFile):
		return nil, unfinished()
	case !s.has(CertFile):
		return nil, fmt.Errorf("there is no %s to keep as the previous CA", CertFile)
	}
	if _, err := s.pair(NextCertFile, NextKeyFile, now, false); err != nil {
		return nil, fmt.Errorf("can't switch: the staged issuing CA %v", err)
	}
	out := s.copy()
	out[PreviousCertFile] = bytes.Clone(s[CertFile])
	out[CertFile], out[KeyFile] = bytes.Clone(s[NextCertFile]), bytes.Clone(s[NextKeyFile])
	delete(out, NextCertFile)
	delete(out, NextKeyFile)
	return out, nil
}

// Finish drops the previous certificate, so only the current CA is trusted. With no previous certificate there is nothing to drop; that is told with
// the CA that signs, and never as "finished": a Secret that never had a rotation looks the same, and the CA that signs may be the one that leaked.
func (s Set) Finish(now time.Time) (Set, error) {
	_, err := s.pair(CertFile, KeyFile, now, false)
	if err != nil {
		return nil, fmt.Errorf("can't finish: the current issuing CA %v", err)
	}
	switch {
	case !s.has(PreviousCertFile) && !s.has(NextCertFile) && !s.has(NextKeyFile):
		return s, AlreadyDone{fmt.Sprintf("nothing to finish: only %s is in this Secret, and it signs. "+
			"If you meant to replace this CA, it was not replaced: run stage", s.signs())}
	case !s.has(PreviousCertFile):
		return nil, errors.New("a new issuing CA is staged and no previous one is there: run switch first")
	case s.has(NextCertFile) || s.has(NextKeyFile):
		return nil, errors.New("a new issuing CA is staged: run switch, or take the staged files away, before finish")
	}
	out := s.copy()
	delete(out, PreviousCertFile)
	return out, nil
}

// Fingerprints are the fingerprints of the current, the staged next and the previous certificates of s, "" for
// one that is not there or is not a certificate. A certificate is public, so this is safe to print.
func (s Set) Fingerprints() (current, next, previous string) {
	of := func(name string) string {
		if c, err := readCA(Mem(s), name); err == nil && c != nil {
			return Fingerprint(c)
		}
		return ""
	}
	return of(CertFile), of(NextCertFile), of(PreviousCertFile)
}
