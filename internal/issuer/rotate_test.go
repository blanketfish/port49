package issuer

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"strings"
	"testing"
	"time"
)

func load(t *testing.T, s Set, now time.Time) *CA {
	t.Helper()
	c, _ := Load(Mem(s), now)
	return c
}

func fp(t *testing.T, s Set, name string) string {
	t.Helper()
	c, err := readCA(Mem(s), name)
	if err != nil || c == nil {
		t.Fatalf("%s: %v", name, err)
	}
	return Fingerprint(c)
}

func clone(s Set) Set {
	c := Set{}
	for k, v := range s {
		c[k] = bytes.Clone(v)
	}
	return c
}

func same(a, b Set) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if w, ok := b[k]; !ok || !bytes.Equal(v, w) {
			return false
		}
	}
	return true
}

// mustFor returns a function that takes a step's two results and fails the test on its error.
func mustFor(t *testing.T) func(Set, error) Set {
	return func(s Set, err error) Set {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
}

// The whole way, loaded after each step: who signs, how many are trusted, and what the record would follow.
func TestARotationWholeWay(t *testing.T) {
	must := mustFor(t)
	now := time.Now()
	s0 := must(NewSet(now))
	a := fp(t, s0, CertFile)
	if c := load(t, s0, now); c.Unavailable != nil || len(c.Trusted) != 1 || Fingerprint(c.Cert) != a || c.Previous != nil {
		t.Fatalf("new: %+v", c)
	}
	oldKey := bytes.Clone(s0[KeyFile])

	s1 := must(s0.Stage(now))
	b := fp(t, s1, NextCertFile)
	if c := load(t, s1, now); c.Unavailable != nil || Fingerprint(c.Cert) != a || len(c.Trusted) != 2 || c.Previous != nil {
		t.Fatalf("staged: signs %s, trusts %d", Fingerprint(c.Cert), len(c.Trusted))
	}
	// A certificate the old CA signed before the switch.
	old := load(t, s1, now)
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	leaf, err := old.Issue(key.Public(), SignIn{Principal: "user:alice@example.com", Issuer: "https://idp.example.com", Subject: "s", Sid: "x"}, now, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	chain := [][]*x509.Certificate{{leaf, old.Cert}}

	s2 := must(s1.Switch(now))
	if c := load(t, s2, now); c.Unavailable != nil || Fingerprint(c.Cert) != b || len(c.Trusted) != 2 ||
		c.Previous == nil || Fingerprint(c.Previous) != a {
		t.Fatalf("switched: %+v", c)
	}
	if _, ok := s2[NextCertFile]; ok {
		t.Error("next certificate is still there after switch")
	}
	if _, ok := s2[NextKeyFile]; ok {
		t.Error("next key is still there after switch")
	}
	for name, v := range s2 {
		if bytes.Equal(v, oldKey) {
			t.Errorf("the old key is in %s after switch", name)
		}
	}
	if issued, _ := load(t, s2, now).Ends(chain); !issued {
		t.Error("a certificate signed before switch is not trusted after it")
	}

	s3 := must(s2.Finish(now))
	if c := load(t, s3, now); c.Unavailable != nil || Fingerprint(c.Cert) != b || len(c.Trusted) != 1 || c.Previous != nil {
		t.Fatalf("finished: %+v", c)
	}
	if _, ok := s3[PreviousCertFile]; ok {
		t.Error("previous is still there after finish")
	}
	if issued, _ := load(t, s3, now).Ends(chain); issued {
		t.Error("a certificate signed before switch is still trusted after finish")
	}
	// And the next rotation starts again from there.
	if _, err := s3.Stage(now); err != nil {
		t.Errorf("stage after finish: %v", err)
	}
}

// Every step run twice: the second says why it did nothing, and every refusal leaves the argument as it was.
func TestEachRotationStepRunTwiceRefusesAndChangesNothing(t *testing.T) {
	must := mustFor(t)
	now := time.Now()
	s0 := must(NewSet(now))
	s1 := must(s0.Stage(now))
	s2 := must(s1.Switch(now))
	for _, c := range []struct {
		name string
		set  Set
		step func(Set, time.Time) (Set, error)
		want string
	}{
		{"stage before the last rotation is finished", s2, Set.Stage, "then run finish, then run stage again"},
		{"switch with nothing staged", s0, Set.Switch, "nothing is staged. Run stage first"},
		{"switch before the last rotation is finished", must(withNext(t, s2, now)), Set.Switch, "the last rotation isn't finished"},
		{"finish while one is staged", must(withNext(t, s2, now)), Set.Finish, "is staged"},
	} {
		before := clone(c.set)
		got, err := c.step(c.set, now)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want %q", c.name, err, c.want)
		}
		// A refusal that tells the reader to wait for the day says what to do when the old CA leaked: waiting would keep it in use.
		if err != nil && strings.Contains(err.Error(), "isn't finished") && !strings.Contains(err.Error(), "If that CA leaked, don't wait: run finish now") {
			t.Errorf("%s: the message says to wait and not what to do when the CA leaked: %v", c.name, err)
		}
		if got != nil {
			t.Errorf("%s: a result came with the refusal", c.name)
		}
		if !same(c.set, before) {
			t.Errorf("%s: the argument changed", c.name)
		}
	}
}

// A step whose result the files hold already is not a refusal: it says so, changes nothing and returns the files as they are, so that the restart
// after it is not skipped when a run was cut after the Secret changed (G4). A step in the wrong order is still refused, above.
func TestAStepThatIsDoneAlreadyReturnsTheFilesAsTheyAre(t *testing.T) {
	must := mustFor(t)
	now := time.Now()
	s0 := must(NewSet(now.Add(-time.Minute)))
	s1 := must(s0.Stage(now))
	s2 := must(s1.Switch(now))
	s3 := must(s2.Finish(now))
	for _, c := range []struct {
		name string
		set  Set
		step func(Set, time.Time) (Set, error)
		want string
	}{
		{"stage after stage", s1, Set.Stage, "already staged (" + fp(t, s1, NextCertFile) + "). The CA that signs now is " + fp(t, s1, CertFile)},
		{"switch after switch", s2, Set.Switch, "already switched: " + fp(t, s2, CertFile)},
		{"finish after finish", s3, Set.Finish, "nothing to finish: only " + fp(t, s3, CertFile)},
	} {
		before := clone(c.set)
		got, err := c.step(c.set, now)
		var done AlreadyDone
		if !errors.As(err, &done) || !strings.Contains(done.Done, c.want) {
			t.Errorf("%s: %v, want AlreadyDone with %q", c.name, err, c.want)
		}
		if !same(got, before) || !same(c.set, before) {
			t.Errorf("%s: the files changed", c.name)
		}
	}
}

// withNext is s with another CA staged, by hand: Stage itself refuses while a previous is there.
func withNext(t *testing.T, s Set, now time.Time) (Set, error) {
	t.Helper()
	cert, key, err := New(now)
	if err != nil {
		return nil, err
	}
	c := clone(s)
	c[NextCertFile], c[NextKeyFile] = cert, key
	return c, nil
}

// A step refuses a set whose pair is damaged, and the refusal holds no file's content.
func TestARotationStepRefusesADamagedPairWithoutPrintingIt(t *testing.T) {
	must := mustFor(t)
	now := time.Now()
	s0 := must(NewSet(now))
	s1 := must(s0.Stage(now))
	other := must(NewSet(now))
	damaged := []struct {
		name string
		set  Set
		step func(Set, time.Time) (Set, error)
	}{
		{"stage, the key is another CA's", Set{CertFile: s0[CertFile], KeyFile: other[KeyFile]}, Set.Stage},
		{"stage, no key", Set{CertFile: s0[CertFile]}, Set.Stage},
		{"stage, no certificate", Set{KeyFile: s0[KeyFile]}, Set.Stage},
		{"switch, the staged key is another CA's", Set{CertFile: s1[CertFile], KeyFile: s1[KeyFile], NextCertFile: s1[NextCertFile], NextKeyFile: other[KeyFile]}, Set.Switch},
		{"switch, a staged certificate alone", Set{CertFile: s1[CertFile], KeyFile: s1[KeyFile], NextCertFile: s1[NextCertFile]}, Set.Switch},
		{"switch, a staged key alone", Set{CertFile: s1[CertFile], KeyFile: s1[KeyFile], NextKeyFile: s1[NextKeyFile]}, Set.Switch},
		{"switch, a staged certificate that is not one", Set{CertFile: s1[CertFile], KeyFile: s1[KeyFile], NextCertFile: []byte("junk"), NextKeyFile: s1[NextKeyFile]}, Set.Switch},
		{"finish, the current key is another CA's", Set{CertFile: s0[CertFile], KeyFile: other[KeyFile], PreviousCertFile: other[CertFile]}, Set.Finish},
	}
	for _, c := range damaged {
		before := clone(c.set)
		_, err := c.step(c.set, now)
		if err == nil {
			t.Errorf("%s: no refusal", c.name)
			continue
		}
		for name, v := range before {
			if bytes.Contains([]byte(err.Error()), v) && len(v) > 8 || strings.Contains(err.Error(), "PRIVATE KEY") ||
				strings.Contains(err.Error(), "BEGIN") {
				t.Errorf("%s: the refusal holds the content of %s", c.name, name)
			}
		}
		if !same(c.set, before) {
			t.Errorf("%s: the argument changed", c.name)
		}
	}
}

// An expired CA is rotated like any other; names that are not the CA's are kept.
func TestAnExpiredCAIsRotatedAndOtherNamesAreKept(t *testing.T) {
	must := mustFor(t)
	now := time.Now()
	s0 := must(NewSet(now.AddDate(-6, 0, 0)))
	s0["tls.crt"] = []byte("somebody else's")
	s1 := must(s0.Stage(now))
	s2 := must(s1.Switch(now))
	c := load(t, s2, now)
	if c.Unavailable != nil || c.Previous == nil || len(c.Trusted) != 1 {
		t.Fatalf("after switch from an expired CA: unavailable %v, previous %v, trusted %d", c.Unavailable, c.Previous != nil, len(c.Trusted))
	}
	s3 := must(s2.Finish(now))
	if string(s3["tls.crt"]) != "somebody else's" {
		t.Error("a name that is not the CA's was changed")
	}
}

// H3: a repeat checks the current pair first, and "nothing to do" always names the CA that signs now and says that nothing was replaced. In a leak
// nobody may read "finished" while the leaked CA still signs.
func TestARepeatChecksTheCurrentPairAndNeverSaysFinishedForACAThatNeverRotated(t *testing.T) {
	must := mustFor(t)
	now := time.Now()
	s0 := must(NewSet(now.Add(-time.Minute)))
	s1 := must(s0.Stage(now))
	s2 := must(s1.Switch(now))

	// finish on a Secret that never rotated: told with the fingerprint and the way to replace, never as "finished"
	_, err := s0.Finish(now)
	var done AlreadyDone
	if !errors.As(err, &done) || !strings.Contains(done.Done, fp(t, s0, CertFile)) || !strings.Contains(done.Done, "(valid from ") ||
		!strings.Contains(done.Done, "If you meant to replace this CA, it was not replaced: run stage") || strings.Contains(strings.ToLower(done.Done), "finished") {
		t.Errorf("finish on a Secret that never rotated: %v", err)
	}
	// every step on a Secret with no usable current pair is refused, as before the repeat existed
	for name, bad := range map[string]Set{
		"empty":             {},
		"no key":            {CertFile: s0[CertFile]},
		"another CA's key":  {CertFile: s0[CertFile], KeyFile: must(NewSet(now))[KeyFile]},
		"only a staged one": {NextCertFile: s1[NextCertFile], NextKeyFile: s1[NextKeyFile]},
	} {
		for step, f := range map[string]func(Set, time.Time) (Set, error){"stage": Set.Stage, "switch": Set.Switch, "finish": Set.Finish} {
			got, err := f(bad, now)
			var d AlreadyDone
			if err == nil || errors.As(err, &d) || got != nil {
				t.Errorf("%s on %s: %v", step, name, err)
			}
		}
	}
	// a previous certificate left from an old rotation: stage names finish first, and a repeat of switch says what was not done
	if _, err := s2.Stage(now); err == nil || !strings.Contains(err.Error(), "run finish") {
		t.Errorf("stage with a previous left: %v", err)
	}
	if _, err := s2.Switch(now); !errors.As(err, &done) || !strings.Contains(done.Done, "run finish, then stage") {
		t.Errorf("switch repeated: %v", err)
	}
	// T1: a staged pair beside a previous one is no "already staged"
	if _, err := must(withNext(t, s2, now)).Stage(now); err == nil || errors.As(err, &done) {
		t.Errorf("stage with a staged pair and a previous one: %v", err)
	}
}

// I3: no comparison of start times. A CA of someone's own that starts earlier than the new one, or later than now (the staging computer's clock is
// behind), rotates and every step can be repeated; the repeat names both CAs and says what was not replaced.
func TestARotationFromACAOfAnyStartTimeCanBeRepeated(t *testing.T) {
	must := mustFor(t)
	now := time.Now()
	for name, madeAt := range map[string]time.Time{
		"starts 30 minutes after the new one": now.Add(30 * time.Minute),
		"starts at the same second":           now,
		"starts years before":                 now.Add(-3 * 365 * 24 * time.Hour),
		"starts after now, by a wrong clock":  now.Add(2 * time.Hour),
	} {
		s0 := must(NewSet(madeAt))
		s1 := must(s0.Stage(now))
		if _, err := s1.Stage(now); !errors.As(err, new(AlreadyDone)) {
			t.Errorf("%s: stage again: %v", name, err)
		}
		s2 := must(s1.Switch(now))
		var done AlreadyDone
		if _, err := s2.Switch(now); !errors.As(err, &done) || !strings.Contains(done.Done, fp(t, s2, CertFile)+" (valid from") ||
			!strings.Contains(done.Done, "It replaced "+fp(t, s2, PreviousCertFile)) ||
			!strings.Contains(done.Done, "If "+fp(t, s2, CertFile)+" is the CA that leaked, it was not replaced: run finish, then stage") {
			t.Errorf("%s: switch again: %v", name, err)
		}
		s3 := must(s2.Finish(now))
		if _, err := s3.Finish(now); !errors.As(err, &done) {
			t.Errorf("%s: finish again: %v", name, err)
		}
	}
	// the previous certificate has to be readable for a repeat of switch to be called done
	s0 := must(NewSet(now))
	s2 := must(must(s0.Stage(now)).Switch(now))
	s2[PreviousCertFile] = []byte("junk")
	if _, err := s2.Switch(now); err == nil || errors.As(err, new(AlreadyDone)) {
		t.Errorf("switch again with an unreadable previous: %v", err)
	}
}
