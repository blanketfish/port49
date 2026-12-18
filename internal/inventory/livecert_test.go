package inventory

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/blanketfish/port49/internal/keyfile"
	"github.com/blanketfish/port49/internal/testpki"
)

func TestARenewedCertificateIsUsedWithoutARestart(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	ca, err := testpki.NewCA("CA", now.Add(-time.Hour), now.Add(1000*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	certFile, keyFile := filepath.Join(dir, "server.pem"), filepath.Join(dir, "server-key.pem")
	issue := func(days int) (cert, key []byte) {
		c, err := ca.Issue(testpki.Leaf{CommonName: "inv", IPs: testpki.Loopback(), NotBefore: now.Add(-time.Hour),
			NotAfter: now.Add(time.Duration(days) * 24 * time.Hour)})
		if err != nil {
			t.Fatal(err)
		}
		if cert, key, err = testpki.PEMs(c); err != nil {
			t.Fatal(err)
		}
		return cert, key
	}
	write := func(path string, body []byte) {
		if err := os.WriteFile(path, body, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	cert, key := issue(10)
	write(certFile, cert)
	write(keyFile, key)
	first, err := keyfile.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		t.Fatal(err)
	}
	var out strings.Builder
	l := NewLiveCert(first, certFile, keyFile, &out)
	valid := func(days int) {
		t.Helper()
		if got, _ := l.Get(nil); got == nil || !l.NotAfter().Equal(now.Add(time.Duration(days)*24*time.Hour)) {
			t.Fatalf("valid until %s, want %d days: %s", l.NotAfter(), days, out.String())
		}
	}
	l.Look()
	valid(10)
	// A renewal writes one file after the other, and a look in between says nothing.
	cert, key = issue(20)
	write(certFile, cert)
	l.Look()
	if valid(10); out.Len() != 0 {
		t.Fatalf("a renewal under way is said: %s", out.String())
	}
	write(keyFile, key)
	l.Look()
	if valid(20); strings.Count(out.String(), "\n") != 1 || !strings.Contains(out.String(), "new connections get the new certificate") {
		t.Fatal(out.String())
	}
	// A CA certificate below the service's own is replaced alone.
	for _, days := range []int{2, 15} {
		mid, err := testpki.NewCA("middle", now.Add(-time.Hour), now.Add(time.Duration(days)*24*time.Hour))
		if err != nil {
			t.Fatal(err)
		}
		out.Reset()
		write(certFile, append(bytes.Clone(cert), mid.PEM()...))
		l.Look()
		if valid(days); strings.Count(out.String(), "new connections get the new certificate") != 1 {
			t.Fatal(out.String())
		}
	}
	write(certFile, cert)
	l.Look()
	valid(20)
	// A pair that stays broken is said once, and the one in use stays.
	out.Reset()
	write(certFile, []byte("not a certificate"))
	for range 4 {
		l.Look()
	}
	if valid(20); strings.Count(out.String(), "can't be read again") != 1 || strings.Contains(out.String(), "not a certificate") {
		t.Fatal(out.String())
	}
	write(certFile, cert)
	l.Look()
	if valid(20); !strings.Contains(out.String(), "can be read again") {
		t.Fatal(out.String())
	}
}

// An edit of the policy starts one sync, once the file has settled, and none for a policy that a sync has read already.
func TestAnEditedPolicyIsSeenOnceItHasSettled(t *testing.T) {
	rig := newSyncRig(t, syncPolicy, devices(1))
	look := func(want bool, when string) {
		t.Helper()
		if got := rig.s.PolicyChanged(); got != want {
			t.Fatalf("%s: %v", when, got)
		}
	}
	write := func(body string) {
		t.Helper()
		if err := os.WriteFile(rig.s.PolicyFile, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	rig.sync(t)
	look(false, "no edit")
	look(false, "no edit")
	write(syncPolicy + "\n# one")
	look(false, "the first look at an edit")
	write(syncPolicy + "\n# one and two")
	look(false, "still being written")
	look(true, "settled")
	rig.sync(t)
	look(false, "after its sync")
	write("not: [a policy")
	look(false, "a broken one")
	look(true, "a broken one, which the sync says")
	rig.sync(t)
	look(false, "the broken one again")
	if err := os.Remove(rig.s.PolicyFile); err != nil {
		t.Fatal(err)
	}
	look(false, "gone, perhaps for a moment")
	look(false, "gone")
}

// An edit of the policy changes no device, so its sync judges the last reads again, and works while the source is down. A source
// with no read since the start is asked.
func TestAnEditedPolicyNeedsNoSource(t *testing.T) {
	rig := newSyncRig(t, syncPolicy, devices(2))
	if res := rig.s.Sync(context.Background(), "policy", LastReads); res.Outcome != "published" || rig.src.reads != 1 {
		t.Fatalf("before any read: %+v after %d reads", res, rig.src.reads)
	}
	rig.src.err = errors.New("down")
	if err := os.WriteFile(rig.s.PolicyFile, []byte(syncPolicy+"\n# edited"), 0o600); err != nil {
		t.Fatal(err)
	}
	if res := rig.s.Sync(context.Background(), "policy", LastReads); res.Outcome != "published" || res.Sequence != 2 || rig.src.reads != 1 {
		t.Fatalf("%+v after %d reads", res, rig.src.reads)
	}
}
