//go:build linux

package port49d

import (
	"bytes"
	"io"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/blanketfish/port49/internal/config"
	"github.com/blanketfish/port49/internal/plainwords"
	"github.com/blanketfish/port49/internal/testpki"
)

// warned starts d's tree, and checks it, and returns what each said. Both must go on.
func warned(t *testing.T, d *driftTree) (start, check string) {
	t.Helper()
	var chk bytes.Buffer
	if n := checkConfig(d.cfgPath, config.RoleDaemon, &chk); n != 0 {
		t.Fatalf("a warning is a refusal (%d):\n%s", n, chk.String())
	}
	var out syncBuffer
	e, o := stderr, stdout
	t.Cleanup(func() { stderr, stdout = e, o })
	stderr, stdout = &out, io.Discard
	_, stop := startDaemon(t, d.cfgPath, &out)
	stop()
	return out.String(), chk.String()
}

// wantWarning fails unless the start and the check each say want once, in the same words, and plainly.
func wantWarning(t *testing.T, d *driftTree, want *regexp.Regexp) {
	t.Helper()
	start, check := warned(t, d)
	line := want.FindString(start)
	if line == "" || strings.Count(start, "port49d: "+line+"\n") != 1 {
		t.Fatalf("the start does not say %s once:\n%s", want, start)
	}
	if strings.Count(check, "port49d check-config: warning: "+line+"\n") != 1 {
		t.Fatalf("the start says\n%s\nand the check says\n%s", line, check)
	}
	if words := plainwords.Find(line); len(words) > 0 {
		t.Errorf("%s\nsays %q; use the plain words in docs/site/contributing/docs-style.md", line, words)
	}
	if !strings.Contains(check, "1 warning, ") || !strings.Contains(check, "a start would go on: read each warning above") {
		t.Errorf("the total does not count the warning:\n%s", check)
	}
}

func certAt(t *testing.T, ca *testpki.CA, from, to time.Time) (certPEM, keyPEM string) {
	t.Helper()
	leaf, err := ca.Issue(testpki.Leaf{CommonName: "server", DNSNames: []string{"tacacs.example.net"},
		IPs: testpki.Loopback(), NotBefore: from, NotAfter: to})
	if err != nil {
		t.Fatal(err)
	}
	c, k, err := testpki.PEMs(leaf)
	if err != nil {
		t.Fatal(err)
	}
	return string(c), string(k)
}

func TestAnExpiredServerCertificateIsAWarning(t *testing.T) {
	now := time.Now()
	t.Run("the broker's", func(t *testing.T) {
		d := newDriftTree(t)
		c, k := certAt(t, d.p.ca, now.Add(-2*time.Hour), now.Add(-time.Hour))
		overwrite(t, d.b.TLSCertFile, c)
		overwrite(t, d.b.TLSKeyFile, k)
		wantWarning(t, d, regexp.MustCompile(`broker: server certificate expired at \S+ \(tls_cert_file `+
			regexp.QuoteMeta(d.b.TLSCertFile)+`\); logins will fail until you replace it and restart`))
	})
	t.Run("the broker's before its time", func(t *testing.T) {
		d := newDriftTree(t)
		c, k := certAt(t, d.p.ca, now.Add(time.Hour), now.Add(2*time.Hour))
		overwrite(t, d.b.TLSCertFile, c)
		overwrite(t, d.b.TLSKeyFile, k)
		wantWarning(t, d, regexp.MustCompile(`broker: server certificate is not valid until .* check this host's clock`))
	})
	t.Run("the TLS listener's", func(t *testing.T) {
		d := newDriftTree(t)
		c, k := certAt(t, d.p.ca, now.Add(-2*time.Hour), now.Add(-time.Hour))
		overwrite(t, d.p.certFile, c)
		overwrite(t, d.p.keyFile, k)
		wantWarning(t, d, regexp.MustCompile(`tls_listener: the server certificate expired at \S+: devices that check `+
			`it refuse this listener until cert_file is replaced`))
	})
}
