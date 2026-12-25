package mfatouch

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/blanketfish/port49/internal/broker/api"
)

// A touch for a certificate is signed over the CSR's hash and the connection's
// exporter value under the issue label, and posted only on that connection
// (spec §13 decision 77 ruling 2).
func TestAnIssueTouchIsSignedForOneCSRAndPostedOnOneConnection(t *testing.T) {
	var mu sync.Mutex
	var bodies []string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if r.URL.Path != "/learn" {
			mu.Lock()
			bodies = append(bodies, string(body))
			mu.Unlock()
		}
		for name, label := range map[string]string{"X-Issue-Ekm": api.IssueExporterLabel, "X-Mfa-Ekm": api.MFAExporterLabel,
			"X-Admin-Ekm": api.AdminExporterLabel} {
			ekm, err := r.TLS.ExportKeyingMaterial(label, nil, 32)
			if err != nil {
				t.Error(err)
			}
			w.Header().Set(name, hex.EncodeToString(ekm))
		}
	}))
	t.Cleanup(srv.Close)
	client := srv.Client()
	client.CheckRedirect = NoRedirect
	// learn is a request of its own on the held connection, and the exporter
	// value the server and the client both read off it under header's label.
	learn := func(header string) (server []byte, clientSide []byte) {
		resp, err := client.Get(srv.URL + "/learn")
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		server, _ = hex.DecodeString(resp.Header.Get(header))
		if len(server) != 32 || resp.TLS == nil {
			t.Fatal("the server did not tell its exporter value")
		}
		clientSide, err = IssueExporter(*resp.TLS)
		if err != nil {
			t.Fatal(err)
		}
		return server, clientSide
	}
	ekm, mine := learn("X-Issue-Ekm")
	if hex.EncodeToString(ekm) != hex.EncodeToString(mine) {
		t.Fatal("the client's issue exporter value is not the server's")
	}
	if mfa, _ := learn("X-Mfa-Ekm"); hex.EncodeToString(mfa) == hex.EncodeToString(mine) {
		t.Fatal("the per-login exporter value is the issue one")
	}

	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	csrSHA := sha256.Sum256([]byte("a csr"))
	sig, err := SignIssue(key, csrSHA, ekm)
	if err != nil || len(sig) == 0 {
		t.Fatalf("SignIssue: %v", err)
	}
	want := sha256.Sum256(api.IssueMessage(csrSHA, ekm))
	if !ecdsa.VerifyASN1(&key.PublicKey, want[:], sig) {
		t.Fatal("the signature is not over api.IssueMessage")
	}

	post := func(ekm []byte, body string) error {
		hreq, _ := http.NewRequest("POST", srv.URL+"/v1/sign-in", nil)
		r, err := PostIssue(t.Context(), client.Do, hreq, []byte(body), ekm, tlsState)
		if err == nil {
			r.Body.Close()
		}
		return err
	}
	if err := post(ekm, `{"ok":1}`); err != nil {
		t.Fatalf("the connection signed over: %v", err)
	}
	// Another purpose's exporter value is another connection's as far as an
	// issue proof goes: nothing is sent. A cut request closes its connection,
	// so the values are learned again after.
	mfaValue, _ := learn("X-Mfa-Ekm")
	if err := post(mfaValue, `{"no":2}`); !errors.Is(err, ErrConnectionChanged) {
		t.Fatalf("the per-login value: %v, want ErrConnectionChanged", err)
	}
	adminValue, _ := learn("X-Admin-Ekm")
	if err := post(adminValue, `{"no":3}`); !errors.Is(err, ErrConnectionChanged) {
		t.Fatalf("the admin value: %v, want ErrConnectionChanged", err)
	}
	ekm, _ = learn("X-Issue-Ekm")
	other := append([]byte(nil), ekm...)
	other[0] ^= 0xff
	if err := post(other, `{"no":4}`); !errors.Is(err, ErrConnectionChanged) {
		t.Fatalf("another connection's value: %v, want ErrConnectionChanged", err)
	}
	mu.Lock()
	defer mu.Unlock()
	for _, b := range bodies {
		if b != "" && b != `{"ok":1}` {
			t.Fatalf("a body reached the server on a connection that was not signed over: %q", b)
		}
	}
}
