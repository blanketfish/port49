package mfatouch

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/blanketfish/port49/internal/broker/api"
)

// A touch for a certificate is signed over the CSR's hash and the connection's
// exporter value under the issue label (spec §13 decision 77 ruling 2); the
// label is not the per-login or the admin one.
func TestAnIssueTouchIsSignedForOneCSRAndOneConnection(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.ReadAll(r.Body)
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
}
