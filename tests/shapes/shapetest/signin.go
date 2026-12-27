package shapetest

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/blanketfish/port49/internal/broker/api"
	"github.com/blanketfish/port49/internal/oidc/oidctest"
	"github.com/blanketfish/port49/internal/testpki"
)

// Person is a certificate and its key that a broker issued after a sign-in, as PEM. Neither is ever printed.
type Person struct{ Cert, Key []byte }

// SignIn is a person's sign-in at the identity provider iss, then POST /v1/certificate on the broker at brokerAddr with a new key: the
// certificate that the broker issues, or a failed test. brokerDir holds the CA of the broker's HTTPS certificate. The sign-in is the one a
// person with a password and a one-time code makes, so a policy that wants both accepts it.
func SignIn(t *testing.T, iss *oidctest.Issuer, brokerDir, brokerAddr, email string) Person {
	t.Helper()
	status, code, p := TrySignIn(t, iss, brokerDir, brokerAddr, email)
	if status != http.StatusOK {
		t.Fatalf("sign-in of %s at %s: status %d, error %q", email, brokerAddr, status, code)
	}
	return p
}

// TrySignIn is SignIn that reports a refusal: the status and the API's error code ("" on a 200).
func TrySignIn(t *testing.T, iss *oidctest.Issuer, brokerDir, brokerAddr, email string) (status int, code string, p Person) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	nonce, err := api.IssuanceNonce(key.Public())
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, key)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := json.Marshal(api.IssueRequest{CSR: base64.RawURLEncoding.EncodeToString(der)})
	tok := iss.IDToken(t, "k1", "port49-cli", "sub-"+email, time.Now(), map[string]any{
		"email": email, "email_verified": true, "amr": []string{"pwd", "otp"}, "acr": "1", "nonce": nonce})
	req, err := http.NewRequest("POST", "https://"+brokerAddr+"/v1/certificate", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("Content-Type", "application/json")
	resp, err := brokerClientWith(t, brokerDir, nil).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		var e api.Error
		_ = json.Unmarshal(raw, &e)
		return resp.StatusCode, e.Error, Person{}
	}
	var ok api.IssueResponse
	if err := json.Unmarshal(raw, &ok); err != nil {
		t.Fatalf("a 200 that is no certificate: %v", err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, "", Person{Cert: []byte(ok.Certificate), Key: pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})}
}

// MintWith asks the broker at brokerAddr for a token on device with the certificate p, and gives the HTTP status and the login, which is
// empty unless the token was made. It is never printed. A broker that has no CA to trust for p refuses the handshake: the status is then 0.
func MintWith(t *testing.T, brokerDir string, p Person, brokerAddr, device string) (status int, login string) {
	t.Helper()
	pair, err := tls.X509KeyPair(p.Cert, p.Key)
	if err != nil {
		t.Fatalf("the issued certificate: %v", err)
	}
	resp, err := brokerClientWith(t, brokerDir, &pair).Post("https://"+brokerAddr+"/v1/tokens", "application/json",
		bytes.NewReader([]byte(`{"devices":["`+device+`"]}`)))
	if err != nil {
		return 0, ""
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	var out api.MintResponse
	if json.Unmarshal(raw, &out) == nil && len(out.Results) == 1 {
		login = out.Results[0].Login
	}
	return resp.StatusCode, login
}

// brokerClientWith is an HTTPS client for the broker at the lab CA of brokerDir, with the client certificate pair when it is not nil.
func brokerClientWith(t *testing.T, brokerDir string, pair *tls.Certificate) *http.Client {
	t.Helper()
	caPEM, err := os.ReadFile(filepath.Join(brokerDir, testpki.LabCA))
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(caPEM)
	cfg := &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS13}
	if pair != nil {
		cfg.Certificates = []tls.Certificate{*pair}
	}
	return &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{TLSClientConfig: cfg}}
}
