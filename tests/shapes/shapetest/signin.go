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
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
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

// MintAnswer is what a mint at a broker said, without the login: Status is the HTTP status (0 when the connection failed), Login whether a login
// came, and Verdict, Reason, Error and Detail are the codes of the first result or of an error body. Only closed codes are kept: never the login, never a body.
type MintAnswer struct {
	Status                 int
	Login                  bool
	Verdict, Reason, Error string
	Detail                 string
}

// Accepted is whether the broker took the person's certificate: a login came, or only the limit of unused ones was reached (token.candidate_cap), which the
// broker counts after it has accepted the certificate and the grant. For a test that asks often and never uses what it gets.
func (a MintAnswer) Accepted() bool {
	return a.Status == 200 && (a.Login || a.Reason == "candidate_cap_reached")
}

// Why is the answer's codes for a failure message: the reason or the error code, never a login.
func (a MintAnswer) Why() string {
	switch {
	case a.Status == 0:
		return "the connection failed"
	case a.Error != "":
		return "error " + a.Error + " (" + a.Detail + ")"
	case a.Reason != "":
		return a.Verdict + " " + a.Reason
	case a.Login:
		return "a login came"
	}
	return fmt.Sprintf("status %d and no result", a.Status)
}

// MintTTLSeconds is how long a token this asks for lives. A token nobody uses counts against the person's candidate cap (token.candidate_cap, 8 by
// default) until it expires, so a test that mints often asks for a short one and never raises the cap.
const MintTTLSeconds = 20

// MintAnswerWith asks POST /v1/tokens for one device with the certificate and key of p and says what the broker answered.
// It is the strict form: store_unavailable is an answer like any other. Right after a start on purpose, use MintAnswerAfterStart.
func MintAnswerWith(t *testing.T, brokerDir string, p Person, brokerAddr, device string) MintAnswer {
	t.Helper()
	return mintAnswerOnce(t, brokerDir, p, brokerAddr, device)
}

// MintAnswerAfterStart is MintAnswerWith for a call right after a broker started, when it answers store_unavailable ("retry shortly", the start gate):
// that, and only that, is tried again for up to a minute, and any other answer, a denial for another reason included, is returned at once. Do not use it
// where a store fault is what the test looks for.
func MintAnswerAfterStart(t *testing.T, brokerDir string, p Person, brokerAddr, device string) MintAnswer {
	t.Helper()
	for deadline := time.Now().Add(time.Minute); ; time.Sleep(time.Second) {
		a := mintAnswerOnce(t, brokerDir, p, brokerAddr, device)
		if (a.Error != "store_unavailable" && a.Reason != "store_unavailable") || time.Now().After(deadline) {
			return a
		}
		t.Logf("mint: store_unavailable, the broker's start gate; trying again")
	}
}

func mintAnswerOnce(t *testing.T, brokerDir string, p Person, brokerAddr, device string) MintAnswer {
	t.Helper()
	pair, err := tls.X509KeyPair(p.Cert, p.Key)
	if err != nil {
		t.Fatalf("the issued certificate: %v", err)
	}
	resp, err := brokerClientWith(t, brokerDir, &pair).Post("https://"+brokerAddr+"/v1/tokens", "application/json",
		bytes.NewReader([]byte(`{"devices":["`+device+`"],"ttl_seconds":`+strconv.Itoa(MintTTLSeconds)+`}`)))
	if err != nil {
		return MintAnswer{}
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	a := MintAnswer{Status: resp.StatusCode}
	var out api.MintResponse
	if resp.StatusCode == 200 && json.Unmarshal(raw, &out) == nil && len(out.Results) == 1 {
		it := out.Results[0]
		a.Login, a.Verdict, a.Reason, a.Error, a.Detail = it.Login != "", it.Verdict, it.Reason, it.Error, it.Detail
	} else if resp.StatusCode != 200 {
		var e api.Error
		if json.Unmarshal(raw, &e) == nil {
			a.Error, a.Detail = e.Error, e.Detail
		}
	}
	return a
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
