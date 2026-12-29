package api

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

// A mint item printed with any verb withholds its tokens, in a slice and
// behind a pointer too, while its JSON, the wire form, keeps them (plan 7b
// final review M-1).
func TestAMintItemPrintsNoToken(t *testing.T) {
	it := MintItem{Device: "leaf1", Verdict: "permit", Login: "LOGINSECRET", Enable: "ENABLESECRET"}
	for _, verb := range []string{"%v", "%+v", "%#v", "%s"} {
		for _, v := range []any{it, &it, []MintItem{it}, MintResponse{Results: []MintItem{it}}} {
			if got := fmt.Sprintf(verb, v); strings.Contains(got, "SECRET") || !strings.Contains(got, "leaf1") {
				t.Fatalf("%s of %T printed a token, or nothing: %d bytes", verb, v, len(got))
			}
		}
	}
	if b, _ := json.Marshal(it); !strings.Contains(string(b), `"login":"LOGINSECRET"`) {
		t.Fatal("the wire form lost its login token")
	}
}

func TestConfigNamesHumanOIDCVerifiers(t *testing.T) {
	b, err := json.Marshal(Config{Methods: []string{"certificate", "oidc"},
		OIDC: []OIDCProvider{{Issuer: "https://sso.example.com/realms/corp", ClientID: "port49-cli",
			Scopes: []string{"openid", "email"}}}})
	if err != nil {
		t.Fatal(err)
	}
	want := `"oidc":[{"issuer":"https://sso.example.com/realms/corp","client_id":"port49-cli","scopes":["openid","email"]}]`
	if !strings.Contains(string(b), want) {
		t.Fatalf("%s lacks %s", b, want)
	}
	b, _ = json.Marshal(Config{Methods: []string{"certificate"}})
	if strings.Contains(string(b), `"oidc"`) {
		t.Fatalf("a certificate-only config names oidc: %s", b)
	}
}

func TestRevokeRequestTakesAnIssuer(t *testing.T) {
	var r RevokeRequest
	if err := json.Unmarshal([]byte(`{"sid":"3c1f","issuer":"https://sso.example.com/realms/corp"}`), &r); err != nil {
		t.Fatal(err)
	}
	if r.Sid != "3c1f" || r.Issuer != "https://sso.example.com/realms/corp" {
		t.Fatalf("decoded %+v", r)
	}
}

// An issue proof is its own purpose (spec §13 decision 77 ruling 2): its exporter label and the context
// of what the touch key signs are neither the per-login proof's nor the admin proof's, so a signature
// made for one is no signature for another.
func TestAnIssueProofIsNotAnotherPurposesProof(t *testing.T) {
	if IssueExporterLabel == MFAExporterLabel || IssueExporterLabel == AdminExporterLabel ||
		!strings.HasPrefix(IssueExporterLabel, "EXPORTER-port49-") {
		t.Fatalf("the issue label %q", IssueExporterLabel)
	}
	csr := sha256.Sum256([]byte("a csr"))
	ekm := bytes.Repeat([]byte{7}, 32)
	got := IssueMessage(csr, ekm)
	if want := append(append([]byte("port49 issue touch v1\x00"), csr[:]...), ekm...); !bytes.Equal(got, want) {
		t.Fatalf("IssueMessage is %x, want the context, the CSR hash, the exporter value", got)
	}
	if bytes.Equal(got, MFAMessage(csr[:], ekm)) || bytes.Equal(got, AdminMessage(csr[:], [32]byte{}, ekm)) {
		t.Fatal("an issue message equals another purpose's")
	}
	other := sha256.Sum256([]byte("another csr"))
	if bytes.Equal(got, IssueMessage(other, ekm)) || bytes.Equal(got, IssueMessage(csr, bytes.Repeat([]byte{8}, 32))) {
		t.Fatal("the message ignores its CSR or its connection")
	}
}

// The touch is an optional object on the three request bodies, and a body with none is the body it was.
func TestTheIssueBodiesTakeAnOptionalTouch(t *testing.T) {
	touch := &IssueTouch{Signature: "sig", Attestation: []string{"a", "b", "c"}}
	for name, v := range map[string]any{
		"certificate": IssueRequest{CSR: "x", Touch: touch},
		"sign-in":     SignInRequest{Name: "n", Password: "p", CSR: "x", Touch: touch},
		"confirm":     ConfirmRequest{Handle: "h", Code: "1", CSR: "x", Touch: touch},
	} {
		b, _ := json.Marshal(v)
		if !strings.Contains(string(b), `"touch":{"signature":"sig","attestation":["a","b","c"]}`) {
			t.Errorf("%s: %s", name, b)
		}
	}
	for name, v := range map[string]any{"certificate": IssueRequest{CSR: "x"}, "sign-in": SignInRequest{CSR: "x"},
		"confirm": ConfirmRequest{CSR: "x"}} {
		if b, _ := json.Marshal(v); strings.Contains(string(b), "touch") {
			t.Errorf("%s with no touch: %s", name, b)
		}
	}
}

// /v1/config says a touch is needed, and says nothing when it is not (an older broker's answer, byte for byte).
func TestConfigSaysATouchIsRequired(t *testing.T) {
	b, _ := json.Marshal(Issuance{CertificateLifetimeSeconds: 3600, HardwareKeyTouchRequired: true})
	if !strings.Contains(string(b), `"hardware_key_touch_required":true`) {
		t.Fatalf("%s", b)
	}
	b, _ = json.Marshal(Issuance{CertificateLifetimeSeconds: 3600})
	if strings.Contains(string(b), "touch") {
		t.Fatalf("%s", b)
	}
}
