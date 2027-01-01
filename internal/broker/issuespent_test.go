package broker

import (
	"context"
	"crypto/elliptic"
	"encoding/base64"
	"errors"
	"math/big"
	"strings"
	"testing"

	"github.com/blanketfish/port49/internal/broker/api"
	"github.com/blanketfish/port49/internal/oidc"
	"github.com/blanketfish/port49/internal/store"
)

// signInFixture is a fixture with issuance, a sign-in signed with alg for a
// fresh key, and that key's certificate request body.
func signInFixture(t *testing.T, alg oidc.Alg) (f *fixture, tok, body string) {
	t.Helper()
	f = newFixture(t, 8)
	iss := f.withIssuance(t)
	iss.AddKey(t, "k-x", alg)
	for _, v := range f.b.Identity.Verifiers {
		if v.Domain == oidc.Humans {
			v.Algorithms = []oidc.Alg{oidc.RS256, oidc.PS256, oidc.ES256, oidc.ES384, oidc.EdDSA}
		}
	}
	key := newECKey(t)
	nonce, err := api.IssuanceNonce(key.Public())
	if err != nil {
		t.Fatal(err)
	}
	tok = iss.IDToken(t, "k-x", testClientID, "sub-alice", f.b.Now(), map[string]any{
		"preferred_username": "alice@example.com", "amr": []string{"pwd", "otp"}, "acr": "1", "nonce": nonce})
	return f, tok, csrBody(t, key)
}

// One sign-in is exchanged for one certificate, however its signature is
// spelled: the other form of an ECDSA signature, padding, spare bits and a
// trailing dot.
func TestOneSignInIsExchangedOnceWhateverItsSpelling(t *testing.T) {
	for _, alg := range []oidc.Alg{oidc.RS256, oidc.PS256, oidc.ES256, oidc.ES384, oidc.EdDSA} {
		t.Run(string(alg), func(t *testing.T) {
			f, tok, body := signInFixture(t, alg)
			p := strings.Split(tok, ".")
			sig, _ := base64.RawURLEncoding.DecodeString(p[2])
			forms := map[string]string{"padding": tok + "=", "a trailing dot": tok + "."}
			const abc = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
			if len(p[2])%4 != 0 {
				i := strings.IndexByte(abc, p[2][len(p[2])-1])
				forms["spare bits"] = tok[:len(tok)-1] + string(abc[i^1])
			}
			if alg == oidc.ES256 || alg == oidc.ES384 {
				n := elliptic.P256().Params().N
				if alg == oidc.ES384 {
					n = elliptic.P384().Params().N
				}
				h := len(sig) / 2
				s := new(big.Int).SetBytes(sig[h:])
				flip := new(big.Int).Sub(n, s).FillBytes(make([]byte, h))
				forms["the other form"] = p[0] + "." + p[1] + "." + base64.RawURLEncoding.EncodeToString(append(append([]byte{}, sig[:h]...), flip...))
			}
			if w := f.bearer(context.Background(), "POST", "/v1/certificate", body, tok); w.Code != 200 {
				t.Fatalf("the first exchange: %d %s", w.Code, apiError(w))
			}
			for name, form := range forms {
				if w := f.bearer(context.Background(), "POST", "/v1/certificate", body, form); w.Code == 200 {
					t.Errorf("%s: a second certificate for one sign-in", name)
				}
			}
		})
	}
}

// The record of the whole token's hash is checked and written with the others.
func TestASignInWhoseWholeTokenIsRecordedIsSpent(t *testing.T) {
	ctx := context.Background()
	f, tok, body := signInFixture(t, oidc.ES256)
	if first, err := f.b.Store.PutOnce(ctx, legacyIssueKey(tok), nil, f.b.Identity.Timing.MaxTokenAge); err != nil || !first {
		t.Fatalf("%v %v", first, err)
	}
	w := f.bearer(ctx, "POST", "/v1/certificate", body, tok)
	if w.Code != 401 || !strings.Contains(w.Body.String(), "sign_in_spent") {
		t.Fatalf("a sign-in spent elsewhere: %d %s", w.Code, w.Body.String())
	}
}

func TestASignInRecordsTheWholeTokenToo(t *testing.T) {
	ctx := context.Background()
	f, tok, body := signInFixture(t, oidc.ES256)
	if w := f.bearer(ctx, "POST", "/v1/certificate", body, tok); w.Code != 200 {
		t.Fatalf("%d %s", w.Code, apiError(w))
	}
	if first, err := f.b.Store.PutOnce(ctx, legacyIssueKey(tok), nil, f.b.Identity.Timing.MaxTokenAge); err != nil || first {
		t.Fatalf("the record of the whole token was not written: first=%v %v", first, err)
	}
	if _, err := f.b.Store.TakeOnce(ctx, issueKey(tok)); errors.Is(err, store.ErrNotFound) {
		t.Fatal("the signed-part record was not written")
	}
}

// otherForm is tok with the second form of its ECDSA signature.
func otherForm(tok string, alg oidc.Alg) string {
	p := strings.Split(tok, ".")
	sig, _ := base64.RawURLEncoding.DecodeString(p[2])
	n := elliptic.P256().Params().N
	if alg == oidc.ES384 {
		n = elliptic.P384().Params().N
	}
	h := len(sig) / 2
	s := new(big.Int).SetBytes(sig[h:])
	return p[0] + "." + p[1] + "." + base64.RawURLEncoding.EncodeToString(append(append([]byte{}, sig[:h]...), new(big.Int).Sub(n, s).FillBytes(make([]byte, h))...))
}

// One sign-in gives one certificate in either form of an ECDSA signature, whichever
// is presented first and whichever record is written first.
func TestASignInIsSpentInEitherFormOfItsSignature(t *testing.T) {
	ctx := context.Background()
	for _, alg := range []oidc.Alg{oidc.ES256, oidc.ES384} {
		for _, wholeFirst := range []bool{true, false} {
			f, tok, body := signInFixture(t, alg)
			whole := func(raw string) bool {
				first, err := f.b.Store.PutOnce(ctx, legacyIssueKey(raw), nil, f.b.Identity.Timing.MaxTokenAge)
				if err != nil {
					t.Fatal(err)
				}
				return first
			}
			here := func(raw string) bool { return f.bearer(ctx, "POST", "/v1/certificate", body, raw).Code == 200 }
			var a, b bool
			if wholeFirst {
				a, b = whole(tok), here(otherForm(tok, alg))
			} else {
				a, b = here(tok), whole(otherForm(tok, alg))
			}
			if !a || b {
				t.Errorf("%s, whole-token record first %v: first %v, second %v", alg, wholeFirst, a, b)
			}
		}
	}
}
