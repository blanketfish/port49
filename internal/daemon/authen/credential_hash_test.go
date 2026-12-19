package authen

import (
	"bytes"
	"context"
	"crypto/md5"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/blanketfish/port49/internal/store"
	"github.com/blanketfish/port49/internal/store/memory"
	"github.com/blanketfish/port49/internal/tacacs/wire"
	"github.com/blanketfish/port49/internal/token"
)

// receiptReads keeps the key of each receipt read. etcd writes the key of a
// slow request to its own log.
type receiptReads struct {
	store.Store
	asked []store.ReceiptKey
	fail  error
}

func (r *receiptReads) GetReceipt(ctx context.Context, k store.ReceiptKey) (store.Receipt, error) {
	r.asked = append(r.asked, k)
	if r.fail != nil {
		return store.Receipt{}, r.fail
	}
	return r.Store.GetReceipt(ctx, k)
}

func (r *receiptReads) Candidates(ctx context.Context, k store.TokenKey) ([]store.Token, error) {
	if r.fail != nil {
		return nil, r.fail
	}
	return r.Store.Candidates(ctx, k)
}

// hashForms is every way the SHA-256 of typed could be written in a log, and
// its first 8 bytes, which is how a login context names it.
func hashForms(typed []byte) []string {
	sum := sha256.Sum256(typed)
	return []string{
		hex.EncodeToString(sum[:]),
		strings.ToUpper(hex.EncodeToString(sum[:])),
		base64.StdEncoding.EncodeToString(sum[:]),
		base64.RawURLEncoding.EncodeToString(sum[:]),
		store.LoginWitness(sum),
	}
}

func noHashOf(t *testing.T, log string, typed []byte) {
	t.Helper()
	for _, h := range hashForms(typed) {
		if strings.Contains(log, h) {
			t.Errorf("the log holds a hash of what was typed (%d bytes): a password can be guessed from it", len(typed))
		}
	}
}

func credentialFields(t *testing.T, rec map[string]any) (sha string, unrecognized bool) {
	t.Helper()
	auth, ok := rec["auth"].(map[string]any)
	if !ok {
		t.Fatalf("no auth block: %v", rec)
	}
	sha, _ = auth["credential_sha256"].(string)
	unrecognized, _ = auth["credential_unrecognized"].(bool)
	if _, there := auth["credential_sha256"]; there && sha == "" {
		t.Error("auth.credential_sha256 is there and empty")
	}
	return sha, unrecognized
}

func (f *fixture) present(method string, service uint8, user string, typed []byte) wire.AuthenReply {
	return f.presentWithin(context.Background(), method, service, user, typed)
}

func (f *fixture) presentWithin(ctx context.Context, method string, service uint8, user string, typed []byte) wire.AuthenReply {
	s := f.h.NewSession(f.peer)
	start := wire.AuthenStart{Action: wire.AuthenActionLogin, PrivLvl: 1, Service: service,
		User: []byte(user), Port: []byte("vty0"), RemAddr: []byte("198.51.100.4")}
	if method == methodPAP {
		start.AuthenType, start.Data = wire.AuthenTypePAP, typed
		reply, _ := s.Start(ctx, start)
		return reply
	}
	start.AuthenType = wire.AuthenTypeASCII
	s.Start(ctx, start)
	reply, _ := s.Continue(ctx, wire.AuthenContinue{UserMsg: typed})
	return reply
}

// A password that port49 refuses is often the break-glass password of every
// device, typed while port49d is healthy. Its plain SHA-256 can be tested
// against a word list, so no form of it is in the log or sent to the store.
func TestATypedPasswordLeavesNoHash(t *testing.T) {
	tok := func(f *fixture) string { return f.tag() + "tok1tok1tok1tok1tok1tok1" }
	cases := map[string]func(*fixture) []byte{
		"a password":                        func(*fixture) []byte { return []byte("Hunter2!") },
		"odd bytes":                         func(*fixture) []byte { return []byte("p\x00\xff\r\n\u00e9\"\\") },
		"empty":                             func(*fixture) []byte { return nil },
		"a long passphrase of letters only": func(*fixture) []byte { return []byte("CorrectHorseBatteryStaple2024") },
		"a token with a character missing":  func(f *fixture) []byte { return []byte(tok(f)[:token.Len-1]) },
		"a token with a wrong character":    func(f *fixture) []byte { return []byte(tok(f)[:token.Len-1] + "-") },
		"a token with a space after it":     func(f *fixture) []byte { return []byte(tok(f) + " ") },
	}
	for name, typed := range cases {
		for _, method := range []string{methodPAP, methodASCII} {
			t.Run(method+"/"+name, func(t *testing.T) {
				reads := &receiptReads{}
				f := setupStore(t, func(st *memory.Store) store.Store { reads.Store = st; return reads })
				in := typed(f)
				if reply := f.present(method, wire.AuthenServiceLogin, "alice", in); reply.Status != wire.AuthenStatusFail {
					t.Fatalf("status %v, want FAIL", reply.Status)
				}
				recs := f.records(t)
				if len(recs) != 1 || recs[0]["reason"] != "token_not_found" {
					t.Fatalf("%v", recs)
				}
				noHashOf(t, f.log.String(), in)
				if sha, unrecognized := credentialFields(t, recs[0]); sha != "" || !unrecognized {
					t.Errorf("credential_sha256 there: %v, credential_unrecognized: %v; want no hash and the marker", sha != "", unrecognized)
				}
				if want := (store.ReceiptKey{NAS: "leaf-01", Kind: store.KindLogin}); len(reads.asked) != 1 || reads.asked[0] != want {
					t.Errorf("%d receipt reads; want one, under a key with no hash and no typed name", len(reads.asked))
				}
			})
		}
	}
}

// The store being down is when people use the break-glass password most: the
// record says store_unavailable, the device gets ERROR as before, and the hash
// stays out of it.
func TestATypedPasswordLeavesNoHashWithTheStoreDown(t *testing.T) {
	f := setupStore(t, func(st *memory.Store) store.Store {
		return &receiptReads{Store: st, fail: errors.New("etcd: no leader")}
	})
	in := []byte("Hunter2!")
	if reply := f.present(methodPAP, wire.AuthenServiceLogin, "alice", in); reply.Status != wire.AuthenStatusError {
		t.Fatalf("status %v, want ERROR", reply.Status)
	}
	recs := f.records(t)
	if len(recs) != 1 || recs[0]["reason"] != "store_unavailable" {
		t.Fatalf("%v", recs)
	}
	noHashOf(t, f.log.String(), in)
	if _, unrecognized := credentialFields(t, recs[0]); !unrecognized {
		t.Error("no marker")
	}
}

// `enable: auto` accepts any password, so what a person types there may be the
// device's own enable secret, and its record is a permit.
func TestAPasswordAtEnableLeavesNoHash(t *testing.T) {
	for _, mode := range []string{"auto", "token", "none"} {
		t.Run(mode, func(t *testing.T) {
			f := setup(t)
			login := f.tag() + "autoautoautoautoautoauto"
			if _, err := f.st.PutToken(context.Background(), store.TokenKey{NAS: "leaf-01", Username: "erin"},
				store.Token{ID: "e1", Secret: []byte(login), Kind: store.KindLogin, Username: "erin",
					Principal: "user:erin@example.com", Enable: mode, MaxPrivilege: 15,
					ExpiresAt: f.now.Add(15 * time.Minute)}); err != nil {
				t.Fatal(err)
			}
			if reply := f.present(methodPAP, wire.AuthenServiceLogin, "erin", []byte(login)); reply.Status != wire.AuthenStatusPass {
				t.Fatalf("the login: %v", reply.Status)
			}
			in := []byte("DeviceEnable1")
			reply := f.present(methodASCII, wire.AuthenServiceEnable, "erin", in)
			if want := mode == "auto"; (reply.Status == wire.AuthenStatusPass) != want {
				t.Fatalf("enable %s: status %v", mode, reply.Status)
			}
			recs := f.records(t)
			if len(recs) != 2 || recs[1]["event"] != "escalate" {
				t.Fatalf("%v", recs)
			}
			noHashOf(t, f.log.String(), in)
			if sha, unrecognized := credentialFields(t, recs[1]); sha != "" || !unrecognized {
				t.Errorf("credential_sha256 there: %v, credential_unrecognized: %v", sha != "", unrecognized)
			}
		})
	}
}

// What has the form of a token keeps its hash, whatever the answer: it is how
// a refused token is found again in the mint record.
func TestATokenKeepsItsHash(t *testing.T) {
	const secret = "tok1tok1tok1tok1tok1tok1"
	cases := map[string]struct {
		typed  func(*fixture) string
		later  time.Duration
		reason string
	}{
		"redeemed":                 {func(f *fixture) string { return f.tag() + secret }, 0, "token_redeemed"},
		"expired":                  {func(f *fixture) string { return f.tag() + secret }, time.Hour, "token_not_found"},
		"two characters swapped":   {func(f *fixture) string { return f.tag() + "kot1" + secret[4:] }, 0, "token_not_found"},
		"made for another device":  {func(*fixture) string { return token.Tag(labTagKey, "leaf-02") + secret }, 0, "device_mismatch"},
		"made for another account": {func(f *fixture) string { return f.tag() + "bob1bob1bob1bob1bob1bob1" }, 0, "token_not_found"},
	}
	for name, c := range cases {
		for _, method := range []string{methodPAP, methodASCII} {
			t.Run(method+"/"+name, func(t *testing.T) {
				f := setup(t)
				f.now = f.now.Add(c.later)
				in := c.typed(f)
				f.present(method, wire.AuthenServiceLogin, "alice", []byte(in))
				recs := f.records(t)
				if len(recs) != 1 || recs[0]["reason"] != c.reason {
					t.Fatalf("%v, want %s", recs, c.reason)
				}
				sum := sha256.Sum256([]byte(in))
				sha, unrecognized := credentialFields(t, recs[0])
				if sha != hex.EncodeToString(sum[:]) || unrecognized {
					t.Errorf("credential_sha256 is the token's: %v, credential_unrecognized: %v", sha == hex.EncodeToString(sum[:]), unrecognized)
				}
			})
		}
	}
}

// chapExchange is what a device sends under CHAP when secret is typed: the id,
// the challenge and the answer.
func chapExchange(secret string) []byte {
	challenge := []byte("0123456789abcdef")
	sum := md5.Sum(bytes.Join([][]byte{{0x2a}, []byte(secret), challenge}, nil))
	return bytes.Join([][]byte{{0x2a}, challenge, sum[:]}, nil)
}

// Under CHAP the device sends no password, only a challenge and an answer made
// from it. Whoever knows the challenge can test guesses against a hash of the
// two, so the hash is written only once a token was found to fit the answer.
func TestARefusedCHAPExchangeLeavesNoHash(t *testing.T) {
	f := setup(t)
	present := func(data []byte) map[string]any {
		t.Helper()
		f.h.NewSession(f.peer).Start(context.Background(), wire.AuthenStart{Action: wire.AuthenActionLogin,
			AuthenType: wire.AuthenTypeCHAP, Service: wire.AuthenServiceLogin, User: []byte("alice"),
			Port: []byte("vty0"), Data: data})
		recs := f.records(t)
		return recs[len(recs)-1]
	}
	for name, data := range map[string][]byte{"a password": chapExchange("Hunter2!"), "too short": []byte("Hunter2!")} {
		rec := present(data)
		if rec["reason"] != "token_not_found" {
			t.Fatalf("%s: %v", name, rec)
		}
		noHashOf(t, f.log.String(), data)
		if sha, unrecognized := credentialFields(t, rec); sha != "" || !unrecognized {
			t.Errorf("%s: credential_sha256 there: %v, credential_unrecognized: %v", name, sha != "", unrecognized)
		}
	}
	good := chapExchange(f.tag() + "tok1tok1tok1tok1tok1tok1")
	sum := sha256.Sum256(good)
	for _, reason := range []string{"token_redeemed", "receipt_replayed"} {
		rec := present(good)
		if rec["reason"] != reason {
			t.Fatalf("%v, want %s", rec, reason)
		}
		if sha, unrecognized := credentialFields(t, rec); sha != hex.EncodeToString(sum[:]) || unrecognized {
			t.Errorf("%s: credential_sha256 is the exchange's: %v, credential_unrecognized: %v", reason, sha == hex.EncodeToString(sum[:]), unrecognized)
		}
	}
}
