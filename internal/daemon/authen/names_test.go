package authen

import (
	"context"
	"crypto/rand"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/blanketfish/port49/internal/daemon/names"
	"github.com/blanketfish/port49/internal/store"
	"github.com/blanketfish/port49/internal/store/memory"
	"github.com/blanketfish/port49/internal/tacacs/wire"
	"github.com/blanketfish/port49/internal/token"
)

// sessionOf is the session block of the last record.
func (f *fixture) sessionOf(t *testing.T) map[string]any {
	t.Helper()
	recs := f.records(t)
	return recs[len(recs)-1]["session"].(map[string]any)
}

// A person types their password at the Username: prompt. It is in no record,
// in no form, however the login ends, and the login ends as it did before.
func TestAPasswordTypedAsTheUsernameIsNotLogged(t *testing.T) {
	down := fmt.Errorf("%w: no leader", store.ErrUnavailable)
	for _, c := range []struct {
		name string
		fail error
		want uint8
	}{{"store up", nil, wire.AuthenStatusFail}, {"store down", down, wire.AuthenStatusError}} {
		for _, how := range []string{"pap", "ascii", "chap", "enable", "wrong device", "unsupported"} {
			t.Run(c.name+"/"+how, func(t *testing.T) {
				f := setupStore(t, func(st *memory.Store) store.Store {
					return &scripted{Store: st, on: fails(c.fail, receiptRead, tokenRead, contextRead)}
				})
				f.h.WithNames(names.New(time.Now, nil))
				typed := "Sommer" + strings.ToLower(rand.Text()[:8]) + "!"
				want := c.want
				var reply wire.AuthenReply
				switch how {
				case "pap":
					reply = f.present(methodPAP, wire.AuthenServiceLogin, typed, []byte("Hunter2!"))
				case "ascii":
					reply = f.present(methodASCII, wire.AuthenServiceLogin, typed, []byte(typed))
				case "enable":
					reply = f.present(methodASCII, wire.AuthenServiceEnable, typed, []byte("Hunter2!"))
				case "chap":
					reply, _ = f.h.NewSession(f.peer).Start(context.Background(), wire.AuthenStart{Action: wire.AuthenActionLogin,
						AuthenType: wire.AuthenTypeCHAP, Service: wire.AuthenServiceLogin, User: []byte(typed), Data: chapExchange("Hunter2!")})
				case "wrong device":
					want = wire.AuthenStatusFail // decided before the store is asked
					reply = f.present(methodPAP, wire.AuthenServiceLogin, typed, []byte(token.Tag(labTagKey, "leaf-02")+"tok1tok1tok1tok1tok1tok1"))
				case "unsupported":
					want = wire.AuthenStatusError
					reply, _ = f.h.NewSession(f.peer).Start(context.Background(), wire.AuthenStart{Action: wire.AuthenActionLogin,
						AuthenType: 0x77, Service: wire.AuthenServiceLogin, User: []byte(typed)})
				}
				if reply.Status != want {
					t.Errorf("status %d, want %d", reply.Status, want)
				}
				if strings.Contains(strings.ToLower(f.log.String()), strings.ToLower(strings.TrimSuffix(typed, "!"))) {
					t.Error("the password is in the log")
				}
				noHashOf(t, f.log.String(), []byte(typed))
				noHashOf(t, f.log.String(), []byte(strings.ToLower(typed)))
				if s := f.sessionOf(t); s["username"] != nil || s["username_redacted"] != true || s["username_unknown"] != true ||
					s["port"] == nil || s["rem_addr"] == nil {
					t.Errorf("%v", s)
				}
			})
		}
	}
}

// A name is shown when port49 issued something for it, and from then on.
func TestANameTheStoreKnowsIsShown(t *testing.T) {
	f := setup(t)
	n := names.New(time.Now, nil)
	f.h.WithNames(n)
	// alice has an unused token, which a login with a wrong password finds.
	f.present(methodPAP, wire.AuthenServiceLogin, "Alice", []byte("Hunter2!"))
	if s := f.sessionOf(t); s["username"] != "alice" || s["username_unknown"] != nil {
		t.Fatalf("with a token waiting: %v", s)
	}
	// Learned: no token is left, and the name is still shown.
	if err := f.st.DeleteTokens(context.Background(), store.TokenKey{NAS: "leaf-01", Username: "alice"}); err != nil {
		t.Fatal(err)
	}
	f.present(methodPAP, wire.AuthenServiceLogin, "alice", []byte("Hunter2!"))
	if s := f.sessionOf(t); s["username"] != "alice" {
		t.Fatalf("with no token left: %v", s)
	}
	// A port49d that never saw the name leaves it out.
	f.h.WithNames(names.New(time.Now, nil))
	f.present(methodPAP, wire.AuthenServiceLogin, "alice", []byte("Hunter2!"))
	if s := f.sessionOf(t); s["username"] != nil || s["username_unknown"] != true {
		t.Fatalf("a port49d that never saw it: %v", s)
	}
}

// The name costs the store nothing: a refused login asks what it asked before.
func TestJudgingANameAsksTheStoreNothing(t *testing.T) {
	for kind := range kinds {
		var reads [2]int
		for i := range reads {
			s := &scripted{on: fails(nil)}
			f := setupStore(t, func(st *memory.Store) store.Store { s.Store = st; return s })
			f.seedLogin(t, "token", 15)
			if i == 1 {
				f.h.WithNames(names.New(time.Now, nil))
			}
			kinds[kind](f, context.Background())
			reads[i] = s.reads
		}
		if reads[0] != reads[1] {
			t.Errorf("%s: %d reads, %d before", kind, reads[1], reads[0])
		}
	}
}
