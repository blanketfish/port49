package broker

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/blanketfish/port49/internal/daemon/authen"
	"github.com/blanketfish/port49/internal/daemon/limits"
	"github.com/blanketfish/port49/internal/daemon/metrics"
	"github.com/blanketfish/port49/internal/decision"
	"github.com/blanketfish/port49/internal/directory"
	"github.com/blanketfish/port49/internal/policy"
	"github.com/blanketfish/port49/internal/store"
	"github.com/blanketfish/port49/internal/tacacs/wire"
	"github.com/blanketfish/port49/internal/token"
)

// longTokenPolicy is groupPolicy with the longest token_ttl a policy may give.
var longTokenPolicy = strings.NewReplacer("{name: ops, group: secret-group, token_ttl: 60s}",
	"{name: ops, group: secret-group, token_ttl: 15m}",
	"{name: oncall, group: oncall-group, token_ttl: 60s", "{name: oncall, group: oncall-group, token_ttl: 15m",
	"roles: [ro], max_privilege: readonly}", "roles: [ro]}").Replace(groupPolicy)

// authenFor is port49d's authentication handler over the fixture's store and
// clock, with the fixture minter's tag key.
func authenFor(f *fixture) *authen.Handler {
	n := 0
	l := limits.New(limits.Config{AuthFailureDelayBase: time.Millisecond, AuthFailureDelayMax: 2 * time.Millisecond,
		AuthFailureWindow: time.Minute}, f.b.Now)
	return authen.New(f.st, decision.NewJSONLines(&bytes.Buffer{}), l, metrics.New(prometheus.NewRegistry()), f.b.Now,
		func() string { n++; return fmt.Sprintf("sess%d", n) }, 15*time.Minute, 2*time.Hour, time.Hour,
		token.NewTagWindow(token.TagKey([]byte("k"))))
}

// loginWith is one PAP login on device as a device sends it; true for PASS.
func loginWith(h *authen.Handler, device, addr, platform, user, secret string) bool {
	reply, _ := h.NewSession(authen.Peer{NAS: device, NASAddr: addr, Platform: platform}).Start(context.Background(),
		wire.AuthenStart{Action: wire.AuthenActionLogin, PrivLvl: 1, AuthenType: wire.AuthenTypePAP,
			Service: wire.AuthenServiceLogin, User: []byte(user), Port: []byte("ssh"), RemAddr: []byte("198.51.100.4"),
			Data: []byte(secret)})
	return reply.Status == wire.AuthenStatusPass
}

// unspent is how many tokens alice holds on device.
func (f *fixture) unspent(t *testing.T, device string) int {
	t.Helper()
	toks, err := f.st.Candidates(context.Background(), store.TokenKey{NAS: device, Username: "alice"})
	if err != nil {
		t.Fatal(err)
	}
	return len(toks)
}

// inGroups is alice's answer with exactly these groups.
func inGroups(names ...string) directory.Answer {
	a := answerFor(corpAlice, "alice")
	a.GroupDNs, a.GroupNames = nil, nil
	for _, n := range names {
		a.GroupDNs, a.GroupNames = append(a.GroupDNs, "cn="+n+",dc=corp"), append(a.GroupNames, n)
	}
	return a
}

// Someone who minted, left the group and opened no session holds a token the
// next pass deletes, so the login at minute 14 fails.
func TestAnUnusedTokenOfALostGroupIsDeletedByThePass(t *testing.T) {
	ctx := context.Background()
	f, _ := groupFixture(t, nil, nil)
	f.reloadDir(t, longTokenPolicy)
	in := inGroups("oncall-group")
	answers := map[string]directory.Answer{corpAlice: f.verifiedNow(in)}
	f.answering(answers)
	it := decodeMint(t, f.mintOnPinned(in, `["leaf1"]`)).Results[0]
	if it.Verdict != "permit" {
		t.Fatalf("%s", it.Verdict)
	}
	f.advance(5 * time.Minute)
	answers[corpAlice] = f.verifiedNow(inGroups("lunch-club"))
	if _, err := f.b.RefreshDirectory(ctx); err != nil {
		t.Fatal(err)
	}
	if n := f.unspent(t, "leaf1"); n != 0 {
		t.Errorf("%d token(s) of a lost group left", n)
	}
	f.advance(9 * time.Minute)
	if loginWith(authenFor(f), "leaf1", "172.100.100.11", "arista_eos", "alice", it.Login) {
		t.Error("the token of the lost group still logs in")
	}
}

// A person the directory has no entry for any more (a disabled account under a
// user_filter) holds no token after the pass.
func TestAnUnusedTokenOfAPersonWithNoEntryIsDeleted(t *testing.T) {
	f, _ := groupFixture(t, nil, nil)
	f.reloadDir(t, longTokenPolicy)
	in := inGroups("secret-group")
	answers := map[string]directory.Answer{corpAlice: f.verifiedNow(in)}
	f.answering(answers)
	decodeMint(t, f.mintOnPinned(in, `["leaf1"]`))
	delete(answers, corpAlice)
	f.advance(5 * time.Minute)
	if _, err := f.b.RefreshDirectory(context.Background()); err != nil {
		t.Fatal(err)
	}
	if n := f.unspent(t, "leaf1"); n != 0 {
		t.Errorf("%d token(s) of a person with no entry left", n)
	}
}

// A token today's policy and groups still mint is never deleted.
func TestAnUnusedTokenThatIsStillRightIsKept(t *testing.T) {
	ctx := context.Background()
	for _, c := range []struct {
		name string
		do   func(t *testing.T, f *fixture, answers map[string]directory.Answer)
	}{
		{"nothing changed", func(t *testing.T, f *fixture, a map[string]directory.Answer) {}},
		{"another group joined", func(t *testing.T, f *fixture, a map[string]directory.Answer) {
			a[corpAlice] = f.verifiedNow(inGroups("secret-group", "lunch-club"))
		}},
		{"an unrelated group left", func(t *testing.T, f *fixture, a map[string]directory.Answer) {
			a[corpAlice] = f.verifiedNow(inGroups("secret-group"))
		}},
		{"a reload with another bundle and the same answer", func(t *testing.T, f *fixture, a map[string]directory.Answer) {
			pol, err := policy.Parse([]byte(longTokenPolicy+"\n# a comment\n"), policy.Env{Devices: f.inventory(),
				Directory: policy.DirectoryOn, Now: f.b.Now(), Bundle: fmt.Sprintf("sha256:%064x", 7)})
			if err != nil {
				t.Fatal(err)
			}
			priors := []Prior{{Policy: f.b.Policy.Swap(pol), At: f.b.Now()}}
			if _, err := f.b.RefreshTokens(ctx, priors); err != nil {
				t.Fatal(err)
			}
		}},
		{"the directory is away", func(t *testing.T, f *fixture, a map[string]directory.Answer) {
			f.b.Directory = directory.ForTestsStaticResolver(f.st, nil, directory.ErrUnavailable)
			f.b.Directory.Cfg.Grace = time.Hour
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			f, _ := groupFixture(t, nil, nil)
			f.reloadDir(t, longTokenPolicy)
			in := inGroups("secret-group", "book-club")
			answers := map[string]directory.Answer{corpAlice: f.verifiedNow(in)}
			f.answering(answers)
			it := decodeMint(t, f.mintOnPinned(in, `["leaf1"]`)).Results[0]
			f.advance(4 * time.Minute)
			answers[corpAlice] = f.verifiedNow(in)
			c.do(t, f, answers)
			if _, err := f.b.RefreshDirectory(ctx); err != nil {
				t.Fatal(err)
			}
			if n := f.unspent(t, "leaf1"); n != 1 {
				t.Fatalf("%d tokens left, want 1", n)
			}
			if !loginWith(authenFor(f), "leaf1", "172.100.100.11", "arista_eos", "alice", it.Login) {
				t.Error("the kept token does not log in")
			}
		})
	}
}

// A token minted on a later verification than the pass's answer is newer than
// that answer and is kept.
func TestAnUnusedTokenMintedAfterThePassVerifiedIsKept(t *testing.T) {
	f, _ := groupFixture(t, nil, nil)
	f.reloadDir(t, longTokenPolicy)
	in := inGroups("secret-group")
	f.answering(map[string]directory.Answer{corpAlice: f.verifiedNow(in)})
	decodeMint(t, f.mintOnPinned(in, `["nx1"]`)) // she holds a token, so the pass visits her
	f.advance(4 * time.Minute)
	first := true
	r := directory.ForTestsFuncResolver(f.st, func(p string) (directory.Answer, error) {
		if first {
			// The pass's server has not heard of oncall-group yet; the mint's has.
			first = false
			old := f.verifiedNow(in)
			f.advance(time.Second)
			both := inGroups("secret-group", "oncall-group")
			if r := decodeMint(t, f.mintOnPinned(both, `["leaf1"]`)).Results[0]; r.Verdict != "permit" {
				t.Fatalf("refused: %s", r.Reason)
			}
			return old, nil
		}
		return f.verifiedNow(inGroups("secret-group", "oncall-group")), nil
	})
	r.Cfg.Grace = time.Hour
	f.b.Directory = r
	if _, err := f.b.RefreshDirectory(context.Background()); err != nil {
		t.Fatal(err)
	}
	if n := f.unspent(t, "leaf1"); n != 1 {
		t.Errorf("a token minted after the pass's verification: %d left, want 1", n)
	}
}

// blobAway fails GetBlob as a store that stopped answering does.
type blobAway struct{ store.Store }

func (blobAway) GetBlob(context.Context, string) ([]byte, error) { return nil, store.ErrUnavailable }

// A store that stops answering in the middle of a pass deletes nothing.
func TestAStoreThatStopsAnsweringMidPassDeletesNoToken(t *testing.T) {
	f, _ := groupFixture(t, nil, nil)
	f.reloadDir(t, longTokenPolicy)
	in := inGroups("secret-group")
	answers := map[string]directory.Answer{corpAlice: f.verifiedNow(in)}
	f.answering(answers)
	decodeMint(t, f.mintOnPinned(in, `["leaf1"]`))
	pol, err := policy.Parse([]byte(longTokenPolicy), policy.Env{Devices: f.inventory(), Directory: policy.DirectoryOn,
		Now: f.b.Now(), Bundle: fmt.Sprintf("sha256:%064x", 9)})
	if err != nil {
		t.Fatal(err)
	}
	f.b.Policy.Swap(pol)
	f.advance(time.Minute)
	answers[corpAlice] = f.verifiedNow(in)
	f.b.Store = blobAway{f.b.Store}
	_, _ = f.b.RefreshDirectory(context.Background())
	if n := f.unspent(t, "leaf1"); n != 1 {
		t.Errorf("%d left, want 1", n)
	}
}

// holdersAway fails the token index as a store that stopped answering does.
type holdersAway struct{ store.Store }

func (holdersAway) TokenPrincipals(context.Context) ([]string, error) {
	return nil, store.ErrUnavailable
}

// A token index that cannot be read costs the pass the unused tokens only:
// open sessions are judged all the same, and the pass says it was not complete.
func TestAnUnreadableTokenIndexStillJudgesTheSessions(t *testing.T) {
	f, _ := groupFixture(t, nil, nil)
	f.reloadDir(t, longTokenPolicy)
	in := inGroups("secret-group")
	answers := map[string]directory.Answer{corpAlice: f.verifiedNow(in)}
	f.answering(answers)
	f.memberContext(t, in, "leaf1", f.now)
	delete(answers, corpAlice)
	f.advance(5 * time.Minute)
	f.b.Store = holdersAway{f.b.Store}
	if _, err := f.b.RefreshDirectory(context.Background()); err == nil {
		t.Error("the pass reported no error")
	}
	if c := f.context(t, "leaf1", "alice"); c.RevokedAt.IsZero() {
		t.Error("her session was not judged")
	}
}

// tokenFault fails the named token reads, as a store that is partly away or a
// record that does not decode does.
type tokenFault struct {
	store.Store
	index, candidates error
	only              string // the principal whose index fails; "" is everyone's
}

func (s tokenFault) TokensByPrincipal(ctx context.Context, p string) ([]store.TokenKey, error) {
	if s.index != nil && (s.only == "" || s.only == p) {
		return nil, s.index
	}
	return s.Store.TokensByPrincipal(ctx, p)
}

func (s tokenFault) Candidates(ctx context.Context, k store.TokenKey) ([]store.Token, error) {
	if s.candidates != nil {
		return nil, s.candidates
	}
	return s.Store.Candidates(ctx, k)
}

// A token read that fails never stops the pass: every open session is judged
// and stamped all the same, and the pass says it was not complete.
func TestATokenReadThatFailsStopsNoSession(t *testing.T) {
	people := []string{"user:alice@corp.example.com", "user:bob@corp.example.com", "user:carol@corp.example.com"}
	for _, c := range []struct {
		what string
		s    tokenFault
	}{
		{"the token index does not answer", tokenFault{index: fmt.Errorf("%w: x", store.ErrUnavailable)}},
		{"one person's token index entry does not decode", tokenFault{index: errors.New("does not decode"), only: people[0]}},
		{"the tokens do not answer", tokenFault{candidates: fmt.Errorf("%w: x", store.ErrUnavailable)}},
	} {
		t.Run(c.what, func(t *testing.T) {
			f, _ := groupFixture(t, nil, nil)
			f.reloadDir(t, longTokenPolicy)
			answers := map[string]directory.Answer{}
			for _, p := range people {
				a := inGroups("secret-group")
				a.Principal, a.Username = p, strings.TrimSuffix(strings.TrimPrefix(p, "user:"), "@corp.example.com")
				answers[p] = f.verifiedNow(a)
				f.memberContext(t, a, "leaf1", f.now)
			}
			f.answering(answers)
			decodeMint(t, f.mintOnPinned(answers[people[0]], `["leaf1"]`))
			f.advance(5 * time.Minute)
			for p, a := range answers {
				answers[p] = f.verifiedNow(a)
			}
			s := c.s
			s.Store = f.b.Store
			f.b.Store = s
			_, err := f.b.RefreshDirectory(context.Background())
			if err == nil {
				t.Error("the pass reported no error")
			}
			for _, p := range people {
				if got := f.context(t, "leaf1", answers[p].Username).RefreshedAt; !got.Equal(f.b.Now()) {
					t.Errorf("%s was not stamped: %s", p, got)
				}
			}
		})
	}
}

// A token made while the directory was answering is newer than the answer the
// pass judges by, and stays, whether or not the person has a session.
func TestATokenMintedWhileTheDirectoryAnswersIsKept(t *testing.T) {
	for _, session := range []bool{false, true} {
		f, _ := groupFixture(t, nil, nil)
		f.reloadDir(t, longTokenPolicy)
		in := inGroups("secret-group")
		f.answering(map[string]directory.Answer{corpAlice: f.verifiedNow(in)})
		decodeMint(t, f.mintOnPinned(in, `["nx1"]`))
		if session {
			f.memberContext(t, in, "nx1", f.now)
		}
		f.advance(4 * time.Minute)
		minted := false
		r := directory.ForTestsFuncResolver(f.st, func(string) (directory.Answer, error) {
			if !minted {
				minted = true
				f.advance(time.Second) // the groups are read; she joins oncall-group and mints elsewhere
				both := f.verifiedNow(inGroups("secret-group", "oncall-group"))
				if x := decodeMint(t, f.mintOnPinned(both, `["leaf1"]`)).Results[0]; x.Verdict != "permit" {
					t.Fatalf("refused: %s", x.Reason)
				}
				f.advance(time.Second) // the answer is stamped last
				return f.verifiedNow(in), nil
			}
			return f.verifiedNow(inGroups("secret-group", "oncall-group")), nil
		})
		r.Cfg.Grace = time.Hour
		f.b.Directory = r
		if _, err := f.b.RefreshDirectory(context.Background()); err != nil {
			t.Fatal(err)
		}
		if n := f.unspent(t, "leaf1"); n != 1 {
			t.Errorf("session %v: %d tokens left after the pass, want 1", session, n)
		}
		f.advance(5 * time.Minute)
		if _, err := f.b.RefreshDirectory(context.Background()); err != nil {
			t.Fatal(err)
		}
		if n := f.unspent(t, "leaf1"); n != 1 {
			t.Errorf("session %v: %d tokens left after the next pass, want 1", session, n)
		}
	}
}

// Someone who gained rights and has no session keeps the unused token they
// have: it gives nothing that today's policy and groups would refuse. One who
// gained a deny loses it.
func TestAnUnusedTokenOfAPersonWhoGainedRightsIsKept(t *testing.T) {
	ctx := context.Background()
	f, _ := groupFixture(t, nil, nil)
	f.reloadDir(t, longTokenPolicy)
	in := inGroups("secret-group")
	answers := map[string]directory.Answer{corpAlice: f.verifiedNow(in)}
	f.answering(answers)
	it := decodeMint(t, f.mintOnPinned(in, `["leaf1"]`)).Results[0]
	for i := 0; i < 2; i++ {
		f.advance(5 * time.Minute)
		answers[corpAlice] = f.verifiedNow(inGroups("secret-group", "oncall-group"))
		if _, err := f.b.RefreshDirectory(ctx); err != nil {
			t.Fatal(err)
		}
		if n := f.unspent(t, "leaf1"); n != 1 {
			t.Fatalf("pass %d: %d tokens left, want 1", i+1, n)
		}
	}
	if !loginWith(authenFor(f), "leaf1", "172.100.100.11", "arista_eos", "alice", it.Login) {
		t.Error("the kept token does not log in")
	}
}

func TestAnUnusedTokenIsDeletedWhenAGroupJoinedThatDeniesACommand(t *testing.T) {
	f, _ := groupFixture(t, nil, nil)
	f.reloadDir(t, restrictingPolicy)
	in := inGroups("secret-group")
	answers := map[string]directory.Answer{corpAlice: f.verifiedNow(in)}
	f.answering(answers)
	decodeMint(t, f.mintOnPinned(in, `["leaf1"]`))
	f.advance(30 * time.Second) // inside the 60 s of token_ttl
	if n := f.unspent(t, "leaf1"); n != 1 {
		t.Fatalf("the fixture holds %d tokens before the pass", n)
	}
	answers[corpAlice] = f.verifiedNow(inGroups("secret-group", "contractors"))
	if _, err := f.b.RefreshDirectory(context.Background()); err != nil {
		t.Fatal(err)
	}
	if n := f.unspent(t, "leaf1"); n != 0 {
		t.Errorf("%d tokens left that give what the new group denies", n)
	}
}

// withinPolicy has four groups whose roles differ in one thing each.
const withinPolicy = `
platform_set: 1.4.0
scopes:
  - {name: all_devices, match: {}}
roles:
  - {name: show_ro, privilege: readonly, permit: ["show **"]}
  - {name: ping_ro, privilege: readonly, permit: ["ping **"]}
  - {name: show_admin, privilege: admin, permit: ["show **"]}
  - {name: show_long, privilege: readonly, permit: ["show **"], attributes: {all: ["timeout*480"]}}
  - {name: show_short, privilege: readonly, permit: ["show **"], attributes: {all: ["timeout*60"]}}
  - {name: show_admin_idle, privilege: admin, permit: ["show **"], attributes: {all: ["idletime*30"]}}
  - {name: show_idle, privilege: readonly, permit: ["show **"], attributes: {all: ["idletime*30"]}}
subjects:
  - {name: a, group: grp-a, token_ttl: 15m}
  - {name: b, group: grp-b, token_ttl: 15m}
  - {name: c, group: grp-c, token_ttl: 15m}
  - {name: d, group: grp-d, token_ttl: 15m}
  - {name: e, group: grp-e, token_ttl: 15m}
  - {name: g, group: grp-g, token_ttl: 1m}
  - {name: h, group: grp-h, token_ttl: 15m}
  - {name: i, group: grp-i, token_ttl: 15m}
  - {name: j, group: grp-j, token_ttl: 15m}
  - {name: k, group: grp-k, token_ttl: 15m}
  - {name: m, group: grp-m, token_ttl: 15m}
grants:
  - {subject: a, scope: all_devices, roles: [show_ro], max_privilege: admin}
  - {subject: b, scope: all_devices, roles: [ping_ro], max_privilege: admin}
  - {subject: c, scope: all_devices, roles: [show_admin], max_privilege: admin}
  - {subject: d, scope: all_devices, roles: [show_ro], max_privilege: readonly}
  - {subject: e, scope: all_devices, roles: [show_idle], max_privilege: admin}
  - {subject: g, scope: all_devices, roles: [show_ro], max_privilege: admin}
  - {subject: h, scope: all_devices, roles: [show_long], max_privilege: admin}
  - {subject: i, scope: all_devices, roles: [show_short], max_privilege: admin}
  - {subject: j, scope: all_devices, roles: [show_ro], max_privilege: admin, attributes: {all: ["idletime*30"]}}
  - {subject: k, scope: all_devices, roles: [show_admin], max_privilege: admin, attributes: {all: ["idletime*30"]}}
  - {subject: m, scope: all_devices, roles: [show_admin_idle], max_privilege: admin}
`

// What a token must not give, one difference at a time: a permit that is gone,
// a higher level, a higher ceiling. Same roles and a lower ceiling are kept
// where they give less.
func TestAnUnusedTokenIsDeletedOnlyForWhatItGivesMore(t *testing.T) {
	for _, c := range []struct {
		what      string
		was, now  []string
		wantToken int
	}{
		{"a permit that is gone", []string{"grp-a", "grp-b"}, []string{"grp-a"}, 0},
		{"a higher level", []string{"grp-c"}, []string{"grp-a"}, 0},
		{"a higher ceiling", []string{"grp-a"}, []string{"grp-d"}, 0},
		{"a shorter token_ttl", []string{"grp-a"}, []string{"grp-g"}, 0},
		{"a longer session timeout", []string{"grp-h"}, []string{"grp-i"}, 0},
		{"other session attributes", []string{"grp-e"}, []string{"grp-a"}, 0},
		// The level goes up: the reply's other attributes are still compared.
		{"readonly to admin, a role's attribute gone", []string{"grp-e"}, []string{"grp-c"}, 0},
		{"readonly to admin, a role's attribute new", []string{"grp-a"}, []string{"grp-m"}, 0},
		{"readonly to admin, a grant's attribute gone", []string{"grp-j"}, []string{"grp-c"}, 0},
		{"readonly to admin, a grant's attribute new", []string{"grp-a"}, []string{"grp-k"}, 0},
		{"readonly to admin, only the level differs", []string{"grp-a"}, []string{"grp-c"}, 1},
		{"the same", []string{"grp-a"}, []string{"grp-a"}, 1},
		{"a permit more", []string{"grp-a"}, []string{"grp-a", "grp-b"}, 1},
		{"a lower ceiling before", []string{"grp-d"}, []string{"grp-a"}, 1},
	} {
		t.Run(c.what, func(t *testing.T) {
			f, _ := groupFixture(t, nil, nil)
			f.reloadDir(t, withinPolicy)
			in := inGroups(c.was...)
			answers := map[string]directory.Answer{corpAlice: f.verifiedNow(in)}
			f.answering(answers)
			if it := decodeMint(t, f.mintOnPinned(in, `["leaf1"]`)).Results[0]; it.Verdict != "permit" {
				t.Fatalf("%s", it.Reason)
			}
			f.advance(5 * time.Minute)
			answers[corpAlice] = f.verifiedNow(inGroups(c.now...))
			if _, err := f.b.RefreshDirectory(context.Background()); err != nil {
				t.Fatal(err)
			}
			if n := f.unspent(t, "leaf1"); n != c.wantToken {
				t.Errorf("%d tokens left, want %d", n, c.wantToken)
			}
		})
	}
}
