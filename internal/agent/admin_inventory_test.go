package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/blanketfish/port49/internal/broker/api"
	"github.com/blanketfish/port49/internal/inventory"
)

// The inventory calls through the agent (decision 85): a sync and a question take no touch, an approval takes one that the agent holds to the
// list, the count and the devices of the body that it sent, and says in words what the touch is for.

const invList = "3f2a9c01d4e5b678"

type invFake struct {
	mu      sync.Mutex
	started []inventory.RunRequest
}

func (s *invFake) Start(_ context.Context, req inventory.RunRequest) (inventory.RunState, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.started = append(s.started, req)
	return inventory.RunState{Run: "0123456789abcdef", State: inventory.RunWaiting}, nil
}
func (s *invFake) State(_ context.Context, run string) (inventory.RunState, error) {
	return inventory.RunState{Run: run, State: inventory.RunRunning}, nil
}
func (s *invFake) Waiting(_ context.Context, id string) (inventory.Waiting, error) {
	if id != "" && id != invList {
		return inventory.Waiting{}, inventory.ErrUnknownChange
	}
	return inventory.Waiting{ID: invList, HeldRemovals: []inventory.HeldRemoval{{Device: "leaf-07", Reasons: []string{"removed"}},
		{Device: "leaf-08", Reasons: []string{"removed"}}}, Held: []inventory.HeldChange{{Device: "leaf-11", From: "key a", To: "key b"}}}, nil
}
func (s *invFake) n() int { s.mu.Lock(); defer s.mu.Unlock(); return len(s.started) }

func approveReq(t *testing.T, id string, count int, devices ...string) AdminRequest {
	t.Helper()
	raw, err := json.Marshal(api.InventoryApproveRequest{ID: id, Count: count, Devices: devices})
	if err != nil {
		t.Fatal(err)
	}
	return AdminRequest{Method: http.MethodPost, Path: api.InventoryApprovePath, Body: raw}
}

// A sync, a question about a run and the list that waits are sent as they are: the key is never asked.
func TestInventoryCallsWithoutATouch(t *testing.T) {
	svc := &invFake{}
	r := newRealRigWith(t, realOpts{mfa: true, admin: true, inventory: svc})
	prompted := false
	for _, req := range []AdminRequest{
		{Method: "POST", Path: api.InventorySyncPath, Body: []byte(`{}`)},
		{Method: "POST", Path: api.InventorySyncPath, Body: []byte(`{"dry_run":true}`)},
		{Method: "GET", Path: api.InventoryRunsPath + "0123456789abcdef"},
		{Method: "GET", Path: api.InventoryWaitingPath},
		{Method: "GET", Path: api.InventoryWaitingPath + "?id=" + invList},
	} {
		out, err := r.a.AdminPrompt(context.Background(), req, func(string) { prompted = true })
		want := http.StatusOK
		if req.Method == "POST" {
			want = http.StatusAccepted
		}
		if err != nil || out.Status != want || prompted || r.touch.Signs() != 0 {
			t.Fatalf("%s %s: %d %v prompted=%v signs=%d %s", req.Method, req.Path, out.Status, err, prompted, r.touch.Signs(), out.Body)
		}
	}
	if len(svc.started) != 2 || svc.started[0].Person != "user:alice@example.com" || !svc.started[1].DryRun {
		t.Fatalf("started %+v", svc.started)
	}
}

// An approval asks for one touch, says in words what it is for, and the broker starts the run with exactly the body that was touched.
func TestAnApprovalTouchesOnceAndSaysWhatItIsFor(t *testing.T) {
	svc := &invFake{}
	r := newRealRigWith(t, realOpts{mfa: true, admin: true, inventory: svc})
	for _, c := range []struct {
		req  AdminRequest
		want string
	}{
		{approveReq(t, invList, 3), "Touch your YubiKey to approve 3 devices (list " + invList + ")"},
		{approveReq(t, invList, 1, "leaf-07"), "Touch your YubiKey to approve 1 device: leaf-07 (list " + invList + ")"},
		{approveReq(t, invList, 2, "leaf-07", "leaf-08"), "Touch your YubiKey to approve 2 devices: leaf-07, leaf-08 (list " + invList + ")"},
	} {
		var prompts []string
		out, err := r.a.AdminPrompt(context.Background(), c.req, func(l string) { prompts = append(prompts, l) })
		if err != nil || out.Status != http.StatusAccepted || len(prompts) != 1 || prompts[0] != c.want {
			t.Fatalf("%s: %d %v %q\n%s", c.req.Body, out.Status, err, prompts, out.Body)
		}
	}
	if r.touch.Signs() != 3 || svc.n() != 3 || svc.started[1].Approve == nil || strings.Join(svc.started[1].Approve.Devices, ",") != "leaf-07" {
		t.Fatalf("signs %d, started %+v", r.touch.Signs(), svc.started)
	}
	if n := r.logRecords(t, "sync_inventory", ""); n != 3 {
		t.Fatalf("%d sync_inventory records", n)
	}
}

// Past five names the prompt says how many more, and the touch still covers every name: the body is what is signed.
func TestThePromptCutsLongNamesButTheTouchCoversThemAll(t *testing.T) {
	names := []string{"a1", "a2", "a3", "a4", "a5", "a6", "a7", "a8", "a9"}
	req := approveReq(t, invList, len(names), names...)
	call, err := classifyAdmin(req)
	if err != nil || call.target != invList+", 9 devices: a1, a2, a3, a4, a5 and 4 more" ||
		approvePromptOf(req.Body) != "Touch your YubiKey to approve 9 devices: a1, a2, a3, a4, a5 and 4 more (list "+invList+")" {
		t.Fatalf("%+v %v %q", call, err, approvePromptOf(req.Body))
	}
}

// The inventory routes are allowlisted exactly: near misses are refused by the agent, and the broker sees none of them.
func TestTheInventoryRoutesAreAllowlisted(t *testing.T) {
	svc := &invFake{}
	r := newRealRigWith(t, realOpts{mfa: true, admin: true, inventory: svc})
	good := func(id string) string { return `{"id":"` + id + `","count":1}` }
	for _, req := range []AdminRequest{
		{Method: "GET", Path: api.InventorySyncPath},
		{Method: "POST", Path: api.InventorySyncPath, Body: []byte(`{"person":"user:mallory@example.com"}`)},
		{Method: "POST", Path: api.InventorySyncPath, Body: []byte(`{} {}`)},
		{Method: "POST", Path: api.InventorySyncPath + "?x=1", Body: []byte(`{}`)},
		{Method: "POST", Path: "/v1/inventory/sync/", Body: []byte(`{}`)},
		{Method: "POST", Path: api.InventoryRunsPath + "0123456789abcdef"},
		{Method: "GET", Path: api.InventoryRunsPath + "0123456789abcde"},
		{Method: "GET", Path: api.InventoryRunsPath + "../approve"},
		{Method: "GET", Path: "/v1/inventory/runs/../approve"},
		{Method: "GET", Path: api.InventoryRunsPath + "0123456789abcdef?x=1"},
		{Method: "GET", Path: api.InventoryRunsPath + "0123456789ABCDEF"},
		{Method: "GET", Path: api.InventoryWaitingPath + "?id=" + invList + "&x=1"},
		{Method: "GET", Path: api.InventoryWaitingPath + "?x=1"},
		{Method: "GET", Path: api.InventoryWaitingPath + "?id=zz"},
		{Method: "GET", Path: api.InventoryWaitingPath + "?id=" + invList + "&id=" + invList},
		{Method: "GET", Path: api.InventoryWaitingPath + "?id=%33f2a9c01d4e5b678"},
		{Method: "GET", Path: api.InventoryWaitingPath, Body: []byte(`{}`)},
		{Method: "GET", Path: api.InventoryApprovePath},
		{Method: "POST", Path: api.InventoryApprovePath + "?x=1", Body: []byte(good(invList))},
		{Method: "POST", Path: api.InventoryApprovePath, Body: []byte(good("x"))},
		{Method: "POST", Path: api.InventoryApprovePath, Body: []byte(`{"id":"` + invList + `","count":0}`)},
		{Method: "POST", Path: api.InventoryApprovePath, Body: []byte(`{"id":"` + invList + `","count":2,"devices":["a"]}`)},
		{Method: "POST", Path: api.InventoryApprovePath, Body: []byte(`{"id":"` + invList + `","count":2,"devices":["a","a"]}`)},
		{Method: "POST", Path: api.InventoryApprovePath, Body: []byte(`{"id":"` + invList + `","count":1,"devices":["a b"]}`)},
		{Method: "POST", Path: api.InventoryApprovePath, Body: []byte(`{"id":"` + invList + `","count":1,"person":"x"}`)},
		{Method: "POST", Path: api.InventoryApprovePath, Body: []byte(good(invList) + good(invList))},
		{Method: "POST", Path: api.InventoryApprovePath, Body: bytes.Repeat([]byte("x"), api.MaxInventoryBody+1)},
	} {
		_, err := r.a.Admin(context.Background(), req)
		var refused *AdminRefusedError
		if !errors.As(err, &refused) {
			t.Errorf("%s %s %.60s: got %v, want an *AdminRefusedError", req.Method, req.Path, req.Body, err)
		}
	}
	if r.logRecords(t, "admin_touch", "") != 0 || r.touch.Signs() != 0 || svc.n() != 0 {
		t.Fatal("a refused call reached the broker or the key")
	}
}

// A challenge for another list, another number of devices or another device than the request is refused by the agent: nothing is shown and
// nothing is signed, whatever the broker says it wants.
func TestAChallengeForAnotherApprovalIsRefusedByTheAgent(t *testing.T) {
	for name, swap := range map[string][2]string{
		"another list":   {invList + ", all 3 devices", "0000000000000001, all 3 devices"},
		"another count":  {"all 3 devices", "all 2 devices"},
		"another device": {invList + ", 1 device: leaf-07", invList + ", 1 device: leaf-08"},
		"another words":  {"approve_inventory", "lift"},
	} {
		t.Run(name, func(t *testing.T) {
			front := func(next http.Handler) http.Handler {
				return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
					rec := httptest.NewRecorder()
					next.ServeHTTP(rec, req)
					body := rec.Body.Bytes()
					if rec.Code == http.StatusUnauthorized && req.URL.Path == api.InventoryApprovePath {
						body = bytes.ReplaceAll(body, []byte(swap[0]), []byte(swap[1]))
					}
					for k, v := range rec.Header() {
						w.Header()[k] = v
					}
					w.WriteHeader(rec.Code)
					_, _ = w.Write(body)
				})
			}
			svc := &invFake{}
			r := newRealRigWith(t, realOpts{mfa: true, admin: true, inventory: svc, front: front})
			req := approveReq(t, invList, 3)
			if name == "another device" {
				req = approveReq(t, invList, 1, "leaf-07")
			}
			prompted := false
			_, err := r.a.AdminPrompt(context.Background(), req, func(string) { prompted = true })
			if !errors.Is(err, ErrChallengeMismatch) || prompted || r.touch.Signs() != 0 || svc.n() != 0 {
				t.Fatalf("%v prompted=%v signs=%d started=%d", err, prompted, r.touch.Signs(), svc.n())
			}
		})
	}
}

// A plain sync whose answer is lost may have started: the agent says it was sent and not answered, never that the broker is unreachable.
func TestAPlainSyncWhoseAnswerIsLostMayHaveStarted(t *testing.T) {
	front := func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			if req.URL.Path == api.InventorySyncPath {
				next.ServeHTTP(httptest.NewRecorder(), req) // the broker does it
				panic(http.ErrAbortHandler)                 // and the connection drops before the answer
			}
			next.ServeHTTP(w, req)
		})
	}
	svc := &invFake{}
	r := newRealRigWith(t, realOpts{mfa: true, admin: true, inventory: svc, front: front})
	_, err := r.a.Admin(context.Background(), AdminRequest{Method: "POST", Path: api.InventorySyncPath, Body: []byte(`{}`)})
	var lost *UnansweredAdminError
	if !errors.As(err, &lost) || svc.n() != 1 {
		t.Fatalf("got %v, started %d, want an *UnansweredAdminError and one run", err, svc.n())
	}
}

// The first request of a call that needs a touch only fetches a challenge and can do nothing: when its answer is lost the broker is
// unreachable, and nothing may have run. Only a plain sync may have started with no proof.
func TestALostChallengeIsAnUnreachableBroker(t *testing.T) {
	front := func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			if req.URL.Path == api.InventoryApprovePath || req.URL.Path == "/v1/tokens/revoke" {
				panic(http.ErrAbortHandler)
			}
			next.ServeHTTP(w, req)
		})
	}
	r := newRealRigWith(t, realOpts{mfa: true, admin: true, inventory: &invFake{}, front: front})
	for _, req := range []AdminRequest{approveReq(t, invList, 3), revokeCall(bobBody)} {
		_, err := r.a.Admin(context.Background(), req)
		var lost *UnansweredAdminError
		if err == nil || errors.As(err, &lost) {
			t.Errorf("%s: got %v, want a broker that did not answer, and no word that it may have run", req.Path, err)
		}
	}
}
