package broker

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"

	"github.com/blanketfish/port49/internal/broker/api"
	"github.com/blanketfish/port49/internal/inventory"
)

// The inventory calls (decision 85): the right first, then the body, then the list at the service, then a touch that covers the whole
// body, then the run. Every service here is a fake that counts what it was asked.

const (
	listID      = "3f2a9c01d4e5b678"
	invSyncPath = "/v1/inventory/sync"
	invAppPath  = "/v1/inventory/approve"
	invWaitPath = "/v1/inventory/waiting"
	invRunPath  = "/v1/inventory/runs/0123456789abcdef"
)

// fakeInventory is port49-inventory as the broker sees it.
type fakeInventory struct {
	mu       sync.Mutex
	started  []inventory.RunRequest
	asked    int // every call of any kind
	waiting  inventory.Waiting
	startErr error
	waitErr  error
	stateErr error
}

func newFakeInventory() *fakeInventory {
	return &fakeInventory{waiting: inventory.Waiting{ID: listID,
		HeldRemovals: []inventory.HeldRemoval{{Device: "leaf-07", Reasons: []string{"removed"}}, {Device: "leaf-08", Reasons: []string{"removed"}}},
		Held:         []inventory.HeldChange{{Device: "leaf-11", From: "key a", To: "key b"}}}}
}

func (s *fakeInventory) Start(_ context.Context, req inventory.RunRequest) (inventory.RunState, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.asked++
	if s.startErr != nil {
		return inventory.RunState{}, s.startErr
	}
	s.started = append(s.started, req)
	return inventory.RunState{Run: "0123456789abcdef", State: inventory.RunWaiting}, nil
}

func (s *fakeInventory) State(_ context.Context, run string) (inventory.RunState, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.asked++
	if s.stateErr != nil {
		return inventory.RunState{}, s.stateErr
	}
	return inventory.RunState{Run: run, State: inventory.RunRunning}, nil
}

func (s *fakeInventory) Waiting(_ context.Context, id string) (inventory.Waiting, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.asked++
	if s.waitErr != nil {
		return inventory.Waiting{}, s.waitErr
	}
	if id != "" && id != s.waiting.ID {
		return inventory.Waiting{}, inventory.ErrUnknownChange
	}
	return s.waiting, nil
}

func (s *fakeInventory) startedN() int { s.mu.Lock(); defer s.mu.Unlock(); return len(s.started) }
func (s *fakeInventory) askedN() int   { s.mu.Lock(); defer s.mu.Unlock(); return s.asked }

func approveBody(t *testing.T, id string, count int, devices ...string) string {
	t.Helper()
	raw, err := json.Marshal(api.InventoryApproveRequest{ID: id, Count: count, Devices: devices})
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

// withInventory gives f's broker the fake service.
func withInventory(f *mfaFixture) *fakeInventory {
	svc := newFakeInventory()
	f.b.Inventory = svc
	return svc
}

// invCalls is every call, one request each, as a caller with no right would make it.
var invCalls = []struct{ name, method, path, body string }{
	{"a sync", "POST", invSyncPath, `{}`},
	{"a dry run", "POST", invSyncPath, `{"dry_run":true}`},
	{"a run", "GET", invRunPath, ""},
	{"the list that waits", "GET", invWaitPath, ""},
	{"an approval", "POST", invAppPath, `{"id":"` + listID + `","count":3}`},
}

// Without sync_inventory a caller gets 403 api_right_missing and one record, whatever it asks, no challenge, and the service is never asked.
func TestEachInventoryCallNeedsTheRight(t *testing.T) {
	f := newMFAFixture(t) // bob's subject and alice's hold no api right here
	svc := withInventory(f)
	for _, c := range invCalls {
		t.Run(c.name, func(t *testing.T) {
			before := recordsWith(t, f, "sync_inventory", "api_right_missing")
			code, raw := f.bob.conn.do(t, c.method, c.path, nil, c.body)
			ans := decodeAdminAnswer(t, raw)
			if code != 403 || ans.Error != "api_right_missing" || ans.Admin != nil || !strings.Contains(ans.Detail, "sync_inventory") {
				t.Fatalf("%d %s %q", code, ans.Error, ans.Detail)
			}
			if recordsWith(t, f, "sync_inventory", "api_right_missing") != before+1 {
				t.Fatal("no sync_inventory record with api_right_missing")
			}
			if f.adminRecords(t, "admin_touch_required") != 0 || f.b.admin.len() != 0 {
				t.Fatal("a caller without the right was issued a challenge")
			}
		})
	}
	if svc.askedN() != 0 {
		t.Fatalf("the service was asked %d times for callers without the right", svc.askedN())
	}
}

// A sync and a dry run need no touch: they start at the service in the caller's name, once, and the answer is the run.
func TestASyncStartsInTheCallersNameWithNoTouch(t *testing.T) {
	f := newMFAFixture(t, withSyncRightOnly())
	svc := withInventory(f)
	// The name is the proven identity's. A header that names someone else changes nothing.
	hdr := map[string]string{"X-Forwarded-User": "user:mallory@example.com", "Port49-Person": "user:mallory@example.com"}
	code, raw := f.alice.conn.post(t, invSyncPath, hdr, `{}`)
	var st inventory.RunState
	if code != 202 || json.Unmarshal(raw, &st) != nil || st.Run != "0123456789abcdef" {
		t.Fatalf("%d %s", code, raw)
	}
	if code, _ := f.alice.conn.post(t, invSyncPath, nil, `{"dry_run":true}`); code != 202 {
		t.Fatalf("dry run: %d", code)
	}
	if len(svc.started) != 2 || svc.started[0].Person != alicePrincipal || svc.started[0].DryRun || svc.started[0].Approve != nil ||
		svc.started[1].Person != alicePrincipal || !svc.started[1].DryRun {
		t.Fatalf("started %+v", svc.started)
	}
	// A body that names a person is refused: the strict decode has no such field.
	if code, _ := f.alice.conn.post(t, invSyncPath, nil, `{"person":"user:mallory@example.com"}`); code != 400 {
		t.Fatalf("a body that names a person: %d", code)
	}
	if svc.startedN() != 2 {
		t.Fatal("a refused body started a run")
	}
	// One record for each start, with the operation and the run, and no touch asked for.
	var ops []string
	for _, r := range f.recs(t) {
		if r["event"] == "sync_inventory" {
			rec := r["inventory_sync"].(map[string]any)
			ops = append(ops, fmt.Sprint(rec["operation"], " ", rec["run"], " ", r["principal"]))
		}
	}
	want := []string{"sync 0123456789abcdef " + alicePrincipal, "dry_run 0123456789abcdef " + alicePrincipal}
	if strings.Join(ops, "|") != strings.Join(want, "|") {
		t.Fatalf("records %q, want %q", ops, want)
	}
	if f.adminRecords(t, "admin_touch_required") != 0 {
		t.Fatal("a sync asked for a touch")
	}
}

// A question about a run, or about the list that waits, is answered and writes no record.
func TestAQuestionWritesNoRecord(t *testing.T) {
	f := newMFAFixture(t, withSyncRightOnly())
	withInventory(f)
	for i := 0; i < 3; i++ {
		if code, raw := f.alice.conn.do(t, "GET", invRunPath, nil, ""); code != 200 || !strings.Contains(string(raw), `"running"`) {
			t.Fatalf("run: %d %s", code, raw)
		}
		code, raw := f.alice.conn.do(t, "GET", invWaitPath+"?id="+listID, nil, "")
		var w inventory.Waiting
		if code != 200 || json.Unmarshal(raw, &w) != nil || w.ID != listID || len(w.HeldRemovals) != 2 {
			t.Fatalf("waiting: %d %s", code, raw)
		}
	}
	if n := recordsWith(t, f, "sync_inventory", ""); n != 0 {
		t.Fatalf("%d records for questions", n)
	}
	for _, bad := range []string{invWaitPath + "?id=xyz", invWaitPath + "?id=" + listID + "&x=1", "/v1/inventory/runs/zz"} {
		if code, _ := f.alice.conn.do(t, "GET", bad, nil, ""); code != 400 {
			t.Errorf("%s: %d", bad, code)
		}
	}
}

// An approval with no proof is asked for a touch for the operation and the target of the list, and starts nothing.
func TestAnApprovalAsksForATouchAndStartsNothing(t *testing.T) {
	f := newMFAFixture(t, withAllAdminRights())
	svc := withInventory(f)
	for _, c := range []struct{ body, target string }{
		{approveBody(t, listID, 3), listID + ", all 3 devices"},
		{approveBody(t, listID, 1, "leaf-07"), listID + ", 1 device: leaf-07"},
		{approveBody(t, listID, 2, "leaf-07", "leaf-08"), listID + ", 2 devices: leaf-07, leaf-08"},
	} {
		code, raw := f.alice.conn.post(t, invAppPath, nil, c.body)
		ans := decodeAdminAnswer(t, raw)
		if code != 401 || ans.Error != "admin_touch_required" || ans.Admin == nil || ans.Admin.Operation != "approve_inventory" ||
			ans.Admin.Target != c.target {
			t.Fatalf("%s: %d %s %+v", c.body, code, ans.Error, ans.Admin)
		}
	}
	if svc.startedN() != 0 || recordsWith(t, f, "sync_inventory", "") != 0 {
		t.Fatal("a call with no proof started a run or wrote a record")
	}
}

// A proved approval starts exactly one run, for the person who touched, with the list, the count and the devices of the body. The proof is
// spent, and the logs have no part of it.
func TestAProvedApprovalStartsOneRunWithExactlyTheBody(t *testing.T) {
	f := newMFAFixture(t, withAllAdminRights())
	svc := withInventory(f)
	body := approveBody(t, listID, 2, "leaf-07", "leaf-08")
	ch := f.adminAsk(t, f.alice.conn, invAppPath, body)
	sig := f.adminSign(t, f.alice.touchKey, ch.Challenge, "POST", invAppPath, body, f.alice.conn.adminExporter(t))
	header := adminHeader(t, ch.Challenge, sig, f.alice.atts)
	code, raw := f.adminSend(t, f.alice.conn, invAppPath, body, header)
	var st inventory.RunState
	if code != 202 || json.Unmarshal(raw, &st) != nil || st.Run == "" {
		t.Fatalf("%d %s", code, raw)
	}
	if len(svc.started) != 1 || svc.started[0].Person != alicePrincipal || svc.started[0].DryRun || svc.started[0].Approve == nil ||
		svc.started[0].Approve.ID != listID || svc.started[0].Approve.Count != 2 ||
		strings.Join(svc.started[0].Approve.Devices, ",") != "leaf-07,leaf-08" {
		t.Fatalf("started %+v", svc.started)
	}
	var rec map[string]any
	for _, r := range f.recs(t) {
		if r["event"] == "sync_inventory" {
			rec = r
		}
	}
	if rec == nil {
		t.Fatal("no sync_inventory record")
	}
	is := rec["inventory_sync"].(map[string]any)
	if is["operation"] != "approve_inventory" || is["list_id"] != listID || is["count"] != float64(2) || is["run"] != st.Run ||
		rec["principal"] != alicePrincipal {
		t.Fatalf("record %v", rec)
	}
	if f.adminRecords(t, "admin_touch_proved") != 1 {
		t.Fatal("no admin_touch_proved record")
	}
	// A replay is refused and starts nothing more.
	if code, raw := f.adminSend(t, f.alice.conn, invAppPath, body, header); code != 401 || decodeAdminAnswer(t, raw).Error != "admin_touch_refused" {
		t.Fatalf("a replay: %d %s", code, raw)
	}
	if svc.startedN() != 1 {
		t.Fatal("a replay started a run")
	}
	for _, secret := range []string{header, sig2s(sig), ch.Challenge} {
		if strings.Contains(f.logs.String(), secret) {
			t.Fatal("the log holds a proof, a signature or a challenge")
		}
	}
}

func sig2s(sig []byte) string { return b64(sig) }

// A touch is for one request: a proof made for one list or one set of devices is refused on a body that names another, so that one touch
// can't approve something else.
func TestATouchCoversTheWholeBody(t *testing.T) {
	f := newMFAFixture(t, withAllAdminRights())
	svc := withInventory(f)
	proved := approveBody(t, listID, 1, "leaf-07")
	for name, other := range map[string]string{
		"another device":      approveBody(t, listID, 1, "leaf-08"),
		"more devices":        approveBody(t, listID, 2, "leaf-07", "leaf-08"),
		"the whole list":      approveBody(t, listID, 3),
		"another list":        approveBody(t, "0000000000000001", 1, "leaf-07"),
		"another count":       approveBody(t, listID, 3, "leaf-07"),
		"the same, respelled": `{"id":"` + listID + `","count":1,"devices":["leaf-07"] }`,
	} {
		ch := f.adminAsk(t, f.alice.conn, invAppPath, proved)
		sig := f.adminSign(t, f.alice.touchKey, ch.Challenge, "POST", invAppPath, proved, f.alice.conn.adminExporter(t))
		code, raw := f.adminSend(t, f.alice.conn, invAppPath, other, adminHeader(t, ch.Challenge, sig, f.alice.atts))
		// A body the service refuses before a touch is answered 409 and never reaches the proof; the others are refused by it.
		if code == 202 || svc.startedN() != 0 {
			t.Fatalf("%s: %d %s, started %d", name, code, raw, svc.startedN())
		}
	}
}

// What is wrong with an approval is said before a touch is asked for: no challenge is issued, nothing starts, and the words are the
// command's.
func TestAnApprovalThatCannotBeRightIsRefusedBeforeATouch(t *testing.T) {
	f := newMFAFixture(t, withAllAdminRights())
	svc := withInventory(f)
	for _, c := range []struct {
		name, body, err, want string
		code                  int
	}{
		{"an unknown ID", approveBody(t, "0000000000000000", 1), "unknown_list",
			"there is no list 0000000000000000 any more. A list is kept for a day after it changed. See what waits now: port49 inventory sync --dry-run. No touch was asked for", 409},
		{"a device not on the list", approveBody(t, listID, 1, "leaf-70"), "not_on_list", "leaf-70 is not on list " + listID + ". No touch was asked for", 409},
		{"a wrong count", approveBody(t, listID, 2), "wrong_count", "list " + listID + " has changed since it was shown to you. See what waits now: port49 inventory sync --dry-run. No touch was asked for", 409},
		{"a count of none", approveBody(t, listID, 0), "bad_request", "count is how many devices", 400},
		{"a bad ID", approveBody(t, "x", 1), "bad_request", "16 digits", 400},
		{"count and names disagree", approveBody(t, listID, 2, "leaf-07"), "bad_request", "count is the number of devices named", 400},
		{"a device twice", approveBody(t, listID, 2, "leaf-07", "leaf-07"), "bad_request", "named once", 400},
		{"a device with a space", approveBody(t, listID, 1, "leaf 07"), "bad_request", "no space", 400},
		{"an unknown field", `{"id":"` + listID + `","count":1,"person":"user:x@example.com"}`, "bad_request", "the body is", 400},
		{"not JSON", `[`, "bad_request", "the body is", 400},
	} {
		t.Run(c.name, func(t *testing.T) {
			code, raw := f.alice.conn.post(t, invAppPath, nil, c.body)
			ans := decodeAdminAnswer(t, raw)
			if code != c.code || ans.Error != c.err || ans.Admin != nil || !strings.Contains(ans.Detail, c.want) {
				t.Fatalf("%d %s %q (challenge %v), want %d %s %q", code, ans.Error, ans.Detail, ans.Admin != nil, c.code, c.err, c.want)
			}
		})
	}
	if f.adminRecords(t, "admin_touch_required") != 0 || f.b.admin.len() != 0 || svc.startedN() != 0 {
		t.Fatal("a challenge was issued, or a run started")
	}
}

// The check before the touch runs again on the request that carries the proof: a list that changed in between is refused, and the touch
// is spent on nothing.
func TestTheListIsCheckedAgainOnTheProvedRequest(t *testing.T) {
	f := newMFAFixture(t, withAllAdminRights())
	svc := withInventory(f)
	body := approveBody(t, listID, 3)
	ch := f.adminAsk(t, f.alice.conn, invAppPath, body)
	sig := f.adminSign(t, f.alice.touchKey, ch.Challenge, "POST", invAppPath, body, f.alice.conn.adminExporter(t))
	svc.mu.Lock()
	svc.waiting = inventory.Waiting{} // the service has no such list any more
	svc.mu.Unlock()
	code, raw := f.adminSend(t, f.alice.conn, invAppPath, body, adminHeader(t, ch.Challenge, sig, f.alice.atts))
	if ans := decodeAdminAnswer(t, raw); code != 409 || ans.Error != "unknown_list" || svc.startedN() != 0 {
		t.Fatalf("%d %s, started %d", code, ans.Error, svc.startedN())
	}
}

// A program that holds the right (a bearer) starts a sync and never approves: it can't touch.
func TestABearerStartsASyncAndNeverApproves(t *testing.T) {
	f := newMFAFixture(t, withSyncRightOnly())
	svc := withInventory(f)
	tok := f.workloadToken(t, f.iss)
	w := f.rawBearer(context.Background(), "POST", invSyncPath, `{}`, tok)
	if w.Code != 202 {
		t.Fatalf("a bearer's sync: %d %s", w.Code, w.Body)
	}
	if len(svc.started) != 1 || svc.started[0].Person != "app:Oxidized-01" {
		t.Fatalf("started %+v", svc.started)
	}
	w = f.rawBearer(context.Background(), "POST", invAppPath, approveBody(t, listID, 3), tok)
	ans := decodeAdminAnswer(t, w.Body.Bytes())
	if w.Code != 401 || ans.Error != "admin_touch_refused" || ans.Admin != nil || svc.startedN() != 1 {
		t.Fatalf("a bearer's approval: %d %s, started %d", w.Code, ans.Error, svc.startedN())
	}
}

// With no service, every call after the right says so and asks for no touch; with the service down it says that, before the touch and after.
func TestTheServiceMissingOrDown(t *testing.T) {
	f := newMFAFixture(t, withAllAdminRights())
	for _, c := range invCalls {
		code, raw := f.alice.conn.do(t, c.method, c.path, nil, c.body)
		ans := decodeAdminAnswer(t, raw)
		if code != 409 || ans.Error != "no_inventory_service" || ans.Admin != nil ||
			!strings.Contains(ans.Detail, "this install has no inventory sync: port49 reads its devices from a file. Edit the file, and put it in place") {
			t.Errorf("%s: %d %s %q", c.name, code, ans.Error, ans.Detail)
		}
	}
	svc := withInventory(f)
	down := fmt.Errorf("%w: dial tcp 10.0.0.9:8445: connect: connection refused", inventory.ErrNoConnection)
	svc.startErr, svc.waitErr = down, down
	code, raw := f.alice.conn.post(t, invSyncPath, nil, `{}`)
	if ans := decodeAdminAnswer(t, raw); code != 503 || ans.Error != "inventory_unreachable" ||
		!strings.Contains(ans.Detail, "the broker can't reach port49-inventory (dial tcp 10.0.0.9:8445: connect: connection refused). No sync was asked for. Logins go on with the last list.") {
		t.Fatalf("a sync: %d %s %q", code, ans.Error, ans.Detail)
	}
	// Down before the touch: the list can't be read, so no challenge.
	code, raw = f.alice.conn.post(t, invAppPath, nil, approveBody(t, listID, 3))
	if ans := decodeAdminAnswer(t, raw); code != 503 || ans.Error != "inventory_unreachable" || ans.Admin != nil {
		t.Fatalf("an approval: %d %s", code, ans.Error)
	}
	// Down after the touch: the start fails, and no record says a run started.
	svc.waitErr = nil
	body := approveBody(t, listID, 3)
	code, raw = f.adminCall(t, f.alice, f.alice.conn, invAppPath, body)
	if ans := decodeAdminAnswer(t, raw); code != 503 || ans.Error != "inventory_unreachable" {
		t.Fatalf("after the touch: %d %s", code, ans.Error)
	}
	if recordsWith(t, f, "sync_inventory", "") != 0 {
		t.Fatal("a start that never happened has a record")
	}
	// Sent and not answered.
	svc.startErr = errors.New("context deadline exceeded")
	code, raw = f.alice.conn.post(t, invSyncPath, nil, `{}`)
	if ans := decodeAdminAnswer(t, raw); code != 503 || ans.Error != "inventory_unanswered" ||
		!strings.Contains(ans.Detail, "Run the command again to see the result") {
		t.Fatalf("unanswered: %d %s %q", code, ans.Error, ans.Detail)
	}
}

// The service's refusals are the person's words: this broker not listed, busy.
func TestTheServicesRefusalsAreSaidInWords(t *testing.T) {
	f := newMFAFixture(t, withAllAdminRights())
	svc := withInventory(f)
	for _, c := range []struct {
		err        error
		code       int
		word, want string
	}{
		{inventory.ErrNotListed, 409, "broker_not_listed",
			"port49-inventory doesn't take a sync from this broker. Add the name that port49-inventory's log shows for this broker under brokers: in port49-inventory.yaml, then start port49-inventory again"},
		{inventory.ErrBusy, 503, "busy", "port49-inventory is busy with other syncs. Try again in a minute"},
	} {
		svc.startErr = c.err
		code, raw := f.alice.conn.post(t, invSyncPath, nil, `{}`)
		if ans := decodeAdminAnswer(t, raw); code != c.code || ans.Error != c.word || ans.Detail != c.want {
			t.Errorf("%v: %d %s %q", c.err, code, ans.Error, ans.Detail)
		}
	}
	svc.startErr, svc.stateErr = nil, inventory.ErrUnknownRun
	code, raw := f.alice.conn.do(t, "GET", invRunPath, nil, "")
	if ans := decodeAdminAnswer(t, raw); code != 404 || ans.Error != "unknown_run" || !strings.Contains(ans.Detail, "Run the command again") {
		t.Errorf("unknown run: %d %s %q", code, ans.Error, ans.Detail)
	}
}

// With the store down every call still works: the right comes from the policy and the touch's challenge is in memory.
func TestTheInventoryCallsNeedNoStore(t *testing.T) {
	f := newMFAFixture(t, withAllAdminRights())
	svc := withInventory(f)
	f.store.failOn("PutOnce", "TakeOnce", "GetMFAProof", "ListRevocations", "GetRevocation")
	defer f.store.failOn()
	if code, raw := f.alice.conn.post(t, invSyncPath, nil, `{}`); code != 202 {
		t.Fatalf("sync with the store down: %d %s", code, raw)
	}
	if code, raw := f.adminCall(t, f.alice, f.alice.conn, invAppPath, approveBody(t, listID, 3)); code != 202 {
		t.Fatalf("approve with the store down: %d %s", code, raw)
	}
	if svc.startedN() != 2 {
		t.Fatalf("started %d", svc.startedN())
	}
}

// Two brokers share nothing: a run started at one is asked about at the other, because the run is the service's.
func TestARunStartedAtOneBrokerIsAskedAboutAtAnother(t *testing.T) {
	a := newMFAFixture(t, withSyncRightOnly())
	b := newMFAFixture(t, withSyncRightOnly())
	svc := newFakeInventory()
	a.b.Inventory, b.b.Inventory = svc, svc
	code, raw := a.alice.conn.post(t, invSyncPath, nil, `{}`)
	var st inventory.RunState
	if code != 202 || json.Unmarshal(raw, &st) != nil {
		t.Fatalf("%d %s", code, raw)
	}
	if code, raw := b.alice.conn.do(t, "GET", "/v1/inventory/runs/"+st.Run, nil, ""); code != 200 || !strings.Contains(string(raw), st.Run) {
		t.Fatalf("%d %s", code, raw)
	}
}

// An approval names up to 20000 devices: 300 long names fit the body limit, which a 4 KiB limit would not.
func TestAnApprovalOfManyDevicesFitsAndTooManyDoesNot(t *testing.T) {
	f := newMFAFixture(t, withAllAdminRights())
	svc := withInventory(f)
	var names []string
	for i := 0; i < 300; i++ {
		names = append(names, fmt.Sprintf("%s-%03d", strings.Repeat("a", 200), i))
	}
	svc.mu.Lock()
	for _, n := range names {
		svc.waiting.HeldRemovals = append(svc.waiting.HeldRemovals, inventory.HeldRemoval{Device: n, Reasons: []string{"removed"}})
	}
	svc.mu.Unlock()
	body := approveBody(t, listID, 300, names...)
	if code, raw := f.adminCall(t, f.alice, f.alice.conn, invAppPath, body); code != 202 {
		t.Fatalf("%d %s", code, raw)
	}
	big := approveBody(t, listID, 1, strings.Repeat("b", 2<<20))
	if code, _ := f.alice.conn.post(t, invAppPath, nil, big); code != 413 {
		t.Fatalf("a body over the limit: %d", code)
	}
}

// A list that changed between the check and the start is refused after the touch with words that say nothing was approved.
func TestAListThatChangedAfterTheTouchIsRefusedInWords(t *testing.T) {
	f := newMFAFixture(t, withAllAdminRights())
	svc := withInventory(f)
	svc.startErr = inventory.ErrWrongCount
	code, raw := f.adminCall(t, f.alice, f.alice.conn, invAppPath, approveBody(t, listID, 3))
	ans := decodeAdminAnswer(t, raw)
	if code != 409 || ans.Error != "wrong_count" || ans.Detail != "list "+listID+" has changed since it was shown to you, so nothing was approved. "+
		"See what waits now: port49 inventory sync --dry-run" || recordsWith(t, f, "sync_inventory", "") != 0 {
		t.Fatalf("%d %s %q", code, ans.Error, ans.Detail)
	}
}

// A question about a run that began is not a sync that was never asked for: whatever the service says then, the words never say "No sync was
// asked for", and they say what to run to find out.
func TestAQuestionAboutARunNeverSaysNoSyncWasAsked(t *testing.T) {
	f := newMFAFixture(t, withSyncRightOnly())
	svc := withInventory(f)
	for _, err := range []error{
		fmt.Errorf("%w: dial tcp 10.0.0.9:8445: connect: connection refused", inventory.ErrNoConnection),
		errors.New("context deadline exceeded"),
	} {
		svc.stateErr = err
		code, raw := f.alice.conn.do(t, "GET", invRunPath, nil, "")
		ans := decodeAdminAnswer(t, raw)
		if code != 503 || ans.Error != "inventory_unanswered" || strings.Contains(ans.Detail, "No sync was asked for") ||
			!strings.Contains(ans.Detail, "Run the command again") || !strings.Contains(ans.Detail, "What was published stays") {
			t.Errorf("%v: %d %s %q", err, code, ans.Error, ans.Detail)
		}
	}
}

// A service that is older than the broker answers 404 not_found on the new paths: the words say to update it, and that running the command
// again does not help.
func TestAnOlderServiceIsSaidToBeOlder(t *testing.T) {
	f := newMFAFixture(t, withAllAdminRights())
	svc := withInventory(f)
	svc.startErr = fmt.Errorf("the inventory service answered 404 (not_found): %w", inventory.ErrNotFound)
	code, raw := f.alice.conn.post(t, invSyncPath, nil, `{}`)
	ans := decodeAdminAnswer(t, raw)
	if code != 409 || ans.Error != "inventory_too_old" || ans.Detail != "port49-inventory is older than this broker and doesn't know this call. "+
		"Upgrade port49-inventory to the version of the broker, then run the command again" {
		t.Fatalf("%d %s %q", code, ans.Error, ans.Detail)
	}
}

// syncRecords are the sync_inventory records in the order they were written.
func syncRecords(t *testing.T, f *mfaFixture) []map[string]any {
	t.Helper()
	var out []map[string]any
	for _, r := range f.recs(t) {
		if r["event"] == "sync_inventory" {
			out = append(out, r["inventory_sync"].(map[string]any))
		}
	}
	return out
}

// The whole list approved has the names of the whole list in the record, since the list is forgotten after a day.
func TestTheRecordOfAWholeListHasItsNames(t *testing.T) {
	f := newMFAFixture(t, withAllAdminRights())
	withInventory(f)
	if code, raw := f.adminCall(t, f.alice, f.alice.conn, invAppPath, approveBody(t, listID, 3)); code != 202 {
		t.Fatalf("%d %s", code, raw)
	}
	recs := syncRecords(t, f)
	if len(recs) != 1 || recs[0]["count"] != float64(3) || fmt.Sprint(recs[0]["devices"]) != "[leaf-07 leaf-08 leaf-11]" {
		t.Fatalf("%v", recs)
	}
}

// A start whose answer was lost may have run: the record says it was sent, with no run number, for a sync and for an approval.
func TestAStartWhoseAnswerWasLostLeavesARecordWithNoRun(t *testing.T) {
	f := newMFAFixture(t, withAllAdminRights())
	svc := withInventory(f)
	svc.startErr = errors.New("context deadline exceeded")
	if code, _ := f.alice.conn.post(t, invSyncPath, nil, `{}`); code != 503 {
		t.Fatalf("sync: %d", code)
	}
	if code, _ := f.adminCall(t, f.alice, f.alice.conn, invAppPath, approveBody(t, listID, 1, "leaf-07")); code != 503 {
		t.Fatalf("approve: %d", code)
	}
	recs := syncRecords(t, f)
	if len(recs) != 2 || recs[0]["operation"] != "sync" || recs[0]["run"] != nil || recs[1]["operation"] != "approve_inventory" ||
		recs[1]["run"] != nil || recs[1]["list_id"] != listID || fmt.Sprint(recs[1]["devices"]) != "[leaf-07]" {
		t.Fatalf("%v", recs)
	}
	// A start that was refused, or never sent, leaves none.
	svc.startErr = inventory.ErrBusy
	f.alice.conn.post(t, invSyncPath, nil, `{}`)
	svc.startErr = fmt.Errorf("%w: refused", inventory.ErrNoConnection)
	f.alice.conn.post(t, invSyncPath, nil, `{}`)
	if n := len(syncRecords(t, f)); n != 2 {
		t.Fatalf("%d records", n)
	}
}

// A read that times out before any touch started nothing, and says so; an answer from the service that is a refusal is an answer, not
// silence: no record with no run, and no "may have started".
func TestWhatTheServiceAnswersIsNotSilence(t *testing.T) {
	f := newMFAFixture(t, withAllAdminRights())
	svc := withInventory(f)
	svc.waitErr = errors.New("context deadline exceeded")
	code, raw := f.alice.conn.post(t, invAppPath, nil, approveBody(t, listID, 3))
	ans := decodeAdminAnswer(t, raw)
	if code != 503 || ans.Error != "inventory_unanswered" || strings.Contains(ans.Detail, "may have started") || ans.Admin != nil ||
		!strings.Contains(ans.Detail, "Nothing was approved") {
		t.Errorf("a read that timed out: %d %s %q", code, ans.Error, ans.Detail)
	}
	svc.waitErr = nil
	for name, err := range map[string]error{"stopping": inventory.ErrNoRun, "bad_request": inventory.Answered(400, "bad_request")} {
		svc.startErr = err
		code, raw := f.alice.conn.post(t, invSyncPath, nil, `{}`)
		ans := decodeAdminAnswer(t, raw)
		if code != 503 || strings.Contains(ans.Detail, "may have started") || strings.Contains(ans.Detail, "No sync was asked for") {
			t.Errorf("%s: %d %s %q", name, code, ans.Error, ans.Detail)
		}
	}
	if n := len(syncRecords(t, f)); n != 0 {
		t.Fatalf("%d records for answers that started nothing", n)
	}
}
