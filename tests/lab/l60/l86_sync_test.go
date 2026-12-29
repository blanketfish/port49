package l60

import (
	"context"
	"fmt"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/blanketfish/port49/internal/broker"
	"github.com/blanketfish/port49/internal/inventory"
)

// Cell (e) of L86: `port49 inventory sync --approve` asks for one touch of a real key, after it printed the list, and an approval is
// only carried out with it (decision 85). The inventory service is a stand-in held in the test: two devices wait for approval, and the
// stand-in records every run that is started. Nothing else is touched: no device, no real service, no etcd.

const (
	syncCellList = "3f2a9c01d4e5b678"
	syncCellOne  = "leaf-07"
	syncCellTwo  = "leaf-08"
)

// syncStandIn is the inventory service as the broker asks it.
type syncStandIn struct {
	mu      sync.Mutex
	started []inventory.RunRequest
}

func (s *syncStandIn) Start(_ context.Context, req inventory.RunRequest) (inventory.RunState, error) {
	s.mu.Lock()
	s.started = append(s.started, req)
	s.mu.Unlock()
	done := inventory.Result{Outcome: "unchanged", Sequence: 1}
	if req.DryRun {
		wt, _ := s.Waiting(context.Background(), "")
		done = inventory.Result{Outcome: "unchanged", Sequence: 1, DryRun: true, HeldID: wt.ID, HeldRemovals: wt.HeldRemovals}
	}
	return inventory.RunState{Run: "0123456789abcdef", State: inventory.RunDone, Result: &done}, nil
}

func (s *syncStandIn) State(_ context.Context, run string) (inventory.RunState, error) {
	return inventory.RunState{Run: run, State: inventory.RunDone, Result: &inventory.Result{Outcome: "unchanged", Sequence: 1}}, nil
}

func (s *syncStandIn) Waiting(_ context.Context, id string) (inventory.Waiting, error) {
	if id != "" && id != syncCellList {
		return inventory.Waiting{}, inventory.ErrUnknownChange
	}
	return inventory.Waiting{ID: syncCellList, HeldRemovals: []inventory.HeldRemoval{
		{Device: syncCellOne, Platform: "arista_eos", Addresses: "10.5.0.7", Reasons: []string{"removed"}},
		{Device: syncCellTwo, Platform: "arista_eos", Addresses: "10.5.0.8", Reasons: []string{"removed"}}}}, nil
}

func (s *syncStandIn) runs() []inventory.RunRequest {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]inventory.RunRequest(nil), s.started...)
}

// l86VerdictE: the dry run took no touch and started a run without an approval; the touched approval started one run that names the
// list and exactly the one device; the untouched approval failed with the timeout words and started none.
func l86VerdictE(look, touched, untouched result, runs []inventory.RunRequest) l86Verdict {
	switch {
	case !strings.Contains(look.stdout, "Waiting for approval") && !strings.Contains(look.stdout, syncCellOne):
		return l86Verdict{false, "the dry run did not show the list that waits"}
	case touched.code != 0:
		return l86Verdict{false, fmt.Sprintf("the touched approval exited %d", touched.code)}
	case !strings.Contains(touched.stderr+touched.stdout, "Touch your YubiKey to approve 1 device: "+syncCellOne+" (list "+syncCellList+")"):
		return l86Verdict{false, "the prompt does not say what the touch is for"}
	case strings.Index(touched.stdout+touched.stderr, "Approve list") > strings.Index(touched.stdout+touched.stderr, "Touch your YubiKey"):
		return l86Verdict{false, "the prompt came before the list"}
	case untouched.code == 0:
		return l86Verdict{false, "the approval ran with no touch"}
	case !strings.Contains(untouched.stderr, touchTimeoutWords):
		return l86Verdict{false, fmt.Sprintf("the untouched approval failed (exit %d) without the timeout words", untouched.code)}
	}
	var approvals int
	for _, r := range runs {
		if r.Approve != nil {
			approvals++
			if r.Approve.ID != syncCellList || r.Approve.Count != 1 || len(r.Approve.Devices) != 1 || r.Approve.Devices[0] != syncCellOne {
				return l86Verdict{false, fmt.Sprintf("an approval started with %+v, want list %s and %s alone", *r.Approve, syncCellList, syncCellOne)}
			}
		}
	}
	if approvals != 1 {
		return l86Verdict{false, fmt.Sprintf("%d approvals started, want 1 (the touched one)", approvals)}
	}
	return l86Verdict{true, fmt.Sprintf("the list came first, the touch covered %s alone, and the untouched approval started nothing", syncCellOne)}
}

// envSessionCert names a certificate file for the key in slot 9a, from the lab CA. Unset, the login uses the certificate on the key.
const envSessionCert = "PORT49_L86_CERT"

// Cell (e): a dry run, an approval with a touch, an approval without one.
func TestL86E(t *testing.T) {
	svc := &syncStandIn{}
	h := l86Begin(t, "e")
	ca := h.needLabCA()
	b := h.startLabBrokerWire(ca, h.yubicoRoots(), l86Policy, func(br *broker.Broker, _ func() time.Time) bool {
		br.Inventory = svc
		return false
	})
	c := &l86Cell{h: h, b: b, sock: socketIn(t), logPath: ""}
	h.step("1", "port49 login: it asks your PIN once. %s If the PIN is refused, the test ends there, with one try used", pinHelp)
	r := h.port49(runOpts{deadline: typedDeadline, terminal: true, oneTry: true}, loginArgs(b, c.sock, h.keyRef(slot9a, false), os.Getenv(envSessionCert), h.keyRef(slot9c, false))...)
	h.obsResult("login", r)
	if r.pinRefused {
		t.Fatal("STOP: the key refused the PIN. One try is used. Look at how many are left (ykman piv info) before you run this again")
	}
	h.mustOK(r, "the login")
	h.step("2", "a dry run: no touch is asked for, and the list that waits is shown")
	look := h.port49(runOpts{deadline: adminDeadline}, "inventory", "sync", "--dry-run", onSock(c.sock))
	h.obsResult("dry_run", look)
	h.step("3", "approve %s alone, from list %s: read the list above the prompt, then TOUCH the key when it blinks (within 15 s). This touch is for that one device only", syncCellOne, syncCellList)
	touched := h.port49(runOpts{deadline: adminDeadline}, "inventory", "sync", "--approve", syncCellList, "--device", syncCellOne, onSock(c.sock))
	h.obsResult("approved", touched)
	h.step("4", "approve %s alone again: do NOT touch the key. The call fails after about 15 s", syncCellOne)
	untouched := h.port49(runOpts{deadline: adminDeadline}, "inventory", "sync", "--approve", syncCellList, "--device", syncCellOne, onSock(c.sock))
	h.obsResult("not_touched", untouched)
	c.finish(l86VerdictE(look, touched, untouched, svc.runs()))
}

// The verdict of cell (e) in the three cases that matter: a pass, an approval that named more than one device, and an approval
// that ran with no touch. The cell itself needs the key.
func TestL86VerdictE(t *testing.T) {
	look := result{stdout: "Waiting for approval: 2 devices\n  remove  leaf-07\n"}
	prompt := "Approve list " + syncCellList + ": 1 device\nTouch your YubiKey to approve 1 device: leaf-07 (list " + syncCellList + ")\n"
	touched := result{stdout: prompt}
	untouched := result{code: 1, stderr: "port49 inventory sync: hwkey: " + touchTimeoutWords + "\n"}
	one := inventory.RunRequest{Approve: &inventory.Approval{ID: syncCellList, Count: 1, Devices: []string{syncCellOne}}}
	if v := l86VerdictE(look, touched, untouched, []inventory.RunRequest{{DryRun: true}, one}); !v.pass {
		t.Errorf("a good run: %v", v)
	}
	two := inventory.RunRequest{Approve: &inventory.Approval{ID: syncCellList, Count: 2, Devices: []string{syncCellOne, syncCellTwo}}}
	if v := l86VerdictE(look, touched, untouched, []inventory.RunRequest{two}); v.pass {
		t.Error("an approval of two devices passed")
	}
	if v := l86VerdictE(look, touched, untouched, []inventory.RunRequest{one, one}); v.pass {
		t.Error("two approvals passed")
	}
	ran := untouched
	ran.code = 0
	if v := l86VerdictE(look, touched, ran, []inventory.RunRequest{one}); v.pass {
		t.Error("an approval with no touch passed")
	}
}

// The command is ended at the first "Wrong PIN", whichever way the words arrive, and only then.
func TestOneWrongPINEndsTheCommand(t *testing.T) {
	stops := 0
	w := &onWrongPIN{stop: func() { stops++ }}
	for _, chunk := range []string{"port49 login: PIN for key:\n", "port49 login: Wro", "ng PIN. Try again:\n", "port49 login: Wrong PIN. Few tries are left\n"} {
		_, _ = w.Write([]byte(chunk))
	}
	if stops != 1 {
		t.Fatalf("stopped %d times, want once", stops)
	}
	w = &onWrongPIN{stop: func() { stops += 10 }}
	_, _ = w.Write([]byte("port49 login: certificate issued\n"))
	if stops != 1 {
		t.Fatal("stopped for words that are not a refused PIN")
	}
}
