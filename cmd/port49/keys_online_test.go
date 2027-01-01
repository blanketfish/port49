//go:build linux

package main

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/blanketfish/port49/internal/agent"
	"github.com/blanketfish/port49/internal/broker/api"
)

var keyAt = time.Date(2026, 12, 27, 9, 30, 0, 0, time.UTC)

func ptr(t time.Time) *time.Time { return &t }

// midRotation is a key with 41 devices still on version 2.
func midRotation() api.KeyStatus {
	return api.KeyStatus{
		At: keyAt, TLSDevices: 210,
		Keys: []api.KeyProgress{{KeyRef: "prod_key", Devices: 8424, NotSeen: 12, Versions: []api.KeyVersion{
			{Version: 3, State: "current", Devices: 8371},
			{Version: 2, State: "old", Devices: 41, LastUsed: ptr(keyAt.Add(-12 * time.Minute)), LastDay: "2027-01-31", Answer: "keep",
				Why: []string{"Keep version 2: 41 devices still use it, and port49 hasn't seen 12 others yet.",
					"port49 hasn't seen 12 devices use any key yet. Log in to each once: `port49 keys status --devices` lists them."}},
		}}},
		Devices: []api.KeyDevice{
			{Device: "leaf-01", KeyRef: "prod_key", Version: 3, State: "current", LastUsed: ptr(keyAt.Add(-10 * time.Minute)), Server: "aaa-1"},
			{Device: "leaf-31", KeyRef: "prod_key", State: "not_seen"},
			{Device: "edge-07", KeyRef: "prod_key", Version: 2, State: "old", LastUsed: ptr(keyAt.Add(-16 * time.Minute)), Server: "aaa-2"},
			{Device: "core-9", KeyRef: "prod_key", State: "refused", Reason: "has no platform in the inventory"},
		},
	}
}

func keyStub(t *testing.T, status int, body any) *adminStub {
	t.Helper()
	return newAdminStub(t, func(agent.AdminRequest) (int, any) { return status, body })
}

func runKeys(t *testing.T, args ...string) (code int, out, errs string) {
	t.Helper()
	var o, e bytes.Buffer
	code = keysStatus(args, &o, &e)
	return code, o.String(), e.String()
}

func TestKeysStatusPrintsTheTally(t *testing.T) {
	stub := keyStub(t, 200, midRotation())
	code, out, errs := runKeys(t)
	if code != 0 || errs != "" {
		t.Fatalf("%d %q", code, errs)
	}
	want := `prod_key, a TACACS+ key, 8,424 devices
  version 3, current  8,371
  version 2, old         41   last used 12 minutes ago, works until 2027-01-31
  not seen yet           12
Keep version 2: 41 devices still use it, and port49 hasn't seen 12 others yet.
  port49 hasn't seen 12 devices use any key yet. Log in to each once: ` + "`port49 keys status --devices`" + ` lists them.

210 devices use TLS and have no TACACS+ key.
To see the devices: port49 keys status --devices
`
	if out != want {
		t.Fatalf("got:\n%s\nwant:\n%s", out, want)
	}
	if strings.Contains(out, "\x1b") {
		t.Fatal("an escape sequence in a buffer")
	}
	reqs := stub.requests()
	if len(reqs) != 1 || reqs[0].Method != "GET" || reqs[0].Path != "/v1/keys/status" || len(reqs[0].Body) != 0 {
		t.Fatalf("%+v", reqs)
	}
}

func TestKeysStatusDevicesWritesOnlyTheListToStdout(t *testing.T) {
	keyStub(t, 200, midRotation())
	code, out, errs := runKeys(t, "--devices")
	if code != 0 {
		t.Fatal(code)
	}
	want := `DEVICE   KEY       VERSION  STATE     LAST USED             PORT49D
edge-07  prod_key        2  old       2026-12-27 09:14 UTC  aaa-2
core-9   prod_key        -  refused   -                     -
leaf-31  prod_key        -  not_seen  -                     -
leaf-01  prod_key        3  current   2026-12-27 09:20 UTC  aaa-1
`
	if out != want {
		t.Fatalf("got:\n%s\nwant:\n%s", out, want)
	}
	if !strings.Contains(errs, "core-9: has no platform in the inventory") || !strings.Contains(errs, "Keep version 2") {
		t.Fatalf("the reasons and sentences are not on stderr: %q", errs)
	}
	if strings.Contains(out, "Keep version") || strings.Contains(out, "has no platform") {
		t.Fatal("a sentence on stdout")
	}
}

func TestKeysStatusCSVIsOnlyCSVOnStdout(t *testing.T) {
	keyStub(t, 200, midRotation())
	code, out, errs := runKeys(t, "--csv")
	if code != 0 {
		t.Fatal(code)
	}
	rows, err := csv.NewReader(strings.NewReader(out)).ReadAll()
	if err != nil || len(rows) != 5 {
		t.Fatalf("%v, %d rows:\n%s", err, len(rows), out)
	}
	if strings.Join(rows[0], ",") != "device,key_ref,version,state,last_used,port49d,reason" ||
		strings.Join(rows[1], ",") != "edge-07,prod_key,2,old,2026-12-27T09:14:00Z,aaa-2," {
		t.Fatalf("%v", rows[:2])
	}
	for _, r := range rows {
		if len(r) != 7 {
			t.Fatalf("a row of %d columns: %v", len(r), r)
		}
	}
	if strings.Contains(out, "Keep version") || !strings.Contains(errs, "Keep version 2") {
		t.Fatalf("the sentences are not on stderr alone: %q", errs)
	}
}

func TestKeysStatusJSONIsTheBrokersAnswer(t *testing.T) {
	keyStub(t, 200, midRotation())
	code, out, _ := runKeys(t, "--json")
	var got api.KeyStatus
	if code != 0 || json.Unmarshal([]byte(out), &got) != nil || got.Keys[0].KeyRef != "prod_key" || len(got.Devices) != 4 {
		t.Fatalf("%d %s", code, out)
	}
}

func TestKeysStatusDoneIsGreenOnlyAtATerminal(t *testing.T) {
	done := api.KeyStatus{At: keyAt, Keys: []api.KeyProgress{{KeyRef: "prod_key", Devices: 3, Versions: []api.KeyVersion{
		{Version: 3, State: "current", Devices: 3},
		{Version: 2, State: "old", LastDay: "2027-01-31", Answer: "can_go",
			Why: []string{"Version 2 can go: every device has used version 3 (the current one) or a later one, and all 3 port49d servers are reporting."}},
	}}}}
	keyStub(t, 200, done)
	_, out, _ := runKeys(t)
	if !strings.Contains(out, "Version 2 can go: every device") || strings.Contains(out, "\x1b") {
		t.Fatalf("%q", out)
	}
	if strings.Contains(out, "No old version") {
		t.Fatal("an old version is listed")
	}
}

// With no old version there is no sentence to carry the problems, so the tally prints them.
func TestKeysStatusSaysTheProblemsWhenThereIsNoOldVersion(t *testing.T) {
	st := api.KeyStatus{At: keyAt, Problems: []string{"No port49d has reported yet. port49d's log says why."},
		Keys: []api.KeyProgress{{KeyRef: "prod_key", Devices: 3, NotSeen: 3, Versions: []api.KeyVersion{{Version: 3, State: "current"}}}}}
	keyStub(t, 200, st)
	_, out, _ := runKeys(t)
	if !strings.Contains(out, "No old version.") || !strings.Contains(out, "No port49d has reported yet. port49d's log says why.") {
		t.Fatalf("%q", out)
	}
}

// Names are the devices' or the broker's, not ours: nothing in them reaches a
// terminal or splits a line or a field.
func TestAHostileNameIsSafeInEveryForm(t *testing.T) {
	st := midRotation()
	name := "bad\x1b[31m,\"x\nINJECTED"
	st.Devices = []api.KeyDevice{{Device: name, KeyRef: "prod_key", State: "refused", Reason: "r\x1b[2J", Server: "s\x1b]0;t"}}
	st.Keys[0].KeyRef = "k\x1b[1m"
	keyStub(t, 200, st)
	for _, form := range []string{"", "--devices", "--csv"} {
		args := []string{}
		if form != "" {
			args = append(args, form)
		}
		_, out, errs := runKeys(t, args...)
		if strings.Contains(out, "\x1b") || strings.Contains(errs, "\x1b") || strings.Contains(out, "\nINJECTED") {
			t.Fatalf("%q: %q %q", form, out, errs)
		}
	}
	_, out, _ := runKeys(t, "--csv")
	if rows, err := csv.NewReader(strings.NewReader(out)).ReadAll(); err != nil || len(rows) != 2 {
		t.Fatalf("the csv is %d rows, %v", len(rows), err)
	}
	_, out, _ = runKeys(t, "--json")
	if strings.Contains(out, "\x1b") {
		t.Fatal("a raw escape byte in the JSON")
	}
}

func TestKeysStatusSaysWhenTheAnswerIsNotAKeyStatus(t *testing.T) {
	newAdminStub(t, func(agent.AdminRequest) (int, any) { return 200, "nope" })
	code, out, errs := runKeys(t)
	if code != 1 || out != "" || !strings.Contains(errs, "not a key status") {
		t.Fatalf("%d %q %q", code, out, errs)
	}
}

func TestKeysStatusRefusalsSayWhatToDo(t *testing.T) {
	keyStub(t, 503, api.Error{Error: "store_unavailable", Detail: "etcd at 10.1.1.1 said no"})
	code, out, errs := runKeys(t)
	if code != 1 || out != "" || !strings.Contains(errs, "its store doesn't answer. Run it again shortly") ||
		strings.Contains(errs, "10.1.1.1") {
		t.Fatalf("%d %q %q", code, out, errs)
	}
	keyStub(t, 403, api.Error{Error: "api_right_missing", Detail: "needs read_key_status"})
	code, _, errs = runKeys(t)
	if code != 1 || !strings.Contains(errs, "read_key_status") {
		t.Fatalf("%d %q", code, errs)
	}
}

func TestAFileNameKeepsTheLogFormAndAskstNoBroker(t *testing.T) {
	stub := keyStub(t, 200, midRotation())
	code, _, _ := runKeys(t, "--policy", "/nonexistent", "--inventory", "/nonexistent", "/nonexistent.log")
	if code == 0 || len(stub.requests()) != 0 {
		t.Fatalf("%d, %d requests", code, len(stub.requests()))
	}
}

// A name that begins like a formula is not run by a spreadsheet.
func TestACSVCellThatIsAFormulaGetsAQuote(t *testing.T) {
	st := midRotation()
	st.Devices = []api.KeyDevice{
		{Device: `=HYPERLINK("http://x","y")`, KeyRef: "prod_key", State: "not_seen"},
		{Device: "@SUM(1)", KeyRef: "prod_key", State: "not_seen"},
		{Device: "-1+1", KeyRef: "prod_key", State: "not_seen"},
		{Device: "+cmd", KeyRef: "prod_key", State: "not_seen", Reason: "=1+1"},
		{Device: "plain-1", KeyRef: "prod_key", State: "not_seen"},
	}
	keyStub(t, 200, st)
	_, out, _ := runKeys(t, "--csv")
	rows, err := csv.NewReader(strings.NewReader(out)).ReadAll()
	if err != nil || len(rows) != 6 {
		t.Fatalf("%v %d\n%s", err, len(rows), out)
	}
	for _, r := range rows[1:] {
		for _, cell := range r {
			if cell != "" && strings.ContainsRune("=+-@", rune(cell[0])) {
				t.Fatalf("a cell a spreadsheet would run: %q", cell)
			}
		}
	}
	got := map[string]bool{}
	for _, r := range rows[1:] {
		got[r[0]] = true
	}
	if !got["'@SUM(1)"] || !got["plain-1"] || !got[`'=HYPERLINK("http://x","y")`] {
		t.Fatalf("%v", got)
	}
}

// JSON leaves no control or format character raw, 8-bit CSI and bidi included.
func TestJSONHasNoRawControlOrFormatCharacter(t *testing.T) {
	st := midRotation()
	st.Devices = []api.KeyDevice{{Device: "a\u009b31m\u202eb\x7fc\U000E0001", KeyRef: "prod_key", State: "not_seen"}}
	keyStub(t, 200, st)
	_, out, _ := runKeys(t, "--json")
	for _, r := range out {
		if r == '\n' || r == ' ' {
			continue
		}
		if r >= 0x7f || r < 0x20 {
			t.Fatalf("a raw character %U in the JSON", r)
		}
	}
	var back api.KeyStatus
	if err := json.Unmarshal([]byte(out), &back); err != nil || back.Devices[0].Device != st.Devices[0].Device {
		t.Fatalf("the escapes do not read back: %v %v", err, back.Devices)
	}
}

// The can-go sentence is long, and is printed whole.
func TestACanGoSentenceIsPrintedWhole(t *testing.T) {
	long := "Version 2 can go: " + strings.Repeat("every device has used version 3 or a later one. ", 12) + "The end."
	st := api.KeyStatus{At: keyAt, Keys: []api.KeyProgress{{KeyRef: "prod_key", Devices: 1, Versions: []api.KeyVersion{
		{Version: 3, State: "current", Devices: 1}, {Version: 2, State: "old", Answer: "can_go", Why: []string{long}}}}}}
	keyStub(t, 200, st)
	_, out, _ := runKeys(t)
	if !strings.Contains(out, "The end.") {
		t.Fatalf("cut: %q", out)
	}
}

// A fleet with IPv4 and IPv6 addresses can have thousands of addresses that never sent anything:
// --devices prints five and "And N more"; --csv has every one.
func TestKeysStatusDevicesLimitsTheNeverSeenAddresses(t *testing.T) {
	st := api.KeyStatus{At: keyAt, Keys: []api.KeyProgress{{KeyRef: "prod_key", Devices: 8, Versions: []api.KeyVersion{{Version: 3, State: "current", Devices: 8}}}}}
	for i := 1; i <= 8; i++ {
		name := fmt.Sprintf("leaf-%02d", i)
		st.Devices = append(st.Devices, api.KeyDevice{Device: name, KeyRef: "prod_key", Version: 3, State: "current",
			Reason: fmt.Sprintf("port49 has never seen %s use 192.0.2.%d.", name, 100+i)})
	}
	keyStub(t, 200, st)
	_, _, errs := runKeys(t, "--devices")
	if got := strings.Count(errs, "port49 has never seen"); got != 5 || !strings.Contains(errs, "And 3 more addresses never seen.") {
		t.Fatalf("want five lines and And 3 more, got %d:\n%s", got, errs)
	}
	keyStub(t, 200, st)
	_, out, _ := runKeys(t, "--csv")
	if got := strings.Count(out, "port49 has never seen"); got != 8 {
		t.Fatalf("--csv must have all eight, got %d:\n%s", got, out)
	}
}

// A version's state is the service's word: it is made safe like the fields around it.
func TestKeysStatusPrintsAVersionsStateMadeSafe(t *testing.T) {
	st := midRotation()
	st.Keys[0].Versions[1].State = "old\x1b]0;t\x07\x1b[2J\nport49: forged line"
	keyStub(t, 200, st)
	code, out, errs := runKeys(t)
	if code != 0 || !strings.Contains(out+errs, "version 2, old") || strings.ContainsAny(out+errs, "\x1b\x07") ||
		strings.Contains(out+errs, "\nport49: forged line") {
		t.Fatalf("exit %d\nstdout %q\nstderr %q", code, out, errs)
	}
}
