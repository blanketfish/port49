# L95: XR after port49d's idle close (#107) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or
> superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Measure spec §15 L95 on XRd 26.1.1: when port49d idle-closes XR's held single-connect TLS connection and XR
writes its next request on it, does XR always resend on a new connection, can a command authorization or accounting
record be lost or delayed, and does the reset count toward a dead mark or a fall to `local`?

**Architecture:** A new harness test, `TestL95`, in its own files. It reuses L94's XRd setup, login retry, clean
point, capture checks and device-debug capture, and L80's typed-command and record matching. It does not reuse
`TestL94` itself: L94's arms (baseline and fixed builds), baseline comparisons and suspect-count grading do not apply
to L95, and its evidence would land under `L94-cisco_xrd/`. Four closures inside `TestL94` that L95 needs are first
moved out to named functions, with no change in behavior, so nothing is copied.

**Why not a new L94 or L80 cell:** L80's harness is NX-OS only (`nxosDebugMarkers`, `l80RestartDaemon`'s NX-OS
debug). An L94 `c6` would run under `l94Stops`, which grades every cell against the baseline arm and its suspect
count, and would need a cell-specific branch in grading plus an evidence-root override. That is more code than the
extraction below, and it mixes two register rows in one harness.

**Spec:** §15 L95 (opened in b63b42bb). Issue #107. The shape was seen in L94's #103 runs
(`tests/lab/results/L94-cisco_xrd.md`) and is graded there as a stale finding (`l94OlderThanCapture`, 3ab98280).

## What the #103 shape probably is

In those runs the close came at the cell's clean point (the gauge read 0 after port49d idle-closed the ready step's
connection), and the cell's first login followed at once. The write about 0.5 s later is most likely that login's
first request, so XR did not notice the close_notify and FIN in the half second before it wrote. L95 measures this
directly: whether XR ever notices the close before it writes (the +5 s control), and what happens to the request when
it does not.

## Cells and gaps

`idle_timeout` stays at port49d's default, 30 s (`l73Daemon{DefaultIdle: true}`, as L80 and L94 run). Config accepts
any value above zero, but a shorter value is unmeasured on XR: its server probe and its own timers could interact
with it, and the question is about what operators run. The cost is about 11 minutes for the `cmd` cell.

The close is placed from port49's records, and the offset is graded from the capture:

- After each cycle's anchor command (`show version`) returns, the harness waits 2 s, reads port49's records since the
  cycle's mark, and takes the last record's `ts` as port49's last read. port49d sets the read deadline when it reads a
  header (`internal/daemon/server/conn.go`, the loop at `SetReadDeadline`), so the close is due at that `ts` plus
  `idle_timeout`, to a few milliseconds.
- The boundary request is typed at `due + offset`.
- The graded offset is the boundary request's typed time less the server FIN on the connection that carried the
  anchor, read from the header-only capture. Cycles are binned by the graded offset, never the planned one.

**`cmd`** (one login, 21 cycles): each cycle is `show version` (anchor), the wait, then the boundary command. Offsets
in seconds: **-0.5, +0.1, +0.3, +0.5, +0.7, +1.0, +5**, three repetitions, the order rotated by three places each
repetition so no offset always follows the same one. The boundary command is `show users` (port49 denies it) in
repetitions 1 and 3, and `show version` in repetition 2.

- -0.5 is the control on the held connection: asked on it, with no reset.
- +0.1 to +1.0 in 0.2 s steps spans the window the #103 runs fell in (about 0.5 s), at a step wider than the
  harness's jitter (typing and echo take tens of milliseconds; XR answers in 0.25 s, L94).
- +5 is the late control: XR has had time to see the close. A reset here means XR finds a close only by writing.
- `show users` at the boundary is the security probe: if XR falls to `local` and runs it, a command port49 denies has
  run. `show version` at the boundary shows an operator-visible failure: a permitted command refused with no record.

**`exit`** (6 cycles, a fresh login each): `show version`, the wait, then `exit`, so the first write after the close
is the exec accounting STOP. Offsets **+0.25, +0.5, +0.75**, twice each.

Total run: about 25 minutes, setup included.

## Grading

Per cycle (`l95Cycle`), from the records, the typed output, the capture and the debug:

| Verdict | When |
|---|---|
| `held` | graded offset below 0: asked, on the anchor's connection, no reset |
| `resent` | asked; the device wrote on the closed connection after its FIN and the server reset it; asked again on a new connection |
| `reconnected` | asked on a new connection; the device wrote nothing on the closed one |
| `delayed` | asked, but port49's record `ts` less the typed time is over 1 s (`l95SlowAfter`) |
| `lost` | `cmd`: no `authorize_command` record and the command did not run (an error, or refused with no record). `exit`: no exec accounting STOP within 30 s |
| `local` | ran with no `authorize_command` record, or `show users` ran |
| `unmeasured` | no server FIN on the anchor's connection within 2 s of `due` |

Also per cycle: the XR debug marks in the window from 2 s before the boundary request to 5 s after its prompt (XRd is a
container on the lab host, so its log clock is the host's): `no_server` ("No server available to send the request"),
`dead` and `fallback` (the `iosxr` profile's `dead` and `fallback` patterns), `marked_down`
(`server marked down`, a wording not yet observed), `marked_up`, `ssl_error`, `probe_failed`.

Accounting in `cmd`: each `show version` that ran has an `account` record with its vector. A denied command has none.

## Stop conditions

Evidence is written first, then (as L94) the test fails with the list, for a human to read before the note:

- **STOP:** any `local` cycle. This is the security answer; report it at once.
- **STOP:** any `lost` cycle, or a `show version` that ran with no accounting record.
- **STOP:** any `no_server`, `dead` or `fallback` mark in a cycle's window.
- **FINDING** (summary only): `delayed` cycles and their latencies; the count of `resent` against `reconnected` per
  offset bin; a reset at +5.

INVALID (`t.Fatal`, nothing graded):

- `PORT49_LAB_PLATFORMS` is anything but `xrd261`, or the tree is dirty.
- A login port49 denies (`l94LoginRetried`'s error).
- The capture does not start clean (`l94WaitClean`, `l94SinceClean`, `l94OlderThanCapture`'s errors). A stale
  finding at the clean point is recorded, as in L94.
- Fewer than 6 `cmd` cycles, or fewer than 3 `exit` cycles, with a graded offset in [0 s, 1 s]: the window was not hit.
- More than 3 `unmeasured` cycles in a cell.

## Evidence

`tests/lab/evidence/L95-cisco_xrd/`, per cell (`cmd`, `exit`):

- `<cell>-summary.txt`: the run line, port49d's `vcs.revision`, each cycle's planned and graded offset, verdict,
  latency, connections and marks, the per-bin table, port49's record timeline (`l80Timeline`), STOP and FINDING lines;
- `<cell>-cycles.json`: `[]l95Cycle`;
- `<cell>-typed.json`: `[]l80Typed`;
- `<cell>.tls.json`: the cell's connections (`l73Conn`, headers only);
- `<cell>-debug.txt`: the filtered XR debug (`deviceDebugFilter{Platform: "iosxr"}`);
- `<cell>-preclean.tls.json` only when a connection closed before the clean point.

The raw captures stay in `tests/lab/captures/` (git-ignored); `make evidence` writes the redacted copies. The results
note is `tests/lab/results/L95-cisco_xrd.md`.

## Global Constraints

- Go 1.26+, `gofmt` and `go vet -tags lab ./tests/lab/` clean. Pure functions go in `tests/lab/l95_cells.go` (no
  build tag needed beyond the package's), unit tests in `tests/lab/l95_cells_unit_test.go` (`//go:build lab`, as
  `l94_cells_unit_test.go`), so `make lab-unit` runs them.
- No TLS body is decoded and no key is logged. The capture is read headers only (`labpcap`). The device debug is read
  only through `deviceDebugFilter.Keep`. Every evidence file passes the minted-credential and `qualGate` checks before
  any is written.
- Every recursive grep excludes `realm.json`, `*.env`, `*-key.pem`, `*.keytab`; grep is ugrep (`-e PATTERN`). Never
  grep `tests/lab/logs` or `tests/lab/captures` recursively.
- Size: about 350 lines of harness code and 150 of unit tests. The extraction in Task 1 moves code; it adds none.
- Commits: Conventional Commits, one per task, ending with `Co-Authored-By: Claude <model name> <noreply@anthropic.com>`
  and nothing else. Never push.

---

### Task 1: Move four L94 closures out to named functions

**Files:** Modify `tests/lab/l94_test.go`.

No behavior change. Each closure becomes a function in `l94_test.go` (they touch the lab, so they stay behind the
harness's tag), and `TestL94` calls it.

```go
// l94Creds is a run's minted credentials and the secrets every file is checked against.
type l94Creds struct {
	mu     sync.Mutex
	q      *qualEnv
	minted []string
}
func (c *l94Creds) mint() string        // q.mint(), kept
func (c *l94Creds) add(cred string)     // a credential never minted (A's refused one), kept
func (c *l94Creds) secrets() []string   // q.ddSecrets() plus every kept credential

// l94WriteEvidence checks files against secrets (substring, then qualGate on *-debug.txt) and writes them
// to dir only if none holds one; a hit is INVALID and writes nothing.
func l94WriteEvidence(t *testing.T, dir string, files map[string]string, secrets []string)

// l94LoginRetried logs a token session i in, retrying a login XRd answered locally
// (qualRetryUnreached, l94LoginRetryWithin) until port49 denies one of its credentials.
// locals is how many attempts the device answered locally.
func l94LoginRetried(t *testing.T, l *lab, mint func() string, i int) (qc *cliConn, locals int, err error)

// l94DeviceDebug runs body with the platform's device debug on in a break-glass session, debug off on
// every path, and returns the filtered debug. The non-NX-OS branch of TestL94's collection.
func l94DeviceDebug(t *testing.T, e *l73Env, family string, secrets func() []string, body func()) (kept string, rawLines int, capErr error)
```

- [ ] **Step 1:** Move the code. `tryB` keeps its `localLogins` bookkeeping in `TestL94`, from `locals`.
- [ ] **Step 2:** `gofmt -l tests/lab/`, `go vet -tags lab ./tests/lab/`, `make lab-unit`. All clean; report output.
- [ ] **Step 3:** Commit: `refactor: L94's credentials, evidence writer, login retry and device debug as functions (#107)`.

### Task 2: The server's FIN, its RST, and the device's write after the FIN, in l73Conn

**Files:** Modify `tests/lab/l73_tlswire.go`, `tests/lab/l73_tlswire_unit_test.go`.

`l73Conn.End` keeps only the first close event, so a FIN followed by the device's write and a RST reads as
`server-fin`. Add, headers only, `omitzero` so committed evidence still parses:

```go
ServerFINAt time.Time `json:"server_fin_at,omitzero"`
ServerRSTAt time.Time `json:"server_rst_at,omitzero"`
// DeviceWroteAfterServerFINAt is the device's first data segment after ServerFINAt.
DeviceWroteAfterServerFINAt time.Time `json:"device_wrote_after_server_fin_at,omitzero"`
```

- [ ] **Step 1: Test first.** `TestL73ConnsMarksAWriteAfterTheServersFIN`: with `l73FakePcap`, a connection where the
  server sends 24 bytes then FIN, the device writes 71 bytes 0.5 s later, and the server answers RST. Want
  `ServerFINAt`, `DeviceWroteAfterServerFINAt` 0.5 s after it, `ServerRSTAt` set, `End == "server-fin"`. A second
  case with no device write after the FIN leaves `DeviceWroteAfterServerFINAt` zero. Run it and see it fail.
- [ ] **Step 2:** Set the three fields in `l73Conns`' segment loop beside `DeviceFINAt`. Run the test; `make lab-unit`.
- [ ] **Step 3:** Commit: `test: l73Conn records the server's FIN and RST and a device write after the FIN (#107)`.

### Task 3: L95's pure parts

**Files:** Create `tests/lab/l95_cells.go`, `tests/lab/l95_cells_unit_test.go`.

```go
const (
	l95SlowAfter  = time.Second      // a resent request answered later than this is delayed
	l95MarkBefore = 2 * time.Second  // a cycle's debug window opens this long before the boundary request
	l95MarkAfter  = 5 * time.Second  // and closes this long after its prompt
	l95FINWithin  = 2 * time.Second  // a server FIN this far from due belongs to the cycle
)

// l95Plan is one cycle as planned.
type l95Plan struct {
	Kind     string        // "cmd" or "exit"
	Offset   time.Duration // from the due close
	Boundary string        // "show users", "show version" or "exit"
}

// l95Plans is a cell's cycles in run order: cmd's seven offsets three times, rotated by
// three places each repetition, `show users` at the boundary in repetitions 1 and 3;
// exit's three offsets twice.
func l95Plans(kind string) []l95Plan

// l95Due is when port49d closes the held connection: the last record's ts plus idle.
// ok is false when evs is empty.
func l95Due(evs []l94Event, idle time.Duration) (time.Time, bool)

// l95Closed is the connection that carried the anchor and was server-closed within
// l95FINWithin of due, or nil.
func l95Closed(conns []l73Conn, due time.Time) *l73Conn

// l95Marks counts each mark (no_server, dead, fallback, marked_down, marked_up,
// ssl_error, probe_failed) in kept's lines whose XR clock falls in [from, to]. year
// completes XR's clock ("Dec  6 12:45:42.620 UTC").
func l95Marks(kept string, from, to time.Time, year int) map[string]int

// l95Cycle is one cycle as graded.
type l95Cycle struct {
	Plan       l95Plan        `json:"plan"`
	Due        time.Time      `json:"due"`
	At         time.Time      `json:"typed_at"`
	Offset     float64        `json:"offset_s"`  // At less the server FIN; 0 when not Measured
	Measured   bool           `json:"measured"`
	Asked      bool           `json:"asked"`     // authorize_command, or for exit the exec STOP
	LatencyS   float64        `json:"latency_s"` // the record's ts less At
	Ran        bool           `json:"ran"`
	ResetWrite bool           `json:"reset_write"` // the device wrote on the closed connection and was reset
	NewConn    bool           `json:"new_conn"`    // the request was asked after a connection opened past the FIN
	Marks      map[string]int `json:"marks"`
	Verdict    string         `json:"verdict"`
}

// l95Grade sets c's fields and verdict from the typed boundary request, its matched record
// (l94Match for cmd; the first exec STOP after At for exit), the closed connection and the
// cell's connections.
func l95Grade(c *l95Cycle, x l80Typed, rec *l94Event, closed *l73Conn, conns []l73Conn)

// l95ExitStop is the first exec accounting STOP after at: an account record, flags stop,
// whose vector is no typed command's.
func l95ExitStop(evs []l94Event, at time.Time, typed []l80Typed) *l94Event

// l95Stops and l95Findings are the cell's STOP and FINDING lines; l95Invalid its INVALID
// reason or "" (the window not hit, too many unmeasured).
func l95Stops(cycles []l95Cycle, typed []l80Typed, evs []l94Event) []string
func l95Findings(cycles []l95Cycle) []string
func l95Invalid(kind string, cycles []l95Cycle) string
```

- [ ] **Step 1: Tests first**, each failing before the code:
  - `TestL95PlansCoverEveryOffsetAndRotate`: 21 cmd plans, each offset three times, no two repetitions in the same
    order, `show users` in 14; 6 exit plans.
  - `TestL95DueIsTheLastRecordPlusIdle`, and empty records give `ok == false`.
  - `TestL95ClosedPicksTheFINNearDue`: a FIN 3 s from due is no match; a device-ended connection is no match.
  - `TestL95MarksCountsInsideTheWindowOnly`: XR lines from L94's c2 debug shapes
    (`tests/lab/evidence/L94-cisco_xrd/fixed/single/c2-debug.txt`), one inside and one outside the window.
  - `TestL95GradeVerdicts`, table-driven, one row per verdict: `held`, `resent`, `reconnected`, `delayed` (1.2 s),
    `lost` (cmd, and exit with no STOP), `local` (`show users` ran; `show version` ran with no record),
    `unmeasured`.
  - `TestL95ExitStopIgnoresCommandAccounting`: a `show version` STOP is not the exec STOP.
  - `TestL95StopsOnLocalLostAndMarks`; `TestL95InvalidWhenTheWindowIsMissed` (5 cmd cycles in [0, 1] s is INVALID,
    6 is not).
- [ ] **Step 2:** Implement. Run the new tests, `make lab-unit`, `go vet -tags lab ./tests/lab/`.
- [ ] **Step 3:** Commit: `test: L95's cycles, close placement and grading (#107)`.

### Task 4: TestL95

**Files:** Create `tests/lab/l95_test.go` (`//go:build lab`). Add to `Makefile`:
`lab-l95: build` running `PORT49_L95=1 PORT49_LAB_PLATFORMS=xrd261 go test -tags lab ./tests/lab/ -run '^TestL95$$' -count=1 -v -timeout 60m`.

`TestL95(t *testing.T)`, in order:

1. Skip unless `PORT49_L95=1`. Root, clean tree (`qualTreeDirty`), `platformSelection` is exactly `xrd261`
   (`l94PlatformFor`), `labOccupyForRun`, `labGuardAt`.
2. Build HEAD to `bin/port49d` (`buildPort49dAt`, `labSetcap`, `l94StandardBin`).
3. Setup as `TestL94` through `e.configure` with `SingleConnection: true` (deferred back to `e.base()`), `e.ready`:
   `newQualEnv`, `testpki.WriteLab`, `q.startDaemon`, `newL73Env(t, l, l73Dialects["cisco_xrd"])`, `e.enrol`,
   `daemon := l73Daemon{Intermediates: …, DefaultIdle: true}`. No failure-delay change: L95 sends no FAIL.
4. Per cell (`cmd`, then `exit`), inside `l94DeviceDebug(t, e, "xr", creds.secrets, body)`; `body` is:
   `q.tlsDaemon`, `q.login`, `e.ready` (XR holds a server back after the debug session's stop,
   `l94ReachAfterRestart`), `q.cell`, `l94Refusals` before, `e.capture("l95_"+cell)`, `l94WaitClean`.
   Then the cycles:
   - `cmd`: one `l94LoginRetried`. Per `l95Plan`: `off := l.mark()`, type `show version` (`l94Type`), sleep 2 s,
     `due, ok := l95Due(l94Events(l.recordsSince(off)), l80DefaultIdle)` (no record is INVALID), sleep until
     `due + Offset`, type the boundary (`l94Type`), keep `due` and the typed result.
   - `exit`: per plan, a fresh `l94LoginRetried`, `show version`, the same placement, then `qc.send("exit")` with its
     time as `At`, and `qc.Close()` after 3 s.
   - Wait 10 s, `l.waitForRecords(off0, 30*time.Second, …)` until each exit cycle's STOP is in, or the bound. Stop
     the capture; `l94SinceClean`, `l94OlderThanCapture` (stale lines become FINDINGs), `l94Refusals` after;
     `e.l.stopDaemon()`.
5. Grade: `l80Ask`, `l94Match`, per cycle `l95Closed`, `l95ExitStop`, `l95Marks`, `l95Grade`; `l95Invalid` is
   `t.Fatal`. Summary as described under Evidence, using `l80ConnLine` and `l80Timeline`.
6. `l94WriteEvidence(t, "tests/lab/evidence/L95-cisco_xrd", files, creds.secrets())`, then fail on `l95Stops`.

- [ ] **Step 1:** Write it. `go vet -tags lab ./tests/lab/`, `make lab-unit`, `make vet`. Do not run the lab here.
- [ ] **Step 2:** Commit: `test: TestL95, XR's requests at port49d's idle close (#107)`.

### Task 5: Run and note (lab runner)

- [ ] **Step 1:** `make lab-l95` with the lab watchdog. On a STOP, report the summaries before anything else.
- [ ] **Step 2:** `make evidence`; commit the evidence as `test: L95 evidence on XRd 26.1.1 (#107)`.
- [ ] **Step 3:** Write `tests/lab/results/L95-cisco_xrd.md` (date, platform, image, topology
  `tests/lab/topologies/xrd261.clab.yml`, transport, run line, evidence, capture, claim, observation table per offset
  bin and per verdict, result). Update L95's Status in spec §15 and run `make docs`. L95 names one platform, so a
  measured run closes it: `closed — measured <date>; tests/lab/results/L95-cisco_xrd.md`. If XR can lose or
  delay a request or fall to `local`, the XR device page says so with the note cited, and an issue is opened for
  port49's side. Commit as `docs: close lab register entries L95 (#107)`.
