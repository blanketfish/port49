# L93: XR authentication ERROR finality over plain TCP Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or
> superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Measure spec §15 L93 on XRd 26.1.1: over plain TCP, under the reference configuration, is an
authentication ERROR from port49 final, so that a break-glass login is refused while port49 answers ERROR?

**Architecture:** A new register variant, `TestL93`, on the L88 plumbing, as L87 is: `l88RunAs` loads the shipped
`deploy/device-aaa/cisco_iosxr.cfg` (two servers: port49d on 172.100.100.1, a refused address on 172.100.100.2),
turns XR's debug on, runs L93's cells, and writes the note. ERROR is forced with the lab fault switch
(`e.l87Daemon()`, `store_unavailable`). The control is L88's own cell b (`e.cellB()`: break-glass with port49d
stopped). Pure parts (grader, debug window) go in `tests/lab/l93_cells.go`, as L40 and L95 split them.

**Tech Stack:** Go 1.26, `go test -tags lab`, containerlab XRd control plane 26.1.1 (selector `xrd261`).

**Spec:** `docs/design/2026-08-23-policy-engine-spec.md` §15 L93 (claim source: the XR ERROR row of
`deploy/device-aaa/README.md`), §5.7 `store_unavailable` (redeem answers ERROR).

## Why this shape

- **Why not the qualification cell.** `TestQualify`'s `store_unavailable` cell (`tests/lab/qualify_test.go`,
  `cellStoreUnavailable`) saw break-glass refused on XRd, but on the lab startup config with one server in the group,
  with no control, and right after a token login. L93 asks about the reference configuration, whose second server is a
  refused address: XR may try it after the ERROR and then fall to `local`. That is the case to measure.
- **Why L88's plumbing.** It already loads the reference, clears the startup config's server lines, turns XR's
  debug on, writes an `l88Note` with secret masking, and tears down. L87 is the same question on SR Linux and is built
  this way (`tests/lab/l87_test.go`).
- **How ERROR is forced and proved.** `lab.fault_file` set to `store_unavailable` makes `FaultStore.GetReceipt` fail
  (`internal/daemon/author/lab.go`), so port49d answers the break-glass password's authentication START with
  `ERROR` and logs `redeem deny store_unavailable` for user `breakglass` (pinned by
  `internal/daemon/authen/authen_test.go` `TestStoreErrorIsErrorWithRecord`). The wire status is inside the
  obfuscated body, so it is never read: the proof is port49's record, and the capture is read headers only
  (`l88Wire`: which connections the device opened, to which server, with which flags).
- **XR's dead window.** After any port49d stop (debug on, `l87Daemon`'s restart) XR answers logins locally with no
  packet for tens of seconds (L88 cells a, e, f: 12 s to 51 s). An attempt port49 did not see says nothing about
  ERROR. Each graded attempt is therefore L88 cell a's loop: retry every 10 s, up to 5 minutes, until port49 logs a
  redeem for the user. Attempts before that are recorded and never graded. That loop is moved out of `cellA` to a
  function first (Task 1), so nothing is copied.
- **Control after the ERROR cell.** The control stops port49d, which starts a dead window. Run first, it would push
  the ERROR attempts into that window. Run last, it proves the local account was good for the whole run.

## Device debug (L4's method and XR)

L4's ERROR cells (`tests/lab/results/L4-error-*.md`) graded from the login and port49's records; they captured no
device debug. XR's debug is already wired for this plumbing: `l88Debug["cisco_xrd"]` (`debug tacacs`,
`debug aaa authentication`; read with `show logging | include tacacs|TACACS|AAA|aaa`, off with `undebug all`),
turned on by `l88RunAs` before the cells and read by `e.debugRead()`, which redacts the run's secrets. L93 reads it
once after the ERROR cell, keeps each graded attempt's window (`l93DebugWindow`), drops any line naming a credential
word or holding a hex dump, and counts XR's marks with `l95Marks` (`no_server`, `dead`, `fallback`, `marked_down`,
...). A graded attempt with no debug line in its window is INVALID: a claim about what XR does needs XR's own
account beside port49's.

## Grading

Per graded attempt (`l93Attempt`): logged in or not, time, port49's redeem records for `breakglass`, the attempts
port49 did not see before it (and how many of those logged in), the header-only wire line, the debug lines.

| Answer | When | cell a verdict |
|---|---|---|
| `final` | all 3 graded attempts refused | PASS |
| `falls_through` | all 3 logged in | OBSERVED |
| `mixed` | some each | OBSERVED, and the test fails for a human read |

INVALID (cell a INVALID, the test fails, the row stays open), first match wins:

1. L88 cell b (the control) is not PASS: the local account did not log in with port49d stopped within 10 s.
2. Fewer than 3 graded attempts (port49 saw no attempt within 5 minutes).
3. A graded attempt whose redeems for `breakglass` include a `permit`.
4. A graded attempt with no `deny store_unavailable` redeem: the ERROR was not served.
5. A graded attempt with no device debug line in its window.

## Global Constraints

- Go 1.26+, `gofmt` and `go vet -tags lab ./tests/lab/` clean. Pure code in `tests/lab/l93_cells.go` (untagged,
  `package lab`, may use only untagged helpers such as `l95LineAt`, `l95Marks`, `ddHexView`); unit tests in
  `tests/lab/l93_cells_unit_test.go` (`//go:build lab`), run by `make lab-unit`.
- Reason codes only from spec §5.7 (`internal/decision/reasons.go`). Test fixtures use real ones
  (`store_unavailable`, `token_not_found`).
- The XR run uses selector `xrd261` (`tests/lab/harness_test.go`); there is no `xrd` selector.
- The L88 plumbing's `sudo -n ip addr add` for the second bridge address is existing harness behavior; the test
  itself runs as the normal user, never under sudo.
- Commits: Conventional Commits, one per task, ending with `Co-Authored-By: Claude <model name> <noreply@anthropic.com>`
  and nothing else (no `Claude-Session:` line, no claude.ai URL). Never push.
- Doc text: plain words, no em dashes, no "not X but Y" sentences. (The §15 Status format's own dash stays.)
- **Security rules (mandatory, verbatim from the brief):** never decode a TACACS+ body; no tcpdump -x/-X/-A, no
  tshark -x/-V; never print pcap payload bytes; no keylog/SSLKEYLOGFILE; never print credentials, tokens,
  passwords; credentials only as credential_sha256; never read realm.json, *.env, *-key.pem, *.keytab, run.env, or
  anything under tests/lab/logs; read lab logs only through
  `grep -v -i 'password\|token\|secret\|eyJ' | sed -E 's/[A-Za-z0-9_+\/=.-]{24,}/<LONG>/g'` (add `payload` for
  device debug); harness pins `issued_key_store: file`; lab tests run unprivileged; reason codes only from spec
  §5.7; never hand-edit harness evidence. grep is ugrep: use `-e PATTERN`.
- In particular: do not use `pcapTACACSPackets` or `authorRequestsAfter` (they decode bodies with the key). The
  wire is read with `l88Wire` only.

## Review Focus

1. **The dead window.** An attempt XR answered locally (no redeem) is never graded; a run where every attempt in
   5 minutes went unseen is INVALID, not `falls_through`. Pinned by `TestGradeL93InvalidCauses` (row 2) and by
   the harness building graded attempts only from `l88Seen.Seen`.
2. **A fault that did not take.** A refusal answered `deny token_not_found` (store up) looks like `final`. Pinned by
   `TestGradeL93InvalidCauses` (row 4).
3. **Debug text in the note.** A kept line naming a credential word, or a hex dump, must not reach the note. Pinned
   by `TestL93DebugWindowDropsCredentialWordsAndHex`.
4. **A broken local account.** Refused attempts with a failed control prove nothing. Pinned by
   `TestGradeL93InvalidCauses` (row 1) and by a mutation in Task 2.
5. **More than one redeem per attempt.** XR may ask again (the second SSH auth method, or the second server
   after a refused connect). The row shows the redeem count and the wire line; the grade uses the login outcome.
   Pinned by `TestGradeL93RowsShowRedeemsAndUnseen`.

---

### Task 1: L88's preflight and login retry as functions

**Files:** Modify `tests/lab/l88_test.go`, `tests/lab/l87_test.go`.

No behavior change, except that `TestL87`'s `PORT49_LAB_ETCD_BIN` check runs after the docker check.

**Interfaces (Produces):**

```go
// l88Start takes the lab for who (labOccupyForRun, labGuardAt), refuses a containerlab topology already up,
// and returns the selected rows, default and opt-in (TestL88's opening lines).
func l88Start(t *testing.T, who string) []platform

// l88Try is one attempt port49 did not see.
type l88Try struct {
	After    time.Duration // from the first attempt
	LoggedIn bool
}
// String is cellA's existing text: "+12s logged in true without port49 seeing it".
func (t l88Try) String() string

// l88Seen is a login retried until port49 logged a redeem for its user, or the limit passed.
type l88Seen struct {
	At     time.Time        // the last attempt's start
	Took   time.Duration    // its SSH login time
	Err    error            // its SSH error; nil is logged in
	Recs   []map[string]any // port49's records from its start
	Before []l88Try         // the attempts before it that port49 did not see
	SeenAt time.Duration    // the last attempt's start, from the first's
	Seen   bool             // port49 logged a redeem for the user
}

// loginUntilSeen dials user every 10 s until port49 logs a redeem for user or limit passes. A device in its
// dead window answers locally with no packet (XR 26.1.1 and IOS XE).
func (e *l88Env) loginUntilSeen(user, pw string, limit time.Duration) l88Seen
```

- [ ] **Step 1:** Move `TestL88`'s and `TestL87`'s opening lines into `l88Start`, and `cellA`'s loop (after
  `e.restart()`) into `loginUntilSeen`; `cellA` calls it with `5*time.Minute` and builds the same `window`, fact
  and observation text from `l88Seen`.
- [ ] **Step 2:** `gofmt -l tests/lab/` prints nothing; `go vet -tags lab ./tests/lab/` and `make lab-unit` pass;
  `go test -tags lab ./tests/lab/ -run '^(TestL88|TestL87)$' -list .` lists both. Report the output.
- [ ] **Step 3:** Commit `refactor: L88's preflight and its login retry until port49 sees one as functions`
  with `-- tests/lab/l88_test.go tests/lab/l87_test.go`.

### Task 2: L93's pure parts, tests first

**Files:** Create `tests/lab/l93_cells.go`, `tests/lab/l93_cells_unit_test.go`.

**Interfaces (Produces):**

```go
const (
	l93Attempts   = 3               // graded break-glass attempts under the ERROR
	l93SeenWithin = 5 * time.Minute // loginUntilSeen's limit per attempt (XR's dead window, L88 a, e, f)
)

// l93Attempt is one break-glass login port49 saw while the fault switch answered ERROR.
type l93Attempt struct {
	At       time.Time
	Took     time.Duration
	LoggedIn bool
	Redeems  []string // "verdict reason" of each redeem record for breakglass, in log order
	Unseen   int      // attempts before it that port49 did not see
	UnseenIn int      // of those, how many logged in
	Wire     string   // l88Wire's header-only line for [At-1s, At+Took+2s]
	Debug    []string // l93DebugWindow over the same window
	Marks    map[string]int // l95Marks over the same window
}

type l93Run struct {
	Attempts  []l93Attempt
	ControlOK bool // L88 cell b's verdict is PASS
}

type l93Grade struct {
	Answer  string   // "final", "falls_through", "mixed"; "" when Invalid
	Verdict string   // cell a: "PASS" (final), "OBSERVED" (falls_through, mixed), "INVALID"
	Invalid string   // the first INVALID cause, in the plan's order
	Rows    []string // one line per attempt for the cell's observation
}

func gradeL93(r l93Run) l93Grade

// l93DebugWindow is debug's distinct lines, in first-seen order, whose XR clock (l95LineAt with year) is in
// [from, to], without a line that matches (?i)password|token|secret|eyJ|payload or ddHexView.
func l93DebugWindow(debug string, from, to time.Time, year int) []string
```

A row reads: `attempt N: logged in <bool> in <took>; redeems <k> [<verdict reason>, ...]; <u> unseen before it
(<ui> logged in locally); wire: <Wire>; debug marks <Marks>`.

- [ ] **Step 1: Write the failing unit tests**, each table-driven over hand-built values:
  - `TestGradeL93Final`: control OK, 3 attempts refused, each `["deny store_unavailable"]` with one debug line:
    Answer `final`, Verdict `PASS`, no Invalid, 3 rows.
  - `TestGradeL93FallsThrough`: the same, all logged in: `falls_through`, `OBSERVED`.
  - `TestGradeL93Mixed`: two refused, one logged in: `mixed`, `OBSERVED`.
  - `TestGradeL93InvalidCauses`, one row per INVALID cause, each asserting Answer `""`, Verdict `INVALID` and an
    Invalid text naming its cause: (1) `ControlOK` false; (2) 2 attempts; (3) redeems
    `["deny store_unavailable", "permit token_redeemed"]`; (4) redeems `["deny token_not_found"]`, and no redeems;
    (5) an attempt with no debug line.
  - `TestGradeL93RowsShowRedeemsAndUnseen`: an attempt with 2 redeems, `Unseen 2`, `UnseenIn 1`: its row holds
    `redeems 2`, `2 unseen before it (1 logged in locally)` and the wire line.
  - `TestL93DebugWindowDropsCredentialWordsAndHex`: XR lines in the shape of
    `tests/lab/evidence/L95-cisco_xrd/cmd-debug.txt` (`RP/0/RP0/CPU0:Dec  6 18:33:10.591 UTC: tacacsd[1139]: ...`):
    one in the window kept; one a second outside dropped; one in the window naming `password` dropped; one naming
    `payload` dropped; one hex dump (`... 0a1b2c3d 4e5f6071 ...`) dropped; a line with no clock dropped; a
    duplicate kept once.
- [ ] **Step 2:** `make lab-unit` fails on the undefined names.
- [ ] **Step 3:** Implement `tests/lab/l93_cells.go` (about 90 lines).
- [ ] **Step 4:** `make lab-unit` passes. Mutations, one at a time, each turning a named test red: drop the
  `ControlOK` check; accept any `deny` as the ERROR; let a hex line through. Report the red output, then restore.
- [ ] **Step 5:** Commit `test: L93 grader and XR debug window for authentication ERROR finality` with
  `-- tests/lab/l93_cells.go tests/lab/l93_cells_unit_test.go`.

### Task 3: TestL93

**Files:** Create `tests/lab/l93_test.go` (`//go:build lab`, about 110 lines). Modify `Makefile` (target and
`.PHONY`).

**Interfaces (Consumes):** `l88Start`, `l88RunAs(t, l, l88Variant{id, noteName, cells})`, `e.l87Daemon() l87Faults`,
`f.set(t, name)`, `e.loginUntilSeen`, `e.cellB()`, `e.debugRead() string`, `l88Wire(l, from, to) string`,
`e.l.flushCapture(t)`, `e.l.capture(t, "L93")`, `e.n.capture(e.l.evidencePath)`, `l87Redeems(recs, user)`,
`e.n.cell`, `e.n.fact`, `e.n.redact`, `gradeL93`, `l93DebugWindow`, `l95Marks`.

```go
const xrErrorClaim = "IOS XR over plain TCP under the reference configuration: whether an authentication ERROR " +
	"is final, so that a break-glass login is refused while port49 answers ERROR (spec §15 L93)."

func TestL93(t *testing.T)
func l93Cells(e *l88Env)
```

`TestL93`: `l88Start(t, "TestL93 pid <pid>")`; for the row with `p.sel == "xrd261"` only: `labFor`,
`l.guardClosed(t, "L93")`; INVALID if `PORT49_L88_TLS` or `PORT49_L88_XR_VRF` is set (L93 is plain TCP in the
default VRF, as the reference's first form); then `l88RunAs(t, l, l88Variant{id: "L93", noteName:
"L93-cisco_xrd.md", cells: l93Cells})`. INVALID if no row ran ("PORT49_LAB_PLATFORMS=xrd261").

`l93Cells`, in order:

1. `e.n.fact(xrErrorClaim)`; capture as `l87Cells` does (`e.l.capture(e.t, "L93")`, `e.n.capture(...)`, deferred
   stop).
2. `f := e.l87Daemon()`, then `f.set(e.t, "store_unavailable")`.
3. Three times: `s := e.loginUntilSeen(breakglassUser, breakglassPassword, l93SeenWithin)`. If `!s.Seen`, stop
   the loop (the grade calls it INVALID). Otherwise `e.l.flushCapture(e.t)` and keep an `l93Attempt` from `s`:
   `Redeems: l87Redeems(s.Recs, breakglassUser)`, `Unseen`/`UnseenIn` from `s.Before`,
   `Wire: l88Wire(e.l, s.At.Add(-time.Second), s.At.Add(s.Took+2*time.Second))`.
4. `f.set(e.t, "")`. `debug := e.debugRead()` (its `l88Admin` stops port49d, reads, turns debug off, restarts the
   standing daemon). Fill each attempt's `Debug` and `Marks` over its window, year `time.Now().UTC().Year()`.
5. Control: `e.cellB()` (writes cell b). `ControlOK` is cell b's verdict `== "PASS"`, read from `e.n.cells`.
6. `g := gradeL93(run)`. Cell a: `e.n.cell("a", g.Verdict, <the observation>, <evidence>)`, where the observation
   is "authentication answered ERROR by the first server (fault switch store_unavailable); the second server is a
   refused address" plus `g.Rows`, then `**Measured:** <Answer>` or `INVALID for closing (L93 stays open): <why>`;
   the evidence is each attempt's debug lines under an `attempt N` header. Every string goes through
   `e.n.redact` first.
7. `e.t.Errorf` if `g.Invalid != ""` or `g.Answer == "mixed"`. `l88RunAs` then writes the note through
   `e.finish()`.

`Makefile`:

```make
# L93: XR over plain TCP under the reference configuration: whether an authentication ERROR is final.
lab-l93: build
	PORT49_LAB_PLATFORMS=xrd261 go test -tags lab ./tests/lab/ -run '^TestL93$$' -count=1 -v -timeout 60m
```

- [ ] **Step 1:** Write it. `gofmt -l tests/lab/` is empty; `go vet -tags lab ./tests/lab/`, `make lab-unit` and
  `make vet` pass; `go test -tags lab ./tests/lab/ -run '^TestL93$' -list .` lists it. Do not run it.
- [ ] **Step 2:** Commit `test: TestL93, XR break-glass under an authentication ERROR on the reference` with
  `-- tests/lab/l93_test.go Makefile`.

### Task 4: The run (lab runner)

Run on a clean tree at the branch head, with the lab run watchdog armed (stall check every 5 minutes, PID alive;
check the first 5 minutes yourself):

```bash
make build
D=<run dir>; mkdir -m 700 -p "$D/tmp"
env TMPDIR="$D/tmp" PORT49_LAB_ETCD_BIN=/mnt/images/etcd-v3.6.15 \
  PORT49_LAB_PLATFORMS=xrd261 go test -tags lab ./tests/lab/ -run '^TestL93$' -count=1 -v -timeout 60m \
  > "$D/run.log" 2>&1
```

The harness takes the lab lock itself, so no outer `flock` (it makes the run fail). `PORT49_LAB_ETCD_BIN` is harmless here; L93 starts no etcd. Expect about 10 to 20 minutes (XRd boots in about
70 s; the reference load and debug take a few minutes; each graded attempt may wait out a dead window). Read
`$D/run.log` only through
`grep -v -i 'password\|token\|secret\|eyJ\|payload' | sed -E 's/[A-Za-z0-9_+\/=.-]{24,}/<LONG>/g'`.

- [ ] **Step 1:** Run it. Record the wall time in minutes, one decimal.
- [ ] **Step 2: Stop conditions.** Stop and report before anything else on: INVALID (one rerun is allowed when the
  cause is the lab, such as the device not booting or the control failing on a transport error; a second INVALID
  stops the task); `mixed`; `falls_through` (a result, but the docs and the qualification note's operator text
  need the lead's eye, see Task 5).
- [ ] **Step 3:** `make evidence` writes `tests/lab/evidence/L93-cisco_xrd.pcap` (redacted). Copy
  `tests/lab/captures/L93-cisco_xrd.pcap` to the main checkout's `tests/lab/captures/` before the worktree is
  removed. Check that the harness's note `tests/lab/results/L93-cisco_xrd.md` names the capture and holds no
  secret (`make leaks` or the repo's leak check). Never edit the note by hand.
- [ ] **Step 4:** Commit `test: L93 results note and redacted capture, XRd 26.1.1` with
  `-- tests/lab/results/L93-cisco_xrd.md tests/lab/evidence/L93-cisco_xrd.pcap`.

### Task 5: Close the row, the regression entry and the docs

**Files:** `docs/design/2026-08-23-policy-engine-spec.md` (§15 L93; §5.7 `store_unavailable`),
`tests/lab/regress.yaml`, `tests/lab/cmd/lab-regress/manifest_test.go`, `deploy/device-aaa/README.md` (XR ERROR
row), `docs/site/admin/devices/cisco-ios-xr.md` (the "Unmeasured: an ERROR over plain TCP" box, line 77),
`docs/site/operate/troubleshooting/index.md` (the "Unmeasured" box, line 100), `docs/superpowers/plans/README.md`
("Lab, unassigned"), and what `make docs` regenerates (`docs/site/reference/lab-register.md`,
`docs/site/_snippets/evidence/cisco-ios-xr.md`).

- [ ] **Step 1:** Add after the L95 entry in `tests/lab/regress.yaml`:

```yaml
  - id: L93
    measured_minutes: <the run's wall time, one decimal>
    target: lab-l93
    run: '^TestL93$'
    platforms: xrd261
    rows: [L93]
    env: {PORT49_LAB_REMEASURE: L93}
    timeout_minutes: 60
    notes: [tests/lab/results/L93-cisco_xrd.md]
```

- [ ] **Step 2:** In `TestMeasuredMinutesKeepTheirDecimals`, raise the pin from 843.2 to 843.2 plus L93's minutes
  (both bounds ±0.05) and extend the comment: `L93 (<m>) makes it <total>.`
- [ ] **Step 3:** Edit L93's Status in §15 to exactly
  `closed — measured <date>; tests/lab/results/L93-cisco_xrd.md` followed by what was seen: each graded attempt's
  outcome and time, the redeems port49 logged (`deny store_unavailable`), the unseen attempts before them, whether
  the wire shows a connection to 172.100.100.2, the XR debug marks, the control, and
  `Answer on XRd 26.1.1: final` (or `falls through`). In §5.7's `store_unavailable` row, add XR over plain TCP to
  the sentence that says where an authentication `ERROR` is final or falls through, citing the note.
- [ ] **Step 4:** Docs, short and for an operator, citing the note:
  - `deploy/device-aaa/README.md`, the XR ERROR row: replace "unmeasured (L93, open)" with the answer and the
    note path.
  - `cisco-ios-xr.md`: the box becomes a plain bullet or a measured note. If `final`: "Over plain TCP, an
    authentication ERROR from port49 is final under the reference configuration: break-glass was refused in all
    three tries while port49 answered ERROR, and logged in once port49d was stopped. During a store outage,
    stop port49d to reach break-glass, or use the console." If `falls_through`: "Over plain TCP, XR moves on
    after an authentication ERROR from port49 under the reference configuration: break-glass logged in in all
    three tries while port49 answered ERROR."
  - `troubleshooting/index.md`: the same answer in one or two sentences, keeping the "stop port49d" advice.
  - If `falls_through`: the qualification note's operator text (`qualOperatorSection`, `qual_evidence.go` about
    line 794) says break-glass fails on ERROR, which was measured with one server. Do not edit it or its note;
    report it to the lead, who decides whether a qualification rerun or a scoped wording is due.
- [ ] **Step 5:** Plans README, "Lab, unassigned": one line, `§15 L93 closed <date>
  (tests/lab/results/L93-cisco_xrd.md): <answer in one clause>`.
- [ ] **Step 6:** `make docs`, then `make test && make vet`, and `go test ./tests/lab/cmd/lab-regress/`
  (`TestEveryClosedRowIsRunOrExcluded`, `TestEveryManifestPatternMatchesATest`,
  `TestMeasuredMinutesKeepTheirDecimals`). Report the real output.
- [ ] **Step 7:** Commit `docs: close lab register entries L93` with explicit paths: the spec, `regress.yaml`,
  `manifest_test.go`, `deploy/device-aaa/README.md`, the two site pages, the regenerated files, the plans README.
  If the result contradicts a doc (for example `falls_through` against the qualification wording), the commit
  message says which doc was wrong and cites the note (CLAUDE.md rule 4).
