# L93: XR authentication ERROR finality over plain TCP Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or
> superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Measure spec §15 L93 on XRd 26.1.1: over plain TCP, under the reference configuration, is an
authentication ERROR from port49 final, so that a break-glass login is refused while port49 answers ERROR?

**Architecture:** A new register variant, `TestL93`, on the L88 plumbing, as L87 is: `l88RunAs` loads the shipped
`deploy/device-aaa/cisco_iosxr.cfg` (two servers: port49d on 172.100.100.1, a refused address on 172.100.100.2),
runs L93's cells with the device debug off (see Rulings), and writes the note. ERROR is forced with the lab fault switch
(`e.l87Daemon()`, `store_unavailable`). The control is L88's own cell b (`e.cellB()`: break-glass with port49d
stopped). Pure parts (grader, shape names) go in `tests/lab/l93_cells.go`, as L40 and L95 split them.

**Tech Stack:** Go 1.26, `go test -tags lab`, containerlab XRd control plane 26.1.1 (selector `xrd261`).

**Spec:** `docs/design/2026-08-23-policy-engine-spec.md` §15 L93 (claim source: the XR ERROR row of
`deploy/device-aaa/README.md`), §5.7 `store_unavailable` (redeem answers ERROR).

## Why this shape

- **Why not the qualification cell.** `TestQualify`'s `store_unavailable` cell (`tests/lab/qualify_test.go`,
  `cellStoreUnavailable`) saw break-glass refused on XRd, but on the lab startup config with one server in the group,
  with no control, and right after a token login. L93 asks about the reference configuration, whose second server is a
  refused address: XR may try it after the ERROR and then fall to `local`. That is the case to measure.
- **Why L88's plumbing.** It already loads the reference, clears the startup config's server lines, turns XR's
  writes an `l88Note` with secret masking, and tears down. L87 is the same question on SR Linux and is built
  this way (`tests/lab/l87_test.go`).
- **How ERROR is forced and proved.** `lab.fault_file` set to `store_unavailable` makes `FaultStore.GetReceipt` fail
  (`internal/daemon/author/lab.go`), so port49d answers the break-glass password's authentication START with
  `ERROR` and logs `redeem deny store_unavailable` for user `breakglass` (pinned by
  `internal/daemon/authen/authen_test.go` `TestStoreErrorIsErrorWithRecord`). The wire status is inside the
  obfuscated body, so it is never read: the proof is port49's record, and the capture is read headers only
  (`l88Wire`: which connections the device opened, to which server, with which flags).
- **XR's dead window.** After any port49d stop (`l87Daemon`'s restart) XR answers logins locally with no
  packet for tens of seconds (L88 cells a, e, f: 12 s to 51 s). An attempt port49 did not see says nothing about
  ERROR. Each graded attempt is therefore L88 cell a's loop: retry every 10 s, up to 5 minutes, until port49 logs a
  redeem for the user. Attempts before that are recorded and never graded. That loop is moved out of `cellA` to a
  function first (Task 1), so nothing is copied.
- **Control after the ERROR cell.** The control stops port49d, which starts a dead window. Run first, it would push
  the ERROR attempts into that window. Run last, it proves the local account was good for the whole run.

## Device debug: none

L4's ERROR cells graded from the login and port49's records and captured no device debug. L93 first planned XR's
debug (`debug tacacs`, `debug aaa authentication`) as the second witness. XR's session debug shows only that
session's own TACACS+ exchanges, so it can never witness another session's login (Rulings (a)). L93 runs with the
device debug off (`l88Variant.noDebug`) and grades on the device's SSH answer, read against cell c (Rulings (b), (c)).

## Grading

Per graded attempt (`l93Attempt`): logged in or not, time, port49's redeem records for `breakglass`, the attempts
port49 did not see before it (and how many of those logged in), the header-only wire line, and the shape of the
SSH error (`l93Shape`: `unable to authenticate`, `EOF`, `reset`, `timeout`, `other`).

| Answer | When | cell a verdict |
|---|---|---|
| `final` | all 3 graded attempts refused (an SSH authentication failure, or the connection closed with no login) | PASS |
| `falls_through` | all 3 logged in | OBSERVED |
| `mixed` | some each, or all refused but XR let break-glass in locally before attempt 2 or 3 | OBSERVED, and the test fails for a human read |

INVALID (cell a INVALID, the test fails, the row stays open), first match wins:

1. L88 cell b (the control) is not PASS: the local account did not log in with port49d stopped within 10 s.
2. Cell c (the FAIL calibration, port49d healthy) was not seen by port49, logged in, had redeems that are not a
   FAIL (a `deny` other than `store_unavailable`), or was answered with a shape other than `unable to
   authenticate` or `EOF`.
3. Fewer than 3 graded attempts (port49 saw no attempt within 5 minutes).
4. A graded attempt whose redeems for `breakglass` include anything but `deny store_unavailable` (a `permit`, a
   `deny token_not_found`: the fault flapped or did not take).
5. A graded attempt that did not log in with no error recorded, or with a `reset`, `timeout` or `other` shape.
6. A graded attempt with no `deny store_unavailable` redeem: the ERROR was not served.

A local login on attempt 1 is XR's dead window after the fault restart and is not graded. `UnseenIn` on attempt 2
or 3 means XR let break-glass in during the ERROR phase: `mixed` (Rulings (e)).

## Global Constraints

- Go 1.26+, `gofmt` and `go vet -tags lab ./tests/lab/` clean. Pure code in `tests/lab/l93_cells.go` (untagged,
  `package lab`, pure, no lab helpers); unit tests in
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
   5 minutes went unseen is INVALID, not `falls_through`. Pinned by `TestGradeL93InvalidCauses` (row 3) and by
   the harness building graded attempts only from `l88Seen.Seen`.
2. **A fault that did not take.** A refusal answered `deny token_not_found` (store up) looks like `final`. Pinned by
   `TestGradeL93InvalidCauses` (row 4).
3. **A misread error shape.** `l73Err` blanks an error naming `password`, which Go's `unable to authenticate,
   attempted methods [none password]` does. The shape comes from the raw error. Pinned by
   `TestL93ShapeOfAnErrorNamingPassword`.
4. **A broken local account.** Refused attempts with a failed control prove nothing. Pinned by
   `TestGradeL93InvalidCauses` (row 1) and by a mutation in Task 2.
5. **More than one redeem per attempt.** XR may ask again (the second SSH auth method, or the second server
   after a refused connect). The row shows the redeem count and the wire line; the grade uses the login outcome.
   Pinned by `TestGradeL93RowsShowRedeemsAndUnseen`.
6. **A local login during the ERROR phase.** `UnseenIn` before attempt 2 or 3 grades `mixed`. Pinned by
   `TestGradeL93ALocalLoginBeforeALaterAttemptIsMixed`.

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

**Built (as run):**

```go
const (
	l93Attempts   = 3               // graded break-glass attempts under the ERROR
	l93SeenWithin = 5 * time.Minute // loginUntilSeen's limit per attempt (XR's dead window, L88 a, e, f)
)

type l93Attempt struct { // one break-glass login port49 saw while the fault switch answered ERROR
	At       time.Time
	Took     time.Duration
	LoggedIn bool
	Err      string   // the scrubbed SSH error text
	Shape    string   // l93Shape of the raw error, taken before the scrub
	Redeems  []string // "verdict reason" of each redeem record for breakglass
	Unseen   int      // attempts before it that port49 did not see
	UnseenIn int      // of those, how many logged in
	Wire     string   // l88Wire's header-only line for [At-1s, At+Took+2s]
}

type l93Calib struct { // cell c: a break-glass login, port49d healthy, answered with a FAIL
	Seen, LoggedIn bool
	Err, Shape     string
	Redeems        []string
	Took           time.Duration
}

type l93Run struct {
	Attempts  []l93Attempt
	Calib     l93Calib
	ControlOK bool // L88 cell b's verdict is PASS
}

type l93Grade struct{ Answer, Verdict, Invalid string; Rows []string; Shapes string }

func l93Shape(err string) string // "unable to authenticate", "EOF", "reset", "timeout", "other"
func gradeL93(r l93Run) l93Grade
```

A row reads: `attempt N: logged in <bool> in <took> (<err>); redeems <k> [<verdict reason>, ...]; <u> unseen before it
(<ui> logged in locally); wire: <Wire>`, with `; LOCAL LOGIN IN THE ERROR PHASE: <ui> before attempt N` on attempt 2
or 3 when `UnseenIn` is above 0. `Shapes` says each distinct answer once with its count.

- [ ] **Step 1: Write the failing unit tests**, table-driven over hand-built values: `TestGradeL93Final`,
  `TestGradeL93FallsThrough`, `TestGradeL93Mixed`, `TestGradeL93InvalidCauses` (one row per INVALID cause),
  `TestGradeL93EOFIsAnERRORRefusalWhenCellCRefusedAFail`, `TestGradeL93RowsShowRedeemsAndUnseen`,
  `TestGradeL93ALocalLoginBeforeALaterAttemptIsMixed`, `TestL93ShapeOfAnErrorNamingPassword`,
  `TestL93ShapesSentenceSaysEachAnswerOnceWithItsCount`.
- [ ] **Step 2:** `make lab-unit` fails on the undefined names.
- [ ] **Step 3:** Implement `tests/lab/l93_cells.go`.
- [ ] **Step 4:** `make lab-unit` passes. Mutations, each turning a named test red: drop the `ControlOK` check; accept
  any `deny` as the ERROR; take the shape from the scrubbed text (`TestL93ShapeOfAnErrorNamingPassword`).
- [ ] **Step 5:** Commit `test: L93 grader for authentication ERROR finality` with
  `-- tests/lab/l93_cells.go tests/lab/l93_cells_unit_test.go`.

### Task 3: TestL93

**Files:** Create `tests/lab/l93_test.go` (`//go:build lab`). Modify `Makefile` (target and `.PHONY`) and
`tests/lab/l88_test.go` (`l88Variant.noDebug`).

`TestL93`: `l88Start(t, "TestL93 pid <pid>")`; for the row with `p.sel == "xrd261"` only: `labFor`,
`l.guardClosed(t, "L93")`; INVALID if `PORT49_L88_TLS` or `PORT49_L88_XR_VRF` is set; then `l88RunAs(t, l,
l88Variant{id: "L93", noteName: "L93-cisco_xrd.md", cells: l93Cells, noDebug: true})`. INVALID if no row ran.

`l93Cells`, in order:

1. The claim and the debug-off fact; capture as `l87Cells` does.
2. **Cell c** (port49d healthy): `e.loginUntilSeen(breakglassUser, breakglassPassword, l93SeenWithin)`; record seen,
   logged in, the scrubbed error, its shape from the raw error (`l93ShapeOf`), the redeems and the time. Its verdict
   is INVALID unless seen, not logged in, a FAIL, and a refusal shape.
3. **Cell a:** `f := e.l87Daemon()`, `f.set(e.t, "store_unavailable")`; three times `loginUntilSeen`; if not seen,
   record the unseen attempts as a fact and stop; else flush the capture, wait 3 s, re-read the records from the
   attempt's offset, and keep an `l93Attempt` (`Unseen`/`UnseenIn` from `s.Before`, `Wire` from `l88Wire`). Then
   `f.set(e.t, "")`.
4. **Cell b** (the control, last): `e.cellB()`; `ControlOK` is its verdict `== "PASS"`.
5. `gradeL93`; cell a carries `g.Shapes`, `g.Rows` and `**Measured:** <Answer>` or `INVALID for closing (L93 stays
   open): <why>`. `e.t.Errorf` if INVALID or `mixed`.

- [ ] **Step 1:** Write it. `gofmt -l tests/lab/` is empty; `go vet -tags lab ./tests/lab/`, `make lab-unit` and
  `make vet` pass. Do not run it.
- [ ] **Step 2:** Commit `test: TestL93, XR break-glass under an authentication ERROR on the reference` with
  `-- tests/lab/l93_test.go Makefile`.

## Rulings during the run (2026-12-07)

Reruns 1 to 8 on XRd 26.1.1 changed the method. The evidence is in the lead's run notes and this branch's commits.

- **(a) No device debug.** Reruns 4 to 6 saw real `tacacsd` lines, but every one was the capture session's own
  `[AUTHOR]` traffic (authorizing its own `show` and `undebug` commands). Not one AUTHEN line from the break-glass
  logins. XR's session debug shows only that session's own TACACS+ exchanges, so it cannot witness another session's
  login. The held session, the keepalive, the tee, the quiet loop and `l93DebugWindow` are gone, and so is the old
  cause "no debug line in the window".
- **(b) Cell c calibrates.** With port49d healthy, a break-glass login is answered with a FAIL
  (`deny token_not_found`). Its SSH error is what a refusal looks like on this device. Cell c runs before cell a.
- **(c) Grading by the SSH answer.** XR answers a FAIL with an SSH authentication failure and an ERROR by closing
  the connection (`handshake failed: EOF`). The EOF counts as a refusal because it occurs only under the fault
  switch, a FAIL refuses normally, and the control logs in. Rerun 8: cell c `unable to authenticate`; cell a 3 of 3
  EOF in about 260 ms, one `deny store_unavailable` each; cell b logged in. A reset, a timeout or any other shape is
  INVALID.
- **(d) The shape comes from the raw error.** `l73Err` blanks an error naming `password`, and Go's `unable to
  authenticate, attempted methods [none password]` names it, so rerun 7 read cell c's shape as `other`. `l93ShapeOf`
  reads `err.Error()` in memory and keeps only the token.
- **(e) A later local login is `mixed`.** `UnseenIn` above 0 on attempt 2 or 3 means XR let break-glass in locally
  during the ERROR phase. That is a measured fall-through for a human read, not INVALID. On attempt 1 it is XR's
  dead window after the restart and is not graded.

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
70 s; the reference load takes a few minutes; each graded attempt may wait out a dead window). Read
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
  the wire shows a connection to 172.100.100.2, the shapes (cell c and each attempt), the control, and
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
