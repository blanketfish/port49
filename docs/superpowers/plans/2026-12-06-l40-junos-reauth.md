# L40: Junos repeated re-authorization Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or
> superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Measure spec §15 L40 on vJunos-router 23.4R2-S2.1 and vSRX3 21.4R3.15: with
`authorization-time-interval` set, does the device re-authorize an open session more than once, and does a
revocation made after the first re-authorization reach the session at the next one?

**Architecture:** A small new test, `TestJunosRepeatedReauthorization`, in `tests/lab/l40_test.go`, with its pure
parts (record reader and grader) in `tests/lab/l40_cells.go`, as L95 splits them. It reuses L36's pieces as they are:
`startSplit` (for the broker's `port49 revoke`), `configureDevice`, `revokeAgent`, `l29Mint`, `l.shell`,
`awaitReauthorization`, `replyTimesFrom`, `repliesWith`, `watchSessionEnd`, `authorReplies`, `denialBefore`,
`shellCell`, `shellBody`, `firstLine`, `wideCell` and `l.result`. Nothing is copied or moved.

**Why not an arm of `TestJunosReauthorizationAfterRestart`:** L36 restarts A and logs a second session in so its
denial is a first re-authorization; L40 needs neither, and needs one session held across two or three intervals.
An arm would add about 50 minutes per platform to every L36 rerun, write two rows' cells into one note, and
make `l.result` write L40 from L36's harness. A separate test grades cleanly against its own row.

**Spec:** §15 L40 (opened 2026-10-04, plan 7e Task 17 review). Prior evidence: L36 (one re-authorization 15m0s after
login, both images); L36's first vJunos run (0cff0d0, one observation, capture not kept) saw no second request in
20 minutes after a revocation that followed the first re-authorization; L17 item 4 (a denied re-authorization does
not end the session, and strips its commands: the next command prints `^ unknown command`).

## Interval and run time

`authorization-time-interval 15`. The images' own completion listing is `(15..1440 minutes)` on both
(`L17-juniper_vjunos-router.md` and `L17-juniper_vsrx.md`, line 44), so 15 is the floor.

Each wait is bounded at `l40Wait = 20 * time.Minute` (one interval plus 5 minutes, the bound L36 used).

| outcome | per platform | both |
|---|---|---|
| a second and a third request come | setup 3 + 15 + 15 + 1 (watch) + 15 + 1 = **50 min** | **~100 min** |
| no second request | 3 + 15 + 20 + 1 = **39 min** | ~78 min |
| worst case (every wait runs out) | 3 + 20 + 20 + 20 = 63 min | ~126 min |

L36 measured 67.3 minutes for two 15-minute waits on both images, which puts setup at about 3 minutes a platform.
The default 120-minute-per-platform budget covers the worst case. Run by hand with
`PORT49_LAB_PLATFORMS=vjunos,vsrx go test -tags lab ./tests/lab/ -run '^TestJunosRepeatedReauthorization$' -count=1 -v -timeout 180m`
after `make build`, with the lab run watchdog armed.

## Timeline (one session per platform)

1. `l.guardClosed(t, "L40")` first. Then `startSplit(t, splitCfg{})` (broker and A, the one server), push
   `set system tacplus-options authorization-time-interval 15`, and `t.Cleanup` deletes it (L36's order).
   `l.capture(t, "L40")`.
2. Mint (`revokeAgent`, `l29Mint`), log in as `sliceUser`, type `show version` once, then `off := l.mark()`. Every
   `authorize_session` record for `sliceUser` after `off` is a re-authorization of the held session: it is the only
   session that user has.
3. **R1:** `awaitReauthorization(t, l, sh, capPath, loginAt, l40Wait)`. The session stays idle: nothing is typed
   until the revocation, so no command can move the device's timer.
4. Once R1's record shows `permit`, `s.revoke(t, "--principal", slicePrincipal)` at once; `revokeAt`.
5. **R2:** `awaitReauthorization(..., r1.Add(time.Second), l40Wait)`, still idle.
6. If R2 came: `watchSessionEnd(sh, 60*time.Second)`, then the next typed command, `show version`, through
   `sh.runOrEnd` (its body's first line and size go in the note, as `shellCell` writes them).
   **R3:** `awaitReauthorization(..., r2.Add(time.Second), l40Wait)`: whether the device keeps asking after a denial.
   R3 is recorded and never fails the run.
7. If R2 did not come: `show version` at the end of the wait, to prove the session was open for all of it.
8. Read records since `off` (`l.waitForRecords`, 30 s), `l40Reauths`, then `gradeL40`, then `l.result(t, "L40", ...)`.

## Task 1: the pure parts, tests first

**Files:** create `tests/lab/l40_cells.go` (untagged, `package lab`, as `l95_cells.go`) and
`tests/lab/l40_cells_unit_test.go` (`//go:build lab`, run by `make lab-unit`).

```go
const l40Wait = 20 * time.Minute

// l40Reauth is one authorize_session record for the held session: its ts and "verdict reason".
type l40Reauth struct {
	At     time.Time
	Answer string // e.g. "permit context_matched", "deny credential_revoked"
}

// l40Reauths are recs' authorize_session records whose session.username is user, in log order.
// A record whose ts does not parse is returned with a zero At (the grader calls that INVALID).
func l40Reauths(recs []map[string]any, user string) []l40Reauth

// l40Run is what the harness saw; it reads no TACACS+ body.
type l40Run struct {
	Login, Revoke   time.Time   // Revoke zero: the revocation was not made
	Interval        time.Duration
	Reauths         []l40Reauth // from port49's records
	WireReqs        int         // AUTHOR seq 1 requests in the capture over the same span
	Ended, Dead     time.Time   // from awaitReauthorization, zero if neither
	ProbeFirstLine  string      // the last `show version`'s first body line
	ProbeEnded      bool
}

// l40Grade is the note's verdict: Answer is "repeats" or "once" when measured, "" when Invalid.
type l40Grade struct {
	Answer  string
	Gaps    []time.Duration // login to R1, R1 to R2, R2 to R3, as many as came
	Invalid string          // why the run cannot close L40
	Failed  []string        // port49 not as the spec says (R1 not permit, R2 not deny credential_revoked)
	Rows    [][2]string     // the observation table's cells
}

func gradeL40(r l40Run) l40Grade
```

Grading:

- **INVALID** (the row stays open; the test fails): no R1 within `l40Wait`; R1 not `permit` (also a `Failed`
  line: the context should match); the revocation failed or came before R1; the session ended or the transport died
  before R2 or before R2's wait ran out; `len(Reauths) != WireReqs` (the records are not the held session's alone);
  a zero `At`; with no R2, a final probe that ended or whose first line is not `Hostname:` (the session was not
  shown open for the whole wait).
- **repeats:** R2 came. `Failed` if R2's answer is not `deny credential_revoked`. The R2 row carries the gap from
  R1 and the probe's output; the R3 row carries its gap or "none within 20m of R2".
- **once:** no R2 within `l40Wait` of R1, the session open at the end. This closes L40 as measured.

- [ ] **Step 1: Write the failing unit tests**, each a table of hand-built records or runs:
  - `TestL40ReauthsReadsTheUsersSessionRecords`: mixed events and users; only `authorize_session` of `sliceUser`,
    in order, `ts` parsed with `time.RFC3339Nano`; a bad `ts` gives a zero `At`.
  - `TestGradeL40Repeats`: R1 +15m permit, revoke +15m02s, R2 +30m deny credential_revoked, R3 +45m: "repeats",
    gaps 15m/15m/15m, no `Invalid`, no `Failed`.
  - `TestGradeL40RepeatsWithoutAThird`: as above, no R3: "repeats", the R3 row says none came, nothing failed.
  - `TestGradeL40Once`: R1 permit, no R2, probe `Hostname: srx1`: "once".
  - `TestGradeL40SecondNotRevokedFails`: R2 `permit context_matched`: "repeats" with one `Failed` line.
  - `TestGradeL40Invalid`: one case per INVALID bullet above, each asserting a non-empty `Invalid` naming its cause.
- [ ] **Step 2:** `make lab-unit` fails (undefined `gradeL40`, `l40Reauths`).
- [ ] **Step 3:** Implement `l40_cells.go` (about 110 lines).
- [ ] **Step 4:** `make lab-unit` passes. Mutation check: flip the `len(Reauths) != WireReqs` test and the
  `deny credential_revoked` comparison in turn; a unit test goes red for each. Report the red output.
- [ ] **Step 5: Commit** `test: L40 record reader and grader for repeated Junos re-authorization` with
  `-- tests/lab/l40_cells.go tests/lab/l40_cells_unit_test.go`.

## Task 2: the harness test

**Files:** create `tests/lab/l40_test.go` (`//go:build lab`, about 110 lines).

```go
const junosRepeatClaim = "On Junos with `tacplus-options authorization-time-interval 15`, whether the device " +
	"re-authorizes an open session more than once, and so whether a revocation made after the first " +
	"re-authorization is denied at the next one; what the session does then is recorded (spec §15 L40)."

func TestJunosRepeatedReauthorization(t *testing.T)
```

`eachPlatform`, skipping non-`juniper_` platforms ("L40 is measured on the Junos images"), then the timeline above.
`WireReqs` is `len(authorRequestsAfter(capPath, markAt))` after a final `l.flushCapture`, where `markAt` is
`time.Now()` taken with `off` in step 2, so the login's own authorization is outside both counts. Each R row also carries `replyTimesFrom` for its request, as L36 writes it. The
note is `gradeL40`'s rows, then the verdict line (`**Measured:** repeats` or `**Measured:** once`, or
`**INVALID for closing (L40 stays open):** <why>`), then `Failed` as L36's "Not as the claim says" list.
`t.Fatalf` if `Invalid` or `Failed` is set, after `l.result` writes the note.

- [ ] **Step 1:** Write the test. `go vet -tags lab ./tests/lab/` is clean; `go test -tags lab ./tests/lab/ -run
  '^TestJunosRepeatedReauthorization$' -list .` lists it. Do not run it.
- [ ] **Step 2: Commit** `test: L40 harness holds a Junos session across three re-authorizations` with
  `-- tests/lab/l40_test.go`.

## Task 3: the run (lab, both platforms)

- [ ] **Step 1:** Run as above, vjunos then vsrx in one invocation, watchdog armed. Copy
  `tests/lab/captures/L40-*.pcap` to main's tree before removing the worktree.
- [ ] **Step 2: Stop conditions.** Stop and report on: any INVALID; a `Failed` line (a port49 defect: open an issue,
  do not close L40); a result that differs between the two images (both notes are kept, and the row closes with
  each image's answer stated); a session that ends within an interval with no denial before it. One rerun of a
  platform is allowed for an INVALID caused by the lab (transport death, a device that did not boot); a second
  INVALID stops the task. A "once" on one image and "repeats" on the other is a result, and closes the row.
- [ ] **Step 3:** `make evidence` writes the redacted `tests/lab/evidence/L40-<platform>.pcap`. The note's header
  points at it, as L36's does.

**Evidence layout:** `tests/lab/results/L40-juniper_vjunos-router.md`, `tests/lab/results/L40-juniper_vsrx.md`
(platform, image, capture pointer, run line from `l.result`); `tests/lab/evidence/L40-juniper_vjunos-router.pcap`,
`tests/lab/evidence/L40-juniper_vsrx.pcap` (redacted); the raw captures stay in git-ignored `tests/lab/captures/`.

## Task 4: close the row and the regression entry

**Files:** `docs/design/2026-08-23-policy-engine-spec.md` (§15 L40), `docs/site/reference/lab-register.md` (L40),
`docs/site/concepts/revocation.md` (the "Unmeasured" box), `tests/lab/regress.yaml`,
`tests/lab/cmd/lab-regress/manifest_test.go`, `docs/superpowers/plans/README.md` ("Lab, unassigned").

- [ ] **Step 1:** Add the entry after L38 in `tests/lab/regress.yaml`:

```yaml
  - id: L40
    measured_minutes: <the run's wall time for both platforms, one decimal>
    run: '^TestJunosRepeatedReauthorization$'
    platforms: vjunos,vsrx
    rows: [L40]
    env: {PORT49_LAB_REMEASURE: L40}
    notes: [tests/lab/results/L40-juniper_vjunos-router.md, tests/lab/results/L40-juniper_vsrx.md]
```

- [ ] **Step 2:** In `TestMeasuredMinutesKeepTheirDecimals`, raise the pin from 769.0 to 769.0 plus L40's minutes
  (both bounds, ±0.05) and extend the comment: `L40 (<m>) makes it <total>.`
- [ ] **Step 3:** Edit L40's Status to `closed — measured <date>; tests/lab/results/L40-juniper_vjunos-router.md,
  L40-juniper_vsrx.md` with what each image did (R1, R2 and R3 times, R2's answer, the probe), and L36's row's last
  sentence to point at it. Mirror it in `lab-register.md`. Replace the revocation page's "Unmeasured" box with the
  measured answer, short, for an operator: either "Junos asks again every interval; a revocation reaches an open
  session at its next re-authorization, which strips its commands and leaves it open" or "Junos re-authorizes once;
  after that only closing the session on the device ends it". Cite the notes.
- [ ] **Step 4:** `make test && make vet`; `go test ./tests/lab/cmd/lab-regress/` passes
  (`TestEveryClosedRowIsRunOrExcluded`, `TestEveryManifestPatternMatchesATest`, `TestMeasuredMinutesKeepTheirDecimals`).
  Report the real output.
- [ ] **Step 5: Commit** `docs: close lab register entries L40` with explicit paths: the spec, the two notes, the
  two evidence pcaps, `lab-register.md`, `revocation.md`, `regress.yaml`, `manifest_test.go`, the plans README.
