# Inventory diff at start (#86) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or
> superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A restart onto a changed bundle writes the same `inventory_change` records, and raises the same alerts, as a
swap would, so a Helm upgrade or a `systemctl restart` that moves an address pages.

**Architecture:** `internal/bundle` gains `Baseline`, a JSON projection of exactly what `Diff` reads. `Diff` becomes
`DiffFrom(BaselineOf(old, now), new, now)`, so a swap and a start share one path. Each process keeps the baseline of
the bundle it last had in force in a file it already owns (beside the accounting spool for port49d, in
`broker.state_dir` for port49-broker), rewritten after every swap's records. At a start the reloader diffs the kept
baseline against the bundle in force, writes the records, and keeps the new one. Both inventory alerts gain a term
for a nonzero count in a process that started within the alert's window, since a start counts before its first scrape.

**Tech Stack:** Go 1.26, standard library; Prometheus rules tested with promtool 3.5.0 (`make alerts-check`).

**Spec:** `docs/design/2026-12-06-inventory-diff-at-start-proposal.md` (accepted 2026-12-06, all four §9
recommendations, item 4 included). Spec §5.7 (the `inventory_change` paragraph), §10 ("Source-of-truth write access
is privilege-granting"), §13 decision 61.

**Deviations from the proposal, decided here:** the file is `baseline.json`, since `bundle.json` is already the
persisted copy's name (`internal/port49d/coldstart.go:31`). It is read with `readOwnerOnly` and written with
`writeOwnerOnlyAs`, the pair the restore record uses (`restorefloor.go:103,134`), since the process wrote it itself;
`fence.Read` is for files other people write.

## Global Constraints

- Go 1.26+, module `github.com/blanketfish/port49`, `gofmt` and `go vet` clean, no cgo. `make check-darwin` still
  builds (`readOwnerOnly`/`writeOwnerOnlyAs` already have `statedir_other.go` twins).
- No new reason code, record kind, record field or metric. The records are `securityEvents`' (`reload.go:1337`),
  with `from_bundle` the kept baseline's bundle ID.
- No device identity in metric labels. No token, secret or record body in any line.
- Paths: port49d (any process whose `procOf(cfg)` is `port49d`, in-process broker or not):
  `cfg.Accounting.SpoolPath + ".baseline.json"`. port49-broker: `filepath.Join(cfg.Broker.StateDir, "baseline.json")`.
- The baseline is JSON, snake_case keys, `"version": 1`. Any other version is "passed over".
- The diff never holds or fails a start. Every fault is one line and the start goes on.
- Exact copy, used by code and tests alike (`<proc>` is `r.procName()`, `sayf` adds `<proc>: `):
  - changed: `<proc>: inventory at start: <rep.Summary()> since the bundle last in force (<path>); <n> security change(s) written as inventory_change records (spec §10)`
  - same bundle ID: nothing is said and nothing is written.
  - none: `<proc>: inventory at start: no earlier bundle at <path>; this start is not compared with one, and the next start is compared with this one`
  - unreadable: `<proc>: inventory at start: the earlier bundle at <path> is passed over: <oneLine(err)>; this start is not compared with one, and the next start is compared with this one`
  - not kept: `<proc>: inventory: the bundle in force (<id>) could not be kept at <path>: <oneLine(err)>; until it is, a restart is compared with an older bundle or with none`. Said once until a write succeeds.
- Alert expressions, verbatim:
  - `port49_inventory_address_moved`: `increase(port49_inventory_changes_total{kind="address_moved"}[15m]) > 0 or (port49_inventory_changes_total{kind="address_moved"} > 0 and on(instance, job) (time() - process_start_time_seconds) < 900)`
  - `port49_inventory_privilege_changes`: the same shape on its existing `kind=~"…"` matcher, `[1h]` and `< 3600`.
- Tests run under `nice -n 19`, with `TMPDIR` a 0700 directory under `$HOME/.cache`
  (`mkdir -m 0700 -p $HOME/.cache/p49t && export TMPDIR=$HOME/.cache/p49t`). Never `-tags lab`. Never
  `make systemd-smoke` on a developer host.
- **Long packages:** run targeted tests in the foreground with `-run`. `internal/port49d` takes many minutes whole: run
  it once per task, in the background (`run_in_background`), then report to the controller straight away with what
  you have. Never sleep, poll or wait idle for it; the controller tells you when it finishes.
- Every recursive grep excludes `realm.json`, `*.env`, `*-key.pem`, `*.keytab`. grep is ugrep: `-e PATTERN`.
- Commits: Conventional Commits, one per task's commit step, ending with
  `Co-Authored-By: Claude <model name> <noreply@anthropic.com>` and nothing else. Never push.

## Review Focus

What an operator meets at 3am that the happy-path tests would miss, each pinned by a named test:

1. **First start** (fresh PVC, new replica, first install): one "no earlier bundle" line, no record, the baseline
   written, and the next restart is compared. Task 4 `TestAFirstStartSaysItHasNothingToCompareAndKeepsTheBundle`.
2. **A corrupt baseline** (truncated, wrong version, owned by someone else): one "passed over" line, the start goes
   on and serves, and the file is replaced. Task 3 `TestReadBaselinePassesOverWhatItCannotUse`, Task 4
   `TestACorruptBaselineIsPassedOverAndReplaced`.
3. **A baseline the process cannot write** (read-only mount, wrong owner of the directory): the start serves, the
   "not kept" line is said once, not at every swap, and a later write that succeeds clears it. Task 4
   `TestABaselineThatCannotBeKeptIsSaidOnce`.
4. **Two replicas**: each diffs its own copy and writes its own records, as each swaps; one with no copy says so and
   the other still reports. Task 5 `TestTwoDaemonsEachReportAMoveAcrossTheirRestart`.
5. **A restart during a store outage**: port49d waits in `openStores` with nothing in force; no record is written and
   the baseline is not moved until the start completes, and then once. Task 5
   `TestARestartDuringAStoreOutageReportsOnceTheStoreAnswers`.

Also pinned: a quarantine that ended while the process was down is not an `admission_changed` (Task 2), and a
restart whose old process counted 1 and whose new one counts 1 still pages (Task 6, promtool).

---

### Task 1: Spec wording

**Files:**
- Modify: `docs/design/2026-08-23-policy-engine-spec.md` (§5.7 near line 2519; §10 near lines 6047 and 6055; §13
  decision 61 near line 12147)

- [ ] **Step 1: §5.7.** In "A sixteenth, `inventory_change`", replace `one record per security-relevant change a bundle
  swap made —` with `one record per security-relevant change a bundle swap made, or a start onto a bundle other than
  the one the process last had in force (§10, decision 61 ruling 7) —`.
- [ ] **Step 2: §10, first bullet.** Replace `every\n  bundle swap writes one` with `every\n  bundle swap, and every
  start onto a bundle other than the one the process last had in force, writes one` (rewrap to the paragraph's width).
- [ ] **Step 3: §10, the `address_moved` bullet.** Replace the sentence from `A move across two swaps is not seen, and
  neither is one a restart` to `is not a swap.` with: `A move across two swaps is not seen. A start is compared with the
  bundle the process last had in force, so a move a restart applies, a Helm upgrade that rolls the pods included, is
  seen; a process's first start has nothing to compare with and sees none (decision 61 ruling 7).`
- [ ] **Step 4: decision 61.** In ruling (5), replace `and a move a restart applies: a restart, including a Helm
  upgrade that rolls the\npods, is not a swap and is not seen, since start runs no diff.` with `A move a restart
  applies was out of scope too until ruling 7.` After ruling (6) add:
  `(7) A start is diffed too (issue #86, accepted 2026-12-06;
  docs/design/2026-12-06-inventory-diff-at-start-proposal.md). Each process keeps what the diff reads of the bundle
  it last had in force, rewritten after every swap: <accounting.spool_path>.baseline.json for port49d,
  <broker.state_dir>/baseline.json for port49-broker. A start onto another bundle writes the records a swap would,
  from_bundle naming the kept one. Every process diffs its own copy, as every process swaps. A first start, or a copy
  that is missing or unreadable, is said in one line and compared with nothing, and the diff never holds a start. Both
  inventory alerts also fire on a nonzero count in a process started within their window, since a start counts
  before its first scrape.` (code-format the two paths and `from_bundle`).
- [ ] **Step 5: Check.** `grep -n -e 'is not a swap' -e 'start runs no diff' docs/design/2026-08-23-policy-engine-spec.md`
  Expected: no output.
- [ ] **Step 6: Commit.** `docs: a start onto a changed bundle writes inventory_change records (spec, #86)`

### Task 2: `bundle.Baseline` and `DiffFrom`

**Files:**
- Create: `internal/bundle/baseline.go`, `internal/bundle/baseline_test.go`
- Modify: `internal/bundle/diff.go:97-224` (`Diff`), `internal/bundle/diff.go:576-587` (`admissionState`)

**Interfaces:**
- Produces:
  ```go
  const BaselineVersion = 1
  type Baseline struct {
      Version  int              `json:"version"`
      Bundle   string           `json:"bundle"`
      Assessed bool             `json:"admission_assessed"` // policy.AdmissionAssessed()
      Devices  []BaselineDevice `json:"devices"`            // by name
      Scopes   []BaselineScope  `json:"scopes"`             // by name
  }
  type BaselineDevice struct {
      Name       string            `json:"name"`
      Platform   string            `json:"platform"`
      Addresses  []netip.Addr      `json:"addresses"`
      Attributes map[string]string `json:"attributes,omitempty"`
      Transport  string            `json:"transport"`         // EffectiveTransport()
      KeyRef     string            `json:"key_ref,omitempty"` // Admitted(name).KeyRef
      Refused    string            `json:"refused,omitempty"` // Admitted(name).Refused
      Quarantine []QuarantineSpan  `json:"quarantine,omitempty"`
  }
  type QuarantineSpan struct {
      From    time.Time `json:"from"`
      Until   time.Time `json:"until,omitzero"`
      Lapsing bool      `json:"lapsing,omitempty"`
  }
  type BaselineScope struct {
      Name        string   `json:"name"`
      SecurityLog bool     `json:"security_log"`
      Selects     []string `json:"selects"` // device names, sorted
  }
  func BaselineOf(p *policy.Policy, now time.Time) Baseline
  func DiffFrom(old Baseline, new *policy.Policy, now time.Time) Report
  func Diff(old, new *policy.Policy, now time.Time) Report // = DiffFrom(BaselineOf(old, now), new, now)
  ```

- [ ] **Step 1: Write the failing tests** in `baseline_test.go`, on `mustBundle`/`dev` from the existing tests:
  - `TestDiffFromABaselineIsTheSwapsDiff`: for each old/new pair already used in `diff_test.go` (the first test's,
    the transport flip, the platform change, the deny-scope leave, the move, the swapped pair), marshal
    `BaselineOf(old, now)` to JSON and back, and assert `DiffFrom(decoded, new, now)` equals `Diff(old, new, now)`
    with `reflect.DeepEqual`.
  - `TestABaselineIsSnakeCaseAndVersioned`: the JSON of a two-device baseline contains `"version":1`,
    `"admission_assessed":`, `"key_ref":`, `"security_log":` and no capital letter in any key.
  - `TestAQuarantineThatEndedIsNotAnAdmissionChange`: a hand-built `Baseline` whose device `leaf-01` carries
    `QuarantineSpan{From: t0, Until: t0.Add(time.Hour)}`, diffed at `t0.Add(2*time.Hour)` against a bundle that
    admits `leaf-01`, has no `admission_changed` change; the same at `t0.Add(time.Minute)` has one, `From:
    "quarantined"`, `To: "admitted"`, `Security: true`.
- [ ] **Step 2: Run, expect FAIL** (`undefined: BaselineOf`): `go test ./internal/bundle/ -run 'Baseline|DiffFrom|QuarantineThatEnded' -count=1`
- [ ] **Step 3: Record the bench before the change:** `go test ./internal/bundle/ -run '^$' -bench BenchmarkInventoryReloadFleet -benchtime 3x -count=1`
- [ ] **Step 4: Implement.** `BaselineOf` reads `Devices()`, `Admitted`, `AdmissionAssessed`, `Quarantines(now)`
  (each entry's `From`, `Until`, `Lapsing != ""`) and, per `Scopes()`, the names `Selects` picks. Move `Diff`'s body
  into an unexported `diffBaselines(old, new Baseline, now time.Time) Report` that reads only `Baseline` fields;
  `DiffFrom` is `diffBaselines(old, BaselineOf(new, now), now)`. `admissionState` takes a `Baseline` and a device:
  refused when `Refused != "" && Assessed`, quarantined when a span is current at now (the rule of
  `policy.QuarantineEntry.Current`, `internal/policy/resolve.go:525`), else admitted. `Report.From`/`To` are the two
  `Bundle` fields. `cmd/port49/inventory.go` keeps calling `Diff`.
- [ ] **Step 5: Run, expect PASS:** `go test ./internal/bundle/ ./cmd/port49/ -count=1`
- [ ] **Step 6: Bench after;** report both numbers to the controller. A slowdown over 25% is a finding to report, not
  to fix silently.
- [ ] **Step 7: Commit.** `refactor: the bundle diff reads a baseline, so a start can diff a kept one (#86)`

### Task 3: The baseline file

**Files:**
- Create: `internal/port49d/baseline.go`, `internal/port49d/baseline_test.go`

**Interfaces:**
- Consumes: `bundle.Baseline`, `bundle.BaselineVersion` (Task 2); `readOwnerOnly(path) ([]byte, error)` and
  `writeOwnerOnlyAs(what, path string, body []byte) error` (`statedir_linux.go:94,131`); `procOf(cfg)`.
- Produces:
  ```go
  func baselinePath(cfg config.Config) string
  func readBaseline(path string) (b bundle.Baseline, ok bool, err error) // ok false, err nil: no file
  func writeBaseline(cfg config.Config, path string, b bundle.Baseline) error
  ```
  `writeBaseline`'s `what` is `"accounting.spool_path's directory "` for port49d and `"broker.state_dir "` for
  port49-broker, as `restorefloor.go:103` and `statedir_linux.go:88` name them.

- [ ] **Step 1: Write the failing tests:**
  - `TestBaselinePathIsBesideTheSpoolOrInTheStateDir`: a port49d config with `SpoolPath: "/var/spool/port49d/acct.jsonl"`
    gives `/var/spool/port49d/acct.jsonl.baseline.json`; a broker-role config with `StateDir: "/var/lib/port49-broker"`
    gives `/var/lib/port49-broker/baseline.json`.
  - `TestABaselineRoundTrips`: write then read in a `safeDir`; equal, `ok` true, file mode `0600`.
  - `TestReadBaselinePassesOverWhatItCannotUse`, table: missing file gives `ok == false, err == nil`; a truncated
    JSON, `{"version":2,...}`, and a file at mode `0666` each give a non-nil error whose text names the path
    (`ownedHere` refuses the last).
- [ ] **Step 2: Run, expect FAIL:** `go test ./internal/port49d/ -run 'Baseline' -count=1`
- [ ] **Step 3: Implement** in `baseline.go`. A version other than `bundle.BaselineVersion` is
  `fmt.Errorf("%s: version %d, this port49 reads %d", path, v, bundle.BaselineVersion)`.
- [ ] **Step 4: Run, expect PASS** (same command).
- [ ] **Step 5: Commit.** `feat: keep the bundle in force as a diff baseline beside each process's state (#86)`

### Task 4: The reloader diffs at start and keeps the baseline after every swap

**Files:**
- Modify: `internal/port49d/reload.go` (the `reloader` struct at line 74, `after` at 1306)
- Create: `internal/port49d/reload_baseline_test.go`

**Interfaces:**
- Consumes: Task 2's `BaselineOf`, `DiffFrom`; Task 3's `readBaseline`, `writeBaseline`; `securityEvents`
  (`reload.go:1337`); `oneLine`.
- Produces: reloader fields `baseline string` (the path; empty turns the feature off, so other rigs are unchanged)
  and `baselineUnkept string` (the bundle ID whose write failure was said); methods
  ```go
  func (r *reloader) diffAtStart(now time.Time)               // reads, diffs, writes records, keeps
  func (r *reloader) keepBaseline(pol *policy.Policy, now time.Time)
  ```
  `after` calls `r.keepBaseline(pol, now)` right after `securityEvents`. `diffAtStart` with the same bundle ID says
  and writes nothing; otherwise it says the matching line from Global Constraints and calls `keepBaseline`.

- [ ] **Step 1: Write the failing tests**, on `newReloadRig(t, minimalPolicy)` with `rig.r.baseline =
  filepath.Join(safeDir(t), "baseline.json")`, the log captured as `TestARefusedSwapWritesNoInventoryChange` does
  (`rig.b.Log = decision.NewJSONLines(&buf); rig.r.log = rig.b.Log`), and stderr through `rig.with`:
  - `TestAFirstStartSaysItHasNothingToCompareAndKeepsTheBundle`: no file; `diffAtStart` says the "no earlier bundle"
    line with the path, writes no record, and `readBaseline` then returns the bundle in force.
  - `TestAStartOntoAMovedAddressWritesTheSwapsRecords`: rig A with the path set takes `twoDevices` by a swap
    (`writeInventory`, `pollTwice`), which keeps its bundle. Rig B, its `baseline` still empty so its own swap keeps
    nothing, takes leaf1 `[10.0.0.3]`, leaf2 `[10.0.0.2, 10.0.0.1]`; then capture B's log, set B's `baseline` to A's
    path and call `diffAtStart`: the log has
    `"kind":"address_moved"`, `"from":"leaf1"`, `"to":"leaf2"` and `"from_bundle":"<first bundle>"`;
    `InventoryChanges{kind="address_moved"}` is 1; stderr has `inventory at start: ` and `3 security change(s)
    written as inventory_change records`; the file now holds the second bundle.
  - `TestAStartOnTheSameBundleSaysNothing`: keep, then `diffAtStart` on the same rig: no output, no record, file
    mtime unchanged.
  - `TestACorruptBaselineIsPassedOverAndReplaced`: write `{"version":1,` to the path; the "passed over" line, no
    record, and the file is then a valid baseline.
  - `TestABaselineThatCannotBeKeptIsSaidOnce`: the path's directory at mode `0500`; `diffAtStart` and then two
    inventory swaps (`rig.writeInventory`, `rig.pollTwice`) say the "could not be kept" line exactly once; after
    `chmod 0700` and one more swap the file exists, and a fourth swap after `chmod 0500` says it once more.
  - `TestASwapKeepsTheBaseline`: after one applied inventory swap the file names `rig.b.Policy.Load().Bundle`.
- [ ] **Step 2: Run, expect FAIL:** `go test ./internal/port49d/ -run 'FirstStart|StartOnto|SameBundle|CorruptBaseline|CannotBeKept|SwapKeeps' -count=1`
- [ ] **Step 3: Implement** as the Interfaces block says.
- [ ] **Step 4: Run, expect PASS** (same command), then the existing swap tests:
  `go test ./internal/port49d/ -run 'InventoryChange|PolicySwap|Reload' -count=1`
- [ ] **Step 5:** Start the whole `internal/port49d` package once in the background; report to the controller now.
- [ ] **Step 6: Commit.** `feat: a start onto a changed bundle writes the swap's inventory_change records (#86)`

### Task 5: Wire both starts

**Files:**
- Modify: `internal/port49d/main.go:1576` (after `newReloader`), `internal/port49d/brokerd.go:984` (after
  `newReloader`, which runs after `passGuardAtStart` at line 635)
- Create: `internal/port49d/baseline_run_test.go`

**Interfaces:**
- Consumes: Task 3's `baselinePath`, Task 4's `diffAtStart`.
- At both sites: `r.baseline = baselinePath(cfg)` then `r.diffAtStart(time.Now())`, before the fetcher starts
  (`main.go`) or the runner is handed `rel` (`brokerd.go`).

- [ ] **Step 1: Write the failing tests** (each captures stderr in a `syncBuffer`; the inventory path is the
  daemon config's `(?m)^inventory_file: (\S+)$`):
  - `TestADaemonRestartOntoAMovedAddressSaysItAtStart`: `etcdSplit`, write `twoDevices`, `runSplitDaemon` (n=1),
    stop, write leaf1 `[10.0.0.3]` and leaf2 `[10.0.0.2, 10.0.0.1]`, start again (n=2): stderr has
    `port49d: inventory at start: ` and `3 security change(s)`, and `<spool_path>.baseline.json` exists.
  - `TestTwoDaemonsEachReportAMoveAcrossTheirRestart`: two daemons (`copyDaemon`) on one inventory, both started
    and stopped, the move written, both started again: the `inventory at start:` line appears twice. Then delete one
    daemon's baseline, stop both, move the address back, start both: one "no earlier bundle" line and one
    `inventory at start:` line.
  - `TestARestartDuringAStoreOutageReportsOnceTheStoreAnswers`: start and stop once, write the move,
    `proxy.Hang(true)`, start again with `go run(ctx, cfg)` and wait for `etcd at ` and `not answering` (the
    `store.go:333` line); assert no `inventory at
    start` line and the baseline still names the first bundle; `proxy.Hang(false)`; wait for `port49d: listening on`;
    the line appears exactly once.
  - `TestABrokerRestartOntoAMovedAddressSaysItAtStart`: `splitFleet`, `f.judged(t)` (`brokerd_test.go:183`),
    `startBroker` n=1, stop, rewrite `f.inventory` with the move, `startBroker` n=2: stderr has
    `port49-broker: inventory at start: `, and `<broker.state_dir>/baseline.json` exists.
- [ ] **Step 2: Run, expect FAIL:** `go test ./internal/port49d/ -run 'RestartOntoAMoved|TwoDaemonsEachReport|RestartDuringAStoreOutage' -count=1`
- [ ] **Step 3: Implement** the two call sites.
- [ ] **Step 4: Run, expect PASS** (same command).
- [ ] **Step 5:** Start the whole `internal/port49d` package once in the background; report to the controller now.
- [ ] **Step 6: Commit.** `feat: port49d and port49-broker diff their bundle at start (#86)`

### Task 6: Alerts and docs

**Files:**
- Modify: `deploy/alerts/port49.rules.yaml:510-521`, `deploy/alerts/port49.rules.test.yaml` (the two inventory
  alerts' cases, near lines 1600-1674), `deploy/helm/port49/files/port49.rules.yaml` (a copy;
  `tests/alerts/alerts_test.go:210` enforces it), `deploy/alerts/README.md:125` and the privilege-changes row,
  `docs/site/admin/inventory.md:29-30`, `internal/docgen/decisionlog.go:286`
- Regenerate: `docs/site/reference/alerts.md`, `docs/site/reference/decision-log.md` (`make docs`)

- [ ] **Step 1: Write the failing promtool cases** (series carry `instance` only, on both the counter and
  `process_start_time_seconds`, so `on(instance, job)` matches):
  - a series first seen at 1 (`"1+0x30"`) with `process_start_time_seconds{instance="b"}` `"0+0x30"`: fires at
    `eval_time: 10m`; quiet at `eval_time: 20m`.
  - the same labels across a restart that counted 1 before and 1 after (`"1+0x30"`) with the start time
    `"0 0 0 0 0 300+0x30"`: fires at `eval_time: 10m`.
  - a long-running process at `"2+0x30"` with start time `"0+0x30"`: quiet at `eval_time: 20m`.
  - the privilege-changes alert: a fresh `device_added` series at 1 with start time 0 fires at `eval_time: 30m`,
    quiet at `eval_time: 70m`.
  Update every expected `summary` of the two alerts to the new text (Step 3).
- [ ] **Step 2: Run, expect FAIL:** `make alerts-check` (downloads promtool 3.5.0 once into `bin/`).
- [ ] **Step 3: Implement.** Set both `expr`s to Global Constraints'. New `address_moved` summary: `An address moved
  from one device to another in a source-of-truth edit, by a swap or by a restart onto the changed inventory. On an
  RFC 8907 device with a shared CIDR or attribute key, that lets the new name's grants be used from hardware that
  held another's; the inventory_change record names both devices. A move across two swaps is not seen, nor is one a
  process meets on its first start.` Copy the file to the Helm chart. In the README rows, replace the restart
  sentence with `A restart onto a changed inventory is seen by every process that kept its earlier bundle
  ([Inventory](../../docs/site/admin/inventory.md#who-may-write-the-inventory)); a first start is not.` and the
  condition column with the new expression.
- [ ] **Step 4: The one docs home.** In `docs/site/admin/inventory.md`, after the `port49 inventory diff` bullet's
  `pages as port49_inventory_address_moved.` add: `A restart is compared with the bundle that process last had in
  force (kept beside its accounting spool, or in broker.state_dir), so an edit applied by a Helm upgrade or
  systemctl restart pages too. A process's first start has nothing to compare with, and a restore from backup
  brings an older copy back, so the first start after it reports the changes since the backup again.` (code-format
  the names). In `decisionlog.go:286` change `a policy or inventory swap made` to `a policy or inventory swap, or a
  start onto a changed bundle, made`.
- [ ] **Step 5: Run, expect PASS:** `make alerts-check && go test ./tests/alerts/ ./internal/docgen/ -count=1`, then
  `make docs` and `git diff --stat` shows only the two generated pages changed among `docs/site/reference/`.
- [ ] **Step 6: Final check:** `make test && make vet`, `internal/port49d` included, run in the background and
  reported when the controller asks; `grep -rn -e 'is not a swap' --exclude=realm.json --exclude='*.env'
  --exclude='*-key.pem' --exclude='*.keytab' docs deploy internal` gives no output.
- [ ] **Step 7: Commit.** `feat: the inventory alerts page on a change a start counts (#86)`
