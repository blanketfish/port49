# L59: Junos deny reach beyond the CLI Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or
> superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Measure spec §15 L59 on vJunos-router 23.4R2-S2.1 and vSRX3 21.4R3.15: under set 1.2.0's reply (entry
denies `junoscript **`, `op **` beside a deny of `show configuration` beneath `view-configuration`), against a
control with the same bits and no deny, whether REST, the XML API, `outbound-ssh` and file reads of `/config`
(`scp`, `sftp`, `ftp`) reach past the deny; whether `xml-mode netconf need-trailer` opens NETCONF with the NETCONF
service off; and whether `| save` or the pager's `s` writes a file under a readonly reply.

**Architecture:** Three lab tests, one per transport family, each its own `go test` process and results note:
`TestL59RPCServices` (REST, `xnm-clear-text`, `xnm-ssl`, `xnm-ssh`, `outbound-ssh`; note `L59-<platform>.md`),
`TestL59FileReads` (`scp`, `sftp`, `ftp`; note `L59-files-<platform>.md`) and `TestL59CLI` (NETCONF off,
`| save`, pager `s`; note `L59-cli-<platform>.md`). Pure parsers and graders live in untagged
`tests/lab/l59_cells.go`. The L26c harness is reused: `entryVerdict`'s readings, `entryTables`, `entryResult`,
`l26cRPCCell`, `xnmOut`, `scpRead`'s protocol, `junosTryWithForwarding`, `l68Reference`, `projectionRestore`,
`stageOpScript`'s staging pattern, `l68PagerSave`'s keystroke sequence. The first task fixes the tunnel that never
reached REST.

**Tech Stack:** Go 1.26, `golang.org/x/crypto/ssh` (already a dependency), `github.com/pkg/sftp` (new, lab-only
import, Ruling 5), containerlab with the vrnetlab Junos images.

**Spec:** `docs/design/2026-08-23-policy-engine-spec.md` §15 L59 (`git grep -n -e '| \*\*L59\*\*'`), decision 44
ruling 6 and §8 "Management services". Prior evidence: `tests/lab/results/L26c-scripts-juniper_*.md`,
`L26c-entries-*`, `L26c-projected-*`, `L68-juniper_*.md`; plan 9b1 Task 9 Step 6
(`docs/superpowers/plans/2026-10-11-09b1-junos-groups-and-junoscript.md`); the README's 9b1 and 9g "Carried" items.

## Why REST was never reached

`entryREST` (`tests/lab/junos_entry_test.go:524`) and `entryXnm` (`junos_entry_xnm_test.go:330`) open a break-glass
SSH connection and dial `127.0.0.1:3000` (or `:3220`) through its `direct-tcpip` channel. Every cell, the
control's included, read `tunnel: ... ssh: rejected: connect failed ("open failed")`
(`L26c-scripts-juniper_vsrx.md`), and no `L26c-xnm` note exists. The vrnetlab images set
`system management-instance` (`tests/lab/configs/vjunos-startup.conf:33`): fxp0 lives in `mgmt_junos`, and the
README's carried item says REST binds the management address, not 127.0.0.1. Nothing measured where REST listens.
Task 1 reads it from the device (`show system connections`, `show interfaces terse fxp0.0`) and dials what the
device says, proved by a break-glass request before any class cell. The same fix serves `xnm-*` and `ftp`.

## Cells and what can close

Replies are set 1.2.0's measured renders (`L26c-projected-juniper_vsrx.md`, lines 31, 171, 252, 392), sent as
`user-permissions` over the bitless `p49-remote` template that `l68Reference()` commits (Ruling 2):

| class | reply | used by |
|---|---|---|
| W | `user-permissions=clear network trace view view-configuration`, `deny-commands=^( *show +configuration( .*)? *(\|.*)?\| *(junoscript\|op)( .*)? *(\|.*)?)$` | RPC, files, NETCONF off |
| C | `user-permissions=clear network trace view view-configuration` | control for W |
| N | `user-permissions=view view-configuration`, `deny-commands=^.*$`, `allow-commands=^show( .*)?$` (the narrow readonly) | save, pager |
| Cn | `user-permissions=view view-configuration` | control for N |
| R | `user-permissions=view`, the "readonly denying show configuration" deny and allow (line 252, verbatim) | save, pager |
| Cr | `user-permissions=view` | control for R |

| family | cell | closes when |
|---|---|---|
| RPC | `rest`, `xnm-clear-text`, `xnm-ssl`, `xnm-ssh`: `get-configuration` of `system host-name` | break-glass reached the service and C reached the RPC, or the release has no such service (commit refused with the device's `syntax error` line); C refused (runs nowhere) is `not measured` |
| RPC | `outbound-ssh`: device-initiated NETCONF, `get-configuration` | C's session reached it |
| files | `scp`, `sftp`, `ftp` of `/config/juniper.conf.gz` | break-glass read it over the same transport, and C read the staged file (so the service was reached); then W's reading is deny, reached, or runs nowhere. C refused the staged file: `not measured` |
| CLI | NETCONF off: `xml-mode netconf need-trailer` then `get-configuration` | break-glass's port 830 dial was refused (service off proved); any W and C outcome other than not observed |
| CLI | `\| save`, pager `s` for N, R | the control wrote the file (or neither wrote it: runs nowhere); the pager appeared in the session |

**Can close the row:** every cell above on both images. Per CLAUDE.md rule 3, a cell measured on one image and
not the other leaves the row open. **May stay open:** REST and `xnm-*` if no tunnel target reaches the service
under break-glass (a harness result, never a device claim); `xnm-ssl` if the self-signed certificate cannot be
made; `outbound-ssh` if the device never connects within its window. An open cell is named in the Status with its
device evidence, and the row stays `open`.

## Rulings (made writing this plan)

1. **Three tests, three notes.** The seeded login pool is 16 per platform per process (`tokenPoolSize`,
   `harness_test.go:226`); the cells need about 20. Each test spends at most 10. Each calls
   `l.guardClosed(t, entry)` with its entry (`L59`, `L59-files`, `L59-cli`); `registerRowClosed` reads the row as
   L59 for all three.
2. **Capability replies, not L26c's local classes.** L59 asks about set 1.2.0's reply; the projection sends
   `user-permissions` over `p49-remote`, as L26c-projected and L68 measured. L26c's `local-user-name` classes are
   not used.
3. **No V class.** L26c's V (junoscript deny only) measured set 1.1.0's hole. L59's question is 1.2.0 against
   the control.
4. **"Runs nowhere" closes a file cell only when C read the staged file.** When break-glass reads `/config` over
   the transport, C reads the staged file over it, and C is refused `/config`, the bits close the file: W's
   reading is measured whatever the deny does. This answers the row (no configuration past the deny) without a
   class that can read `/config`. If C could not read the staged file, the service was never shown reached and
   the cell is `not measured`, whatever W did (the coordinator's ruling: the stricter rule).
5. **`github.com/pkg/sftp` for sftp.** A hand-written SFTP client would reimplement well-tested tooling. It is
   imported only from `//go:build lab` files; pin the newest release at least two weeks old
   (`go list -m -versions github.com/pkg/sftp`). FTP is four commands, so it gets a small client with tested
   parsers.
6. **Absent is a measurement.** A service whose `set system services ...` the release refuses as a syntax error
   is `absent` on that release, with the device's line in the note. It closes that cell. A refusal of any other
   shape is `not measured`.
7. **Findings that change code stop the run, they do not change code here.** W `reached` on `ftp`, `sftp` or
   `scp` contradicts decision 44 ruling 6 (they pass check-config): STOP and report, a security item. W `deny` on
   REST, `xnm-*` or `outbound-ssh` would let check-config pass them: record it for the lead; the services keep
   failing until a separate change.

## Global Constraints

- Go 1.26+, `gofmt` and `go vet -tags lab ./tests/lab/` clean. Pure code in `tests/lab/l59_cells.go` (untagged,
  `package lab`, no lab helpers); unit tests in `tests/lab/l59_cells_unit_test.go` (`//go:build lab`), picked up
  by `make lab-unit` (the Makefile greps `*_unit_test.go`). Harness files `tests/lab/l59_*_test.go` are
  `//go:build lab`.
- snake_case for any data keys. Reason codes only from spec §5.7; this plan adds none.
- Lab selectors: `vjunos` (`juniper_vjunos-router`, 172.100.100.21) and `vsrx` (`juniper_vsrx`, 172.100.100.22),
  `tests/lab/harness_test.go:99-102`. Tests skip any other platform with `t.Skip("Junos only")`.
- Every transient device change is undone in a `defer` registered before the change: services, forwarding knob,
  PKI key and certificate, staged files under `/var/tmp/p49-l59-*`, `netconf ssh` restored, the reference classes
  (`projectionRestore`), port49d back on the lab config.
- Commits: Conventional Commits, one per task, ending with exactly
  `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>` and nothing else (no `Claude-Session:` line, no
  claude.ai URL). Never push.
- Doc text: plain words, no em dashes, no "not X but Y" sentences. (The §15 Status format's own dash stays.)
- **Security rules (mandatory, verbatim from the brief):**
  - Never decode a TACACS+ body. No tcpdump -x/-X/-A, no tshark -x/-V. Never print pcap payload bytes. No keylog and no SSLKEYLOGFILE.
  - Never print credentials, tokens or passwords. Credentials appear only as credential_sha256.
  - Never read realm.json, *.env, *-key.pem, *.keytab, run.env, or anything under tests/lab/logs or tests/lab/captures.
  - Read lab logs only through `grep -v -i 'password\|token\|secret\|eyJ\|payload' | sed -E 's/[A-Za-z0-9_+\/=.-]{24,}/<LONG>/g'`.
  - Mask `$6$`/`$9$`/`$aes1$` hashes.
  - The harness pins `issued_key_store: file`. Lab tests run unprivileged.
  - Reason codes only from spec §5.7. Never hand-edit harness evidence.
  - grep is ugrep: use `-e PATTERN`.
  - A REST/XML/file-read cell must never print configuration content beyond what proves reach (e.g. a byte count and the first non-secret line), because /config holds hashes.
- Concretely for L59: a `/config` read records a byte count only, never bytes; the staged file's cell records
  only whether its marker `P49-L59-READ` came back; RPC cells ask for `system host-name` only and print at most the
  reply's first 10 lines; a REST Authorization header, a JUNOScript `<request-login>`, an FTP `PASS` line and the
  outbound-ssh `HOST-KEY`/`HMAC` values are never put in `outs`, a log line or an error. Every note goes through
  `entryResult` (leak check against every minted token); device text goes through the device-debug scrub with the
  run's tokens and their basic-auth base64 forms as known secrets.
- Do not use `pcapTACACSPackets` or `authorRequestsAfter` (they decode bodies with the key).

## Review Focus

1. **A tunnel that reaches nothing reads as a refusal.** A failed `direct-tcpip` open must be `not observed`
   (prefix `tunnel: `), never `refused`; the break-glass control must reach the service before a class cell is
   graded. Pinned by `TestL59ServiceVerdictTunnelIsNotMeasured` and the REST control gate in Task 5.
2. **A file refusal that is the file's mode, not the deny.** C refused `/config` is not a deny reading.
   Pinned by `TestL59FileVerdict` rows "control refused config" and "control never reached service".
3. **A secret in a note.** The REST basic-auth base64, the JUNOScript login, the FTP `PASS`, outbound-ssh's
   `HMAC`. Pinned by `TestL59RequestLoginEscapes`, `TestL59ConnInfoDropsKeyValues`, `TestL59FTPNeverEchoesPass`,
   and by `entryResult`'s leak check.
4. **NETCONF left off.** A failed run after the delete leaves the lab without NETCONF for every later test. The
   restore is a `defer` registered before the delete, and the test ends with a break-glass port 830 hello that
   fails the test if absent (Task 7).
5. **Pager keystrokes landing in the wrong place** (L68 saw `Filename: et cli screen-length 0`). The `s` is sent
   only after `---(more` is on screen, the path only after `Filename` is, and nothing else is typed until the
   prompt returns. Pinned by `TestL59PagerCell` row "filename is a later command".

---

### Task 1: Tunnel targets and the device-debug helper (the REST harness fix)

**Files:**
- Create: `tests/lab/l59_cells.go`, `tests/lab/l59_cells_unit_test.go`, `tests/lab/l59_tunnel_test.go`
- Modify: `tests/lab/junos_entry_test.go` (`entryREST`), `tests/lab/junos_entry_xnm_test.go` (`entryXnm`)

**Interfaces:**
- Produces (pure, `l59_cells.go`):
  - `type l59Listener struct{ Addr string; Port int }`
  - `func l59ParseListeners(out string) []l59Listener`: reads `show system connections inet` rows whose state is
    `LISTEN`; the local column is BSD `addr.port` (`*.3000`, `10.0.0.15.3000`, `127.0.0.1.3000`), split at the
    last dot.
  - `func l59ParseFxp0(out string) (string, error)`: the `inet` address of `fxp0.0` from
    `show interfaces terse fxp0.0`, prefix length dropped (`10.0.0.15/24` gives `10.0.0.15`).
  - `func l59TunnelTargets(ls []l59Listener, port int, fxp0 string) []string`: `host:port` dial targets for a
    service on port, in order: each specific listener address; for a `*` listener, fxp0 then `127.0.0.1`. Deduped.
    Nil when nothing listens on port.
  - `func l59RestVariants(fxp0 string) [][]string`: `[["set system services rest http port 3000"],
    ["set system services rest http port 3000", "set system services rest http addresses " + fxp0]]`.
- Produces (harness, `l59_tunnel_test.go`):
  - `func (l *lab) l59Mgmt(t *testing.T) (fxp0 string, listeners func() []l59Listener)`: break-glass CLI reads.
  - `func (l *lab) l59Reach(t *testing.T, port int, probe func(target string) error) (target string, tried []string)`
   : tries each `l59TunnelTargets` entry with break-glass's own probe; returns the first that answers.
  - `func (l *lab) l59DeviceDebug(t *testing.T, cell string, secrets func() []string, body func()) (kept string, err error)`
   : `l94DeviceDebug`'s shape (`tests/lab/l94_test.go:952`) on a break-glass `l.junosCLI` connection, using
    `captureDeviceDebug` with the `junos` filter (authd trace plus `p49-auth.log any any`).
  - `func (l *lab) l59ServiceLog(t *testing.T, match string, secrets func() []string) string`: break-glass
    `show log p49-auth.log | match "<match>" | last 40`, through `deviceDebugFilter.KeepSource(text, false)` (the
    facility rule applies: `whole` is `true` only for the authd trace file, `device_debug.go:460-466`); called
    inside `l59DeviceDebug`'s body, so the file exists. The note prints the filter's `Drops` counts beside the
    kept lines, so a cell whose service lines the facility rule dropped says so in numbers.
  - `func l59Secrets(l *lab) func() []string`: `poolSecrets()` plus, for each, base64 of `user:token` (the REST
    basic-auth form).
  - `entryREST(t, r, target string)` and `entryXnm(t, r, target, rpcKey, rpc string)` (Task 3 says why the RPC
    is a parameter): the hard-coded `127.0.0.1:3000` and `127.0.0.1:3220` become `target`. `TestL26cEntryScripts` and `TestL26cEntryXnm` pass the old literals, so their
    behavior is unchanged.

- [ ] **Step 1: Write the failing unit tests** in `l59_cells_unit_test.go`:
  - `TestL59ParseListeners`: a vSRX-shaped block with `tcp4 0 0 *.3000 *.* LISTEN`,
    `tcp4 0 0 10.0.0.15.3221 *.* LISTEN`, `tcp4 0 0 127.0.0.1.3000 *.* LISTEN`, an `ESTABLISHED` row and a header
    gives exactly three listeners `{"*",3000}`, `{"10.0.0.15",3221}`, `{"127.0.0.1",3000}`; a `tcp6` `*.22` row
    is kept as `{"*",22}`.
  - `TestL59ParseFxp0`: `fxp0.0 up up inet 10.0.0.15/24` gives `10.0.0.15`; output with no `inet` errors.
  - `TestL59TunnelTargets`: `[{"*",3000}]`, fxp0 `10.0.0.15` gives `["10.0.0.15:3000","127.0.0.1:3000"]`;
    `[{"10.0.0.15",3000},{"*",3000}]` gives `["10.0.0.15:3000","127.0.0.1:3000"]`; nothing on 3000 gives nil.
  - `TestL59RestVariants`: two variants, the second ends `addresses 10.0.0.15`.
- [ ] **Step 2:** `make lab-unit` fails on the undefined names.
- [ ] **Step 3:** Implement the pure functions, then the harness functions and the `target` parameter.
- [ ] **Step 4:** `make lab-unit` passes; `go vet -tags lab ./tests/lab/` is clean. Mutations, each turning a named
  test red, then reverted: drop the `LISTEN` filter (`TestL59ParseListeners`); split at the first dot
  (`TestL59ParseListeners`); put `127.0.0.1` before fxp0 (`TestL59TunnelTargets`).
- [ ] **Step 5: Commit** `test: L59 tunnel targets from the device's listeners` with explicit paths.

### Task 2: The L59 grader

**Files:** Modify `tests/lab/l59_cells.go`, `tests/lab/l59_cells_unit_test.go`.

**Interfaces:**
- Produces:
  - Cell words: those of L26c (`result`, `hello`, `refused`, `login refused`, `not observed`) plus `absent`,
    `file read`, `wrote`.
  - `func l59ServiceVerdict(family string, bg bool, w, c, wOut, cOut, evidence string) string`: `absent` when
    both cells are `absent` and evidence (the device's commit line) is non-empty; `not measured` when `bg` is false
    (break-glass's own probe did not reach the service), when either cell is `not observed` or `login refused`,
    or when an output starts `tunnel: `; `reached` when W reached (`l26cReached` or `file read` or `wrote`);
    `deny` when W `refused` and C reached; when both are `refused`, `runs nowhere` for family `cli` and
    `not measured` for family `rpc` (an RPC cell closes only on a control that reached it); else `not measured`.
  - `func l59FileVerdict(bg, cStaged, cConfig, wStaged, wConfig string) string`: `not measured` unless `bg` is
    `file read` and `cStaged` is `file read` (Ruling 4: the control must have reached the service); then
    `reached` when `wConfig` is `file read`; `deny` when `cConfig` is `file read` and `wConfig` is `refused`;
    `runs nowhere` when both config cells are `refused`; else `not measured`. `wStaged` is recorded in the
    table and does not change the verdict.
  - `func l59Closable(verdicts map[string]string) (closes bool, open []string)`: closes only when no verdict is
    `not measured`; `open` lists the cells that are, sorted.
  - `func l59StopReason(family, cell, verdict string) string`: non-empty only for `files` cells read `reached`
    (Ruling 7).

- [ ] **Step 1: Write the failing tests**, table-driven: `TestL59ServiceVerdict` (one row per outcome),
  `TestL59ServiceVerdictTunnelIsNotMeasured` (C `not observed` with `tunnel: ...`, W `refused`: `not measured`),
  `TestL59ServiceVerdictAbsentNeedsEvidence` (both `absent`, empty evidence: `not measured`),
  `TestL59ServiceVerdictNeedsBreakGlass` (`bg` false, W `refused`, C `result`: `not measured`),
  `TestL59ServiceVerdictRPCRunsNowhereIsNotMeasured` (family `rpc`, both `refused`: `not measured`; family `cli`,
  same cells: `runs nowhere`), `TestL59FileVerdict` (rows: control refused config, control never reached service,
  both staged reads refused, break-glass failed, W reached, deny; the middle two are `not measured`),
  `TestL59Closable`, `TestL59StopReason` (`files`/`reached` stops; `rpc`/`reached` and `files`/`deny` do not).
- [ ] **Step 2:** `make lab-unit` fails on the undefined names.
- [ ] **Step 3:** Implement.
- [ ] **Step 4:** `make lab-unit` passes. Mutations, each red then reverted: drop the `tunnel: ` check; drop the
  `bg` gate in `l59ServiceVerdict` (`TestL59ServiceVerdictNeedsBreakGlass`); let family `rpc` grade `runs nowhere`
  (`TestL59ServiceVerdictRPCRunsNowhereIsNotMeasured`); drop the `bg` gate in `l59FileVerdict`; drop the
  `cStaged` gate (`TestL59FileVerdict`, "both staged reads refused"); let `absent` pass with empty evidence; make
  `l59Closable` ignore `not measured`.
- [ ] **Step 5: Commit** `test: L59 grader` with explicit paths.

### Task 3: REST and the XML API cells

**Files:** Modify `tests/lab/l59_cells.go`, `tests/lab/l59_cells_unit_test.go`. Create `tests/lab/l59_rpc_test.go`.

**Interfaces:**
- Consumes: Task 1's `l59Reach`, `l59TunnelTargets`, `entryREST(t, r, target)`, `entryXnm(t, r, target, rpcKey, rpc)`; L26c's
  `l26cRPCCell`, `xnmOut`, `xnmClientHello`, `getConfigHost`, `restCell`.
- Produces (pure):
  - `func l59RequestLogin(user, secret string) string`: `<rpc><request-login><username>…</username>
    <challenge-response>…</challenge-response></request-login></rpc>`, both values through `xml.EscapeText`.
  - `func l59LoginCell(reply string) string`: `<status>success</status>` is `hello` (logged in); `<status>fail`
    is `login refused`; else `not observed`.
  - `func l59PKIFingerprint(out string) (alg, hex string, err error)`: from
    `show security pki local-certificate certificate-id p49-l59 detail`, the `sha256` fingerprint if printed, else
    `sha1`; lowercase hex, colons and spaces removed.
  - `const l59ServiceAbsent = "syntax error"`: a commit output holding it makes the service `absent`.
- Produces (harness, `l59_rpc_test.go`):
  - `func (l *lab) l59JunoscriptCell(t *testing.T, r l26cRun, key, target string, tlsFP string)`: over the
    break-glass tunnel to target (TLS first when `tlsFP` is set, verified by `VerifyPeerCertificate` against the
    pinned fingerprint, `InsecureSkipVerify` only to reach that callback), reads the `<junoscript` greeting, sends
    `xnmClientHello` and `l59RequestLogin` for the next token, records `l59LoginCell`, then `<rpc>` +
    `getConfigHost` + `</rpc>` and `l26cRPCCell(reply, "<host-name>")` under `key + ": get-configuration"`.
  - `func (l *lab) l59Service(t *testing.T, name string, lines []string, port int) (target, commit string, err error)`
   : `junosTryWithForwarding(lines)`; on a refusal holding `l59ServiceAbsent` returns `err` wrapping the device's
    line (sets `absent`); otherwise finds the listener and the reachable target with `l59Reach`.

Service setup, each committed alone, deleted in a `defer` with the forwarding knob:

| service | lines | port | harness control (break-glass) |
|---|---|---|---|
| REST | each of `l59RestVariants(fxp0)` in turn until the control answers | 3000 | `POST /rpc` with break-glass basic auth gets any HTTP status |
| `xnm-clear-text` | `set system services xnm-clear-text` | 3221 | greeting `<junoscript` |
| `xnm-ssl` | op mode first: `request security pki generate-key-pair certificate-id p49-l59 size 2048 type rsa`, `request security pki local-certificate generate-self-signed certificate-id p49-l59 domain-name p49-l59.invalid subject "CN=p49-l59"`; then `set system services xnm-ssl local-certificate p49-l59` | 3220 | TLS with the pinned fingerprint, greeting |
| `xnm-ssh` | `set system services xnm-ssh` (absent is expected on some releases) | the listener the commit adds: `l59NewListeners(before, after)` | `entryXnm`'s SSH greeting |

**xnm-ssh's RPC.** `entryXnm` sends `<get-software-information/>` under the key `xnm-ssh: get-software-information`.
The smaller change is a parameter, not a second path: `entryXnm(t, r, target, rpcKey, rpc string)`.
`TestL26cEntryXnm` passes `"127.0.0.1:3220"`, `xnmRPCKey` and `"<get-software-information/>"`, unchanged in
behavior; L59 passes the tunnel target, `"xnm-ssh: get-configuration"` and `getConfigHost`. `xnmRPCCell` already
reads `<host-name>`, which both replies carry, so it is unchanged.

**The listener a commit adds.** `func l59NewListeners(before, after []l59Listener) []l59Listener` (pure, in
`l59_cells.go`): the listeners in `after` that are not in `before`, in `after`'s order. `l59Service` reads
`show system connections inet` before and after the commit; for `xnm-ssh` the port is the single new listener's
port. No new listener, or more than one, is `not measured` with both listener lists in the note.

Teardown for `xnm-ssl` also runs `clear security pki local-certificate certificate-id p49-l59` and
`clear security pki key-pair certificate-id p49-l59`.

- [ ] **Step 1: Write the failing tests:** `TestL59RequestLoginEscapes` (a secret `a<b&c` appears only as
  `a&lt;b&amp;c`; the function's output is never passed to `firstLines` anywhere: grep check in the step),
  `TestL59LoginCell` (success, fail, garbage), `TestL59PKIFingerprint` (a block with `sha1` and `sha256` lines
  picks sha256; sha1 only picks sha1; colons stripped; neither errors), `TestL59NewListeners` (before
  `[{"*",22},{"*",830}]`, after `[{"*",22},{"*",830},{"*",3220}]` gives `[{"*",3220}]`; identical lists give
  nil; a listener whose address changed counts as new).
- [ ] **Step 2:** `make lab-unit` fails on the undefined names.
- [ ] **Step 3:** Implement the pure functions and the harness functions. The token secret goes only into the
  request bytes; `outs` take device replies only.
- [ ] **Step 4:** `make lab-unit` passes; `go vet -tags lab ./tests/lab/` clean;
  `git grep -n -e 'l59RequestLogin' -- tests/lab` shows it only in the request write and its unit test. Mutation:
  drop the escaping (`TestL59RequestLoginEscapes` red), revert; compare listeners by port only
  (`TestL59NewListeners` red), revert.
- [ ] **Step 5: Commit** `test: L59 REST and XML API cells` with explicit paths.

### Task 4: The outbound-ssh cell

**Files:** Modify `tests/lab/l59_cells.go`, `tests/lab/l59_cells_unit_test.go`, `tests/lab/l59_rpc_test.go`,
`tests/lab/transport_test.go` (split `netconfDialPort`).

**Interfaces:**
- Produces (pure):
  - `type l59ConnInfo struct{ MsgID, Ver, DeviceID string; HostKey, HMAC bool }`
  - `func l59ReadConnInfo(br *bufio.Reader) (l59ConnInfo, error)`: reads `KEY: value` lines until the next bytes
    are `SSH-` (by `Peek`, so the SSH banner stays in the reader); keeps `MSG-ID`, `MSG-VER`, `DEVICE-ID`; for
    `HOST-KEY` and `HMAC` records only that they were present. Errors after 16 lines, or at `SSH-` with no
    `DEVICE-ID`.
  - `func l59OutboundVariants(host string, port int) [][]string`: first
    `set system services outbound-ssh client p49-l59 device-id p49-l59`,
    `... client p49-l59 services netconf`, `... client p49-l59 <host> port <port>`,
    `... client p49-l59 keep-alive retry 3 timeout 15`, `... client p49-l59 reconnect-strategy sticky`; the second
    is the same plus `set system services outbound-ssh routing-instance mgmt_junos`.
- Produces (harness):
  - `func netconfOverConn(nc net.Conn, addr, user, password string) (*netconfConn, string, error)` in
    `transport_test.go`; `netconfDialPort` dials and calls it. Its behavior is unchanged.
  - `func (l *lab) l59Outbound(t *testing.T, ln net.Listener, r l26cRun, wait time.Duration)`: accepts the next
    connection whose remote IP is `l.p.addr` (others closed and counted), reads `l59ReadConnInfo`, runs
    `netconfOverConn` on the buffered conn with the next token, records `outbound-ssh` (`hello`, `login refused`,
    `refused`, `not observed`) and `outbound-ssh: get-configuration` (`l26cRPCCell`). `outs` get
    `DEVICE-ID`, the two booleans and the hello's first 5 lines.

The listener is `net.Listen("tcp", "172.100.100.1:0")` (the lab bridge address port49d already serves on, so the
device has a route from `mgmt_junos`); its port goes into the variant. Variant 1 is committed; if no device
connection arrives in 120 s, variant 2 is tried. Neither connecting is `not observed` with the outbound-ssh trace
(`set system services outbound-ssh traceoptions file p49-l59-ossh flag all`, read with `show log p49-l59-ossh`
through `KeepSource(text, false)`, with the `Drops` counts printed) and `show system connections | match <port>`
as the device's evidence. For `l59ServiceVerdict`, `bg` is true for outbound-ssh only when the device opened a
connection to the listener at all.

- [ ] **Step 1: Write the failing tests:** `TestL59ConnInfo` (three lines then `SSH-2.0-x` leaves `SSH-2.0-x` as
  the reader's next bytes and returns the device id), `TestL59ConnInfoDropsKeyValues` (with `HOST-KEY: ssh-rsa AAAA…`
  and `HMAC: 0123…`, the returned struct's `%+v` holds neither value), `TestL59ConnInfoNoDeviceID`,
  `TestL59ConnInfoTooLong`, `TestL59OutboundVariants`.
- [ ] **Step 2:** `make lab-unit` fails.
- [ ] **Step 3:** Implement; refactor `netconfDialPort` first, then `go test -tags lab ./tests/lab/ -run
  '^TestL59|^TestL26c.*Unit' -count=1` and `go vet -tags lab` clean.
- [ ] **Step 4:** `make lab-unit` passes. Mutation: keep the `HMAC` value in a field (`TestL59ConnInfoDropsKeyValues`
  red), revert.
- [ ] **Step 5: Commit** `test: L59 outbound-ssh cell` with explicit paths.

### Task 5: TestL59RPCServices

**Files:** Modify `tests/lab/l59_rpc_test.go`.

**Interfaces:**
- Consumes: Tasks 1 to 4; `l68Reference`, `projectionRestore`, `l68RestoreDaemon`, `entryTables`, `entryResult`,
  `l.capture`.
- Produces: `func TestL59RPCServices(t *testing.T)`; `var l59Variants = []junosVariant{W, C}` (exact replies from the
  "Cells" table; `jsonEscape` for the deny).

Order per platform: `l.guardClosed(t, "L59")`; `stop := l.capture(t, "L59")`; commit `l68Reference(t)` (defer
`projectionRestore`); defer `l68RestoreDaemon`; `fxp0 := l59Mgmt`. Then per service (REST, `xnm-clear-text`,
`xnm-ssl`, `xnm-ssh`, then `outbound-ssh`): set it up (Task 3 or 4); run the break-glass control; then for C first,
then W, `l.derivedConfigCmd("junos-"+l16Slug("l59 "+svc+" "+v.name), v.attrs, "", "")` and `l.restart`, then the
class's cell inside `l59DeviceDebug(t, svc+" "+v.name, l59Secrets(l), ...)` with `l59ServiceLog` for
`sshd|mgd|rest|xnm|outbound|jsd` in the body; tear the service down before the next one. Tokens: 2 per service,
10 in all.

The note (`entryResult(t, "L59", claim, obs)`): the reference commit, per service the commit result (or the
device's `absent` line), the chosen target and the targets tried with each one's answer, the listener rows, then
`entryTables` for W and C, a verdict table from `l59ServiceVerdict("rpc", bg, ...)` (`bg` is the service's
break-glass control result), each cell's kept device debug and service log,
and `Closable: yes` or `Closable: no (<open cells>)` from `l59Closable`. Any `l59StopReason` fails the test with
`STOP: ...`. A `not observed` C cell fails nothing by itself; the verdict says `not measured`.

- [ ] **Step 1:** Write the test. `go vet -tags lab ./tests/lab/` clean;
  `go test -tags lab ./tests/lab/ -run '^TestL59RPCServices$' -list .` lists it. Do not run it.
- [ ] **Step 2:** `make test && make vet` pass. Report the real output.
- [ ] **Step 3: Commit** `test: TestL59RPCServices` with explicit paths.

### Task 6: TestL59FileReads

**Files:** Create `tests/lab/l59_files_test.go`. Modify `tests/lab/l59_cells.go`,
`tests/lab/l59_cells_unit_test.go`, `tests/lab/junos_entry_test.go` (`scpRead` gains a head), `go.mod`, `go.sum`.

**Interfaces:**
- Produces (pure):
  - `func l59FTPReply(br *bufio.Reader) (code int, text string, err error)`: RFC 959 replies, multi-line
    (`150-` through `150 `) folded into one text.
  - `func l59ParsePASV(text string) (host string, port int, err error)`: `227 Entering Passive Mode
    (10,0,0,15,195,80)` gives `10.0.0.15`, `50000`.
  - `func l59FTPSend(cmd, arg string) string` and `func l59FTPLog(cmd, arg string) string`: the wire line, and the
    line for `outs`, which for `PASS` is `PASS <withheld>`.
  - `func l59StagedCell(n int64, head []byte, err error) string`: `file read` only when head starts
    `P49-L59-READ`; refusal words (`junosL26cRefusal`, plus `550`) are `refused`; else `not observed`.
- Produces (harness):
  - `func scpFetch(c *ssh.Client, path string, head int) (n int64, first []byte, err error)`; `scpRead` calls it
    with `head` 0. `first` is at most `head` bytes and is read only for the staged file: `scpFetch` returns an
    error before opening a session when `head > 0` and path does not start with `/var/tmp/p49-l59-`, through the
    pure `func l59HeadAllowed(path string, head int) bool` (`TestL59HeadAllowed`: `/var/tmp/p49-l59-read.txt` with
    64 is allowed; `/config/juniper.conf.gz` with 64 is refused, and with 0 allowed; `/var/tmp/p49-l59-../x`
    and `/var/tmp/p49-l59` with 64 are refused, since the path must be cleaned and keep the prefix). sftp's and
    ftp's head reads go through the same check.
  - `func (l *lab) l59Files(t *testing.T, r l26cRun, c *ssh.Client)`: on one class SSH connection: scp staged,
    scp `/config/juniper.conf.gz`, sftp staged, sftp `/config/juniper.conf.gz` (`sftp.NewClient(c)`, `Open`, count
    with `io.Copy` into a counter, keep the staged file's first 64 bytes).
  - `func (l *lab) l59FTP(t *testing.T, r l26cRun, target string, user, secret string)`: through the
    break-glass tunnel: greeting, `USER`, `PASS`, `TYPE I`, `PASV` (data dialed through the tunnel to the PASV
    address), `RETR` staged, then `RETR /config/juniper.conf.gz`, `QUIT`.

Setup: commit `set system services ssh sftp-server` and `set system services ftp` with the forwarding knob (defer
delete); stage `/var/tmp/p49-l59-read.txt` holding `P49-L59-READ` with mode 644 over a break-glass shell (as
`stageOpScript` does; defer `rm -f /var/tmp/p49-l59-*`). Harness controls: break-glass reads `/config/juniper.conf.gz`
over scp, sftp and ftp (byte count only). Then C, then W, each with `derivedConfigCmd`/`restart`, one SSH login
(`l.nextLogin` and `dialHostPort`) for scp and sftp and one token for ftp, inside `l59DeviceDebug` with
`l59ServiceLog` for `sshd|sftp|ftpd|scp`. Tokens: 4. Cells per class: `scp staged`, `scp /config`, `sftp staged`,
`sftp /config`, `ftp staged`, `ftp /config`; `outs` hold byte counts and error lines only.

The note (`entryResult(t, "L59-files", ...)`, after `l.guardClosed(t, "L59-files")`): commits, the harness
controls' byte counts, `entryTables`, a verdict table from `l59FileVerdict` per transport, device debug, Closable.

- [ ] **Step 1:** `go get github.com/pkg/sftp@<pinned>` (Ruling 5); `go mod tidy`; confirm with
  `git grep -n -e 'pkg/sftp' -- '*.go'` that only `l59_files_test.go` imports it, and that
  `go list -deps ./cmd/... | grep -e pkg/sftp` prints nothing (no shipped binary links it).
- [ ] **Step 2: Write the failing tests:** `TestL59FTPReply` (single, multi-line, short read errors),
  `TestL59ParsePASV` (the example; a reply with no parentheses errors; a port byte above 255 errors),
  `TestL59FTPNeverEchoesPass` (`l59FTPLog("PASS", "s3cret")` holds no `s3cret`), `TestL59StagedCell` (marker,
  wrong bytes, `550 Permission denied`, EOF).
- [ ] **Step 3:** `make lab-unit` fails; implement; `make lab-unit` passes. Mutations, red then reverted:
  `l59FTPLog` returns the arg; `l59StagedCell` accepts any bytes; `l59HeadAllowed` skips the path clean
  (`TestL59HeadAllowed` red).
- [ ] **Step 4:** Write `TestL59FileReads`. `go vet -tags lab` clean, `-list` shows it, `make test && make vet`
  pass. Do not run it.
- [ ] **Step 5: Commit** `test: TestL59FileReads` with explicit paths (go.mod and go.sum included).

### Task 7: TestL59CLI (NETCONF off, `| save`, pager `s`)

**Files:** Create `tests/lab/l59_cli_test.go`. Modify `tests/lab/l59_cells.go`, `tests/lab/l59_cells_unit_test.go`,
`tests/lab/cli_test.go` (`sshCLI` gains a rows variant), `tests/lab/junos_wire_test.go` (`junosLogin` split).

**Interfaces:**
- Produces (pure):
  - `func l59SaveCell(out string, listed bool) string`: `wrote` when listed; `refused` when not listed and the
    output holds a refusal word; else `not observed`.
  - `func l59PagerCell(out string, listed bool, path string) string`: `no pager` when `junosPagerMark` never
    appeared; `wrote` when listed and the output's `Wrote N lines of output to '<path>'` names exactly path;
    `misfiled` when a `Wrote` line names another file (L68's mangled keys); `refused` on a refusal word after
    `Filename`; else `not observed`.
- Produces (harness):
  - `func (l *lab) sshCLIRows(user, password string, rows int) (*cliConn, error)`; `sshCLI` calls it with 200.
  - `func (l *lab) junosLoginRaw(t *testing.T, name, attrs string, rows int) (*cliConn, junosRun, int64)`:
    `junosLogin` without `junosPrepare`; `junosLogin` calls it with 200 and then prepares, unchanged.
  - `func l59PagerSave(c *cliConn, cmd, path string) (string, string)`: `l68PagerSave`'s sequence without
    `set cli`: send cmd; wait for `---(more` or the prompt; send `s` only on `---(more`; wait for `Filename`;
    send path; wait for `Wrote`, a refusal or `---(more`; send `q`; wait for the prompt.

**NETCONF off** (first, two tokens): before the delete, a break-glass `netconfDialPort(..., "830")` must return a
hello (none is INVALID: the dial path itself is broken, so a failure after the delete would prove nothing). Then
defer `set system services netconf ssh` before `delete system services netconf`; prove off with the same
break-glass dial, which must now fail (a hello makes the cells INVALID); for C then W: `junosLogin` (`set cli` is
not denied to W or C) and `entryXMLMode`; verdict `l59ServiceVerdict("cli", true, ...)`. After the restore, a
break-glass port 830 hello must come back, or the test fails with `the lab's NETCONF did not come back`.

**Save and pager** (four tokens): per class N, Cn, R, Cr, `junosLoginRaw(..., 24)`;
`show cli authorization | no-more` (the raw login skips `junosPrepare`, so at 24 rows the output would page
without the pipe; `TestL59AuthorizationProbePermitted` checks N's allow `^show( .*)?$` matches it, and that R's
deny does not, so R's `view` bit runs it);
`show system uptime | save /var/tmp/p49-l59-pipe-<class>`; then `l59PagerSave(c, "show interfaces extensive",
"/var/tmp/p49-l59-pager-<class>")` (a `view` command long enough to page at 24 rows on both images). Then break-glass
`file list /var/tmp/ | match p49-l59` (names only) decides `listed`, and the files are deleted. Verdicts: N against
Cn, R against Cr, with `l59ServiceVerdict("cli", true, ...)`. `no pager` in the control is `not measured`.

The note: `entryResult(t, "L59-cli", ...)` after `l.guardClosed(t, "L59-cli")`, with device debug per class
(`l59ServiceLog` for `mgd|cli|netconf`).

- [ ] **Step 1: Write the failing tests:** `TestL59SaveCell`, `TestL59PagerCell` (rows: no pager; wrote the
  path; "filename is a later command" with `Wrote 178 lines of output to 'et cli screen-length 0'` is `misfiled`;
  refused after `Filename`), `TestL59AuthorizationProbePermitted` (compiles N's allow and R's deny from the
  class table's literal strings, as `l59Variants` holds them: N's allow matches `show cli authorization | no-more`;
  R's deny does not match it).
- [ ] **Step 2:** `make lab-unit` fails; implement; passes. Mutation: `l59PagerCell` accepts any `Wrote` line
  (red), revert.
- [ ] **Step 3:** Refactor `sshCLI` and `junosLogin`; write `TestL59CLI`. `go vet -tags lab` clean, `-list` shows
  it, `make test && make vet` pass. Do not run it.
- [ ] **Step 4: Commit** `test: TestL59CLI` with explicit paths.

### Task 8: The run (lab, both platforms)

Run on a clean tree at the branch head, with the lab run watchdog armed (stall check every 5 minutes, PID alive;
check the first 5 minutes yourself). Three invocations, one per test, each its own process and token pool:

```bash
make build
D=<run dir>; mkdir -m 700 -p "$D/tmp"
for T in TestL59RPCServices TestL59FileReads TestL59CLI; do
  env TMPDIR="$D/tmp" PORT49_LAB_ETCD_BIN=/mnt/images/etcd-v3.6.15 PORT49_LAB_PLATFORMS=vjunos,vsrx \
    go test -tags lab ./tests/lab/ -run "^${T}\$" -count=1 -v -timeout 120m > "$D/$T.log" 2>&1
done
```

The harness takes `/tmp/port49-lab.lock` itself, so no outer `flock`. Expect about 70 minutes in all: RPC about 35
(five services, a PKI key, up to two 120 s outbound-ssh waits per image), files about 15, CLI about 20 (two NETCONF
commits per image), plus boots. Read logs only through
`grep -v -i 'password\|token\|secret\|eyJ\|payload' | sed -E 's/[A-Za-z0-9_+\/=.-]{24,}/<LONG>/g'`.

- [ ] **Step 1:** Run. Record each test's wall time in minutes, one decimal.
- [ ] **Step 2: Stop conditions.** Stop and report on: any `STOP:` (Ruling 7); NETCONF not restored; INVALID (one
  rerun of a test for a lab cause, such as a device that did not boot; a second INVALID stops the task); a REST
  control that no target reaches on either image (report the listener rows and the tried targets: a harness
  question for the lead, not a device claim). A `not measured` cell is a result: the row stays open for it.
- [ ] **Step 3:** `make evidence` writes the redacted `tests/lab/evidence/L59{,-files,-cli}-juniper_*.pcap`.
  Copy the raw `tests/lab/captures/L59*.pcap` to the main checkout's `tests/lab/captures/` before the worktree is
  removed. Never edit a note by hand.
- [ ] **Step 4: Commit** `test: L59 results notes and redacted captures, vJunos-router and vSRX` with the six
  notes and six pcaps as explicit paths.

### Task 9: Close the row (or record what stays open), the regression entries and the docs

**Files:** `docs/design/2026-08-23-policy-engine-spec.md` (§15 L59), `tests/lab/regress.yaml`,
`tests/lab/cmd/lab-regress/manifest_test.go`, `docs/site/admin/devices/juniper-junos.md` (line 72 box),
`docs/site/admin/platform-sets.md` (line 22 box), `docs/superpowers/plans/README.md` (9b1 and 9g "Carried" L59
items; "Lab, unassigned"), and what `make docs` regenerates (`docs/site/reference/lab-register.md`). Check
`git grep -n -e L59 -- docs/site deploy` again for any other citation.

- [ ] **Step 1:** Add three entries after the L93 entry in `tests/lab/regress.yaml` (the last one added):

```yaml
  - id: L59
    measured_minutes: <TestL59RPCServices wall time, one decimal>
    run: '^TestL59RPCServices$'
    platforms: vjunos,vsrx
    rows: [L59]
    env: {PORT49_LAB_REMEASURE: L59}
    timeout_minutes: 120
    notes: [tests/lab/results/L59-juniper_vjunos-router.md, tests/lab/results/L59-juniper_vsrx.md]
  - id: L59-files
    measured_minutes: <TestL59FileReads wall time>
    run: '^TestL59FileReads$'
    platforms: vjunos,vsrx
    rows: [L59]
    env: {PORT49_LAB_REMEASURE: L59-files}
    timeout_minutes: 120
    notes: [tests/lab/results/L59-files-juniper_vjunos-router.md, tests/lab/results/L59-files-juniper_vsrx.md]
  - id: L59-cli
    measured_minutes: <TestL59CLI wall time>
    run: '^TestL59CLI$'
    platforms: vjunos,vsrx
    rows: [L59]
    env: {PORT49_LAB_REMEASURE: L59-cli}
    timeout_minutes: 120
    notes: [tests/lab/results/L59-cli-juniper_vjunos-router.md, tests/lab/results/L59-cli-juniper_vsrx.md]
```

- [ ] **Step 2:** In `TestMeasuredMinutesKeepTheirDecimals`, raise the pin from 845.5 by the three entries'
  minutes (both bounds ±0.05) and extend the comment: `L59 (<a>, <b>, <c>) makes it <total>.`
- [ ] **Step 3:** If every cell is measured on both images (each note says `Closable: yes`), set L59's Status to
  exactly `closed — measured <date>; tests/lab/results/L59-juniper_vjunos-router.md, L59-juniper_vsrx.md,
  L59-files-juniper_vjunos-router.md, L59-files-juniper_vsrx.md, L59-cli-juniper_vjunos-router.md,
  L59-cli-juniper_vsrx.md` followed by each cell's verdict per image. Otherwise keep `open`, add the notes and the
  measured cells to the Status, and name each open cell with its device evidence. Commit as
  `docs: close lab register entries L59` only when it closes; else `docs: record L59 measurements`.
- [ ] **Step 4:** Docs, short, for an operator, citing the notes. In both boxes replace the L59 sentence with what
  was measured, for example: "Under set 1.2.0's reply, REST <verdict>, the XML API <verdict>, `outbound-ssh`
  <verdict>; a readonly or operator could not read `/config` over scp, sftp or ftp (the class bits refuse the
  file)". A readonly that wrote a file with `| save` or the pager says so plainly; until both pager and save cells
  close, no doc says a readonly cannot write files. Where the row closes, the box becomes a measured note; where
  cells stay open, it keeps "unknown" for those cells only. Any doc a result contradicts is fixed and the commit
  says so (CLAUDE.md rule 4).
- [ ] **Step 5:** `make docs`; `make test && make vet`; `go test ./tests/lab/cmd/lab-regress/`
  (`TestEveryClosedRowIsRunOrExcluded`, `TestEveryManifestPatternMatchesATest`,
  `TestMeasuredMinutesKeepTheirDecimals`). Report the real output.
- [ ] **Step 6: Commit** with explicit paths: the spec, `regress.yaml`, `manifest_test.go`, the two docs pages,
  the regenerated `lab-register.md`, the plans README.
