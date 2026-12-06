# `check-config` Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or
> superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** `port49d check-config` and `port49-broker check-config` run every offline check a start makes, through the
start's own functions, and print the start's refusal lines without reading a secret, waiting for etcd or binding a
port.

**Architecture:** The fence, `keyfile`, `secretref` and the accounting spool each gain a check beside their read,
and the read calls the check on the same descriptor. `config.LoadWith` takes the resolver, so a checking resolver
turns every secret read in `config.load` into a stat. `preflight` in `internal/port49d` holds the policy compile,
the device keys, the broker's TLS pair and anchors and the RFC 9887 listener's files. `runOnce` and `runBroker` take
those only from its return, and both now run it before the store wait (ruling 1). `check-config` calls the same
`preflight` in check mode, which collects every fault of the last stage.

**Tech Stack:** Go 1.26, the standard library, `golang.org/x/sys` only where already used.

**Spec:** `docs/design/2026-12-05-check-config-proposal.md` (accepted 2026-12-05; its Status line and §7 are the
rulings, binding). Spec §5.7 (reason codes, unchanged), §13 decision 53 (secret references), the host-local
authority paragraph of §2.

## Global Constraints

- Go 1.26+, module `github.com/blanketfish/port49`, `gofmt` and `go vet` clean, no cgo. `make check-darwin` still
  builds: every new exported function in `fence` gets a `fence_other.go` twin that refuses, as `ReadSecret`'s does.
- **Ruling 1:** the policy and the device keys load before `openStores` (port49d) and `openBroker` (port49-broker).
- **Ruling 2:** at euid 0 `check-config` refuses, prints the `sudo -u <user>` line and exits 1; `--as-root` runs it.
- **Ruling 3:** no secret's contents are read. A file secret is opened, fstatted and closed. A mismatched cert/key
  pair passes the check and fails the start; that gap is documented, never closed by reading the key.
- **Ruling 4:** each `env:` reference is one "not checked" line naming the key that holds it (`encryption.current.secret_ref (id "v1")`,
  `keys.k version 1 secret_ref`), never the variable, and nothing looks it up.
- Exit codes: 0 no refusal, 1 any refusal (root included), 2 usage. "Not checked" lines never change the code.
- Output, on stdout, in this order: each refusal as the start prints it (`port49d: <err>` or `port49-broker: <err>`),
  then each "not checked" line, then the total. Usage and the root refusal go to stderr.
- Exact copy, used by code and tests alike:
  - total: `<bin> check-config: <n> refusal(s), <m> not checked; a start would fail` when n > 0, and
    `<bin> check-config: 0 refusals, <m> not checked; the offline checks pass` when n = 0. `refusal` for n = 1,
    `refusals` otherwise.
  - `<bin> check-config: not checked (an env: reference, read from the unit's environment, not this shell's): <at>`
  - `port49d check-config: not checked (needs etcd): version floor, role grants (port49d store-roles), marks, restore floor, judged bundle`
  - `port49-broker check-config: not checked (needs etcd): version floor, role grants (port49d store-roles), marks, witness, issuer record`
  - `<bin> check-config: not checked (needs a bind): metrics_listen <a>[, listen <a>][, tls_listener.listen <a>][, broker.listen <a>]`
  - `<bin> check-config: not checked (needs the inventory service): a fetch and the mirror_dir copy` and, with no
    persisted copy, `<bin> check-config: not checked (needs the inventory service): the policy against the service's inventory; state_dir holds no copy`
  - `<bin> check-config: not checked (reads the CA's private key): the issuing CA; the start says its state and never refuses on it`
  - root: `<bin> check-config: this runs as root, and each file's owner and group are judged by who runs the check, so every line would be wrong; run it as the service's user, e.g. sudo -u <bin> <bin> check-config --config <path>, or pass --as-root for a <bin> that runs as root`
    (`<bin>` is the unit's user too: `port49d`, `port49-broker`, as `deploy/systemd/*.service` set them).
- No reason code and no decision-log record: `check-config` writes operator lines to stdout, as `keys-diagnose`
  does, and spec §5.7 is untouched. No metric.
- No secret, token or env variable name in any output or error. No personal path in any file.
- Tests run under `nice -n 19`, with `TMPDIR` a 0700 directory with a short path under `$HOME/.cache`
  (`mkdir -m 0700 -p $HOME/.cache/p49t && export TMPDIR=$HOME/.cache/p49t`). Never `-tags lab`. Never
  `make systemd-smoke` on a developer host (it has a real TPM; CI runs it).
- Every recursive grep excludes `realm.json`, `*.env`, `*-key.pem`, `*.keytab`. grep is ugrep: `-e PATTERN`, never
  `--` before a pattern.
- Commits: Conventional Commits, one per task's commit step, ending with `Co-Authored-By: Claude <model name> <noreply@anthropic.com>`
  and nothing else.

## Review Focus

1. **A 33- or 34-byte encryption key file that is not 32 bytes plus a newline.** The check passes sizes 32, 33 and 34
   (`trimOneNewline` drops LF or CRLF), and the start refuses it. The check's "got N" is the file's size, which is
   one or two more than the start's for a file that ends in a newline. Task 7 pins both as known gaps beside the
   mismatched pair; the docs list them.
2. **check-config run while port49d serves.** port49d holds the revocations lock for life. The check must read the
   file without the lock, write no marker beside it, and return at once. Task 6 tests it with the lock held.
3. **A tree whose every secret is `env:`.** It prints 0 refusals. The total line carries the not-checked count so a
   reader does not take "0 refusals" for "all checked". Task 6 tests the count.
4. **A Kubernetes Secret volume (`name -> ..data/name`, `root:<fsGroup> 0440`).** `CheckSecret` must follow links and
   accept the group read exactly as `ReadSecret` does. Task 1 runs the existing link and group fixtures through both.
5. **A key file deleted while etcd is down.** Before this plan a run after a store gone waited for etcd with no
   deadline and only then named the key. Now the run names the key every 5 s and never waits on the store until the
   key is back. Task 5 tests the again-run.

---

## File map

| File | Change |
|---|---|
| `internal/fence/fence_linux.go` | `openSecret`, `openIn`, `openChecked` hold the checks on an open descriptor; `CheckSecret`; `BeforeSecretRead` seam |
| `internal/fence/fence_other.go` | `CheckSecret` refuses off Linux |
| `internal/fence/seams_test.go` | the seam regex names `BeforeSecretRead` |
| `internal/keyfile/keyfile.go` | `CheckSecret`, `CheckX509KeyPair` |
| `internal/daemon/acct/spool.go` | `CheckSpool` |
| `internal/inventory/client.go` | `CheckClient`; `newClient` shares its URL and CA steps |
| `internal/directory/conn.go` | `CheckCredentials` |
| `internal/secretref/secretref.go` | `NewChecking`, `Checking`, `Check`, `CheckText`, `Unchecked` |
| `internal/config/config.go` | `LoadWith`; `resolveInto` returns a size; the 32-byte rule as a size rule in check mode; `Config.CheckSecret` |
| `internal/port49d/livekeys.go` | `versions` walker shared by `build` and the new `check` |
| `internal/port49d/tlslistener.go` | `readTLSFiles`; `tlsListenerFrom` |
| `internal/port49d/preflight.go` (new) | `startInputs`, `brokerFiles`, `readBrokerFiles`, `preflight` |
| `internal/port49d/main.go` | `runOnce` on `preflight`; `buildBrokerFrom` replaces `buildBroker*` |
| `internal/port49d/brokerd.go` | `runBroker` on `preflight`; `check-config` in `brokerSubcommands` |
| `internal/port49d/checkconfig.go` (new) | `checkConfigCmd`, `checkConfig` |
| `internal/port49d/buildbroker_test.go` (new) | the old `buildBroker`, `buildBrokerAnchor` as test helpers |
| docs, spec, `tests/ci/docs_content_26_test.go` | Task 8 |

---

### Task 1: The fence's secret check

**Files:**
- Modify: `internal/fence/fence_linux.go:144-226` (`ReadSecret`), `:316-335` (`readIn`), `:337-368` (`readChecked`)
- Modify: `internal/fence/fence_other.go`
- Modify: `internal/fence/seams_test.go:16`
- Test: `internal/fence/check_linux_test.go` (new)

**Interfaces:**
- Produces:
  - `func CheckSecret(path, within string, max int64) (int64, error)`: `ReadSecret`'s every refusal, word for word,
    and the file's size; reads no byte. A size over `max` is refused with `readChecked`'s size `Refusal`.
  - `var BeforeSecretRead = func(path string) {}`: called by `ReadSecret` after the checks and before the first
    byte is read, with the resolved target. A test seam: no production code assigns it.
  - unexported `openSecret(path, within string, max int64) (*os.File, fs.FileInfo, error)`: everything
    `ReadSecret` does today up to and including the `check` closure and the size test on `fi.Size()`, on one
    descriptor, returned open. `ReadSecret` = `openSecret` + `BeforeSecretRead` + the bounded read; `CheckSecret` =
    `openSecret` + close + `fi.Size()`.
  - The same split for `Read` and `ReadNoLink`: `openIn(dir, base, max, what) (*os.File, error)` and
    `openChecked(f, target, max, what, check) (fs.FileInfo, error)`, which `readChecked` becomes a thin read over.
    No new exported read check (nothing offline needs one: the files `Read` fences are public and read).

- [ ] **Step 1: Write the failing tests** in `check_linux_test.go`:

```go
// Every refusal ReadSecret makes, CheckSecret makes in the same words, and a file both accept gives
// CheckSecret its size. The fixtures are the ones fence_linux_test.go and acl_linux_test.go already build
// (missing file, mode 0644, a group this process is not in, a link out of within, a FIFO, over max, the
// ..data link chain of a Secret volume at 0440 with our gid).
func TestCheckSecretRefusesWhatReadSecretRefusesInItsWords(t *testing.T) {
	for name, mk := range secretFixtures(t) { // a table helper built from the existing fixtures
		path, within := mk(t)
		raw, rerr := ReadSecret(path, within, 64)
		n, cerr := CheckSecret(path, within, 64)
		if fmt.Sprint(rerr) != fmt.Sprint(cerr) {
			t.Errorf("%s: ReadSecret %v, CheckSecret %v", name, rerr, cerr)
		}
		if rerr == nil && n != int64(len(raw)) {
			t.Errorf("%s: size %d, read %d bytes", name, n, len(raw))
		}
	}
}

// CheckSecret never reaches the read: BeforeSecretRead is not called, and the file's atime is not the point.
func TestCheckSecretReadsNoByte(t *testing.T) {
	path, within := goodSecret(t) // 0600, ours
	called := false
	defer func(f func(string)) { BeforeSecretRead = f }(BeforeSecretRead)
	BeforeSecretRead = func(string) { called = true }
	if _, err := CheckSecret(path, within, 64); err != nil || called {
		t.Fatalf("err %v, read hook called %v", err, called)
	}
	if _, err := ReadSecret(path, within, 64); err != nil || !called {
		t.Fatalf("ReadSecret: err %v, read hook called %v", err, called)
	}
}
```

  In `seams_test.go`, the regex becomes `` `\bfence\.(FileOwner|FileGroup|ReadOnlyFS|Geteuid|AfterResolve|BeforeSecretRead)\s*=[^=]` ``.
  In `fence_other_test.go`, add `CheckSecret` to `TestReadRefusesOffLinux` with the same "on Linux only" assertion.

- [ ] **Step 2: Run to verify they fail**

Run: `nice -n 19 go test ./internal/fence/ -run '^TestCheckSecret' -count=1`
Expected: FAIL, `undefined: CheckSecret`.

- [ ] **Step 3: Implement** the split above. The size refusal on `fi.Size() > max` reuses `readChecked`'s
  `Refusal` text exactly, so a file over the bound is refused before the read in both paths. `ReadSecret` keeps its
  doc comment; `CheckSecret`'s says it is `ReadSecret` with no read. `fence_other.go`:
  `func CheckSecret(path, _ string, _ int64) (int64, error) { _, err := Read(path, 0, "secret file"); return 0, err }`.

- [ ] **Step 4: Run the package**

Run: `nice -n 19 go test ./internal/fence/ -count=1 && GOOS=darwin go vet ./internal/fence/`
Expected: PASS, and vet prints nothing.

- [ ] **Step 5: Commit**

```bash
git add internal/fence/
git commit -m "feat(fence): CheckSecret, ReadSecret's checks without the read"
```

---

### Task 2: The checks beside the other secret reads

**Files:**
- Modify: `internal/keyfile/keyfile.go`, `internal/daemon/acct/spool.go:199-235`, `internal/inventory/client.go:91-115`,
  `internal/directory/conn.go:50-113`
- Test: `internal/keyfile/check_test.go`, `internal/daemon/acct/check_test.go`, `internal/inventory/check_test.go`,
  `internal/directory/check_test.go` (all new)

**Interfaces:**
- Consumes: `fence.CheckSecret` (Task 1).
- Produces:
  - `func keyfile.CheckSecret(path string) (int64, error)`: `keyfile.ReadSecret`'s steps (absolute path, `within`
    its directory, one retry on `fs.ErrNotExist`, `"keyfile: %w"`) over `fence.CheckSecret`.
  - `func keyfile.CheckX509KeyPair(certFile, keyFile string) error`: `readCert(certFile)` (public, read), then
    `CheckSecret(keyFile)`; each error exactly as `LoadX509KeyPair` returns it. Does not test that the pair matches
    (ruling 3).
  - `func acct.CheckSpool(path string) error`: what `probeWritable` refuses, without creating anything: `unix.Access`
    on `path` with `W_OK` when it exists, else on its directory with `W_OK|X_OK`; the errno is returned as
    `fmt.Errorf("acct: cannot write the accounting spool at %s: %w", path, &fs.PathError{Op: "open", Path: path, Err: errno})`,
    which is `probeWritable`'s line for the same fault.
  - `func inventory.CheckClient(rawURL, caFile, certFile, keyFile string) error`: `newClient`'s URL and CA checks
    (moved into an unexported `checkClientInputs(rawURL, caFile string) (*url.URL, error)` that `newClient` calls),
    then `keyfile.CheckX509KeyPair`, wrapped `"tls_cert_file %s, tls_key_file %s: %w"`, all through `clean`.
  - `func directory.CheckCredentials(b Bind, check func(ref string) error) error`: per mechanism, the refusals
    `LoadCredentials` makes before it uses a secret's bytes, in its words: `external` → `keyfile.CheckX509KeyPair`;
    `gssapi` → `keyfile.CheckSecret(b.KeytabFile)`, `readKRB5Conf`, `krbconfig.NewFromString`, the principal's shape
    (the keytab's contents and enctypes are not checked); `simple` → `check(b.PasswordRef)`; else the
    `mechanism %q` refusal.

- [ ] **Step 1: Write the failing tests.** One per package, each a parity table: for every file fault the existing
  tests of that package build (missing file, a mode the fence refuses, a FIFO), the check's error string equals the
  load's. Plus:

```go
// keyfile: a pair whose key does not match its certificate passes the check (ruling 3: the key is not read).
func TestCheckX509KeyPairDoesNotMatchThePair(t *testing.T) {
	cert, _ := writePair(t)
	_, otherKey := writePair(t)
	if err := CheckX509KeyPair(cert, otherKey); err != nil {
		t.Fatalf("a mismatched pair is the start's to refuse: %v", err)
	}
	if _, err := LoadX509KeyPair(cert, otherKey); err == nil {
		t.Fatal("the start loads a mismatched pair")
	}
}

// acct: a missing directory, and one we cannot write, give probeWritable's line; nothing is created.
func TestCheckSpoolSaysWhatNewSpoolSaysAndCreatesNothing(t *testing.T) {
	for _, path := range []string{filepath.Join(t.TempDir(), "gone", "acct.jsonl"), readOnlyDirSpool(t)} {
		_, nerr := NewSpool(1, path, nopSink{}, testMetrics())
		cerr := CheckSpool(path)
		if nerr == nil || fmt.Sprint(nerr) != fmt.Sprint(cerr) {
			t.Errorf("%s: NewSpool %v, CheckSpool %v", path, nerr, cerr)
		}
	}
	ok := filepath.Join(t.TempDir(), "acct.jsonl")
	if err := CheckSpool(ok); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(ok); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("CheckSpool created %s", ok)
	}
}
```

  `readOnlyDirSpool` makes a 0500 directory and skips when euid is 0 (root writes anyway). For `directory`,
  `TestCheckCredentialsSaysWhatLoadCredentialsSays` covers `external` with a missing key, `gssapi` with a missing
  keytab and a missing `krb5_conf`, and `simple` with a `check` that returns an error, which comes back unchanged.

- [ ] **Step 2: Run to verify they fail**

Run: `nice -n 19 go test ./internal/keyfile/ ./internal/daemon/acct/ ./internal/inventory/ ./internal/directory/ -run 'Check' -count=1`
Expected: FAIL, undefined functions.

- [ ] **Step 3: Implement** the five functions as the Interfaces block gives them.

- [ ] **Step 4: Run the four packages**

Run: `nice -n 19 go test ./internal/keyfile/ ./internal/daemon/acct/ ./internal/inventory/ ./internal/directory/ -count=1`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add internal/keyfile/ internal/daemon/acct/ internal/inventory/ internal/directory/
git commit -m "feat: checks beside the key pair, keytab, spool and inventory client loads"
```

---

### Task 3: The checking resolver and `config.LoadWith`

**Files:**
- Modify: `internal/secretref/secretref.go:107-160`
- Modify: `internal/config/config.go:791-829` (`Load`, `LoadBroker`, `load`), `:1015-1029` (the encryption loop),
  `:1201-1215` (`resolveKeys`), `:2223-2244` (`resolveInto`, `ResolveSecret`)
- Test: `internal/secretref/check_test.go`, `internal/config/check_test.go` (new)

**Interfaces:**
- Consumes: `fence.CheckSecret` (Task 1).
- Produces (secretref):
  - `func NewChecking() *Resolver`: a resolver whose `lookupEnv` and `readFile` are nil, `checkFile` is
    `fence.CheckSecret`, and `checking` is true.
  - `func (r *Resolver) Checking() bool`
  - `func (r *Resolver) Check(at string, ref Ref, within string) (int64, error)`: for `file:`, `within` as `Resolve`
    defaults it, `checkFile`'s error wrapped `"%s: %w"` with `ref` as `Resolve` wraps it, and size 0 refused with
    `Resolve`'s `"%s: the secret is empty"`; returns the size. For `env:`, records `at` (once, in first-seen order)
    and returns `-1, nil`; nothing is looked up (ruling 4).
  - `func (r *Resolver) CheckText(at, text string) (Ref, int64, error)`: `ResolveText`'s shape and error prefixes,
    over `Check`.
  - `func (r *Resolver) Unchecked() []string`: the `at` keys recorded, a copy.
  - `Resolve` on a checking resolver returns `errors.New("secretref: a checking resolver reads no secret")` and calls
    neither field. The recording is guarded by a mutex (liveKeys may call it under its own lock; no other lock is
    taken inside).
- Produces (config):
  - `func LoadWith(path string, role Role, res *secretref.Resolver) (Config, error)`; `Load` and `LoadBroker` become
    `LoadWith(path, RoleDaemon, secretref.New())` and `LoadWith(path, RoleBroker, secretref.New())`. `c.Secrets` is `res`.
  - `func (c *Config) resolveInto(at, text string) (int64, error)`: with a resolving resolver, as today, returning
    the secret's length; with a checking one, `CheckText` and the size (`-1` for `env:`), storing nothing.
  - The encryption loop: with a checking resolver and size ≥ 0, a size other than 32, 33 or 34 is refused with the
    start's format string and `got <size>`; an `env:` key skips the size rule. With a resolving one, unchanged.
  - `func (c Config) CheckSecret(at, text string) error`: `CheckText` through `c.Secrets` (a nil resolver gets
    `secretref.NewChecking()`); for `directory.CheckCredentials`.

- [ ] **Step 1: Write the failing tests**

```go
// secretref: a checking resolver gives Resolve's errors for every file fault, looks up no variable, and reads
// no file. readFile and lookupEnv are left nil on purpose: a call panics the test.
func TestACheckingResolverReadsNothing(t *testing.T) {
	r := NewChecking()
	dir := t.TempDir()
	missing := Ref{Scheme: SchemeFile, Name: filepath.Join(dir, "gone")}
	_, rerr := New().Resolve(missing, "")
	if _, cerr := r.Check("encryption.current.secret_ref (id \"v1\")", missing, ""); fmt.Sprint(rerr) != fmt.Sprint(cerr) {
		t.Fatalf("Resolve %v, Check %v", rerr, cerr)
	}
	empty := writeSecret(t, dir, "empty", "") // 0600
	if _, err := r.Check("k", Ref{Scheme: SchemeFile, Name: empty}, ""); err == nil || !strings.Contains(err.Error(), "the secret is empty") {
		t.Fatal(err)
	}
	n, err := r.Check("keys.k version 1 secret_ref", Ref{Scheme: SchemeEnv, Name: "PORT49_KEY_X"}, "")
	if n != -1 || err != nil {
		t.Fatalf("env: %d %v", n, err)
	}
	if got := r.Unchecked(); !slices.Equal(got, []string{"keys.k version 1 secret_ref"}) {
		t.Fatalf("Unchecked %q", got)
	}
	if _, err := r.Resolve(missing, ""); err == nil {
		t.Fatal("a checking resolver resolved")
	}
}
```

```go
// config: LoadWith on a checking resolver refuses what Load refuses, in Load's words, for a missing encryption
// key file and a 16-byte one with no newline; passes 32, 33 and 34 bytes; and a 33-byte key with no newline
// passes the check and fails Load (Review Focus 1).
func TestLoadWithACheckingResolverHoldsTheKeySizeRule(t *testing.T) {
	for _, c := range []struct {
		body      string
		loadFails bool
		checkOK   bool
	}{
		{strings.Repeat("a", 16), true, false},
		{strings.Repeat("a", 32), false, true},
		{strings.Repeat("a", 32) + "\n", false, true},
		{strings.Repeat("a", 32) + "\r\n", false, true},
		{strings.Repeat("a", 33), true, true}, // the known gap
	} {
		path := configWithFileKey(t, c.body) // an existing minimal port49d.yaml with encryption.current a file: ref
		_, lerr := Load(path)
		_, cerr := LoadWith(path, RoleDaemon, secretref.NewChecking())
		if (lerr != nil) != c.loadFails || (cerr == nil) != c.checkOK {
			t.Errorf("%d bytes: Load %v, check %v", len(c.body), lerr, cerr)
		}
		if lerr != nil && cerr != nil && lerr.Error() != cerr.Error() {
			t.Errorf("%d bytes: Load says %q, the check %q", len(c.body), lerr, cerr)
		}
	}
}
```

  Add a missing-file row and an `env:` row (`T_ENC_UNSET` unset: `Load` refuses, `LoadWith` passes and
  `cfg.Secrets.Unchecked()` holds `encryption.current.secret_ref (id "v1")`).

- [ ] **Step 2: Run to verify they fail**

Run: `nice -n 19 go test ./internal/secretref/ ./internal/config/ -run 'Checking|LoadWith' -count=1`
Expected: FAIL, undefined.

- [ ] **Step 3: Implement** as the Interfaces block gives it.

- [ ] **Step 4: Run both packages, and the binaries that call `config.Load`**

Run: `nice -n 19 go test ./internal/secretref/... ./internal/config/ -count=1 && go build ./...`
Expected: PASS, and the build succeeds.

- [ ] **Step 5: Commit**

```bash
git add internal/secretref/ internal/config/
git commit -m "feat(config): LoadWith a checking resolver, the key size rule by stat"
```

---

### Task 4: Device keys and the RFC 9887 files in check mode

**Files:**
- Modify: `internal/port49d/livekeys.go:66-115` (`build`)
- Modify: `internal/port49d/tlslistener.go:263-300` (`read`), `:532-590` (`tlsListenerOf`)
- Test: `internal/port49d/livekeys_check_test.go` (new); `internal/port49d/tlslistener_test.go` (the three
  `tlsListenerOf` calls keep compiling through a test helper)

**Interfaces:**
- Consumes: `secretref.Resolver.Check` (Task 3), `keyfile.CheckSecret` (Task 2).
- Produces:
  - `func (k *liveKeys) versions(pol *policy.Policy, all bool, visit func(at, text string, r secretref.Ref) error) (map[string]map[int]string, []error)`:
    `build`'s loop, in its order: parse, the allowance refusal, the "held since it started" refusal, then `visit` for
    each reference not held and not seen in this walk. `all == false` returns at the first error.
  - `build` is `versions(pol, false, …)` with a `visit` that resolves into `fresh` and wraps a read error in
    `keyUnreadError` as today; its errors and their texts are unchanged.
  - `func (k *liveKeys) check(pol *policy.Policy) []error`: `versions(pol, true, …)` whose `visit` is
    `k.res.Check(at, r, k.allow.FileDir)` wrapped `fmt.Errorf("%s %w", at, err)`. Holds and puts nothing.
  - `func readTLSFiles(tc config.TLSListenerConfig, check bool) (tlsFiles, [32]byte, error)`: `read`'s body; with
    `check`, the key is `keyfile.CheckSecret` and `files.key` stays nil. `(*tlsListener).read` is
    `readTLSFiles(l.cfg, false)`.
  - `func tlsListenerFrom(cfg config.Config, files tlsFiles, sum [32]byte, m *metrics.Metrics, say func(string, ...any), devices func() []admission.Device) (*tlsListener, *certstatus.Checker, error)`:
    `tlsListenerOf` without its `read`. `tlsListenerOf` moves to `tlslistener_test.go` as a helper that reads, then
    calls `tlsListenerFrom`.

- [ ] **Step 1: Write the failing tests**

```go
// check refuses what build refuses, in build's words, and every fault, not the first: a reference outside
// key_secret_refs, a missing file, a world-readable one, and an env: one, which is recorded, not refused.
func TestCheckRefusesEveryKeyFaultInBuildsWords(t *testing.T) {
	dir := safeDir(t)
	allow := secretref.Allowance{EnvPrefix: "PORT49_KEY_", FileDir: dir}
	worldReadable := writeMode(t, dir, "wide", "s3cret", 0o644)
	pol := keyedPolicy(t, "keys:\n"+
		"  a:\n    current: {version: 1, secret_ref: file:/etc/elsewhere}\n"+
		"  b:\n    current: {version: 1, secret_ref: file:"+filepath.Join(dir, "gone")+"}\n"+
		"  c:\n    current: {version: 1, secret_ref: file:"+worldReadable+"}\n"+
		"  d:\n    current: {version: 1, secret_ref: env:PORT49_KEY_D}\n")
	res := secretref.NewChecking()
	errs := newLiveKeys(res, allow).check(pol)
	if len(errs) != 3 {
		t.Fatalf("want 3 refusals, got %d: %v", len(errs), errs)
	}
	for i, ref := range []string{"a", "b", "c"} {
		one := keyedPolicy(t, "keys:\n  "+ref+":\n    current: "+currentOf(pol, ref)+"\n")
		_, berr := newLiveKeys(secretref.New(), allow).build(one)
		if berr == nil || berr.Error() != errs[i].Error() {
			t.Errorf("%s: build %v, check %v", ref, berr, errs[i])
		}
	}
	if got := res.Unchecked(); !slices.Equal(got, []string{"keys.d version 1 secret_ref"}) {
		t.Fatalf("Unchecked %q", got)
	}
}

// The reload path is build, so a reload still refuses a missing key file with the start's line.
func TestAReloadRefusesAMissingKeyFileInTheStartsWords(t *testing.T) { /* reload_test.go's rig, a policy edit that
	adds version 2 with a missing file: ref; the refusal line the reloader says contains build's error text */ }

// In check mode the key file is stat'ed, never read; the certificate and the CA are read as at a start.
func TestReadTLSFilesInCheckModeReadsNoKey(t *testing.T) {
	p := writeDevicePKI(t)
	tc := config.TLSListenerConfig{CertFile: p.certFile, KeyFile: p.keyFile, ClientCAFile: p.caFile}
	defer func(f func(string)) { fence.BeforeSecretRead = f }(fence.BeforeSecretRead)
	fence.BeforeSecretRead = func(path string) { t.Errorf("read %s", path) }
	f, _, err := readTLSFiles(tc, true)
	if err != nil || f.key != nil || f.cert == nil || f.ca == nil {
		t.Fatalf("%v", err)
	}
	os.Remove(p.keyFile)
	_, _, cerr := readTLSFiles(tc, true)
	fence.BeforeSecretRead = func(string) {}
	_, _, rerr := readTLSFiles(tc, false)
	if cerr == nil || cerr.Error() != rerr.Error() {
		t.Fatalf("check %v, read %v", cerr, rerr)
	}
}
```

  The third test goes in a `_linux_test.go` file (it assigns a fence seam).

- [ ] **Step 2: Run to verify they fail**

Run: `nice -n 19 go test ./internal/port49d/ -run '^(TestCheckRefusesEveryKeyFaultInBuildsWords|TestAReloadRefusesAMissingKeyFileInTheStartsWords|TestReadTLSFilesInCheckModeReadsNoKey)$' -count=1`
Expected: FAIL, undefined.

- [ ] **Step 3: Implement** as the Interfaces block gives it.

- [ ] **Step 4: Run the key and TLS tests, then the package**

Run: `nice -n 19 go test ./internal/port49d/ -run 'LiveKeys|Keys|TLS|Tls|Reload' -count=1`, then
`nice -n 19 go test ./internal/port49d/ -count=1 -timeout 30m`
Expected: PASS both.

- [ ] **Step 5: Commit**

```bash
git add internal/port49d/livekeys.go internal/port49d/tlslistener.go internal/port49d/*_test.go
git commit -m "refactor(port49d): device keys and the RFC 9887 files have a check mode"
```

---

### Task 5: `preflight`, and the keys before the store

**Files:**
- Create: `internal/port49d/preflight.go`
- Modify: `internal/port49d/main.go:282-460` (`buildBroker*`), `:851-1290` (`runOnce`)
- Modify: `internal/port49d/brokerd.go:451-600` (`runBroker`)
- Create: `internal/port49d/buildbroker_test.go`
- Test: `internal/port49d/preflight_test.go` (new)

**Interfaces:**
- Consumes: `liveKeys.check`, `readTLSFiles`, `tlsListenerFrom` (Task 4); `keyfile.CheckX509KeyPair` (Task 2).
- Produces:

```go
// startInputs is what a start reads before any store (check-config proposal §5): the only place runOnce and
// runBroker take the policy, the device keys, the broker's TLS material and the RFC 9887 files from.
type startInputs struct {
	pol      *policy.Policy // nil with neither broker: nor policy:
	keys     *liveKeys      // nil for port49-broker and with no policy
	keyBuild keyBuild       // keys' first build; the caller puts it
	broker   *brokerFiles   // nil with no broker: block
	tls      *tlsRead       // nil with no tls_listener
}

type tlsRead struct {
	files tlsFiles
	sum   [32]byte
}

// brokerFiles is the broker's server pair and trust anchors. In check mode cert is zero.
type brokerFiles struct {
	cert     tls.Certificate
	human    namedAnchor  // its cert nil for a broker with no x509 verifier
	workload *namedAnchor // nil without broker.identity.machines[].trust_anchor_file
}

// readBrokerFiles is buildBrokerAnchorWith's TLS and anchor reads, its refusals and their wraps moved here
// verbatim; with check, the pair is keyfile.CheckX509KeyPair and broker.ReadAnchor, wrapped as
// broker.LoadTLSAnchor wraps them. Every fault in check mode, the first otherwise.
func readBrokerFiles(cfg config.Config, check bool) (*brokerFiles, []error)

// preflight compiles the policy against cfg.Inventory (loadPolicy), then reads the broker's files, builds the
// device keys and reads the RFC 9887 files, in that order. In a start it returns at the first fault and says
// what loadPolicy's callers said (sayPolicy, sayFailClosed, keyset.Notices); with check (cfg.Secrets a checking
// resolver) it says nothing, stops after a policy fault, and returns every fault of the rest, with trustOf
// run on the RFC 9887 CA files too. A device-key fault is wrapped "<policyKey> <file>: %w", as runOnce wraps
// it today.
func preflight(cfg config.Config, inventoryFrom string, check bool, m *metrics.Metrics) (startInputs, []error)

// buildBrokerFrom is buildBrokerAnchorWith on in: it reads no policy and no TLS file.
func buildBrokerFrom(cfg config.Config, in startInputs, st store.Store, minter *token.Minter,
	log decision.Emitter, m *metrics.Metrics, loaded *loadedIssuer) (*http.Server, *broker.Broker, []namedAnchor, error)
```

- `buildBroker`, `buildBrokerAnchor` and `buildBrokerAnchorWith` leave production code. `buildbroker_test.go`
  keeps `buildBroker` and `buildBrokerAnchor` with their signatures for the 36 test call sites: each runs
  `loadPolicy`, `sayPolicy`, `sayFailClosed` and `readBrokerFiles(cfg, false)`, then `buildBrokerFrom`.
- The start order after this task (port49d): `config.Load` → inventory file → `announce` → metrics bind → cold start
  (inventory.service) → **`preflight`** → `EncryptionKeys` → `openStores` → spool → `buildBrokerFrom` → `dk.put` →
  revocations → … → `tlsListenerFrom(cfg, in.tls.files, in.tls.sum, …)` → binds. port49-broker: `LoadBroker` →
  inventory → metrics → cold start → `ownStateDir` → **`preflight`** → `EncryptionKeys` → `openBroker` →
  `buildBrokerFrom(…, bs.issuer)`.

What moves, and what an operator sees:

| Case | Before | After | Test |
|---|---|---|---|
| Log order | store lines, then the policy's lines and key notices | the policy's lines and key notices, then the store lines | `TestTheStartSaysThePolicyBeforeTheStore` |
| A key fault with etcd down, cold start | waits `start_timeout` (30 s), then a store refusal; the key fault only once etcd answers | the key refusal at once, no store line | `TestAKeyFaultIsRefusedBeforeTheStoreWait` |
| `/readyz` during that start | `waiting for the store: …` for up to `start_timeout` | `starting: …` until the refusal, never the store message | same test: no store line is said, so `rd.set(readyStore)` never ran |
| Run after a store gone, key file deleted | waits for etcd with no deadline, listeners closed, then names the key | names the key every 5 s (`runLoop`'s line); no store wait until it is back | `TestARunAfterAStoreGoneNamesAKeyFaultAtOnce` |
| In-process broker | `buildBroker` loads and says the policy | `preflight` does, once; the broker serves that policy | `TestTheInProcessBrokerSaysItsPolicyOnce` |
| Policy reload | `loadPolicy` + `build` | unchanged | Task 4's reload test |

  No existing test asserts the old order (a grep of `internal/port49d/*_test.go` for `strings.Index` comparisons
  finds none on store versus policy lines). If one fails on order, change its expectation and say in the commit
  message that ruling 1 moved the policy ahead of the store.

- [ ] **Step 1: Write the failing tests** in `preflight_test.go`:

```go
// A key fault ends a cold start at once on etcd that does not answer: before ruling 1 it waited start_timeout.
func TestAKeyFaultIsRefusedBeforeTheStoreWait(t *testing.T) {
	daemonCfg, proxy, _ := etcdSplitServerWith(t, strings.Replace(minimalPolicy, "env:PORT49_KEY_RUN",
		"env:PORT49_KEY_ABSENT", 1), nil)
	proxy.Hang(true)
	begun := time.Now()
	out, err := runExpectingRefusal(t, daemonCfg)
	if err == nil || !strings.Contains(err.Error(), "keys.k version 1 secret_ref") {
		t.Fatalf("%v\n%s", err, out)
	}
	if took := time.Since(begun); took > 5*time.Second {
		t.Fatalf("the refusal took %v: the start waited for the store", took)
	}
	if strings.Contains(out, "not answering") || strings.Contains(out, "store:") {
		t.Fatalf("the start spoke to the store first:\n%s", out)
	}
}

// After a store gone (again), the same fault is said at once: the run never reaches the store's unbounded wait.
func TestARunAfterAStoreGoneNamesAKeyFaultAtOnce(t *testing.T) {
	// The fixture above; call runOnce with again=true and the arguments run() builds, under a 20s context
	// (before this task it waits on the store with no deadline); it returns the key refusal within 5s and
	// says no store line.
}

// The policy's lines come before the store's: a notice for an accept version with no retire_after precedes
// "at or above the floor".
func TestTheStartSaysThePolicyBeforeTheStore(t *testing.T) { /* etcdSplitServerWith a policy whose key k has an
	accept version with no retire_after; startSplitDaemon; strings.Index(notice) < strings.Index("at or above the floor") */ }

// The in-process broker serves the policy preflight compiled, said once: the fail-closed count line of
// failclosed_test.go's fixture appears exactly once in a start.
func TestTheInProcessBrokerSaysItsPolicyOnce(t *testing.T) { /* failclosed fixture; startDaemon; strings.Count == 1 */ }

// preflight in check mode reports the broker's TLS key, a device key and the RFC 9887 key, all three.
func TestPreflightInCheckModeReportsEveryLastStageFault(t *testing.T) { /* writeRunConfigWith + p.block, three
	files removed; config.LoadWith(…, secretref.NewChecking()); fencedInventory; preflight(cfg, …, true, m);
	len(errs) == 3, each the start's text */ }
```

- [ ] **Step 2: Run to verify they fail**

Run: `nice -n 19 go test ./internal/port49d/ -run '^(TestAKeyFaultIsRefusedBeforeTheStoreWait|TestARunAfterAStoreGoneNamesAKeyFaultAtOnce|TestTheStartSaysThePolicyBeforeTheStore|TestTheInProcessBrokerSaysItsPolicyOnce|TestPreflightInCheckModeReportsEveryLastStageFault)$' -count=1`
Expected: FAIL: the first three on timing and order, the last two on undefined `preflight`.

- [ ] **Step 3: Implement** `preflight.go`, then rewire `runOnce` and `runBroker` to the order above. The error
  paths after `preflight` and before the spool exist need no `stopSpool()`; the deferred `closeMetrics` covers them.

- [ ] **Step 4: Run the new tests, then the whole package**

Run: the Step 2 command, then `nice -n 19 go test ./internal/port49d/ -count=1 -timeout 30m && go vet ./internal/port49d/`
Expected: PASS, and vet prints nothing.

- [ ] **Step 5: Commit**

```bash
git add internal/port49d/
git commit -m "feat(port49d): preflight loads the policy and the keys before the store wait"
```

---

### Task 6: The `check-config` subcommands

**Files:**
- Create: `internal/port49d/checkconfig.go`
- Modify: `internal/port49d/main.go:76-97` (`daemonSubcommands`), `:128-133` (the usage line)
- Modify: `internal/port49d/brokerd.go:46-65` (`brokerSubcommands`), `:98` (the usage line)
- Test: `internal/port49d/checkconfig_test.go`, `internal/port49d/checkconfig_linux_test.go` (new)

**Interfaces:**
- Consumes: `config.LoadWith`, `secretref.NewChecking` (Task 3); `fencedInventory`, `readPersisted`, `ownStateDir`,
  `readRevocations`, `openOIDC`, `brokerStateDir`; `acct.CheckSpool`, `inventory.CheckClient`,
  `directory.CheckCredentials` (Task 2); `preflight` (Task 5).
- Produces:
  - `func checkConfigCmd(bin string, role config.Role, defaultCfg string, args []string, stdout, stderr io.Writer) int`:
    flags `--config` (default `defaultCfg`) and `--as-root`; usage `usage: <bin> check-config [--config FILE] [--as-root]`
    → 2; `fence.Geteuid() == 0` without `--as-root` → the root line on stderr, 1; else `checkConfig`, 0 or 1.
  - `func checkConfig(cfgPath string, role config.Role, out io.Writer) int`: returns the refusal count. The stages:
    1. `config.LoadWith(cfgPath, role, secretref.NewChecking())`. A fault ends the stages.
    2. The inventory. No service: `fencedInventory`. A service: `config.VerifyKeys`, `inventory.CheckClient`, then
       `readPersisted(svc.StateDir, keys)`; a copy sets `cfg.Inventory` and `inventoryFrom` as the start's cold start
       does; none leaves the inventory empty (the policy and its keys: block are still checked) and adds the
       "no copy" not-checked line. A fault ends the stages.
    3. Each independent, all reported: port49d role, `acct.CheckSpool(cfg.Accounting.SpoolPath)` and, with a
       broker, `readRevocations(cfg.Broker.RevocationsFile)` wrapped `"broker.revocations_file %s: %w"` (no lock, no
       marker: Review Focus 2); broker role, `ownStateDir(cfg.Broker.StateDir)` wrapped `"broker.state_dir: %w"`;
       then `preflight(cfg, inventoryFrom, true, metrics.New(prometheus.NewRegistry()))`; with
       `broker.directory`, `directory.CheckCredentials(d.Bind, func(ref string) error { return cfg.CheckSecret("broker.directory.bind.password_secret_ref", ref) })`
       wrapped `"config: %w"` as `openDirectory` wraps; with a broker, `openOIDC(cfg, brokerStateDir(cfg), m, discard)`.
    Then the not-checked lines (Global Constraints) in this order: each `cfg.Secrets.Unchecked()` entry, etcd (when
    `cfg.Stores.Session.Backend == config.BackendEtcd`, and always for the broker role), the inventory service,
    the issuing CA (when `broker.identity.issuance` is set), the binds; then the total.
  - The tables: `"check-config": func(a []string) int { return checkConfigCmd("port49d", config.RoleDaemon, "/etc/port49/port49d.yaml", a, os.Stdout, os.Stderr) }`
    and the broker's with `"port49-broker", config.RoleBroker, "/etc/port49/port49-broker.yaml"`. Both usage lines
    name `check-config`.

- [ ] **Step 1: Write the failing tests**

```go
func TestCheckConfigUsage(t *testing.T) {
	for _, args := range [][]string{{"extra"}, {"--nope"}} {
		var out, errw bytes.Buffer
		if code := checkConfigCmd("port49d", config.RoleDaemon, "/nonexistent", args, &out, &errw); code != 2 {
			t.Errorf("%q: exit %d", args, code)
		}
	}
}

// A clean tree: exit 0, one not-checked line per env: reference (named by key, not by variable), the binds,
// and the total with the count.
func TestCheckConfigOnACleanTreeExitsZero(t *testing.T) {
	cfgPath := writeRunConfig(t, brokerConfig(t, minimalPolicy).Broker) // brokerConfig inits the revocations file
	var out bytes.Buffer
	if n := checkConfig(cfgPath, config.RoleDaemon, &out); n != 0 {
		t.Fatalf("%d refusals:\n%s", n, out.String())
	}
	for _, want := range []string{
		`port49d check-config: not checked (an env: reference, read from the unit's environment, not this shell's): encryption.current.secret_ref (id "v1")`,
		"port49d check-config: not checked (an env: reference, read from the unit's environment, not this shell's): keys.k version 1 secret_ref",
		"port49d check-config: not checked (needs a bind): metrics_listen 127.0.0.1:0, listen 127.0.0.1:0, broker.listen ",
		"port49d check-config: 0 refusals, 4 not checked; the offline checks pass\n",
	} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("missing %q in:\n%s", want, out.String())
		}
	}
	if strings.Contains(out.String(), "T_RUN_ENC") || strings.Contains(out.String(), "PORT49_KEY_RUN") {
		t.Fatalf("an env: variable is named:\n%s", out.String())
	}
}
```

  The 4 is three env: lines (`encryption.current`, `keys.k`, `keys.lab_key`, the last two naming one variable
  under two keys) and the binds line; if the fixture yields another count, the test states the real one. Also:
  - `TestCheckConfigReportsEveryIndependentFault`: the broker TLS key, a device key file and the spool directory
    gone → 3 refusal lines, `3 refusals`, `checkConfigCmd` exits 1.
  - `TestCheckConfigStopsAtTheInventory`: the inventory file and the broker TLS key gone → only the inventory line.
  - `TestCheckConfigOnEtcdSaysWhatNeedsTheStore`: `etcdSplitServer` with `proxy.Hang(true)` → the etcd line,
    returns within 2 s.
  - `TestCheckConfigLeavesTheRevocationsFileAlone`: hold `lockRevocationsWait` on the file, delete its marker; the
    check returns within 2 s with 0 refusals and the marker is still absent.
  - In `checkconfig_linux_test.go` (assigns `fence.Geteuid`): `TestCheckConfigRefusesRoot` (euid 0 → 1, stderr holds
    `sudo -u port49d port49d check-config --config <path>`, stdout empty; the broker's says `sudo -u port49-broker`)
    and `TestCheckConfigAsRootJudgesAsRoot` (`--as-root`, euid 0 → runs, exit 1, a line holds `owned by uid`).
  - `TestBrokerCheckConfigSaysWhatRunBrokerSays`: `splitFleet`, `ownedAs(t, 4242, <state dir>)`; `runBroker`'s
    error appears in `checkConfig(f.broker, config.RoleBroker, &out)` as `port49-broker: <err>`.

- [ ] **Step 2: Run to verify they fail**

Run: `nice -n 19 go test ./internal/port49d/ -run 'CheckConfig' -count=1`
Expected: FAIL, undefined.

- [ ] **Step 3: Implement** `checkconfig.go` and register both commands.

- [ ] **Step 4: Run the new tests and the command-name lints**

Run: `nice -n 19 go test ./internal/port49d/ -run 'CheckConfig|Subcommand|Healthcheck' -count=1 && nice -n 19 go test ./cmd/port49/ -run '^TestEveryServerSubcommandNamedIsOneTheBinaryHas$' -count=1`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add internal/port49d/checkconfig.go internal/port49d/checkconfig*_test.go internal/port49d/main.go internal/port49d/brokerd.go
git commit -m "feat: port49d check-config and port49-broker check-config"
```

---

### Task 7: The drift table and the no-read test

**Files:**
- Test: `internal/port49d/checkconfig_drift_linux_test.go` (new)

**Interfaces:**
- Consumes: `checkConfig` (Task 6); the start fixtures `brokerConfig`, `writeRunConfigWith`, `writePolicyFile`,
  `runExpectingRefusal`, `startSplitDaemon`, `writeDevicePKI(t).block`, `splitFleet`.

- [ ] **Step 1: Write the table.** One row per refusal; each row makes a fresh clean tree on the memory store
  (listeners on `127.0.0.1:0`), applies its break, runs the real start (`runExpectingRefusal`) and `checkConfig`
  on the same tree, and asserts `strings.Contains(check, "port49d: "+startErr.Error()+"\n")` and a nonzero count.
  Device keys use `file:` references under a `key_secret_refs: {file_dir: <dir>}` the row appends.

| Row | Break |
|---|---|
| device key missing | the policy's `file:` key removed |
| device key mode | the key file `chmod 0644` |
| device key outside `key_secret_refs` | `file:/etc/elsewhere` |
| device key empty | the key file truncated |
| encryption key missing | `encryption.current` a `file:` ref to nothing |
| encryption key short | a 16-byte file, no newline |
| policy file missing | `broker.policy_file` removed |
| policy file group-writable | `chmod 0664` |
| policy with no `keys:` block | `runKeys` cut from the policy |
| inventory file missing | removed |
| broker TLS key missing | `broker.tls_key_file` removed |
| `client_ca_file` missing | removed |
| RFC 9887 key missing | `p.block("127.0.0.1:0")` appended, `p.keyFile` removed |
| revocations file missing | `broker.revocations_file` removed, no marker |
| spool directory missing | `accounting.spool_path` under a missing directory |

  Two rows for the broker run `runBroker` on `splitFleet`'s `f.broker` with `proxy.Hang(true)` (the refusal comes
  from `preflight`, before the store): the broker TLS key missing and the policy file missing.

  The clean row: `startSplitDaemon` reaches `port49d: listening on`, and `checkConfig` returns 0.

  The known gaps, pinned so a change to them is seen: a mismatched TLS pair (`writeDevicePKI` twice, the second
  key) and a 33-byte encryption key with no newline each make `checkConfig` return 0 and the start refuse.

- [ ] **Step 2: Write the no-read test**

```go
// check-config reads no secret on any fixture (ruling 3): every secret read goes through fence.ReadSecret,
// and its hook fails the test.
func TestCheckConfigReadsNoSecretOnAnyFixture(t *testing.T) {
	defer func(f func(string)) { fence.BeforeSecretRead = f }(fence.BeforeSecretRead)
	fence.BeforeSecretRead = func(p string) { t.Errorf("check-config read the secret file %s", p) }
	for _, row := range driftRows { // the table above, clean row included, with file: refs throughout
		cfgPath := row.tree(t)
		checkConfig(cfgPath, config.RoleDaemon, io.Discard)
	}
}
```

- [ ] **Step 3: Run**

Run: `nice -n 19 go test ./internal/port49d/ -run '^(TestCheckConfigMatchesTheStart|TestCheckConfigReadsNoSecretOnAnyFixture)$' -count=1 -v`
Expected: PASS, one subtest per row. A row that fails names a start refusal the check words differently: fix the
check, not the row.

- [ ] **Step 4: Run the package once**

Run: `nice -n 19 go test ./internal/port49d/ -count=1 -timeout 30m`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add internal/port49d/checkconfig_drift_linux_test.go
git commit -m "test(port49d): check-config says what the start says, and reads no secret"
```

---

### Task 8: Docs, the spec's host-local list, and the inventory fix

**Files:**
- Modify: `docs/site/reference/config/port49d.md` (a new `## Checking a config before a restart` after the intro,
  and one line in `## port49-broker.yaml`)
- Modify: `deploy/systemd/README.md` (install step 8, upgrade step 1, the troubleshoot section's first paragraph)
- Modify: `deploy/compose/README.md` (upgrade step 1, troubleshoot), `deploy/helm/port49/README.md` (upgrade, one line)
- Modify: `docs/site/admin/policy.md:92-102` ("Checking a change"), `docs/site/admin/inventory.md:58`
- Modify: `docs/design/2026-08-23-policy-engine-spec.md:146` (host-local authority)
- Create: `tests/ci/docs_content_26_test.go`

Follow the existing pages' style and the humanizer rules: short sentences, the command first, a check after it,
no bold labels, no "not X but Y". One home: the reference section holds what the command checks, its output, its
exit codes, the root rule and the gaps; every other page gives the command and links there.

- [ ] **Step 1: Write the failing docs test** `tests/ci/docs_content_26_test.go`:

```go
package ci

// check-config: the reference section is its one home; the policy and inventory pages carry their fixes.
func init() {
	mustSay["reference/config/port49d.md"] = append(mustSay["reference/config/port49d.md"],
		"port49d check-config", "port49-broker check-config", "--as-root", "not checked", "a start would fail",
		"0 refusals", "do not match", "33 or 34 bytes",
	)
	mustSay["admin/policy.md"] = append(mustSay["admin/policy.md"], "port49d check-config")
	mustSay["admin/inventory.md"] = append(mustSay["admin/inventory.md"], "unadmitted_source")
}
```

  And `TestTheInstallAndUpgradeStepsRunCheckConfig`: `deploy/systemd/README.md` holds
  `sudo -u port49d port49d check-config` and `sudo -u port49-broker port49-broker check-config` inside both the
  `install` and the `upgrade` snippet markers; `deploy/compose/README.md`'s `upgrade` snippet holds `check-config`.

- [ ] **Step 2: Run to verify it fails**

Run: `nice -n 19 go test ./tests/ci/ -run '^(TestEveryPageSaysWhatItMust|TestTheInstallAndUpgradeStepsRunCheckConfig)$' -count=1`
Expected: FAIL on the missing strings.

- [ ] **Step 3: Write the docs**
  - Reference section: the two commands as run under systemd; one sentence on what runs (the start's own checks on
    config, inventory, policy, secrets by owner, mode and size, TLS and CA files, the spool directory, the
    revocations file or `broker.state_dir`) and that it reads no secret, waits for no store and binds nothing; the
    output example from the proposal §4 with the total line in this plan's words; exit codes 0, 1, 2; the root rule
    and `--as-root`; the gaps, one line each: a certificate and key that do not match, an encryption key file of 33
    or 34 bytes that is not 32 bytes and a newline, a keytab's contents, the issuing CA, anything `env:`.
  - systemd install step 8: run both checks before `systemctl enable --now`; to check, each ends
    `0 refusals, N not checked; the offline checks pass`.
  - systemd upgrade step 1: install the package, run both checks with the new binaries, then restart. One sentence:
    pre-beta, a removed config key is refused and this is where it shows.
  - systemd troubleshoot, first paragraph: one sentence that `check-config` prints every refusal at once, without
    waiting for etcd, while the old process still serves.
  - compose upgrade step 1: after `docker compose build`, `docker compose run --rm --no-deps port49d check-config`
    and the broker's, before `up -d` (check the service names and the config path against `compose.yaml`; the image
    runs as 65532, so no root refusal).
  - helm upgrade, one line: a pod that refuses its config stays not Ready and the rollout stops with the old pods
    serving; `kubectl -n port49 logs` on the new pod shows the line `check-config` would print.
  - `admin/policy.md` "Checking a change": on the server, after an edit and before any restart,
    `sudo -u port49d port49d check-config`. A reload refused keeps the old bundle and sets
    `port49_policy_file_refused`, but the file stays on disk for the next restart; link the reference section.
  - `admin/inventory.md:58`: a device that connects from an unlisted address is closed with an `unvalidated` record
    whose diagnosis is `unadmitted_source` (`internal/daemon/server/conn.go`, `unadmitted`), and nothing in it points
    back at the inventory.
  - Spec §2, host-local authority: add `check-config` to the list of host-local commands.

- [ ] **Step 4: Run the docs tests and the lints**

Run: `nice -n 19 go test ./tests/ci/ -count=1 && nice -n 19 go test ./cmd/port49/ -count=1`
Expected: PASS, `TestEveryCommandTheDocsNameExists` included.

- [ ] **Step 5: Run the whole suite**

Run: `nice -n 19 make test && make vet && make check-darwin`
Expected: every package `ok`, vet clean, darwin builds. Report the real output.

- [ ] **Step 6: Commit**

```bash
git add docs/ deploy/ tests/ci/docs_content_26_test.go
git commit -m "docs: check-config before a start, an upgrade and a restart; unadmitted_source on the inventory page"
```
