// Package touchslot tests touch-test.sh, the owner's one-step-at-a-time key test for the spare slot, with stub ykman,
// openssl and port49 programs. The real ykman is never run: every program the script calls is a stub on PATH.
package touchslot

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

const (
	serial  = "98765432"
	version = "feature/hwkey-spare-slot-TEST"
)

const ykmanStub = `#!/bin/bash
# A pretend ykman. The world is the files in $WORLD.
W="$WORLD"
echo "ykman $*" >> "$W/log"
dev=""
if [ "$1" = "--device" ]; then dev="$2"; shift 2; fi
write() { echo "$1 $*" >> "$W/writes"; }
if [ -n "$dev" ] && ! grep -qx "$dev|.*" "$W/keys" 2>/dev/null; then echo "Error: no device $dev" >&2; exit 1; fi
fw=$(head -n1 "$W/keys" | cut -d'|' -f3)
case "$*" in
  "--version") echo "YubiKey Manager (ykman) version: $(cat "$W/ykmanver")" ;;
  "list --serials") cut -d'|' -f1 "$W/keys" ;;
  "list") while IFS='|' read -r s m f; do echo "$m ($f) [OTP+FIDO+CCID] Serial: $s"; done < "$W/keys" ;;
  "piv info")
    echo "PIV version: $fw"; echo "PIN tries remaining: $(cat "$W/pintries")"; echo "CHUID: $(cat "$W/chuid" 2>/dev/null)"
    [ -e "$W/slot95" ] && { echo "Slot 95 (RETIRED20):"; echo "  Algorithm: ECCP256"; }
    [ -e "$W/other9a" ] && { echo "Slot 9A (AUTHENTICATION):"; }
    exit 0 ;;
  "piv keys info 95") if [ -e "$W/slot95" ]; then echo "Algorithm: ECCP256"; else echo "Error: No key stored in slot 95 (RETIRED20)." >&2; exit 1; fi ;;
  "piv keys import "*" 95 "*) [ -e "$W/slot95" ] && { echo "would replace" >> "$W/replaced"; }; echo "imported-$RANDOM" > "$W/slot95"; write import "$@" ;;
  "piv keys generate "*" 95 port49-95.pub.pem") [ -e "$W/slot95" ] && echo "replaced" >> "$W/replaced"; echo "generated-$RANDOM" > "$W/slot95"; echo "PUB-$(cat "$W/slot95")" > port49-95.pub.pem; write generate "$@" ;;
  "piv keys export 95 -") if [ -e "$W/slot95" ]; then echo "-----BEGIN PUBLIC KEY-----"; cat "$W/slot95"; else echo "Error: No key stored" >&2; exit 1; fi ;;
  "piv keys delete 95") [ -e "$W/slot95" ] || { echo "Error: No key stored in slot 95" >&2; exit 1; }; rm -f "$W/slot95"; write key-delete "$@" ;;
  "piv certificates generate "*" 95 port49-95.pub.pem") touch "$W/cert95"; write cert-generate "$@" ;;
  "piv certificates delete "*"95") rm -f "$W/cert95"; write cert-delete "$@" ;;
  "piv keys attest 95 attest95.pem") echo ATTEST > attest95.pem ;;
  "piv certificates export f9 f9.pem") echo F9 > f9.pem ;;
  *) write UNEXPECTED "$@"; echo "stub: unexpected ykman $*" >&2; exit 2 ;;
esac
`

const opensslStub = `#!/bin/bash
echo "openssl $*" >> "$WORLD/log"
case "$1" in
  ecparam) out=""; while [ $# -gt 0 ]; do [ "$1" = "-out" ] && out="$2"; shift; done; echo THROWAWAY-PRIVATE-KEY > "$out" ;;
  verify) if [ "$(cat "$WORLD/chain" 2>/dev/null)" = "refuse" ]; then echo "error 20: unable to get local issuer certificate"; exit 2; else echo "attest95.pem: OK"; fi ;;
esac
`

const port49Stub = `#!/bin/bash
W="$WORLD"
echo "PORT49_CONFIG=$PORT49_CONFIG $*" >> "$W/p49log"
case "$1" in
  version) echo "port49 $(cat "$W/p49version")"; exit 0 ;;
esac
[ -n "$PORT49_CONFIG" ] || { echo "stub: no PORT49_CONFIG" >&2; exit 2; }
state=none
if [ -e "$W/slot95" ]; then state=$(sed 's/-.*//' "$W/slot95"); fi
if [ -e "$W/hidden" ]; then [ "$state" != none ] && state=hidden; fi
case "$1 $2" in
  "hwkey status")
    sess=true; [ -e "$W/nosession" ] && sess=false
    case "$state" in
      none|hidden) echo '{"token":"t","roots":"r","checks":[{"name":"session_slot","ok":true,"why":""},{"name":"touch_slot","ok":false,"why":"slot 95: no key with that id on t: pkcs11: nothing is listed in that slot"}],"ready":false}' ;;
      imported) echo '{"token":"t","checks":[{"name":"touch_slot","ok":true,"why":""},{"name":"touch_attested","ok":false,"why":"the token holds no attestation certificate for this key"}],"ready":false}' ;;
      *) if [ -e "$W/nosession" ]; then
           echo '{"token":"t","checks":[{"name":"session_slot","ok":false,"why":"slot 9a: nothing is listed in that slot"},{"name":"touch_slot","ok":true,"why":""},{"name":"touch_attested","ok":false,"why":"not checked: a key is missing"}],"ready":false}'
         elif [ "$(cat "$W/chain" 2>/dev/null)" = "refuse" ]; then
           echo '{"token":"t","checks":[{"name":"touch_slot","ok":true,"why":""},{"name":"touch_attested","ok":false,"why":"the touch slot attestation does not verify against the roots (--roots r): x509"}],"ready":false}'
         else
           echo '{"token":"t","checks":[{"name":"touch_slot","ok":true,"why":""},{"name":"touch_attested","ok":true,"why":""},{"name":"touch_policy","ok":true,"why":""},{"name":"same_token","ok":true,"why":""}],"ready":false}'
         fi ;;
    esac ;;
  "hwkey setup")
    case "$state" in
      none) echo "# port49 found slot 95 empty."; echo "ykman piv keys info 95" ;;
      hidden) echo "# Slot 95 is empty" ;;
      *) echo "# Slot 95 holds a key port49 cannot use as the touch key, see above." ;;
    esac
    echo "touch_key: pkcs11:id=%18" >> "$PORT49_CONFIG" ;;
esac
`

type world struct {
	t       *testing.T
	dir     string // $WORLD
	home    string
	folder  string // the owner's folder
	bin     string // stub directory on PATH
	realCfg string
	script  string
}

func sum(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }

func newWorld(t *testing.T) *world {
	t.Helper()
	root := t.TempDir()
	w := &world{t: t, dir: filepath.Join(root, "world"), home: filepath.Join(root, "home"), folder: filepath.Join(root, "home", "touch-slot-test"),
		bin: filepath.Join(root, "bin")}
	for _, d := range []string{w.dir, w.home + "/.port49", w.bin} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Mkdir(w.folder, 0o700); err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string]string{"ykman": ykmanStub, "openssl": opensslStub} {
		w.write(filepath.Join(w.bin, name), body, 0o755)
	}
	w.realCfg = filepath.Join(w.home, ".port49", "config.yaml")
	w.write(w.realCfg, "broker: https://b.example:8443\n", 0o600)
	w.setKeys(serial + "|YubiKey 5C NFC|5.8.0")
	w.set("ykmanver", "5.8.0")
	w.set("pintries", "3/3")
	w.set("chuid", "abc")
	w.set("p49version", version)
	// the files the owner fetches
	p49 := port49Stub
	w.write(filepath.Join(w.folder, "port49-touchslot"), p49, 0o755)
	roots := "ROOTS PEM\n"
	w.write(filepath.Join(w.folder, "yubico-piv-attestation-roots.pem"), roots, 0o644)
	tmpl, err := os.ReadFile("touch-test.sh.in")
	if err != nil {
		t.Fatal(err)
	}
	body := strings.NewReplacer("@@P49_SHA256@@", sum([]byte(p49)), "@@ROOTS_SHA256@@", sum([]byte(roots)), "@@VERSION@@", version).Replace(string(tmpl))
	w.script = filepath.Join(w.folder, "touch-test.sh")
	w.write(w.script, body, 0o644)
	return w
}

func (w *world) write(p, body string, mode os.FileMode) {
	w.t.Helper()
	if err := os.WriteFile(p, []byte(body), mode); err != nil {
		w.t.Fatal(err)
	}
}
func (w *world) set(name, v string)  { w.write(filepath.Join(w.dir, name), v, 0o644) }
func (w *world) touch(name string)   { w.set(name, "") }
func (w *world) remove(name string)  { os.Remove(filepath.Join(w.dir, name)) }
func (w *world) setKeys(l ...string) { w.set("keys", strings.Join(l, "\n")+"\n") }
func (w *world) read(name string) string {
	b, _ := os.ReadFile(filepath.Join(w.dir, name))
	return string(b)
}
func (w *world) has(name string) bool {
	_, err := os.Stat(filepath.Join(w.dir, name))
	return err == nil
}

// run runs `bash touch-test.sh args...` and returns everything it printed and its exit code.
func (w *world) run(args ...string) (string, int) {
	w.t.Helper()
	cmd := exec.Command("bash", append([]string{w.script}, args...)...)
	cmd.Dir = w.folder
	cmd.Env = []string{"PATH=" + w.bin + ":/usr/bin:/bin", "HOME=" + w.home, "WORLD=" + w.dir, "TMPDIR=" + w.dir}
	out, err := cmd.CombinedOutput()
	code := 0
	if ee, ok := err.(*exec.ExitError); ok {
		code = ee.ExitCode()
	} else if err != nil {
		w.t.Fatal(err)
	}
	if strings.Contains(string(out), serial) {
		w.t.Errorf("the serial number was printed:\n%s", out)
	}
	return string(out), code
}

// writes is the ykman commands that write to the YubiKey, by kind.
func (w *world) writes() string {
	var kinds []string
	for _, l := range strings.Split(strings.TrimSpace(w.read("writes")), "\n") {
		if l != "" {
			kinds = append(kinds, strings.Fields(l)[0])
			if !strings.Contains(l, " 95") && !strings.Contains(l, "95 ") {
				w.t.Errorf("a write that does not name slot 95: %q", l)
			}
		}
	}
	return strings.Join(kinds, ",")
}

func (w *world) steps(n ...string) {
	w.t.Helper()
	for _, s := range n {
		if out, code := w.run(s); code != 0 {
			w.t.Fatalf("step %s: exit %d\n%s", s, code, out)
		}
	}
}

func (w *world) refuses(args ...string) string {
	w.t.Helper()
	out, code := w.run(args...)
	if code == 0 {
		w.t.Fatalf("%v was not refused:\n%s", args, out)
	}
	return out
}

func (w *world) stateExists() bool {
	_, err := os.Stat(filepath.Join(w.folder, "state"))
	return err == nil
}

func TestStep1Refusals(t *testing.T) {
	for name, mutate := range map[string]func(*world){
		"a Nano":                   func(w *world) { w.setKeys(serial + "|YubiKey 5C Nano|5.8.0") },
		"a FIPS key":               func(w *world) { w.setKeys(serial + "|YubiKey 5C NFC FIPS|5.8.0") },
		"another model":            func(w *world) { w.setKeys(serial + "|YubiKey 5 NFC|5.8.0") },
		"firmware 5.4.3":           func(w *world) { w.setKeys(serial + "|YubiKey 5C NFC|5.4.3") },
		"firmware 5.6.9":           func(w *world) { w.setKeys(serial + "|YubiKey 5C NFC|5.6.9") },
		"two keys":                 func(w *world) { w.setKeys(serial+"|YubiKey 5C NFC|5.8.0", "11111111|YubiKey 5C Nano FIPS|5.4.3") },
		"two 5C NFC":               func(w *world) { w.setKeys(serial+"|YubiKey 5C NFC|5.8.0", "22222222|YubiKey 5C NFC|5.8.0") },
		"no key":                   func(w *world) { w.set("keys", "") },
		"ykman 5.4.0":              func(w *world) { w.set("ykmanver", "5.4.0") },
		"slot 95 listed":           func(w *world) { w.touch("slot95") },
		"PIN tries not full":       func(w *world) { w.set("pintries", "2/3") },
		"a different port49 build": func(w *world) { w.set("p49version", "main") },
		"a binary that was changed": func(w *world) {
			os.WriteFile(filepath.Join(w.folder, "port49-touchslot"), []byte("#!/bin/sh\n"), 0o755)
		},
		"a roots file that was changed": func(w *world) {
			os.WriteFile(filepath.Join(w.folder, "yubico-piv-attestation-roots.pem"), []byte("x"), 0o644)
		},
		"a binary that is not executable": func(w *world) { os.Chmod(filepath.Join(w.folder, "port49-touchslot"), 0o644) },
	} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t)
			mutate(w)
			w.refuses("1")
			if w.writes() != "" || w.stateExists() {
				t.Errorf("writes %q, state %v", w.writes(), w.stateExists())
			}
		})
	}
}

// fullRun runs steps 1 to 10 and checks what each did.
func fullRun(t *testing.T, w *world) {
	t.Helper()
	w.steps("1", "2", "3", "4", "5", "6", "7", "8", "9", "10")
}

func TestAFullRunWithASessionKeyThenUndo(t *testing.T) {
	w := newWorld(t)
	before, _ := os.ReadFile(w.realCfg)
	fi, _ := os.Stat(w.realCfg)
	fullRun(t, w)
	if got := w.writes(); got != "import,generate,cert-generate" {
		t.Fatalf("writes: %s", got)
	}
	out, code := w.run("undo")
	if code != 0 || w.writes() != "import,generate,cert-generate,cert-delete,key-delete" {
		t.Fatalf("undo: exit %d, writes %s\n%s", code, w.writes(), out)
	}
	if _, err := os.Stat(w.folder + "/state"); err == nil {
		t.Error("the state folder is kept after a good undo")
	}
	if entries, _ := os.ReadDir(w.folder); len(entries) != 0 {
		t.Errorf("files left after a good undo: %v", entries)
	}
	if w.has("slot95") || w.has("cert95") {
		t.Error("slot 95 still holds something")
	}
	// the real config was read, never written; every port49 call used the private copy
	after, _ := os.ReadFile(w.realCfg)
	fi2, _ := os.Stat(w.realCfg)
	if string(before) != string(after) || !fi.ModTime().Equal(fi2.ModTime()) {
		t.Error("the real config changed")
	}
	for _, l := range strings.Split(strings.TrimSpace(w.read("p49log")), "\n") {
		if !strings.HasPrefix(l, "PORT49_CONFIG="+w.folder+"/config.yaml ") && !strings.HasSuffix(l, " version") { // version reads no config
			t.Errorf("port49 ran without the private config: %q", l)
		}
	}
	if !strings.Contains(out, "matches the start") {
		t.Errorf("undo does not say what it did:\n%s", out)
	}
}

func TestAFullRunWithoutASessionKeyChecksTheChainWithOpenssl(t *testing.T) {
	w := newWorld(t)
	w.touch("nosession")
	w.steps("1", "2", "3", "4", "5", "6", "7", "8", "9", "10")
	if got := w.writes(); got != "import,generate" {
		t.Fatalf("writes: %s (no certificate may be made without a session key)", got)
	}
	if !strings.Contains(w.read("log"), "openssl verify") {
		t.Error("the chain was not checked")
	}
	if _, code := w.run("undo"); code != 0 || w.writes() != "import,generate,key-delete" {
		t.Errorf("undo: exit %d, writes %s", code, w.writes())
	}
}

func TestARefusedChainEndsTheStepAndUndoWorks(t *testing.T) {
	for name, nosession := range map[string]bool{"port49": false, "openssl": true} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t)
			w.set("chain", "refuse")
			if nosession {
				w.touch("nosession")
			}
			w.steps("1", "2", "3", "4", "5", "6")
			out := w.refuses("7")
			if !strings.Contains(out, "REFUSED") {
				t.Errorf("\n%s", out)
			}
			if _, code := w.run("undo"); code != 0 || w.writes() != "import,generate,key-delete" {
				t.Errorf("undo: exit %d, writes %s", code, w.writes())
			}
		})
	}
}

func TestEachStepOutOfOrderOrTwiceIsRefused(t *testing.T) {
	order := []string{"1", "2", "3", "4", "5", "6", "7", "8", "9", "10"}
	for i, step := range order {
		t.Run("skipping to "+step, func(t *testing.T) {
			w := newWorld(t)
			w.steps(order[:max(i-1, 0)]...) // one step short
			if i > 0 {
				w.refuses(step)
			}
			if got := w.writes(); i-1 < 4 && got != "" {
				t.Errorf("writes %q", got)
			}
		})
		t.Run("repeating "+step, func(t *testing.T) {
			w := newWorld(t)
			w.steps(order[:i+1]...)
			before := w.read("writes")
			w.refuses(step)
			if w.read("writes") != before {
				t.Errorf("a repeated step wrote: %q", w.read("writes"))
			}
			if i < 9 { // and the step before it, now that a later one is done
				if i > 0 {
					w.refuses(order[i-1])
				}
			}
		})
	}
}

func TestAStopHalfwayThenUndo(t *testing.T) {
	for stop, want := range map[string]string{
		"1": "", "2": "", "3": "", "4": "import,key-delete", "5": "import,key-delete", "6": "import,generate,key-delete",
		"7": "import,generate,key-delete",
	} {
		t.Run("after step "+stop, func(t *testing.T) {
			w := newWorld(t)
			for _, s := range []string{"1", "2", "3", "4", "5", "6", "7"} {
				w.steps(s)
				if s == stop {
					break
				}
			}
			if out, code := w.run("undo"); code != 0 || w.writes() != want {
				t.Errorf("exit %d, writes %q, want %q\n%s", code, w.writes(), want, out)
			}
			if w.has("slot95") {
				t.Error("the key is still in slot 95")
			}
		})
	}
}

func TestUndoWorksAfterAHalfDoneImport(t *testing.T) {
	// The import ran, the terminal was lost before the script recorded anything more: marker, no recorded key.
	w := newWorld(t)
	w.steps("1", "2", "3")
	if err := os.WriteFile(w.folder+"/state/made-95", nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if out, code := w.run("undo"); code != 0 || w.writes() != "" {
		t.Errorf("exit %d, writes %q\n%s", code, w.writes(), out)
	}
}

func TestUndoWithNothingStarted(t *testing.T) {
	w := newWorld(t)
	if out, code := w.run("undo"); code != 0 || w.writes() != "" || !strings.Contains(out, "nothing was written") {
		t.Errorf("exit %d\n%s", code, out)
	}
	w2 := newWorld(t)
	w2.touch("slot95") // step 1 refuses; then undo has nothing recorded
	w2.refuses("1")
	if _, code := w2.run("undo"); code != 0 || w2.writes() != "" || !w2.has("slot95") {
		t.Errorf("undo after a refused step 1: exit %d", code)
	}
}

func TestAWrongKeySwappedInBetweenIsRefused(t *testing.T) {
	for _, swap := range []string{"another 5C NFC", "the Nano FIPS", "two keys"} {
		t.Run(swap, func(t *testing.T) {
			w := newWorld(t)
			w.steps("1", "2", "3")
			switch swap {
			case "another 5C NFC":
				w.setKeys("22222222|YubiKey 5C NFC|5.8.0")
			case "the Nano FIPS":
				w.setKeys("33333333|YubiKey 5C Nano FIPS|5.4.3")
			default:
				w.setKeys(serial+"|YubiKey 5C NFC|5.8.0", "33333333|YubiKey 5C Nano FIPS|5.4.3")
			}
			w.touch("slot95") // whatever is in the other key's slot 95
			for _, step := range []string{"4", "undo"} {
				w.refuses(step)
			}
			if w.writes() != "" {
				t.Errorf("writes %q", w.writes())
			}
			if !w.stateExists() {
				t.Error("the folder was removed")
			}
		})
	}
}

func TestASlotThatHoldsSomeoneElsesKeyIsNeverTouched(t *testing.T) {
	t.Run("at step 1", func(t *testing.T) {
		w := newWorld(t)
		w.set("slot95", "other-key")
		w.refuses("1")
		if w.writes() != "" {
			t.Error("wrote")
		}
	})
	t.Run("between steps 3 and 4", func(t *testing.T) {
		w := newWorld(t)
		w.steps("1", "2", "3")
		w.set("slot95", "other-key")
		w.refuses("4")
		// undo leaves it alone, says so, and keeps the folder because the YubiKey differs from the start
		out, code := w.run("undo")
		if code == 0 || w.writes() != "" || !w.has("slot95") || !strings.Contains(out, "did not make") || !w.stateExists() {
			t.Errorf("exit %d, writes %q\n%s", code, w.writes(), out)
		}
	})
	t.Run("swapped after our import", func(t *testing.T) {
		w := newWorld(t)
		w.steps("1", "2", "3", "4")
		w.set("slot95", "other-key") // not the key step 4 recorded
		out, code := w.run("undo")
		if code == 0 || w.writes() != "import" || !w.has("slot95") || !strings.Contains(out, "not one this test recorded") {
			t.Errorf("exit %d, writes %q\n%s", code, w.writes(), out)
		}
		w.refuses("6")
		if w.writes() != "import" {
			t.Errorf("step 6 wrote over someone else's key: %q", w.writes())
		}
	})
	t.Run("never replaced", func(t *testing.T) {
		w := newWorld(t)
		fullRun(t, w)
		if w.has("replaced") && !strings.Contains(w.read("replaced"), "replaced") {
			t.Error("?")
		}
		if got := strings.Count(w.read("replaced"), "\n"); got != 1 { // only step 6's own over step 4's
			t.Errorf("%d keys were replaced", got)
		}
	})
}

func TestPort49NotSeeingTheKeyStopsAndUndoDeletesIt(t *testing.T) {
	w := newWorld(t)
	w.steps("1", "2", "3", "4")
	w.touch("hidden")
	out := w.refuses("5")
	if !strings.Contains(out, "DOES NOT SHIP") {
		t.Errorf("\n%s", out)
	}
	if _, code := w.run("undo"); code != 0 || w.writes() != "import,key-delete" {
		t.Errorf("exit %d, writes %s", code, w.writes())
	}
}

func TestUndoKeepsTheFolderUnlessTheYubiKeyMatchesTheStart(t *testing.T) {
	w := newWorld(t)
	w.steps("1", "2", "3", "4")
	w.touch("other9a") // something else appeared in 9a since the start
	out := w.refuses("undo")
	if !w.stateExists() || !strings.Contains(out, "does not match the start") {
		t.Errorf("folder kept %v\n%s", w.stateExists(), out)
	}
}

func TestADryRunRunsNothing(t *testing.T) {
	w := newWorld(t)
	for _, s := range []string{"1", "2", "3", "4", "5", "6", "7", "8", "9", "10", "undo"} {
		out, code := w.run("--dry-run", s)
		if code != 0 {
			t.Fatalf("--dry-run %s: exit %d\n%s", s, code, out)
		}
	}
	if w.read("log") != "" || w.read("p49log") != "" || w.writes() != "" || w.stateExists() {
		t.Errorf("a dry run ran something:\n%s\n%s", w.read("log"), w.read("p49log"))
	}
	out, _ := w.run("--dry-run", "4")
	if !strings.Contains(out, "would run: ykman --device SERIAL piv keys import") {
		t.Errorf("\n%s", out)
	}
}

func TestNoPINOrKeyEverGoesInAnArgument(t *testing.T) {
	w := newWorld(t)
	fullRun(t, w)
	for _, l := range strings.Split(w.read("log"), "\n") {
		for _, bad := range []string{" --pin ", " -P ", "--management-key", " -m ", "--puk", "--new-pin", "123456"} {
			if strings.Contains(l+" ", bad) {
				t.Errorf("%q in %q", bad, l)
			}
		}
		if strings.HasPrefix(l, "ykman ") && !strings.HasPrefix(l, "ykman --device "+serial) && !strings.HasPrefix(l, "ykman list") && !strings.HasPrefix(l, "ykman --version") {
			t.Errorf("a ykman line without --device: %q", l)
		}
	}
}

func TestThePromptIsAnnouncedWithItsTries(t *testing.T) {
	w := newWorld(t)
	w.steps("1", "2", "3")
	out, _ := w.run("4")
	for _, want := range []string{"management key", "PIN tries left: 3/3", "never sees it"} {
		if !strings.Contains(out, want) {
			t.Errorf("step 4 never says %q:\n%s", want, out)
		}
	}
}

func TestAnAgentWithoutATokenKeyIsSaidPlainly(t *testing.T) {
	w := newWorld(t)
	w.steps("1")
	w.write(filepath.Join(w.dir, "p49version"), version, 0o644)
	// make the stub print the agent's refusal
	body := "#!/bin/bash\n" + `case "$1" in version) echo "port49 ` + version + `";; *) echo "the session key is not on a token";; esac` + "\n"
	w.write(w.folder+"/port49-touchslot", body, 0o755)
	if out, code := w.run("2"); code == 0 || !strings.Contains(out, "not on a token") {
		t.Errorf("exit %d\n%s", code, out)
	}
}

// Step 6 replaces only the key step 4 imported: a key put in slot 95 since is never generated over.
func TestStep6WillNotReplaceAKeyItDidNotImport(t *testing.T) {
	w := newWorld(t)
	w.steps("1", "2", "3", "4", "5")
	w.set("slot95", "other-key")
	out := w.refuses("6")
	if w.writes() != "import" || !strings.Contains(out, "not the one step 4 imported") || w.has("replaced") && strings.Contains(w.read("replaced"), "replaced") {
		t.Errorf("writes %q\n%s", w.writes(), out)
	}
}

// A YubiKey that differs from the start at undo is reported, whatever the folder.
func TestUndoSaysWhatDiffersAndKeepsTheFolder(t *testing.T) {
	w := newWorld(t)
	w.steps("1", "2", "3", "4")
	w.set("chuid", "changed") // the YubiKey's CHUID changed behind our back
	out := w.refuses("undo")
	if !w.stateExists() || !strings.Contains(out, "does not match the start") || w.writes() != "import,key-delete" {
		t.Errorf("writes %q\n%s", w.writes(), out)
	}
}

// The config is the owner's own file: a changed one keeps the folder, and a repeated undo never touches a key again.
func TestACleanupNeedsTheUndoAndTheConfigAsSaved(t *testing.T) {
	w := newWorld(t)
	fullRun(t, w)
	w.refuses("cleanup") // the undo has not finished
	was := w.writes()
	if !w.stateExists() {
		t.Error("cleanup before undo removed the folder")
	}
	w.write(w.realCfg, "broker: https://other.example\n", 0o600) // the config differs from step 1
	out := w.refuses("undo")
	if !strings.Contains(out, "not as it was") || !w.stateExists() {
		t.Errorf("a changed config did not keep the folder:\n%s", out)
	}
	afterFirst := w.writes()
	if afterFirst == was {
		t.Errorf("the first undo deleted nothing: %s", afterFirst)
	}
	w.refuses("undo") // again: finished, so no key is touched, config still differs
	w.refuses("cleanup")
	if w.writes() != afterFirst {
		t.Errorf("a repeated undo wrote again: %q then %q", afterFirst, w.writes())
	}
	w.write(w.realCfg, "broker: https://b.example:8443\n", 0o600)
	w.steps("cleanup")
	if w.stateExists() {
		t.Error("state kept after a good cleanup")
	}
	if w.writes() != afterFirst {
		t.Errorf("cleanup wrote to the key: %q", w.writes())
	}
}

func TestUndoTwiceAndWithAnotherKeyPluggedInTouchesNothingMore(t *testing.T) {
	w := newWorld(t)
	fullRun(t, w)
	body, _ := os.ReadFile(w.script)
	w.steps("undo")
	done := w.writes()
	// a new terminal, the folder and script put back, another YubiKey in with a key in slot 95
	os.MkdirAll(w.folder, 0o700)
	w.write(w.script, string(body), 0o644)
	w.setKeys("22222222|YubiKey 5C NFC|5.8.0")
	w.touch("slot95")
	if out, code := w.run("undo"); code != 0 || w.writes() != done || !strings.Contains(out, "nothing was written") {
		t.Errorf("second undo: exit %d, writes %q\n%s", code, w.writes(), out)
	}
	if !w.has("slot95") {
		t.Error("slot 95 on the other key was touched")
	}
}

func TestUndoAfterStepsThatMadeNoKeyWritesNothing(t *testing.T) {
	w := newWorld(t)
	w.steps("1", "2", "3")
	if out, code := w.run("undo"); code != 0 || w.writes() != "" {
		t.Errorf("exit %d, writes %q\n%s", code, w.writes(), out)
	}
	if w.stateExists() {
		t.Error("state kept")
	}
}
