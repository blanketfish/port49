//go:build lab

package lab

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// Each L49 phase has its own compose directory, so phase B's stack does not
// remove phase A's logs (startComposeWith removes its directory).
func TestComposeDirNamesEachPhase(t *testing.T) {
	if got := composeDirName("arista_eos", ""); got != "compose-arista_eos" {
		t.Errorf("no phase: %q", got)
	}
	a, bc := composeDirName("arista_eos", "a"), composeDirName("arista_eos", "bc")
	if a != "compose-arista_eos-a" || bc != "compose-arista_eos-bc" {
		t.Errorf("phases: %q, %q", a, bc)
	}
}

const oxidizedStaleLog = `I, [2026-10-08T02:19:01.100 #1]  INFO -- : lib/oxidized/nodes.rb: Loaded 1 nodes
E, [2026-10-08T02:19:05.200 #8] ERROR -- : 172.100.100.11 raised Errno::ENOTTY with msg "Inappropriate ioctl for device"
E, [2026-10-08T02:19:05.300 #8] ERROR -- : 172.100.100.11 status no_connection, retries exhausted, creating crashfile
I, [2026-10-08T02:19:06.000 #8]  INFO -- : Configuration updated for nothing
`

func TestStaleRunExcerptKeepsClassAndMessage(t *testing.T) {
	got, err := staleRunExcerpt(oxidizedStaleLog, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"Errno::ENOTTY", "Inappropriate ioctl for device", "creating crashfile"} {
		if !strings.Contains(got, want) {
			t.Errorf("excerpt lacks %q: %q", want, got)
		}
	}
	if strings.Contains(got, "Loaded 1 nodes") || strings.Contains(got, "Configuration updated") {
		t.Errorf("excerpt holds unrelated lines: %q", got)
	}
}

func TestStaleRunExcerptRefusesASecret(t *testing.T) {
	log := oxidizedStaleLog + `E, [x] ERROR -- : 172.100.100.11 raised Net::SSH::AuthenticationFailed with msg "tok-SECRET-1"` + "\n"
	if got, err := staleRunExcerpt(log, []string{"tok-SECRET-1"}); err == nil || strings.Contains(got, "tok-SECRET-1") {
		t.Errorf("a registered secret was quoted: %q, %v", got, err)
	}
	jws := `E, [x] ERROR -- : raised Errno::ENOTTY eyJhbGciOiJF.eyJzdWIiOiJ4.c2ln` + "\n"
	if got, err := staleRunExcerpt(jws, nil); err == nil || strings.Contains(got, "eyJ") {
		t.Errorf("a compact JWS was quoted: %q, %v", got, err)
	}
}

func TestStaleRunExcerptOfAQuietLogIsEmpty(t *testing.T) {
	got, err := staleRunExcerpt("I, [x]  INFO -- : all quiet\n", nil)
	if err != nil || got != "" {
		t.Errorf("got %q, %v", got, err)
	}
}

func TestCrashfilesListsOnlyFiles(t *testing.T) {
	dir := t.TempDir()
	if got := crashfiles(dir); len(got) != 0 {
		t.Errorf("no crash directory: %v", got)
	}
	// Oxidized's node crashfiles are ROOT/crashes/<ip> (node.rb, config.rb:48);
	// ROOT/crash is the single process-crash file (cli.rb), a different thing.
	if err := os.MkdirAll(filepath.Join(dir, "crashes", "sub"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "crashes", "172.100.100.11"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	got := crashfiles(dir)
	if len(got) != 1 || got[0] != "172.100.100.11" {
		t.Errorf("got %v", got)
	}
	if processCrashed(dir) {
		t.Error("no process-crash file yet")
	}
	if err := os.WriteFile(filepath.Join(dir, "crash"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if !processCrashed(dir) {
		t.Error("the process-crash file is missed")
	}
}

// The directory the harness reads crashfiles from must be Oxidized's ROOT in
// the container: OXIDIZED_HOME, else $HOME/.config/oxidized, and that path must
// be a host mount. The example config must not move the crash directory.
func TestOxidizedRootIsAHostMountOfTheOverlay(t *testing.T) {
	raw, err := os.ReadFile("compose/oxidized.yaml")
	if err != nil {
		t.Fatal(err)
	}
	got, err := oxidizedHostRoot(raw, "/L")
	if err != nil {
		t.Fatal(err)
	}
	if want := "/L/oxidized"; got != want {
		t.Errorf("host root %q, want %q (startOxidized's o.dir)", got, want)
	}
	cfg, err := os.ReadFile("../../examples/oxidized/config")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(cfg), "\ncrash:") {
		t.Error("examples/oxidized/config sets crash:; the harness reads ROOT/crashes")
	}
	if _, err := oxidizedHostRoot([]byte("services:\n  oxidized:\n    environment:\n      HOME: /elsewhere\n    volumes:\n      - ${PORT49_COMPOSE_LOCAL}/oxidized:/oxhome/.config/oxidized\n"), "/L"); err == nil {
		t.Error("a mount that is not at ROOT was accepted")
	}
}

// A token that straddles the 220-character cut is caught: the whole line is
// checked before it is cut.
func TestStaleRunExcerptScrubsBeforeItCuts(t *testing.T) {
	secret := "tok-ABCDEFGHIJKLMNOP-0123456789"
	line := "E, [x] ERROR -- : raised Errno::ENOTTY msg " + strings.Repeat("p", 220-len("E, [x] ERROR -- : raised Errno::ENOTTY msg ")-8) + secret
	if len(line) <= 220 || strings.Index(line, secret) >= 220 || strings.Index(line, secret)+len(secret) <= 220 {
		t.Fatalf("fixture does not straddle the cut: %d", len(line))
	}
	got, err := staleRunExcerpt(line+"\n", []string{secret})
	if err == nil || got != "" {
		t.Errorf("a token across the cut survived: %q, %v", got, err)
	}
}

func TestCrashfilesSince(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "crashes")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	old, fresh := filepath.Join(dir, "172.100.100.11"), filepath.Join(dir, "172.100.100.12")
	for _, p := range []string{old, fresh} {
		if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	since := time.Now()
	if err := os.Chtimes(old, since.Add(-time.Hour), since.Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(fresh, since, since); err != nil {
		t.Fatal(err)
	}
	got := crashfilesSince(root, since)
	if len(got) != 1 || got[0] != "172.100.100.12" {
		t.Errorf("got %v", got)
	}
	// a file that already existed and was overwritten by the run counts
	if err := os.Chtimes(old, since.Add(time.Second), since.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if got := crashfilesSince(root, since); len(got) != 2 {
		t.Errorf("an overwritten crashfile was missed: %v", got)
	}
}

func TestOxidizedDownWhy(t *testing.T) {
	if why := oxidizedDownWhy(false, nil); why != "" {
		t.Errorf("alive: %q", why)
	}
	if why := oxidizedDownWhy(true, nil); why != "" {
		t.Errorf("a process-crash file with the REST API answering is not down: %q", why)
	}
	if why := oxidizedDownWhy(true, errors.New("connection refused")); !strings.Contains(why, "process-crash file") {
		t.Errorf("crashed: %q", why)
	}
	if why := oxidizedDownWhy(false, errors.New("connection refused")); !strings.Contains(why, "REST") || strings.Contains(why, "process-crash file exists") {
		t.Errorf("gone without a crash file: %q", why)
	}
}

func TestScrubWrapperSaid(t *testing.T) {
	if got := scrubWrapperSaid("node leaf1 queued", []string{"s3cret-token-1"}); got != "node leaf1 queued" {
		t.Errorf("clean text changed: %q", got)
	}
	got := scrubWrapperSaid("login s3cret-token-1 failed", []string{"s3cret-token-1"})
	if strings.Contains(got, "s3cret") || !strings.Contains(got, "withheld") {
		t.Errorf("leak kept: %q", got)
	}
}

func TestOfferedMethods(t *testing.T) {
	m, ok := offeredMethods("x@172.100.100.11: Permission denied (publickey,keyboard-interactive).\n")
	if !ok || m != "publickey,keyboard-interactive" {
		t.Errorf("%q, %v", m, ok)
	}
	if _, ok := offeredMethods("ssh: connect to host 172.100.100.11 port 22: Connection refused\n"); ok {
		t.Error("a refused connection read as an answer")
	}
}

// Phase A's line states no device fact it did not measure.
func TestAuthMethodsLineStatesOnlyWhatWasMeasured(t *testing.T) {
	for _, plat := range []string{"arista_eos", "cisco_nxos", "juniper_vsrx"} {
		for _, ok := range []bool{true, false} {
			got := authMethodsLine(plat, "none password keyboard-interactive", ok)
			if !strings.Contains(got, "`auth_methods`") || !strings.Contains(got, "`eos` model alone") || strings.Contains(got, "offers only") || strings.Contains(got, ".md:") {
				t.Errorf("%s/%v: %q", plat, ok, got)
			}
			if ok != strings.Contains(got, "none password keyboard-interactive") {
				t.Errorf("%s/%v: offered methods quoted only when read: %q", plat, ok, got)
			}
			if (plat == "arista_eos") != strings.Contains(got, "L4-error-arista_eos.md") {
				t.Errorf("%s: the EOS citation belongs to the EOS note alone: %q", plat, got)
			}
		}
	}
}

func TestJWSShapeCoversAFivePartJWE(t *testing.T) {
	jwe := "eyJhbGciOiJkaXIifQ..aXY.Y2lwaGVydGV4dA.dGFn"
	if got := jwsShape.ReplaceAllString("x="+jwe+" y", "<r>"); got != "x=<r> y" {
		t.Errorf("a JWE keeps parts: %q", got)
	}
}

// Zero authorize_command records is a measurement, not a fault: Junos sends no
// per-command TACACS+ authorization for Oxidized's commands.
func TestAuthorizationLine(t *testing.T) {
	if got := authorizationLine("juniper_vsrx", 3); got != "" {
		t.Errorf("records arrived, nothing to add: %q", got)
	}
	junos := authorizationLine("juniper_vjunos-router", 0)
	if !strings.Contains(junos, "sent no per-command authorization for Oxidized's commands") || strings.Contains(junos, "unenforced_rules") {
		t.Errorf("junos is sent its rules at login, so no snippet report is cited: %q", junos)
	}
	eos := authorizationLine("arista_eos", 0)
	if !strings.Contains(eos, "sent no per-command authorization for Oxidized's commands") || strings.Contains(eos, "unenforced_rules") {
		t.Errorf("no platform is said to be consistent with unenforced_rules: %q", eos)
	}
}

// What a phase waits for is the redeem; authorize_command rides along when it
// arrives within the quiet period.
func TestSettleOnRedeemAloneTakesLateAuthorizeCommand(t *testing.T) {
	rec := func(ev string) map[string]any {
		return map[string]any{"event": ev, "session": map[string]any{"username": oxidizedUser}}
	}
	start := time.Now()
	read := func() []map[string]any {
		recs := []map[string]any{rec("redeem")}
		if time.Since(start) > 30*time.Millisecond {
			recs = append(recs, rec("authorize_command"))
		}
		return recs
	}
	got, ok := settleRecordsFn(read, wantsEvents(oxidizedUser, "redeem"), 150*time.Millisecond, time.Second)
	if !ok || len(got) != 2 {
		t.Errorf("ok=%v, %d records", ok, len(got))
	}
	// with none, the wait still ends (a measured zero) at the quiet period
	only := func() []map[string]any { return []map[string]any{rec("redeem")} }
	begin := time.Now()
	got, ok = settleRecordsFn(only, wantsEvents(oxidizedUser, "redeem"), 100*time.Millisecond, 5*time.Second)
	if !ok || len(got) != 1 || time.Since(begin) > time.Second {
		t.Errorf("ok=%v, %d records, %v", ok, len(got), time.Since(begin))
	}
}

// The checks of a backup see lines, whichever form the answer has.
func TestOxidizedTextIsTheLinesOfTheBackup(t *testing.T) {
	const cfg = "# Model: vmx\nsystem {\n    host-name srx1;\n}\n"
	for form, v := range map[string]any{"a list of lines": strings.SplitAfter(cfg, "\n"), "one string": cfg} {
		body, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		got, said, err := oxidizedText(body)
		if err != nil || got != cfg || said != form {
			t.Fatalf("%s: %q, %q, %v", form, got, said, err)
		}
	}
	for _, bad := range []string{cfg, `{"system":1}`, `[1]`, `[]`, `""`, `null`, ""} {
		if got, _, err := oxidizedText([]byte(bad)); err == nil || got != "" || strings.Contains(err.Error(), "system") {
			t.Errorf("%q was read as %q, %v", bad, got, err)
		}
	}
}

// A backup is compared with phase A's by the known words its top-level lines start with, on Junos and on the other
// platforms; only known words, counts and sizes are said.
func TestBackupBlocksAreTheTopLevelNamesAndNothingElse(t *testing.T) {
	junos := "## Last commit: today\nversion 23.4R2;\nsystem {\n    host-name srx1;\n    login {\n        user x;\n    }\n}\ninterfaces {\n    fxp0 {\n    }\n}\n"
	if got, other := backupBlocks(junos); strings.Join(got, ",") != "interfaces,system,version" || other != 0 {
		t.Errorf("junos blocks: %v %d", got, other)
	}
	eos := "! Command: show running-config\nhostname leaf1\ninterface Ethernet1\n   no shutdown\ninterface Ethernet2\naaa authorization exec default local\nend\n"
	if got, _ := backupBlocks(eos); strings.Join(got, ",") != "aaa,end,hostname,interface" {
		t.Errorf("eos blocks: %v", got)
	}
	// The text of a banner starts in column 0: its words are counted, never returned.
	banner := "hostname leaf1\nbanner login\nWelcome to leaf1\nEOF\ninterface Ethernet1\n"
	got, other := backupBlocks(banner)
	if strings.Join(got, ",") != "banner,hostname,interface" || other != 2 {
		t.Errorf("banner: %v, %d other lines", got, other)
	}
	whole, _ := backupBlocks(junos)
	if m := missingBlocks(whole, junos); len(m) != 0 {
		t.Errorf("a whole backup lacks %v", m)
	}
	cut := "version 23.4R2;\nsystem {\n    host-name srx1;\n}\n"
	if m := strings.Join(missingBlocks(whole, cut), ","); m != "interfaces" {
		t.Errorf("a backup with a host-name and no interfaces lacks %q, want interfaces", m)
	}
	if missingBlocks(whole, "") == nil {
		t.Error("an empty backup lacks nothing")
	}
}

// Junos keeps the name of a section it refuses and writes ACCESS-DENIED in its place, so the names all count as there:
// the count of ACCESS-DENIED is what shows it (L26c, L68).
func TestAccessDeniedSectionsAreCountedWhateverTheirNames(t *testing.T) {
	refused := "version /* ACCESS-DENIED */;\nsystem {\n    host-name srx1;\n}\ninterfaces { /* ACCESS-DENIED */ };\nsecurity { /* ACCESS-DENIED */ };\n"
	whole := "version 23.4R2;\nsystem {\n    host-name srx1;\n}\ninterfaces {\n    fxp0 {\n    }\n}\nsecurity {\n    x;\n}\n"
	base, _ := backupBlocks(whole)
	if m := missingBlocks(base, refused); len(m) != 0 {
		t.Fatalf("the names are all there, as the comparison sees it: %v", m)
	}
	if n := accessDenied(refused); n != 3 {
		t.Errorf("ACCESS-DENIED counted %d times, want 3", n)
	}
	if n := accessDenied(whole); n != 0 {
		t.Errorf("a whole backup has %d", n)
	}
}

// A backup more than 10% smaller than phase A's is not whole.
func TestShorterByMoreThanTenPercent(t *testing.T) {
	for _, c := range []struct {
		base, got int
		want      bool
	}{{1000, 1000, false}, {1000, 900, false}, {1000, 899, true}, {1000, 1200, false}, {0, 0, false}} {
		if got := shorterByMoreThan(c.base, c.got, 10); got != c.want {
			t.Errorf("base %d, got %d: %v, want %v", c.base, c.got, got, c.want)
		}
	}
}

// The secrets of the fixtures are made when the test runs (fixtureSecret), so that no value is in the source.
const junosTemplate = `## Last commit: 2026-12-28 01:02:03 UTC by someone
version 23.4R2-S2.1;
system {
    host-name srx1;
    tacplus-server {
        10.0.0.1 {
            secret "@ONE@";
        }
    }
    radius-server {
        10.0.0.4 {
            secret "@RADIUS@";
        }
    }
    accounting {
        destination {
            tacplus {
                server {
                    10.0.0.1 {
                        secret "@TWO@";
                    }
                }
            }
        }
    }
    login {
        user oxidized {
            class readonly;
            authentication {
                encrypted-password "@PW1@";
            }
        }
        user admin {
            class super-user;
            authentication {
                encrypted-password "@PW2@";
            }
        }
    }
}
interfaces {
    ge-0/0/0 {
        description "uplink";
    }
}
`

// fixtureSecret is a random value of a device's secret, made for one test.
func fixtureSecret(t *testing.T) string {
	t.Helper()
	b := make([]byte, 12)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(b)
}

func without(cfg string, drop ...string) string {
	var out []string
	for _, ln := range strings.Split(cfg, "\n") {
		keep := true
		for _, d := range drop {
			if strings.Contains(ln, d) {
				keep = false
			}
		}
		if keep {
			out = append(out, ln)
		}
	}
	return strings.Join(out, "\n")
}

// junosFixture is the backup of phase A, with the values of this test.
type junosValues struct{ one, two, radius, pw1, pw2 string }

func junosFixture(t *testing.T) (string, junosValues) {
	t.Helper()
	v := junosValues{fixtureSecret(t), fixtureSecret(t), fixtureSecret(t), fixtureSecret(t), fixtureSecret(t)}
	return strings.NewReplacer("@ONE@", v.one, "@TWO@", v.two, "@RADIUS@", v.radius, "@PW1@", v.pw1, "@PW2@", v.pw2).Replace(junosTemplate), v
}

// maskPasswords is a backup as the readonly role gets it: the password of each user is a comment.
func maskPasswords(cfg string, v junosValues) string {
	for _, pw := range []string{v.pw1, v.pw2} {
		cfg = strings.Replace(cfg, `encrypted-password "`+pw+`";`, `encrypted-password /* SECRET-DATA */;`, 1)
	}
	return cfg
}

func TestMissingLinesCountsTheSecretsAndNamesNoValue(t *testing.T) {
	whole, v := junosFixture(t)
	// as L101 measured: both TACACS+ secrets gone, the passwords masked: 2 of 2, and 2 masked lines
	l101 := maskPasswords(without(whole, v.one, v.two), v)
	missing, secrets, masked, blocks, other := missingLines(whole, l101)
	if missing != 2 || secrets != 2 || masked != 2 || len(blocks) != 0 || other != 0 {
		t.Errorf("as L101 measured: %d missing, %d secrets, %d masked, blocks %v, other %d", missing, secrets, masked, blocks, other)
	}
	// the mark Junos puts after a secret is no difference; a value that differs is
	trailing := strings.Replace(whole, `encrypted-password "`+v.pw1+`";`, `encrypted-password "`+v.pw1+`"; ## SECRET-DATA`, 1)
	if missing, _, masked, _, _ = missingLines(whole, trailing); missing != 0 || masked != 0 {
		t.Errorf("a value followed by the mark: %d missing, %d masked", missing, masked)
	}
	another := strings.Replace(whole, `encrypted-password "`+v.pw1+`";`, `encrypted-password "`+fixtureSecret(t)+`"; ## SECRET-DATA`, 1)
	if missing, _, masked, _, _ = missingLines(whole, another); missing != 1 || masked != 0 {
		t.Errorf("another value: %d missing, %d masked", missing, masked)
	}
	// a password line that is really gone is missing, and is no TACACS+ secret
	gone := without(maskPasswords(whole, v), "encrypted-password /* SECRET-DATA */")
	if missing, secrets, masked, blocks, _ = missingLines(whole, gone); missing != 2 || secrets != 0 || masked != 0 || !slices.Equal(blocks, []string{"system"}) {
		t.Errorf("passwords gone: %d missing, %d secrets, %d masked, blocks %v", missing, secrets, masked, blocks)
	}
	// a RADIUS secret that is missing is no TACACS+ secret: it counts as missing and fails
	missing, secrets, _, blocks, _ = missingLines(whole, without(whole, v.radius))
	if missing != 1 || secrets != 0 || !slices.Equal(blocks, []string{"system"}) {
		t.Errorf("a RADIUS secret: %d missing, %d secrets, blocks %v", missing, secrets, blocks)
	}
	// each TACACS+ secret alone
	for name, drop := range map[string]string{"tacplus-server": v.one, "accounting": v.two} {
		if missing, secrets, _, _, _ = missingLines(whole, without(whole, drop)); missing != 1 || secrets != 1 {
			t.Errorf("the %s secret alone: %d missing, %d secrets", name, missing, secrets)
		}
	}
	// a timestamp that differs is no line
	if missing, _, _, _, _ = missingLines(whole, strings.Replace(whole, "01:02:03", "09:09:09", 1)); missing != 0 {
		t.Errorf("a changed timestamp counts: %d", missing)
	}
	// another line lacking too: it is counted, not a secret, and only its top-level block is named
	missing, secrets, _, blocks, other = missingLines(whole, without(whole, v.one, v.two, `description "uplink"`))
	if missing != 3 || secrets != 2 || !slices.Equal(blocks, []string{"interfaces"}) || other != 0 {
		t.Errorf("one more line lacking: %d missing, %d secrets, blocks %v, other %d", missing, secrets, blocks, other)
	}
	// the same line under another block is another line
	moved := strings.Replace(whole, `class readonly;`, `class super-user;`, 1)
	if missing, secrets, _, blocks, _ = missingLines(whole, moved); missing != 1 || secrets != 0 || !slices.Equal(blocks, []string{"system"}) {
		t.Errorf("a changed line: %d %d %v", missing, secrets, blocks)
	}
	// a line present twice in phase A and once in this one is missing once
	twice := whole + "interfaces {\n    ge-0/0/0 {\n        description \"uplink\";\n    }\n}\n"
	if missing, _, _, _, _ = missingLines(twice, whole); missing != 3 {
		// the repeated block, its inner block and the description
		t.Errorf("a repeated block: %d", missing)
	}
	// no result holds a value: the only strings returned are words of knownBlocks
	for _, b := range blocks {
		if !knownBlocks[b] {
			t.Errorf("%q is not a known block word", b)
		}
	}
}

func TestMissingLinesOnAristaAndCisco(t *testing.T) {
	va, vc := fixtureSecret(t), fixtureSecret(t)
	arista := "! Command: show running-config\nhostname leaf1\ntacacs-server host 10.0.0.1 key " + va + "\naaa authentication login default group tacacs+ local\ninterface Ethernet1\n   description x\n"
	cisco := "Building configuration...\nhostname r1\ntacacs server t1\n address ipv4 10.0.0.1\n key " + vc + "\naaa new-model\n"
	for name, c := range map[string]struct{ cfg, secret string }{"arista": {arista, va}, "cisco": {cisco, vc}} {
		if m, s, _, b, o := missingLines(c.cfg, c.cfg); m != 0 || s != 0 || len(b) != 0 || o != 0 {
			t.Errorf("%s against itself: %d %d %v %d", name, m, s, b, o)
		}
		if m, s, _, _, _ := missingLines(c.cfg, without(c.cfg, c.secret)); m != 1 || s != 1 {
			t.Errorf("%s without its key: %d missing, %d secrets", name, m, s)
		}
		if m, s, _, b, _ := missingLines(c.cfg, without(c.cfg, c.secret, "aaa ")); m != 2 || s != 1 || !slices.Equal(b, []string{"aaa"}) {
			t.Errorf("%s without a key and an aaa line: %d %d %v", name, m, s, b)
		}
	}
}

// The config the lab runs is the example with the REST port changed, and remove_secret false in phases A to C and the example's own
// true in phase E.
func TestTheLabRunsTheExampleWithRemoveSecretAsThePhaseSays(t *testing.T) {
	raw, err := os.ReadFile("../../examples/oxidized/config")
	if err != nil {
		t.Fatal(err)
	}
	example := string(raw)
	shipped, err := harnessOxidizedConfig(example, true)
	if err != nil {
		t.Fatal(err)
	}
	if want := strings.Replace(example, "rest: 127.0.0.1:8888\n", "rest: 127.0.0.1:18888\n", 1); shipped != want {
		t.Error("phase E's config is not the example as it ships, with only the REST port changed")
	}
	whole, err := harnessOxidizedConfig(example, false)
	if err != nil {
		t.Fatal(err)
	}
	if want := strings.Replace(shipped, "remove_secret: true", "remove_secret: false", 1); whole != want || !strings.Contains(whole, "remove_secret: false") {
		t.Error("phases A to C do not run the example with remove_secret false and nothing else changed")
	}
	// an example without the setting is refused, so that the lab cannot start from a config that no longer ships it
	if _, err := harnessOxidizedConfig(strings.Replace(example, "remove_secret: true", "remove_secret: false", 1), true); err == nil {
		t.Error("an example that does not ship remove_secret: true was accepted")
	}
}
