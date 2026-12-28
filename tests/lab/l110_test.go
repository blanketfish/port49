//go:build lab

package lab

import (
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/blanketfish/port49/tests/lab/labcreds"
	"github.com/blanketfish/port49/tests/lab/labpcap"
)

// L110: a device put back from an Oxidized backup, by the steps of examples/oxidized/README.md ("Put a device back from a backup").
// With the shipped example (`remove_secret: true`) and the example's role, on each platform: a backup is made; the steps are
// followed (the git command, the marks, the values put back, made at run time); the running device is changed visibly (hostname,
// one interface description, the TACACS+ server removed); the restored file is loaded with the platform's own replace command; and
// the break-glass account and port49 are logged in with. A note says what the platform did with the file, whether the running
// configuration is as it was, and whether the page's table was complete. A value is never in a note, a log or an argument; the
// copies of the restored file are 0600 and removed, also after a failure.

const l110Claim = "A device put back from an Oxidized backup, by the page's own steps (`examples/oxidized/README.md`, \"Put a device back from a backup\"). With the shipped Oxidized example (`remove_secret: true`) and the example's role: a backup is taken; each step of the page is followed, the values made at run time; the running device is then changed (hostname, one interface description, the TACACS+ server removed) and the restored file is loaded with the platform's replace command, over the break-glass account. PASS iff the platform takes the file as it is (PASS WITH THE EDIT when it takes it only after one edit that the note gives as a command to type: the page then says so), the running configuration afterwards equals the one before (every line, secrets by kind only), the break-glass account logs in, and a login through port49 works. The note says which lines a platform refused, whether the page's table named every secret the backup lacked, and the command that worked where the page says \"the way you always restore this platform\"."

// l110Platform is what differs by platform: the commands the page leaves to the reader.
type l110Platform struct {
	show        string                     // prints the running configuration
	prepare     []string                   // configuration lines the transfer needs (not undone: the replace removes them)
	mutate      []string                   // the visible changes, as configuration lines
	undo        func(node string) []string // puts the device as it was, whatever the restore did
	copyCmds    func(url string) []string  // each way to have the device fetch the file, in order
	replaceCmds []string                   // each way to replace the running configuration, in order
	remove      string                     // deletes the file on the device
	mergeHelp   string                     // asks the help what a copy of the file can be sent to
	saveCmd     string                     // keeps the device's own configuration, secrets included, in a file on it
	rollbackCmd string                     // puts that file back as the configuration
	dropSaved   string                     // deletes that file
}

const l110File = "l110.restore"

var l110Platforms = map[string]l110Platform{
	"arista_eos": {
		show:   "show running-config",
		mutate: []string{"interface Management1", "description l110", "exit", "aaa group server tacacs+ port49", "no server 172.100.100.1", "exit", "no tacacs-server host 172.100.100.1"},
		undo: func(node string) []string {
			return append([]string{"hostname " + node, "interface Management1", "no description", "exit"}, secondServerLinesFor("172.100.100.1")...)
		},
		copyCmds: func(url string) []string {
			return []string{"copy " + url + " flash:" + l110File, "copy " + url + " vrf MGMT flash:" + l110File}
		},
		replaceCmds: []string{"configure replace flash:" + l110File, "configure replace flash:" + l110File + " ignore-errors"},
		remove:      "delete flash:" + l110File,
		mergeHelp:   "copy flash:" + l110File + " ?",
		saveCmd:     "copy running-config flash:l110.before",
		rollbackCmd: "configure replace flash:l110.before",
		dropSaved:   "delete flash:l110.before",
	},
	"cisco_nxos": {
		show:   "show running-config",
		mutate: []string{"interface mgmt0", "description l110", "exit", "aaa group server tacacs+ port49", "no server 172.100.100.1", "exit", "no tacacs-server host 172.100.100.1"},
		undo: func(node string) []string {
			return append([]string{"hostname " + node, "interface mgmt0", "no description", "exit"}, secondServerLinesFor("172.100.100.1")...)
		},
		copyCmds: func(url string) []string {
			return []string{"copy " + url + " bootflash:" + l110File + " vrf management", "copy " + url + " bootflash:" + l110File}
		},
		replaceCmds: []string{"configure replace bootflash:" + l110File + " verbose", "configure replace bootflash:" + l110File + " best-effort verbose"},
		remove:      "delete bootflash:" + l110File + " no-prompt",
		mergeHelp:   "copy bootflash:" + l110File + " ?",
		saveCmd:     "copy running-config bootflash:l110.before",
		rollbackCmd: "configure replace bootflash:l110.before verbose",
		dropSaved:   "delete bootflash:l110.before no-prompt",
	},
	"cisco_iosxe": {
		show:    "show running-config",
		prepare: []string{"ip http client source-interface GigabitEthernet1"},
		mutate:  []string{"interface GigabitEthernet1", "description l110", "exit", "aaa group server tacacs+ port49", "no server name port49-host", "exit", "no tacacs server port49-host"},
		undo: func(node string) []string {
			return []string{"hostname " + node, "interface GigabitEthernet1", "no description", "exit", "tacacs server port49-host", "address ipv4 172.100.100.1", "key 0 " + labKeyDefault, "exit",
				"aaa group server tacacs+ port49", "server name port49-host", "exit", "no ip http client source-interface"}
		},
		copyCmds: func(url string) []string {
			return []string{"copy " + url + " flash:" + l110File}
		},
		replaceCmds: []string{"configure replace flash:" + l110File + " force"},
		remove:      "delete /force flash:" + l110File,
		mergeHelp:   "copy flash:" + l110File + " ?",
		saveCmd:     "copy running-config flash:l110.before",
		rollbackCmd: "configure replace flash:l110.before force",
		dropSaved:   "delete /force flash:l110.before",
	},
	"juniper_vjunos-router": l110Junos,
	"juniper_vsrx":          l110Junos,
}

var l110Junos = l110Platform{
	show: "show configuration",
	// The TACACS+ servers stay: with none, an empty `accounting destination tacplus` is left and the commit is refused. Their secret
	// is replaced by another value instead (added at run time, see onDevice), which commits and is as visible to the restore.
	mutate: []string{"set system host-name l110restore", "set interfaces fxp0 description l110"},
	undo: func(node string) []string {
		return []string{"set system host-name " + node, "delete interfaces fxp0 description",
			`set system tacplus-server 172.100.100.1 secret "` + labKeyDefault + `"`, "set system tacplus-server 172.100.100.1 routing-instance mgmt_junos",
			`set system accounting destination tacplus server 172.100.100.1 secret "` + labKeyDefault + `"`,
			"set system accounting destination tacplus server 172.100.100.1 routing-instance mgmt_junos"}
	},
	copyCmds: func(url string) []string {
		// the management interface is in the mgmt_junos instance, so the default instance cannot reach the host: that form goes first
		return []string{"file copy " + url + " /var/tmp/" + l110File + " routing-instance mgmt_junos", "file copy " + url + " /var/tmp/" + l110File}
	},
	replaceCmds: []string{"load override /var/tmp/" + l110File},
	remove:      "file delete /var/tmp/" + l110File,
}

// secondServerLinesFor are the lines that put a TACACS+ server and its group membership back on EOS and NX-OS.
func secondServerLinesFor(addr string) []string {
	return []string{"tacacs-server host " + addr + " key 0 " + labKeyDefault, "aaa group server tacacs+ port49", "server " + addr, "exit"}
}

// l110Refusal matches the words a device uses for a line it did not take.
var l110Refusal = regexp.MustCompile(`(?i)(^%|invalid input|error|failed|unable|cannot|not supported|aborted|unknown command|syntax error|incomplete)`)

// l110Refused are the lines of a device's reply that say a line was refused, with every value hidden, at most limit of them.
func l110Refused(reply string, values []string, limit int) (count int, shown []string) {
	for _, ln := range strings.Split(strings.ReplaceAll(reply, "\r", ""), "\n") {
		ln = strings.TrimSpace(ln)
		if ln == "" || !l110Refusal.MatchString(ln) || l110Aborted.MatchString(ln) {
			continue // "Rollback aborted after N passes" is judged by the configuration that results, not by the message
		}
		count++
		if len(shown) < limit {
			shown = append(shown, oneLineMax(maskRestoreValues(ln, values), 160))
		}
	}
	return
}

// l110Questions are the questions a device asks before a copy or a replace.
var l110Questions = []string{"(y/n)", "[y/n]", "[confirm]", "(yes/no)", "Proceed?", "Do you want to continue", "Destination filename"}

// l110Reply answers the question a device ended its output with: the bracketed default (an empty line) where it offers one,
// "y" otherwise.
func l110Reply(last string) string {
	if strings.Contains(last, "[confirm]") || strings.Contains(last, "Destination filename") {
		return ""
	}
	return "y"
}

// l110Exec sends a command at the device's prompt and answers its confirmation questions, returning everything it said.
func l110Exec(c *cliConn, cmd string, within time.Duration, prompts ...string) (string, error) {
	confirm := l110Questions
	from := len(c.transcript())
	if err := c.send(cmd); err != nil {
		return "", err
	}
	deadline := time.Now().Add(within)
	var all string // what the device said before each question too: a refusal may come before one
	for answered := 0; ; answered++ {
		tail, err := c.expectFrom(from, time.Until(deadline), append(append([]string{}, prompts...), confirm...)...)
		all += tail
		if err != nil {
			return all, err
		}
		last := tail
		if len(last) > 160 {
			last = last[len(last)-160:]
		}
		asked := false
		for _, q := range confirm {
			if strings.Contains(last, q) {
				asked = true
			}
		}
		if !asked || answered >= 3 {
			return all, nil
		}
		reply := l110Reply(last)
		if err := c.send(reply); err != nil {
			return all, err
		}
		from = len(c.transcript()) // the question just answered must not be taken for the next one
		time.Sleep(time.Second)
	}
}

type l110Run struct {
	t           *testing.T
	l           *lab
	obs         strings.Builder
	ev          stepEvidence
	secrets     []string
	version     string
	dir         string
	fatal       error
	restored    string // the file that is put back, values in it: never printed
	saved       bool   // the device's own configuration was kept in a file (Junos: as the rescue configuration) to go back to
	putBackDone bool
	withEdit    bool // the platform took the file only after an edit
	reached     bool // the device part ran, so a note is written whatever came after
	back        runningDiff
	o           *oxidized // the Compose stack, whose port49d holds the TACACS+ port
}

// l110Renamed is the host name the device is given before the restore; the file must put the old one back.
const l110Renamed = "l110restore"

// rename changes the host name over the open session, which changes the prompt every later wait looks for.
func (r *l110Run) rename(c *cliConn, from, to string) error {
	if _, err := c.sendExpect("configure terminal", 45*time.Second, from+"(config"); err != nil {
		return err
	}
	if _, err := c.sendExpect("hostname "+to, 45*time.Second, to+"(config"); err != nil {
		return err
	}
	if _, err := c.sendExpect("end", 45*time.Second, to+"#"); err != nil {
		return err
	}
	c.prompt = to + "#"
	return nil
}

// lastPrompt is the prompt of the host names that comes last in tail, "" for none.
func lastPrompt(tail string, hosts ...string) string {
	best, at := "", -1
	for _, h := range hosts {
		if i := strings.LastIndex(tail, h+"#"); i > at {
			best, at = h+"#", i
		}
	}
	return best
}

// settlePrompt sends an empty line and takes the prompt the device answers with, of the host names it may have.
func (r *l110Run) settlePrompt(c *cliConn, hosts ...string) error {
	from := len(c.transcript())
	if err := c.send(""); err != nil {
		return err
	}
	var want []string
	for _, h := range hosts {
		want = append(want, h+"#")
	}
	tail, err := c.expectFrom(from, 60*time.Second, want...)
	if err != nil {
		return err
	}
	c.prompt = lastPrompt(tail, hosts...)
	return nil
}

// breakglass runs fn over the break-glass CLI with port49d stopped. In this test port49d is the Compose stack's container, not the
// harness's own process, so that is the one to stop, and it is started again and its readiness is waited for before this returns (the device is waited for by the test, not here:
// a device with no TACACS+ server sends nothing, and that is a finding, not a reason to stop). A failure inside
// ends the test, and the stack's cleanup takes the stack down and puts the harness's port49d back.
func (r *l110Run) breakglass(t *testing.T, fn func(*cliConn) error) {
	t.Helper()
	l := r.l
	l.simStop = func() error {
		if err := r.o.c.StopDaemon(); err != nil {
			return fmt.Errorf("stopping the stack's port49d: %w", err)
		}
		return waitPortClosed(l.tacacs(), 30*time.Second)
	}
	defer func() { l.simStop = nil }()
	l.withAdminCLI(t, l110OpenCLI, fn)
	if err := r.o.c.StartDaemon(); err != nil {
		t.Fatalf("starting the stack's port49d again: %v", err)
	}
	for _, addr := range []string{"127.0.0.1:9050", "127.0.0.1:9049"} {
		deadline := time.Now().Add(3 * time.Minute)
		for !httpOK("http://" + addr + "/readyz") {
			if time.Now().After(deadline) {
				t.Fatalf("INVALID: %s/readyz not 200 in 3m after port49d was started again", addr)
			}
			time.Sleep(time.Second)
		}
	}
}

// waitPortClosed waits until nothing accepts a connection on addr.
func waitPortClosed(addr string, within time.Duration) error {
	deadline := time.Now().Add(within)
	for time.Now().Before(deadline) {
		c, err := net.DialTimeout("tcp", addr, 2*time.Second)
		if err != nil {
			return nil
		}
		c.Close()
		time.Sleep(500 * time.Millisecond)
	}
	return fmt.Errorf("something still listens on %s after %v", addr, within)
}

func (r *l110Run) say(format string, a ...any) { fmt.Fprintf(&r.obs, format+"\n", a...) }

func TestL110Restore(t *testing.T) {
	eachPlatform(t, func(t *testing.T, l *lab) {
		if _, ok := l110Platforms[l.p.name]; !ok {
			t.Skipf("L110 has no restore commands for %s", l.p.name)
		}
		// Only the logins through port49 are recorded. The restored file goes to the device over plain HTTP and holds the lab's
		// shared secret, the break-glass hash and the generated values, so the transfer must not be in the capture.
		stop := l.captureFiltered(t, "L110-restore", func() string { return l110CaptureFilter })
		defer stop()
		r := &l110Run{t: t, l: l}
		// The note is written when the device part ran, whatever came after: a failed restore is a finding with its note.
		defer func() {
			if !r.reached {
				return
			}
			if t.Failed() {
				r.say("- **How the run ended:** it did not pass; the lines above say where.")
			} else if r.withEdit {
				r.say("- **How the run ended:** passed with the edit named above; the platform does not take the file as it is.")
			}
			l.flushCapture(t)
			if raw, err := os.ReadFile(l.capAbs); err != nil {
				stop()
				os.Remove(l.capAbs)
				t.Errorf("INVALID: the capture cannot be read back to check what it holds: %v", err)
				return
			} else if n, err := packetsOutsidePort(raw, l110CapturePort); err != nil || n > 0 {
				stop()
				os.Remove(l.capAbs) // so that no copy of it reaches tests/lab/evidence
				t.Errorf("INVALID: the capture holds %d packets that are not TCP port %d (error: %v); the capture is removed and nothing is written", n, l110CapturePort, err)
				return
			}
			r.write(t, l.captureLine(t)+" "+l110NotRecorded)
		}()
		r.run(t)
	})
}

// l110CapturePort is the only port the capture of this test may hold; the filter is built from it.
const l110CapturePort = 49

// l110CaptureFilter is the capture's filter: the logins through port49 only.
var l110CaptureFilter = fmt.Sprintf("tcp port %d", l110CapturePort)

// l110NotRecorded is what the note says about the transfer.
const l110NotRecorded = "The capture holds only the logins through port49 (TCP port 49). The transfer of the restored file is not recorded: it is plain HTTP and carries the file's values."

// packetsOutsidePort counts, by header only, the packets of a capture that are not TCP with the port at one end. A packet that is
// not IPv4 TCP counts as outside. A trailing partial record is not counted.
func packetsOutsidePort(raw []byte, port uint16) (int, error) {
	f, err := labpcap.Parse(raw)
	if err != nil {
		return 0, err
	}
	n := 0
	for _, r := range f.Records {
		fl, ok := labpcap.FlowOf(f.Link, f.Bytes(r))
		if !ok || (fl.SrcPort != port && fl.DstPort != port) {
			n++
		}
	}
	return n, nil
}

// l110RunSecrets is everything that must not reach a note, a log or an error text: the generated values, the break-glass password,
// the lab's shared secret and the break-glass hash. An empty string is left out, because it would match everywhere.
func l110RunSecrets(values []string, password, sharedSecret, hash string) []string {
	out := append([]string{}, values...)
	for _, v := range []string{password, sharedSecret, hash} {
		if v != "" {
			out = append(out, v)
		}
	}
	return out
}

// l110OddSecrets says which entries of the list of secrets cannot be a key, a password or a hash (they hold white space, or are
// shorter than four characters), by position and length only: such an entry hides ordinary text and a real value may be missing.
func l110OddSecrets(secrets []string) []string {
	var odd []string
	for i, v := range secrets {
		if strings.ContainsAny(v, " \t\r\n") || len(v) < 4 {
			odd = append(odd, fmt.Sprintf("entry %d of %d has %d characters", i+1, len(secrets), len(v)))
		}
	}
	return odd
}

// junosHashOf is the encrypted password of a user in a Junos configuration, "" for none.
func junosHashOf(cfg, user string) string {
	for _, l := range configLines(cfg) {
		path, text, _ := strings.Cut(l, "\x00")
		if !strings.Contains(path, "user "+user) {
			continue
		}
		// a line of a comment that starts with the same words (the startup config's comment does) is not a statement
		if m := junosHashLine.FindStringSubmatch(strings.TrimSpace(text)); m != nil {
			return m[1]
		}
	}
	return ""
}

// junosHashLine is the statement that holds a crypt hash: `encrypted-password "$6$salt$hash";`.
var junosHashLine = regexp.MustCompile(`^encrypted-password "(\$[0-9a-z]+\$[^"\s]+)";?$`)

func (r *l110Run) run(t *testing.T) {
	l := r.l
	pf := l110Platforms[l.p.name]
	node := l.p.node
	r.dir = privateDir(t, "l110-"+l.p.name)
	t.Cleanup(func() { _ = os.RemoveAll(r.dir) }) // the copies of the file, with their values, also after a failure
	r.version = fmt.Sprintf("%s (`%s`), Oxidized %s (image `%s`)", l.p.version, l.p.image, oxidizedBuild, oxidizedImage)

	// 1. A backup, with the shipped example and the example's role.
	o := startOxidized(t, l, true, "l110", nil)
	r.o = o
	o.awaitNode(node, 3*time.Minute)
	if err := useShippedExample(o); err != nil {
		t.Fatalf("INVALID: %v", err)
	}
	o.awaitRun(node, time.Time{}, 5*time.Minute)
	start := time.Now()
	if err := wrapperFault(o.runWrapper("15m")); err != nil {
		t.Fatalf("INVALID: the backup: %v", err)
	}
	status, ended := o.awaitRun(node, start, 5*time.Minute)
	r.say("- **Stack:** the compose stack with Oxidized, `examples/oxidized/config` as it ships (`vars: {remove_secret: true}`), the example's role; one backup, run %s with status `%s`.",
		endedWord(ended, 5*time.Minute), status)
	if !ended || status != "success" {
		t.Fatalf("INVALID: the backup did not run (status %q, ended %v)", status, ended)
	}

	// 2. The page's step 1: the git command, as the page writes it.
	copyPath := filepath.Join(r.dir, node+".restore")
	gitErr := exec.Command("sh", "-c", `umask 077; git --git-dir "$1" show "HEAD:$2" > "$3"`, "sh", filepath.Join(o.dir, "configs.git"), node, copyPath).Run()
	gitWorked := gitErr == nil
	backup, readErr := os.ReadFile(copyPath)
	if !gitWorked || readErr != nil || strings.TrimSpace(string(backup)) == "" {
		// the page's command did not give a file: the backup is read through Oxidized's API so that the rest can go on
		text, err := o.fetchConfig(node)
		if err != nil || strings.TrimSpace(text) == "" {
			t.Fatalf("INVALID: no backup could be read (git show: %v; API: %v)", gitErr, err)
		}
		backup = []byte(text)
		if err := os.WriteFile(copyPath, backup, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	r.say("- **Page step 1** (`git --git-dir ~/.config/oxidized/configs.git show HEAD:%s > file`, umask 077): worked as written: %s. The copy is %d bytes, mode 0600.",
		"NODE", yesNo(gitWorked), len(backup))
	r.ev.add("git_show", map[string]any{"worked_as_written": gitWorked, "bytes": len(backup)})

	// 3. Steps 2 and 3: the marks, and the values put back.
	rs := restorer{TacacsKey: labKeyDefault, BreakglassUser: breakglassUser, BreakglassPassword: breakglassPassword, Gen: randomValue}
	if strings.HasPrefix(l.p.name, "juniper") {
		if p, err := l.startupConfigPath(); err == nil {
			if raw, err := os.ReadFile(p); err == nil {
				rs.BreakglassHash = junosHashOf(string(raw), breakglassUser)
			}
		}
		if rs.BreakglassHash == "" {
			t.Fatal("INVALID: the break-glass account's hash is not in the startup config, so it cannot be put back")
		}
	}
	restored, rep := restoreFromBackup(string(backup), rs)
	r.restored = restored
	r.secrets = append(r.secrets, l110RunSecrets(rep.Values, breakglassPassword, labKeyDefault, rs.BreakglassHash)...)
	if odd := l110OddSecrets(r.secrets); len(odd) > 0 {
		t.Fatalf("INVALID: the list of values to hide holds entries that are not values: %s", strings.Join(odd, "; "))
	}
	if err := os.WriteFile(copyPath, []byte(restored), 0o600); err != nil {
		t.Fatal(err)
	}
	r.say("- **Page steps 2 and 3** (find each mark, put a value in each place): %s.", restoreSentence(rep))
	r.ev.add("restore_file", map[string]any{"found": rep.Found, "put": rep.Put, "left": rep.Left, "added": rep.Added})

	// The table: what the backup lacks against what the running device holds, by kind.
	pre := r.deviceRead(t, pf, pf.show)
	lost := lostKinds(pre, string(backup))
	notNamed, namedNotLost := pageGaps(l.p.name, lost)
	r.say("- **Page's table for this platform** (%s): kinds the device holds with a value and the backup does not: %s. Kinds the page does not name: %s. Kinds the page names that nothing was lost of: %s.",
		strings.Join(restorePageTable[l.p.name], ", "), kindsSentence(lost), kindsSentence(notNamed), kindsSentence(namedNotLost))
	r.ev.add("page_table", map[string]any{"lost_kinds": lost, "not_named_by_page": notNamed, "named_not_lost": namedNotLost,
		"table_complete": len(notNamed) == 0})

	// 4. Change the running device visibly, load the file, and log in. Everything on the device is done with port49d stopped,
	// the way the page says to restore (the break-glass account), and the device is put back as it was afterwards.
	srv, err := serveOnce("172.100.100.1", l.p.addr, "/"+l110File, copyPath)
	if err != nil {
		t.Fatalf("INVALID: serving the restored file to the device: %v", err)
	}
	defer srv.Close()
	// The device is put back as it was on every way out, a failed test included (a cleanup runs after the note is written).
	t.Cleanup(func() { r.putBack(t, pf, pre) })
	var res l110Device
	r.breakglass(t, func(c *cliConn) error {
		res = r.onDevice(c, pf, srv)
		return nil
	})
	if res.openFault != "" {
		r.fatal = errors.New(res.openFault)
	}
	srv.Close()
	r.reached = true
	r.withEdit = res.tookWithEdit
	r.reportRestore(res) // what the restore did is written down before anything waits for the device

	// 5. A login through port49, with the key that was put back; not tried when the device has no TACACS+ server to ask.
	viaPort49 := false
	if !res.hasServer || res.keysWithValue == 0 {
		r.say("- **Login through port49 after the restore:** not tried: the configuration after the restore names port49d as a server: %s, and holds a shared secret with a value: %s.",
			yesNo(res.hasServer), yesNo(res.keysWithValue > 0))
	} else if user, token, err := o.mintLogin(t, node, "L110 restore"); err == nil {
		if outs, err := l.loginWithin(user, token, 60*time.Second, pf.show); err == nil && len(outs) > 0 && hostnameLine(outs[0]) != "" {
			viaPort49 = true
		}
	}

	// 6. Whatever the restore did, the device is put back as it was, and then it is waited for.
	back := r.putBack(t, pf, pre)
	r.say("- **The device after it was put back** differs from before in %d lines (it must be 0).", back.Differ)
	if back.Differ != 0 {
		t.Errorf("the device was not left as it was: %d lines differ after it was put back", back.Differ)
	}
	if err := l.awaitTACACS(); err != nil {
		r.say("- **After it was put back** the device sent port49d no packet within the wait: %s.", oneLineMax(maskRestoreValues(err.Error(), r.secrets), 200))
		t.Errorf("INVALID: the device does not speak to port49d after it was put back")
	}
	r.say("- **Break-glass login after the restore:** %s. **Login through port49 after the restore:** %s.", yesNo(res.breakglassOK), yesNo(viaPort49))
	r.ev.add("login", map[string]any{"breakglass_login": res.breakglassOK, "port49_login": viaPort49, "platform": l.p.name})

	if r.fatal != nil {
		t.Fatalf("INVALID: %s", maskRestoreValues(r.fatal.Error(), r.secrets))
	}
	if !(res.tookAsIs || res.tookWithEdit) || res.diff.Differ != 0 || !res.breakglassOK || !viaPort49 {
		t.Errorf("the restore did not pass: took as is %v, %d lines differ, break-glass %v, port49 %v", res.tookAsIs, res.diff.Differ, res.breakglassOK, viaPort49)
	}
}

// useShippedExample writes examples/oxidized/config as it ships into the stack and restarts Oxidized on it.
func useShippedExample(o *oxidized) error {
	raw, err := os.ReadFile(filepath.Join(o.repo, "examples", "oxidized", "config"))
	if err != nil {
		return err
	}
	cfg, err := harnessOxidizedConfig(string(raw), true)
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(o.dir, "config"), []byte(cfg), 0o600); err != nil {
		return err
	}
	if out, err := o.c.run("--profile", "oxidized", "restart", "oxidized"); err != nil {
		return fmt.Errorf("restarting Oxidized: %v\n%s", err, tailOf(out, 400))
	}
	return o.awaitREST(3 * time.Minute)
}

// l110OpenCLI opens the break-glass CLI this platform's configuration is changed over.
func l110OpenCLI(l *lab) (*cliConn, error) { return l.l110FreshLogin() }

type l110Device struct {
	openFault                        string
	mutated, hostChanged, serverGone bool
	copyWorked                       string
	replaceWorked                    string
	tookAsIs                         bool
	tookWithEdit                     bool   // accepted after the edit named in editWorked
	editWorked, editCommand          string // the edit, and the command to type for it
	editsTried                       []string
	refused                          int
	refusedShown                     []string
	diff                             runningDiff
	differing                        []string
	breakglassOK                     bool
	copyTried, replaceTried          []string
	abortPasses                      int  // "Rollback aborted after N passes": N, 0 for no such message
	copyIdx                          int  // which of the copy commands worked
	hasServer, hasGroup              bool // the configuration after the restore names the TACACS+ server, and the aaa group
	keysWithValue                    int  // TACACS+ keys with a value in the configuration after the restore
}

// show reads the running configuration over the open CLI. An error is returned, with values masked, never swallowed.
func (r *l110Run) show(c *cliConn, pf l110Platform) (string, error) {
	if strings.HasPrefix(r.l.p.name, "juniper") {
		text, err := junosRead(c, pf.show+" | no-more")
		if err != nil {
			return "", r.masked(err)
		}
		return text, nil
	}
	out, err := r.l.adminShow(c, pf.show)
	if err != nil {
		return "", r.masked(err)
	}
	text := cleanShow(out, strings.TrimSuffix(c.prompt, "#"))
	if strings.TrimSpace(text) == "" {
		return "", fmt.Errorf("`%s` answered with %d bytes and no configuration", pf.show, len(out))
	}
	return text, nil
}

// masked is err with every value of this run hidden.
func (r *l110Run) masked(err error) error {
	return errors.New(oneLineMax(maskRestoreValues(err.Error(), r.secrets), 400))
}

// junosRead runs one operational command and returns its output without the echo and the prompt. It waits for the user's prompt
// ("breakglass@host> ", or root@ on the console) and then for the line to be complete, because a prompt's first characters can
// arrive before the rest and the rest would be taken for the next command's answer.
func junosRead(c *cliConn, cmd string) (string, error) {
	from := len(c.transcript())
	if err := c.send(cmd); err != nil {
		return "", err
	}
	tail, err := c.expectFrom(from, 180*time.Second, breakglassUser+"@", "root@")
	if err != nil {
		return "", fmt.Errorf("`%s`: %w", cmd, err)
	}
	for end := time.Now().Add(15 * time.Second); time.Now().Before(end); time.Sleep(250 * time.Millisecond) {
		if t := c.transcript(); from <= len(t) && strings.HasSuffix(t[from:], "> ") {
			tail = t[from:]
			break
		}
	}
	text := junosConfigText(tail)
	if strings.TrimSpace(text) == "" {
		return "", fmt.Errorf("`%s` answered with %d bytes and no configuration", cmd, len(tail))
	}
	return text, nil
}

// junosConfigText is a command's reply without its echo (the first line) and without the prompt line and blank lines at the end.
func junosConfigText(out string) string {
	lines := strings.Split(strings.ReplaceAll(out, "\r", ""), "\n")
	if len(lines) > 0 {
		lines = lines[1:]
	}
	for len(lines) > 0 {
		last := strings.TrimSpace(lines[len(lines)-1])
		if last == "" || (strings.Contains(last, "@") && strings.HasSuffix(last, ">")) {
			lines = lines[:len(lines)-1]
			continue
		}
		break
	}
	return strings.Join(lines, "\n") + "\n"
}

// deviceRead reads the running configuration over the break-glass CLI, port49d stopped.
func (r *l110Run) deviceRead(t *testing.T, pf l110Platform, cmd string) string {
	var out string
	var rerr error
	r.breakglass(t, func(c *cliConn) error {
		out, rerr = r.show(c, pf)
		return nil
	})
	if rerr != nil {
		t.Fatalf("INVALID: the running configuration could not be read over the break-glass account: %v", rerr)
	}
	return out
}

// applyLines types configuration lines. A refusal is returned only when strict.
func (r *l110Run) applyLines(c *cliConn, pf l110Platform, lines []string, lenient bool) error {
	l := r.l
	if strings.HasPrefix(l.p.name, "juniper") {
		_, err := junosConfigure(c, lines...)
		return err
	}
	cfg := strings.TrimSuffix(c.prompt, "#") + "(config" // the prompt carries the host name the device has now
	if _, err := c.sendExpect("configure terminal", 45*time.Second, cfg); err != nil {
		return err
	}
	var first error
	for _, ln := range lines {
		got, err := c.sendExpect(ln, 60*time.Second, cfg)
		if err != nil {
			return err
		}
		if (strings.Contains(got, "% ") || strings.Contains(got, "ERROR")) && first == nil {
			first = fmt.Errorf("%q was refused by the device", ln)
		}
	}
	if _, err := c.sendExpect("end", 45*time.Second, c.prompt); err != nil {
		return err
	}
	if lenient {
		return nil
	}
	return first
}

// onDevice is steps 4 to 6 of the page on the device: the visible changes, the file fetched, the replace, the readbacks.
func (r *l110Run) onDevice(c *cliConn, pf l110Platform, srv *onceServer) (res l110Device) {
	l := r.l
	junos := strings.HasPrefix(l.p.name, "juniper")
	if junos {
		if err := junosPrepare(c); err != nil {
			res.openFault = "no Junos CLI: " + err.Error()
			return
		}
	}
	if junos { // the restore replaces everything, the root password included, so the device's own configuration is kept to go back to
		out, err := c.sendExpect("request system configuration rescue save", 120*time.Second, junosOpPrompt)
		r.saved = err == nil && !strings.Contains(out, "error")
	} else if pf.saveCmd != "" { // the same on the others: the restore puts generated values in the other accounts too
		out, err := l110Exec(c, pf.saveCmd, 120*time.Second, c.prompt)
		n, _ := l110Refused(out, nil, 1)
		r.saved = err == nil && n == 0
	}
	defer func() { // a host name the restore left behind is put right on every way out, or the next login finds no prompt it knows
		if !junos && c.prompt == l110Renamed+"#" {
			_ = r.rename(c, l110Renamed, l.p.node)
		}
	}()
	before, err := r.show(c, pf)
	if err != nil {
		res.openFault = "reading the configuration before the changes: " + err.Error()
		return
	}
	if junos {
		r.junosCheckNow(c, "on the device's own configuration, before the changes")
	} else {
		r.say("- **Shape of the file that is put back** (no value in it): %s. **Shape of the device's own running configuration:** %s.", l110Shape(r.restored), l110Shape(before))
	}
	if len(pf.prepare) > 0 {
		if err := r.applyLines(c, pf, pf.prepare, true); err != nil {
			res.openFault = "the lines the transfer needs: " + err.Error()
			return
		}
	}
	mutate := pf.mutate
	if junos {
		other := randomValue()
		r.secrets = append(r.secrets, other)
		mutate = append(append([]string{}, mutate...), `set system tacplus-server 172.100.100.1 secret "`+other+`"`,
			`set system accounting destination tacplus server 172.100.100.1 secret "`+other+`"`)
	}
	if err := r.applyLines(c, pf, mutate, false); err != nil {
		res.openFault = "changing the device before the restore: " + err.Error()
		return
	}
	if !junos { // Junos's mutate lines carry the host name; the others' prompts carry it, so it is changed on its own
		if err := r.rename(c, l.p.node, l110Renamed); err != nil {
			res.openFault = "changing the host name before the restore: " + err.Error()
			return
		}
	}
	mutated, err := r.show(c, pf)
	if err != nil {
		res.openFault = "reading the configuration after the changes: " + err.Error()
		return
	}
	if junos {
		r.junosCheckNow(c, "after the changes, before the restore")
	}
	res.mutated = true
	res.hostChanged = hostnameLine(mutated) != hostnameLine(before)
	res.serverGone = secretCounts(mutated)["tacacs_radius_key"].WithValue < secretCounts(before)["tacacs_radius_key"].WithValue
	what := "the TACACS+ server's shared secret gone from the configuration"
	if junos { // Junos shows a secret as a mark, so only the commit says it changed
		res.serverGone = true
		what = "the TACACS+ shared secret replaced by another value (the commit took it; Junos does not show it)"
	}
	r.say("- **The device changed before the restore:** hostname line changed: %s; %s: %s; description line there: %s.",
		yesNo(res.hostChanged), what, yesNo(res.serverGone), yesNo(strings.Contains(mutated, "description l110")))

	// The file reaches the device: the device fetches it from this host.
	urlText := srv.URL
	for ci, cmd := range pf.copyCmds(urlText) {
		res.copyTried = append(res.copyTried, strings.ReplaceAll(cmd, urlText, "http://HOST:PORT/"+l110File))
		var out string
		var err error
		if junos {
			out, err = c.sendExpect(cmd, 90*time.Second, junosOpPrompt)
			if err != nil { // a copy that hangs is stopped, or the next command would be typed into it
				_, _ = c.sendKeysExpect("\x03", 30*time.Second, junosOpPrompt)
			}
		} else {
			out, err = l110Exec(c, cmd, 120*time.Second, c.prompt)
		}
		_ = out
		fetched := false
		select {
		case <-srv.Done:
			fetched = true
		case <-time.After(20 * time.Second):
		}
		if fetched && err == nil {
			res.copyWorked = res.copyTried[len(res.copyTried)-1]
			res.copyIdx = ci
			break
		}
	}
	if res.copyWorked == "" {
		res.openFault = "no way to have the device fetch the file worked; tried: " + strings.Join(res.copyTried, " | ")
		return
	}

	// The replace, with the platform's own command.
	for i, cmd := range pf.replaceCmds {
		res.replaceTried = append(res.replaceTried, cmd)
		var out string
		var err error
		if junos {
			out, err = r.junosLoad(c, cmd)
		} else {
			// the file puts the host name back, so the prompt that comes is the old one; a refused file leaves the new one
			out, err = l110Exec(c, cmd, 240*time.Second, l.p.node+"#", l110Renamed+"#")
		}
		var count int
		var shown []string
		if junos {
			count, shown = l110JunosRefused(out, r.secrets, 10)
		} else {
			count, shown = l110Refused(out, r.secrets, 10)
		}
		if err != nil {
			count++
			shown = append(shown, oneLineMax(maskRestoreValues(err.Error(), r.secrets), 160))
		}
		r.noteAbort(&res, out)
		if i == 0 {
			res.refused, res.refusedShown = count, shown
			res.tookAsIs = count == 0
		}
		if count == 0 {
			res.replaceWorked = cmd
			if junos {
				res.replaceWorked = cmd + "; commit check; commit confirmed 5; a new login; commit"
			}
			break
		}
	}
	if junos && res.replaceWorked == "" {
		r.junosBisect(c, pf, res.copyIdx, before)
	}
	if !junos && res.replaceWorked == "" && len(pf.replaceCmds) > 0 {
		r.tryEdits(c, pf, &res, before)
	}
	if !junos {
		if err := r.settlePrompt(c, l.p.node, l110Renamed); err != nil {
			res.openFault = "the prompt after the restore: " + err.Error()
			return
		}
	}
	after, err := r.show(c, pf)
	if err != nil {
		res.openFault = "reading the configuration after the restore: " + err.Error()
		return
	}
	res.hasServer = l110HasServer(after)
	res.hasGroup = strings.Contains(after, "aaa group server tacacs+ port49")
	res.keysWithValue = secretCounts(after)["tacacs_radius_key"].WithValue
	res.diff = diffRunning(before, after)
	res.differing = r.differing(before, after, 10)
	if res.abortPasses > 0 && res.diff.Differ != 0 {
		res.tookAsIs = false // the message said the replace gave up, and the configuration is not the one that was meant
	}

	// A restore that left the new host name is put right in this session, after the comparison above: a login looks for the
	// device's own prompt, and the undo lines at the end need the login too.
	if !junos && c.prompt == l110Renamed+"#" {
		if err := r.rename(c, l110Renamed, l.p.node); err != nil {
			res.openFault = "putting the host name back: " + err.Error()
			return
		}
	}
	// Break-glass, over a fresh login: the account is among what the file put back.
	if bc, err := l.l110FreshLogin(); err == nil {
		res.breakglassOK = true
		bc.Close()
	}
	// The file on the device goes.
	if junos {
		_, _ = c.sendExpect(pf.remove, 60*time.Second, junosOpPrompt)
	} else {
		_, _ = l110Exec(c, pf.remove, 60*time.Second, c.prompt)
	}
	return
}

// l110FreshLogin logs in as the break-glass account over a new connection.
func (l *lab) l110FreshLogin() (*cliConn, error) {
	if strings.HasPrefix(l.p.name, "juniper") {
		return l.junosCLI(breakglassUser, breakglassPassword)
	}
	return adminCLI(l)
}

// differing are up to limit lines that are in one running configuration and not the other, with values hidden.
func (r *l110Run) differing(before, after string, limit int) []string {
	have := map[string]int{}
	for _, l := range configLines(after) {
		have[l]++
	}
	var out []string
	for _, l := range configLines(before) {
		if kind, _, ok := classifyStatement(l); ok && kind != "" {
			continue
		}
		if have[l] > 0 {
			have[l]--
			continue
		}
		if len(out) < limit {
			_, text, _ := strings.Cut(l, "\x00")
			out = append(out, oneLineMax(maskRestoreValues(strings.TrimSpace(text), r.secrets), 120))
		}
	}
	return out
}

// l110HasServer says whether a configuration names port49d's address as a TACACS+ server.
func l110HasServer(cfg string) bool {
	lowered := strings.ToLower(cfg)
	return strings.Contains(cfg, "172.100.100.1") && (strings.Contains(lowered, "tacacs") || strings.Contains(lowered, "tacplus"))
}

// reportRestore writes what the restore did, from what the device said: the transfer, each replace command, the lines refused, the
// configuration afterwards against before, and whether it still names the TACACS+ server, its key by kind and the aaa group.
func (r *l110Run) reportRestore(res l110Device) {
	l := r.l
	r.say("- **Transfer** (the page leaves it to the reader): the device fetched the file with `%s` (tried: %s).", l110OrNone(res.copyWorked), strings.Join(res.copyTried, " | "))
	r.say("- **Replace** (\"the way you always restore this platform\"): the command that worked: `%s`; commands tried, in order: `%s`.", l110OrNone(res.replaceWorked), strings.Join(res.replaceTried, "`, `"))
	if res.tookAsIs {
		r.say("- **The platform took the file as it is:** yes, with the first command.")
	} else {
		r.say("- **The platform took the file as it is:** no. Lines of its reply that say a line was refused: %d. The first %d, values hidden: %s.",
			res.refused, len(res.refusedShown), "`"+strings.Join(res.refusedShown, "`; `")+"`")
	}
	if res.tookWithEdit {
		r.say("- **The platform took the file after one edit:** %s. The edit, as one command to type on the machine that holds the copy of the backup (FILE is the copy): `%s`. The test ran exactly this command.",
			res.editWorked, res.editCommand)
	} else if len(res.editsTried) > 0 {
		r.say("- **Edits tried, none accepted:** %s.", strings.Join(res.editsTried, "; "))
	}
	r.say("- **Running configuration after the restore against before:** %d lines differ; secret statements the device had and no longer has, by kind: %s; secret statements it has now and had not: %s. Lines that differ, values hidden: %s.",
		res.diff.Differ, l110Counts(res.diff.SecretMissing), l110Counts(res.diff.SecretAdded), l110Quoted(res.differing))
	if strings.HasPrefix(l.p.name, "juniper") { // Junos has no aaa group
		r.say("- **After the restore the configuration holds** port49d as a server: %s; shared secrets with a value: %d.", yesNo(res.hasServer), res.keysWithValue)
	} else {
		r.say("- **After the restore the configuration holds** port49d as a server: %s; shared secrets with a value: %d; the aaa group (`port49`): %s.",
			yesNo(res.hasServer), res.keysWithValue, yesNo(res.hasGroup))
	}
	r.ev.add("device", map[string]any{
		"hostname_changed": res.hostChanged, "server_gone": res.serverGone, "copy_command": res.copyWorked, "replace_command": res.replaceWorked,
		"took_as_is": res.tookAsIs, "took_with_edit": res.tookWithEdit, "edit": res.editWorked, "edit_command": res.editCommand, "refused_lines": res.refused, "lines_differ": res.diff.Differ,
		"secret_missing_by_kind": res.diff.SecretMissing, "secret_added_by_kind": res.diff.SecretAdded,
		"has_server": res.hasServer, "has_group": res.hasGroup, "tacacs_keys_with_value": res.keysWithValue, "platform": l.p.name,
	})
}

// putBack returns the device to the configuration it had, over the break-glass account with port49d stopped: the file of the
// restore is deleted, and the configuration the test kept before the changes is put back as it was (Junos: rollback rescue); the
// plain undo lines are the way only when that was not kept. It runs once, and it reads the device afterwards.
func (r *l110Run) putBack(t *testing.T, pf l110Platform, pre string) runningDiff {
	t.Helper()
	if r.putBackDone {
		return r.back
	}
	r.putBackDone = true
	l := r.l
	junos := strings.HasPrefix(l.p.name, "juniper")
	var undone string
	var rerr error
	r.breakglass(t, func(c *cliConn) error {
		if junos {
			_, _ = c.sendExpect(pf.remove, 60*time.Second, junosOpPrompt)
			if err := junosPrepare(c); err != nil {
				return err
			}
			if r.saved {
				_ = r.applyLines(c, pf, []string{"rollback rescue"}, true)
				_, _ = c.sendExpect("request system configuration rescue delete", 60*time.Second, junosOpPrompt)
			} else {
				_ = r.applyLines(c, pf, pf.undo(l.p.node), true)
			}
		} else {
			_, _ = l110Exec(c, pf.remove, 60*time.Second, c.prompt)
			if r.saved {
				_, _ = l110Exec(c, pf.rollbackCmd, 240*time.Second, c.prompt)
				_, _ = l110Exec(c, pf.dropSaved, 60*time.Second, c.prompt)
			} else {
				_ = r.applyLines(c, pf, pf.undo(l.p.node), true)
			}
		}
		undone, rerr = r.show(c, pf)
		return nil
	})
	if rerr != nil {
		t.Errorf("INVALID: the configuration after putting the device back could not be read, so it is not known whether it was left as it was: %v", rerr)
		r.say("- **The device after it was put back** could not be read: %s.", rerr)
		return runningDiff{Differ: -1}
	}
	r.back = diffRunning(pre, undone)
	return r.back
}

func l110OrNone(s string) string {
	if s == "" {
		return "none"
	}
	return s
}

func l110Counts(m map[string]int) string {
	if len(m) == 0 {
		return "none"
	}
	var ps []string
	for _, k := range restoreOrder(m) {
		ps = append(ps, fmt.Sprintf("%s %d", k, m[k]))
	}
	return strings.Join(ps, ", ")
}

func l110Quoted(l []string) string {
	if len(l) == 0 {
		return "none"
	}
	return "`" + strings.Join(l, "`; `") + "`"
}

func (r *l110Run) write(t *testing.T, captureLine string) {
	t.Helper()
	name := "L110-restore-" + r.l.p.name
	evPath := filepath.Join("tests", "lab", "evidence", name+".json")
	body, err := r.ev.encode(r.secrets)
	if err != nil {
		t.Fatal(err)
	}
	obs := "- **Device capture:** " + captureLine + "\n" + r.obs.String()
	note := workloadNote("L110", r.l.p.name, l110Claim, obs, evPath, runLine(), r.version)
	if lerr := stepLeak(note, r.secrets); lerr != nil {
		t.Fatalf("the note is not written: %v", lerr)
	}
	for _, d := range []string{"evidence", "results"} {
		if err := os.MkdirAll(filepath.Join(root, "tests", "lab", d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(root, evPath), body, 0o644); err != nil {
		t.Fatal(err)
	}
	notePath := filepath.Join(root, "tests", "lab", "results", name+".md")
	if err := os.WriteFile(notePath, []byte(labcreds.RedactNote(note)), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Logf("wrote %s and %s", notePath, filepath.Join(root, evPath))
}
