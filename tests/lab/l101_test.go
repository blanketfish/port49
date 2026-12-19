//go:build lab

package lab

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/blanketfish/port49/internal/devicemock"
	"github.com/blanketfish/port49/internal/testpki"
	"github.com/blanketfish/port49/tests/lab/labcreds"
)

// l101Run is one image's run: the two people's agents, the break-glass session
// every commit goes through, and the readings so far.
type l101Run struct {
	*qualEnv
	dir, cfgPath, inv, export string
	bg                        *cliConn
	agents                    map[string]*l101Person
	open                      map[string]*cliConn // the sessions held since B0
	got                       map[string][2]string
	reader                    map[string]l101Reading // l101ro's reading of each step with More
	more                      bool                   // the step asks for l101More too
	rows, openRows, bgRows    []string
	facts                     []string
	partial                   string // why steps were left out, "" in a full run
	deviceLog, compare        []string
	stoppedAt                 string // the step the run is in or stopped at, "" after the last

	// What reaches outside the test: the host, port49d, the broker and the device. A fake replaces these.
	checkHost  func()
	startD     func(cfg string)
	signIn     func(*l101Person) error
	mintFor    func(user string) (tok, mintErr string)
	breakglass func() (said string, ok bool)
	askNetconf func(user string) string
	quietFor   time.Duration // how long a session says nothing before its answer is taken as whole
	pollEvery  time.Duration
	promptIn   time.Duration // how long a new session may take to its first prompt
}

func newL101Run(q *qualEnv) *l101Run {
	r := &l101Run{qualEnv: q, open: map[string]*cliConn{}, got: map[string][2]string{}, reader: map[string]l101Reading{}, quietFor: 500 * time.Millisecond, pollEvery: 5 * time.Second,
		promptIn: 90 * time.Second}
	r.checkHost, r.startD, r.signIn, r.askNetconf = r.guard, r.startDaemon, r.agentLogin, r.netconf
	r.mintFor = func(user string) (string, string) {
		r.sock = r.agents[user].sock
		return r.l78Mint()
	}
	r.breakglass = func() (string, bool) {
		outs, err := r.l.loginWithin(breakglassUser, breakglassPassword, 60*time.Second, "show version")
		return breakglassRan(r.l.p.name, outs, err, 1)
	}
	return r
}

type l101Person struct{ user, mail, sock, out string }

// TestL101Move is L101 (#139): a Junos device moves from platform set 1.0.0 to the
// newer set and back, l101Move's steps and then l101Traps'. Break-glass is
// proved at every step with port49d stopped, which is when it is needed, and
// the run stops where it fails. PORT49_LAB_L101_SHORT=1 runs the move and T1.
func TestL101Move(t *testing.T) {
	l101Start(t, func(r *l101Run) { r.run() })
}

// l101Start checks that the lab is free and runs fn on the one platform named.
func l101Start(t *testing.T, fn func(*l101Run)) {
	if os.Getenv("PORT49_LAB_L101") != "1" {
		t.Skip("opt-in: make lab-l101 PLATFORM=vjunos (or vsrx, vjunos26), make lab-l101-oxidized PLATFORM=vjunos (or vsrx)")
	}
	sel, _, err := platformSelection()
	if err != nil {
		t.Fatal(err)
	}
	if len(sel) != 1 || !strings.HasPrefix(sel[0].name, "juniper_") {
		t.Fatalf("one Junos platform at a time: PORT49_LAB_PLATFORMS names %d", len(sel))
	}
	if err := labOccupyForRun(labLockPath, fmt.Sprintf("%s pid %d", t.Name(), os.Getpid())); err != nil {
		t.Fatalf("INVALID: %v", err)
	}
	if err := labGuardAt(l66StopSentinel, "/", l66DiskFloorMB); err != nil {
		t.Fatalf("INVALID: %v", err)
	}
	if out, err := exec.Command("docker", "ps", "--filter", "label=containerlab", "--format", "{{.Names}}").Output(); err != nil {
		t.Fatalf("INVALID: docker ps: %v", err)
	} else if s := strings.TrimSpace(string(out)); s != "" {
		t.Fatalf("INVALID: a containerlab topology is already up (%s): the lab is single-occupant", strings.ReplaceAll(s, "\n", ", "))
	}
	p := sel[0]
	t.Run(p.name, func(t *testing.T) {
		// What the run measures is worth nothing if the hand-written replies are not the newer set's.
		TestL101HandWrittenRepliesAreTheNewerSets(t)
		fn(newL101Run(newQualEnv(t, labFor(t, p))))
	})
}

// prepare writes the two people's certificates and the conformance config,
// stops port49d, opens the break-glass session and gets the classes to load.
// The caller defers what it returns.
func (r *l101Run) prepare() (done func()) {
	r.guard()
	if err := testpki.WriteLabWith(filepath.Join(root, slicePKIDir), sliceEmail, []string{l101AdminMail, l101ROMail}, time.Now()); err != nil {
		r.t.Fatal(err)
	}
	r.cfgPath = r.config()
	var err error
	if r.dir, err = labPrivateSub("port49d-qual-" + r.l.p.name + "-policy"); err != nil {
		r.t.Fatal(err)
	}
	inv, err := os.ReadFile(filepath.Join(r.dir, "inventory.yaml"))
	if err != nil {
		r.t.Fatalf("INVALID: %v", err)
	}
	r.inv = string(inv)
	r.agents = map[string]*l101Person{l101Admin: {user: l101Admin, mail: l101AdminMail}, l101RO: {user: l101RO, mail: l101ROMail}}
	if err := r.l.stopDaemon(); err != nil {
		r.t.Fatal(err)
	}
	if r.bg, err = r.l.junosCLI(breakglassUser, breakglassPassword); err != nil {
		r.t.Fatalf("INVALID: no break-glass session before the first step: %v", err)
	}
	r.bg.prompt = l101Prompt(r.bg.transcript())
	if _, err := r.bg.sendExpect("set cli screen-width 1000", 45*time.Second, junosOpPrompt); err != nil {
		r.t.Fatalf("INVALID: %v", err)
	}
	r.exportClasses()
	return func() {
		r.stopAgents()
		r.bg.Close()
	}
}

func (r *l101Run) run() {
	pick, partial := func(string) bool { return true }, ""
	if os.Getenv("PORT49_LAB_L101_SHORT") == "1" {
		pick, partial = l101Short, "This was a short run."
	}
	if list := os.Getenv("PORT49_LAB_L101_STEPS"); list != "" {
		var err error
		if pick, err = l101Pick(list); err != nil {
			r.t.Fatal(err)
		}
		partial = "This run repeats single steps."
		r.slug += l101StepsSlug(list)
	}
	defer r.prepare()()
	defer r.restoreDaemon()
	stop := r.l.capture(r.t, r.entry())
	r.start = r.l.mark()
	r.measure(pick, partial, func() {
		stop()
		r.l.captureNote = r.l.stoppedCaptureLine(r.t)
		r.note()
	})
	if r.stoppedAt != "" {
		r.t.Errorf("the run stopped at %s", r.stoppedAt)
	}
}

// measure walks the steps and then calls finish, also where a step ends the
// test: the readings so far are worth their note.
func (r *l101Run) measure(pick func(id string) bool, partial string, finish func()) {
	r.partial = partial
	defer finish()
	defer r.closeOpen()
	for _, s := range append(slices.Clone(l101Move), l101Traps...) {
		if !pick(s.ID) {
			continue
		}
		if !l101InMove(s.ID) {
			r.closeOpen() // the held sessions are the move's
		}
		r.stoppedAt = s.ID + ": the test ended inside this step"
		if why := r.step(s); why != "" {
			r.stoppedAt = s.ID + ": " + why
			return
		}
	}
	r.stoppedAt = ""
}

func (r *l101Run) entry() string { return "L101-" + r.slug }

// exportClasses runs the command the page names, on the newer set's policy.
func (r *l101Run) exportClasses() {
	if err := r.state(l101New, l101Shipped); err != nil {
		r.t.Fatalf("INVALID: %v", err)
	}
	out, err := exec.Command(filepath.Join(root, "bin", "port49"), "platform", "export", "--classes", "--config", r.cfgPath,
		"--policy", filepath.Join(r.dir, "policy.yaml"), "--inventory", filepath.Join(r.dir, "inventory.yaml"), l101Shipped).Output()
	if err != nil {
		r.t.Fatalf("INVALID: port49 platform export --classes: %v", err)
	}
	r.export = string(out)
	if _, err := l101Classes(r.export, true); err != nil {
		r.t.Fatalf("INVALID: %v", err)
	}
}

// state writes the policy and the inventory port49d starts on next.
func (r *l101Run) state(policy, platform string) error {
	text, err := l101Policy(policy)
	if err != nil {
		return err
	}
	inv, err := l101Inventory(r.inv, r.l.p.node, platform)
	if err != nil {
		return err
	}
	return errors.Join(r.l78Write(filepath.Join(r.dir, "policy.yaml"), text), r.l78Write(filepath.Join(r.dir, "inventory.yaml"), inv))
}

// step makes s's state and reads it. It returns why the run must stop, or "".
// port49d is down while the device changes, so a commit's accounting waits in
// the device and break-glass is proved as it is used.
func (r *l101Run) step(s l101Step) string {
	r.checkHost()
	r.stopAgents()
	if err := r.l.stopDaemon(); err != nil {
		return "port49d did not stop: " + err.Error()
	}
	for _, d := range s.Device {
		if err := r.device(d); err != nil {
			return "the device did not take " + d + ": " + r.scrub(oneLine(err.Error()))
		}
	}
	t0 := time.Now()
	said, ok := r.breakglass()
	r.bgRows = append(r.bgRows, fmt.Sprintf("| %s | %s | %s |", s.ID, said, time.Since(t0).Round(100*time.Millisecond)))
	if !ok {
		return "break-glass failed with port49d stopped: " + said
	}
	if err := r.state(s.Policy, s.Platform); err != nil {
		return err.Error()
	}
	cfg := r.cfgPath
	if s.Warn {
		var err error
		if cfg, err = r.warnConfig(); err != nil {
			return err.Error()
		}
	}
	r.startD(cfg)
	for _, p := range r.agents {
		if err := r.signIn(p); err != nil {
			return err.Error()
		}
	}
	if s.ID != "B0" && len(r.open) > 0 {
		for _, user := range []string{l101Admin, l101RO} {
			c := r.open[user]
			if c == nil {
				continue // the device closed it at an earlier step, which has its row
			}
			rd := r.read(c)
			if rd.Closed {
				c.Close()
				delete(r.open, user)
			}
			r.openRows = append(r.openRows, fmt.Sprintf("| %s | `%s` | %s | %s |", s.ID, user, l101Rights(rd), l101Shown(rd)))
		}
	}
	wantAdmin, wantRO := l101Want(s, r.got)
	if s.CutOff {
		return r.cutOffStep(s)
	}
	r.more = s.More
	defer func() { r.more = false }()
	var got [2]string
	for i, w := range []struct{ user, want string }{{l101Admin, wantAdmin}, {l101RO, wantRO}} {
		rd, reply := r.newLogin(w.user, s.ID == "B0")
		got[i] = l101Rights(rd)
		verdict := l101Verdict(w.want, got[i])
		extra := l101Shown(rd)
		if rd.Why != "" {
			extra = rd.Why
		}
		if s.Warn {
			extra += "; the warning was shown: " + yesNo(rd.Warned)
		}
		if s.Netconf {
			extra += "; NETCONF: " + r.askNetconf(w.user)
		}
		r.rows = append(r.rows, fmt.Sprintf("| %s | %s | `%s` | %s | %s | %s | %s |", s.ID, s.What, w.user, l101Can(rd), verdict, extra, reply))
		if s.More && w.user == l101RO {
			r.reader[s.ID] = rd
		}
	}
	r.got[s.ID] = got
	r.compareReaders(s.ID)
	if s.ID == "B0" && got != [2]string{wantAdmin, wantRO} {
		return "the start is not the one the plan needs, so no later step can be compared with it"
	}
	return ""
}

// compareReaders says, after T1d, what the newer replies changed for the reader.
func (r *l101Run) compareReaders(id string) {
	if id != "T1d" {
		return
	}
	for _, was := range []struct{ id, what string }{
		{"T0n", "a template user in a smaller class"},
		{"T0d", "no template user, so in `remote`'s class super-user"},
	} {
		if _, ok := r.reader[was.id]; ok {
			r.facts = append(r.facts, fmt.Sprintf("With the newer replies before the classes (T1d), against set 1.0.0 with %s (%s), `%s` %s.",
				was.what, was.id, l101RO, l101Compare(r.reader[was.id], r.reader[id])))
		}
	}
}

// cutOffStep reads a step in which the device is expected to cut the logins
// off: three logins for each person, then the same step with the `remote` user
// back, as the proof that it was missing (l101CutOff).
func (r *l101Run) cutOffStep(s l101Step) string {
	people := []string{l101Admin, l101RO}
	tries, replies := map[string][]l101Try{}, map[string]string{}
	before, logErr := r.deviceLines()
	for range l101Tries {
		for _, user := range people {
			rd, reply := r.newLogin(user, false)
			tries[user] = append(tries[user], l101Try{Reading: rd, Permitted: r.permitted(reply)})
			replies[user] = reply
		}
	}
	r.keepDeviceLog(s.ID, before, logErr)
	if err := r.device(l101DevRemote); err != nil {
		return "the device did not take " + l101DevRemote + ": " + r.scrub(oneLine(err.Error()))
	}
	var got [2]string
	for i, user := range people {
		back, _ := r.newLogin(user, false)
		extra := "each of the three logins"
		if why := l101CutOff(tries[user], back); why != "" {
			says, alike := l101TriesSay(tries[user])
			if alike && tries[user][0].Reading.Cut {
				says = l101NotObserved // the logins were cut off, and the rest of the proof is missing
			}
			got[i], extra = says, why
		} else {
			got[i] = l101Cut
		}
		extra += "; with `remote` back: " + l101Rights(back)
		r.rows = append(r.rows, fmt.Sprintf("| %s | %s | `%s` | %s | %s | %s | %s |", s.ID, s.What, user, got[i],
			l101Verdict("", got[i]), extra, replies[user]))
	}
	r.got[s.ID] = got
	return ""
}

// permitted reads what l101Reply wrote: port49d's answer to the session.
func (r *l101Run) permitted(reply string) bool { return strings.HasPrefix(reply, "permit ") }

// deviceLines is the device's own log lines about the two people and remote,
// not yet scrubbed.
func (r *l101Run) deviceLines() ([]string, error) {
	out, err := r.ask(r.bg, "show log messages | match \"l101|remote\" | except UI_ | last 60 | no-more", false)
	if err != nil {
		return nil, err
	}
	var lines []string
	for _, ln := range strings.Split(strings.ReplaceAll(out, "\r", ""), "\n") {
		if ln = strings.TrimSpace(ln); ln != "" && !strings.Contains(ln, "show log messages") && !strings.HasPrefix(ln, r.bg.prompt) {
			lines = append(lines, ln)
		}
	}
	return lines, nil
}

// keepDeviceLog keeps the lines that came since before, masked, for the note.
// They say why, where they do; the proof doesn't rest on them.
func (r *l101Run) keepDeviceLog(step string, before []string, err error) {
	after := []string{}
	if err == nil {
		after, err = r.deviceLines()
	}
	if err != nil {
		r.deviceLog = append(r.deviceLog, step+": the log was not read: "+r.scrub(oneLine(err.Error())))
		return
	}
	lines, withheld := l101Device(l101NewLines(before, after), r.scrub)
	if withheld > 0 {
		r.deviceLog = append(r.deviceLog, fmt.Sprintf("%s: lines withheld because they quote a typed command: %d", step, withheld))
	} else if len(lines) == 0 {
		r.deviceLog = append(r.deviceLog, step+": the device logged no line about these logins")
	}
	for _, ln := range lines {
		r.deviceLog = append(r.deviceLog, step+": "+ln)
	}
}

// warnConfig is the conformance config with the session time warning on.
func (r *l101Run) warnConfig() (string, error) {
	text, err := devicemock.MergeFragment([]byte(r.cfgText), []byte(l101WarnSession))
	if err != nil {
		return "", err
	}
	path := strings.TrimSuffix(r.cfgPath, ".yaml") + "-warn.yaml"
	return path, os.WriteFile(path, text, 0o644)
}

func l101Shown(rd l101Reading) string {
	said := "class not shown"
	if rd.Class != "" {
		said = fmt.Sprintf("class `%s`, permissions [%s]", rd.Class, strings.Join(rd.Permissions, " "))
	}
	if len(rd.Retyped) > 0 {
		said += "; refused when typed at once, another answer typed slowly: `" + strings.Join(rd.Retyped, "`, `") + "`"
	}
	return said
}

// device does one action over the held break-glass session.
func (r *l101Run) device(d string) error {
	push := func(lines []string) error {
		if _, err := junosConfigure(r.bg, lines...); err != nil {
			return err
		}
		var set []string
		for _, ln := range lines {
			if strings.HasPrefix(ln, "set ") {
				set = append(set, ln)
			}
		}
		return junosVerifyApplied(r.bg, set)
	}
	switch d {
	case l101DevStart:
		return push(l101DeviceStart(l101OldClass))
	case l101DevSuper:
		return push(l101DeviceStart("super-user"))
	case l101DevNoRemote:
		return push([]string{"delete system login user remote"})
	case l101DevRemote:
		return push([]string{"set system login user remote class " + l101OldClass})
	case l101DevStrict:
		return push([]string{"set system tacplus-options strict-authorization"})
	case l101DevNoNetops:
		return push([]string{"delete system login user " + l101Netops})
	case l101DevNetops:
		return push([]string{"set system login user " + l101Netops + " class " + l101NetopsCls})
	case l101DevViewUser:
		return push([]string{"set system login user " + l101ViewUser + " class " + l101OldClass})
	case l101DevNoStrict:
		lines, err := l101Classes(r.export, false)
		if err != nil {
			return err
		}
		return push(lines)
	case l101DevWait:
		return r.waitOldClasses()
	case l101DevRollback:
		return r.rollback()
	}
	lines, err := l101Classes(r.export, true)
	if err != nil {
		return err
	}
	minutes := 1 // classes_expire and classes_unconfirmed
	if d == l101DevClasses {
		minutes = 10
	}
	if err := r.commitConfirmed(lines, minutes); err != nil {
		return err
	}
	switch d {
	case l101DevClasses:
		if err := push(nil); err != nil { // the confirming commit
			return err
		}
		return junosVerifyApplied(r.bg, slices.DeleteFunc(lines, func(l string) bool { return !strings.HasPrefix(l, "set ") }))
	case l101DevExpire, l101DevConfirm1:
		// The new classes must have been there, or "they went away by themselves" says nothing.
		if err := junosVerifyApplied(r.bg, slices.DeleteFunc(lines, func(l string) bool { return !strings.HasPrefix(l, "set ") })); err != nil {
			return fmt.Errorf("commit confirmed 1 was accepted, and the new classes were not seen before it ran out: %w", err)
		}
		if d == l101DevExpire {
			return r.waitOldClasses()
		}
		return nil
	}
	return fmt.Errorf("no device action %q", d)
}

func (r *l101Run) commitConfirmed(lines []string, minutes int) error {
	if _, err := r.bg.sendExpect("configure", 60*time.Second, junosCfgPrompt); err != nil {
		return err
	}
	for _, ln := range lines {
		out, err := r.bg.sendExpect(ln, 60*time.Second, junosCfgPrompt)
		if err != nil {
			return err
		}
		if why := junosLineRefusal(ln, out); why != "" {
			return fmt.Errorf("%q was refused: %s", ln, why)
		}
	}
	out, err := r.bg.sendExpect(fmt.Sprintf("commit confirmed %d", minutes), 180*time.Second, "commit complete", "error:", "failed")
	if err != nil {
		return fmt.Errorf("commit confirmed: %w", err)
	}
	if !strings.Contains(out, "commit complete") {
		return fmt.Errorf("commit confirmed did not complete: %s", oneLine(out))
	}
	_, err = r.bg.sendExpect("exit", 60*time.Second, junosOpPrompt)
	return err
}

// waitOldClasses waits until the device has put back the configuration of
// before `commit confirmed 1`: read from the device, never assumed by the clock.
func (r *l101Run) waitOldClasses() error {
	t0 := time.Now()
	for time.Since(t0) < 4*time.Minute {
		out, err := junosShow(r.bg, "show configuration system login user remote | display set | no-more")
		if err != nil {
			return err
		}
		if strings.Contains(out, "class "+l101OldClass) {
			r.facts = append(r.facts, fmt.Sprintf("`commit confirmed 1` was undone by the device %s after the commit returned.",
				time.Since(t0).Round(time.Second)))
			return nil
		}
		time.Sleep(r.pollEvery)
	}
	return errors.New("the old classes did not come back within 4 minutes of commit confirmed 1")
}

// rollback finds the first rollback without the new class, says its number,
// and commits it.
func (r *l101Run) rollback() error {
	var shown []string
	for n := 1; n <= 5; n++ {
		out, err := junosShow(r.bg, fmt.Sprintf("show system rollback %d | match \"class p49-\" | no-more", n))
		if err != nil {
			return err
		}
		shown = append(shown, out)
	}
	// The command the page names, as a person types it. A refusal is a result too, so it
	// goes into the note and the step goes on.
	const compare = "show system rollback compare 2 0"
	out, err := r.ask(r.bg, compare+" | no-more", false)
	if err != nil {
		return err
	}
	var said []string
	for _, ln := range strings.Split(strings.ReplaceAll(out, "\r", "\n"), "\n") {
		if !strings.Contains(ln, compare) && !strings.HasPrefix(strings.TrimSpace(ln), r.bg.prompt+">") {
			said = append(said, ln)
		}
	}
	r.compare = append([]string{"After `commit confirmed 10` and the confirming `commit`, break-glass typed `" + compare + "`:", "", "```"},
		append(l101Masked(said, r.scrub), "```")...)
	switch {
	case l101Refusal.MatchString(strings.ReplaceAll(out, "\r", "\n")):
		r.compare = append(r.compare, "", "The device refused that command.")
	case len(l101Masked(said, r.scrub)) == 0:
		r.compare = append(r.compare, "", "The device showed nothing for it.")
	}
	n := l101RollbackWithout(shown)
	if n == 0 {
		return errors.New("none of rollback 1 to 5 holds the old classes alone")
	}
	r.facts = append(r.facts, fmt.Sprintf("After `commit confirmed 10` and the confirming `commit`, the old classes are in `rollback %d`.", n))
	if _, err := junosConfigure(r.bg, fmt.Sprintf("rollback %d", n)); err != nil {
		return err
	}
	return junosVerifyApplied(r.bg, []string{"set system login user remote class " + l101OldClass})
}

func (r *l101Run) agentLogin(p *l101Person) error {
	dir, err := os.MkdirTemp("", "p49l101")
	if err != nil {
		return err
	}
	r.t.Cleanup(func() { os.RemoveAll(dir) })
	p.sock = filepath.Join(dir, "a", "agent.sock")
	pki := filepath.Join(root, slicePKIDir)
	cert, key := testpki.LabClientFiles(p.mail)
	out, err := withAgent(exec.Command(filepath.Join(root, "bin", "port49"), "login", "--broker", sliceBrokerURL,
		"--cert", filepath.Join(pki, cert), "--key", filepath.Join(pki, key), "--broker-ca", filepath.Join(pki, testpki.LabCA)), p.sock).CombinedOutput()
	if err != nil {
		return fmt.Errorf("port49 login as %s: %w", p.user, err)
	}
	p.out = string(out)
	return nil
}

func (r *l101Run) stopAgents() {
	for _, p := range r.agents {
		if p.out != "" {
			stopSliceAgent(r.t, p.out)
			p.out = ""
		}
	}
}

// newLogin mints for user, logs in and reads the session, with the reply
// port49d recorded. keep holds the session open as the one of B0.
func (r *l101Run) newLogin(user string, keep bool) (l101Reading, string) {
	off := r.l.mark()
	tok, mintErr := r.mintFor(user)
	if mintErr != "" {
		return l101Reading{Unproved: "no token: " + mintErr}, "none"
	}
	c, err := r.l.sshCLI(user, tok)
	closed := false
	if err == nil {
		if _, err = c.expect(r.promptIn, junosOpPrompt); err == nil {
			if c.prompt = l101Prompt(c.transcript()); c.prompt == "" {
				err = errors.New("the session opened without a Junos prompt")
			}
		}
		if err != nil {
			select {
			case <-c.done:
				closed = true
			default:
			}
			c.Close()
		}
	}
	var rd l101Reading
	if err != nil {
		rd = l101LoginEnd(oneLine(err.Error()), closed)
		// Read before it is scrubbed: scrub withholds a line that says "password", and SSH's refusal does.
		rd.Unproved = r.scrub(rd.Unproved)
	} else {
		rd = r.read(c)
		rd.Warned = strings.Contains(c.transcript(), "port49: session ends in")
		if keep {
			r.open[user] = c
		} else {
			c.Close()
		}
	}
	recs := r.l.waitForRecords(off, 6*r.pollEvery, func(rs []map[string]any) bool {
		return len(recordsFor(qualEvents(rs, "authorize_session", nil), user)) > 0
	})
	reply := "no record"
	for _, rec := range recordsFor(qualEvents(recs, "authorize_session", nil), user) {
		reply = l101Reply(rec)
	}
	redeemed := l101Redeemed(recs, user)
	if why := l101Unproved(rd.Opened, redeemed, reply != "no record"); why != "" && rd.Unproved == "" {
		rd.Unproved = why
	}
	return rd, reply
}

// l101Redeemed says whether port49d accepted a token of user.
func l101Redeemed(recs []map[string]any, user string) bool {
	return len(recordsFor(qualEvents(recs, "redeem", func(m map[string]any) bool { return str(m, "verdict") == "permit" }), user)) > 0
}

// l101Reply is a session record's verdict, reason, and the names and bytes of
// the attributes it sent.
func l101Reply(rec map[string]any) string {
	said := str(rec, "verdict") + " " + str(rec, "reason")
	if msg := str(rec, "server_msg"); msg != "" {
		said += fmt.Sprintf(", a message of %d bytes", len(msg))
	}
	reply, _ := rec["reply"].(map[string]any)
	attrs, _ := reply["attributes"].([]any)
	if len(attrs) == 0 {
		return said + ", no attributes"
	}
	var names []string
	total := 0
	for _, a := range attrs {
		s, _ := a.(string)
		total += len(s)
		name, _, _ := strings.Cut(s, "=")
		names = append(names, name)
	}
	return fmt.Sprintf("%s, %s, %d bytes of attributes", said, strings.Join(names, " "), total)
}

// said waits until the session has said nothing for quietFor. A refused line of
// several words prints several prompts, so the first prompt is not the end.
func (r *l101Run) said(c *cliConn, from int) string {
	for end := time.Now().Add(20 * time.Second); time.Now().Before(end); {
		n := len(c.transcript())
		time.Sleep(r.quietFor)
		if len(c.transcript()) == n {
			break
		}
	}
	return c.transcript()[from:]
}

// ask types cmd after an empty line has brought the prompt back, and returns
// everything the session says. slowly types one character at a time.
func (r *l101Run) ask(c *cliConn, cmd string, slowly bool) (string, error) {
	if _, err := c.sendExpect("", 45*time.Second, c.prompt+"> "); err != nil {
		return "", err
	}
	r.said(c, 0)
	from := len(c.transcript())
	keys := []string{cmd + "\n"}
	if slowly {
		keys = strings.Split(cmd+"\n", "")
	}
	for _, k := range keys {
		if _, err := fmt.Fprint(c.in, k); err != nil {
			return "", err
		}
		if slowly {
			time.Sleep(r.quietFor / 10)
		}
	}
	if _, err := c.expectFrom(from, 60*time.Second, c.prompt+"> ", c.prompt+"# "); err != nil {
		return "", err
	}
	return r.said(c, from), nil
}

// read types the probes into an open session. Paging is cut with no-more,
// since the session may not be allowed `set cli`. A refusal is asked for a
// second time, typed slowly: Junos has garbled the first line after a long
// idle and called it an unknown command (junosLiveness).
func (r *l101Run) read(c *cliConn) l101Reading {
	rd := l101Reading{Opened: true}
	failed := func(doing string) l101Reading {
		select {
		case <-c.done:
			rd.Closed = true
		default:
			rd.Unproved = "no prompt " + doing
		}
		return rd
	}
	out, err := r.ask(c, "show cli authorization | no-more", false)
	if err != nil {
		return failed("from the open session")
	}
	if rd.Class, rd.Permissions = l101Authorization(out); rd.Class == "" {
		if out, err = r.ask(c, "show cli authorization | no-more", true); err != nil {
			return failed("after `show cli authorization`")
		}
		rd.Class, rd.Permissions = l101Authorization(out)
	}
	for _, p := range l101Probes {
		cell := ""
		for _, slowly := range []bool{false, true} {
			out, err := r.ask(c, p.Cmd, slowly)
			if err != nil {
				return failed("after `" + p.Cmd + "`")
			}
			if strings.Contains(out, c.prompt+"# ") {
				if _, err := c.sendExpect("exit", 60*time.Second, c.prompt+"> "); err != nil {
					return failed("after leaving configuration mode")
				}
			}
			first := cell
			cell = l101Cell(out, p.Runs)
			if slowly && first != cell {
				rd.Retyped = append(rd.Retyped, p.Cmd)
			}
			if cell == l101Ran {
				break
			}
		}
		rd.Cells = append(rd.Cells, cell)
	}
	if !r.more {
		return rd
	}
	for _, p := range l101More {
		cell := ""
		for _, slowly := range []bool{false, true} {
			out, err := r.ask(c, p.Cmd, slowly)
			if err != nil {
				return failed("after `" + p.Cmd + "`")
			}
			if cell = l101Cell(out, p.Runs); cell == l101Ran {
				break
			}
		}
		rd.More = append(rd.More, cell)
	}
	return rd
}

// netconf asks for the host name over NETCONF with a token of its own, which
// the command denies do not reach (L12).
func (r *l101Run) netconf(user string) (said string) {
	off := r.l.mark()
	tok, mintErr := r.mintFor(user)
	if mintErr != "" {
		return "not observed: no token"
	}
	defer func() {
		recs := r.l.waitForRecords(off, 30*time.Second, func(rs []map[string]any) bool {
			return len(recordsFor(qualEvents(rs, "redeem", nil), user)) > 0
		})
		if !l101Redeemed(recs, user) {
			said = "not observed: port49d has no record of accepting the token; " + said
		}
	}()
	nc, _, err := r.l.netconfDial(user, tok)
	if err != nil {
		return "no session: " + r.scrub(oneLine(err.Error()))
	}
	defer nc.Close()
	reply, err := nc.rpc(1, "<get-configuration><configuration><system><host-name/></system></configuration></get-configuration>")
	switch {
	case err != nil:
		return "not observed: " + r.scrub(oneLine(err.Error()))
	case strings.Contains(reply, "<host-name>"):
		return "read the configuration"
	case strings.Contains(reply, "rpc-error"):
		return "refused"
	}
	return "answered without the host name"
}

func (r *l101Run) closeOpen() {
	for _, c := range r.open {
		c.Close()
	}
	r.open = map[string]*cliConn{}
}

func (r *l101Run) note() {
	records, err := l101Evidence(r.l.recordsSince(r.start), r.secrets)
	if err != nil {
		r.t.Fatalf("INVALID: %v", err)
	}
	files := map[string][]byte{"decisions.jsonl": records}
	claim, text := r.noteText()
	secrets := append([]string{breakglassPassword, labcreds.Key}, r.secrets...)
	dir := filepath.Join(root, "tests", "lab", "evidence", r.entry()+"-"+r.l.p.name)
	if bad := qualWriteEvidence(dir, files, claim+"\n"+text, secrets); len(bad) > 0 {
		r.t.Fatalf("INVALID: nothing written:\n  %s", strings.Join(bad, "\n  "))
	}
	r.l.result(r.t, r.entry(), claim, text)
}

// l101Evidence is the whitelisted decision records, each once and under its
// own name: qualRecords writes {user} for the one person it is given, and this
// run has two.
func l101Evidence(recs []map[string]any, secrets []string) ([]byte, error) {
	kept, err := qualRecords(recs, "(nobody)", secrets)
	if err != nil {
		return nil, err
	}
	var out []byte
	for _, k := range kept {
		b, err := json.Marshal(k)
		if err != nil {
			return nil, err
		}
		out = append(append(out, b...), '\n')
	}
	return out, nil
}

// notRun is the steps without a reading, in order.
func (r *l101Run) notRun() []string {
	var out []string
	for _, s := range append(slices.Clone(l101Move), l101Traps...) {
		if _, ok := r.got[s.ID]; !ok {
			out = append(out, s.ID)
		}
	}
	return out
}

func (r *l101Run) noteText() (claim, text string) {
	var b strings.Builder
	fmt.Fprintf(&b, "Two people: `%s` has `**` at admin and, on set 1.0.0, `local-user-name=%s`; `%s` has `show **` at readonly and no "+
		"attribute. \"everything\" is `show version`, `show configuration system host-name` and `configure` all run; \"view\" is "+
		"the two shows alone; \"nothing\" is a login whose every command is refused.\n\n", l101Admin, l101Netops, l101RO)
	fmt.Fprintf(&b, "**How the newer replies were made.** The policy stays on set 1.0.0, and the device has a platform of its own, "+
		"`%s`, based on `%s`, whose attributes are written by hand. They are the ones set %s renders for the same people "+
		"(`TestL101HandWrittenRepliesAreTheNewerSets`). The Junos device that was not moved keeps its replies, which is the same test's "+
		"and not a measurement (B4).\n\n", l101Trial, l101Shipped, l101NewSet)
	b.WriteString("New logins, each with a new token:\n\n| step | state | person | can do | against the plan | what the device showed | port49d's record |\n|---|---|---|---|---|---|---|\n")
	b.WriteString(strings.Join(r.rows, "\n") + "\n")
	b.WriteString("\nThe sessions opened at B0 and held through the move and back:\n\n| step | person | can do | what the device showed |\n|---|---|---|---|\n")
	b.WriteString(strings.Join(r.openRows, "\n") + "\n")
	b.WriteString("\nBreak-glass (local password), a new login with port49d stopped, after the device changed:\n\n| step | result | took |\n|---|---|---|\n")
	b.WriteString(strings.Join(r.bgRows, "\n") + "\n\n")
	for _, f := range r.facts {
		b.WriteString("- " + f + "\n")
	}
	if len(r.reader) > 0 {
		b.WriteString("- `clear` and `restart` were typed alone, so nothing was cleared or restarted. \"Not denied\" means that Junos asked for the rest of the command.\n")
	}
	if len(r.compare) > 0 {
		b.WriteString("\n" + strings.Join(r.compare, "\n") + "\n\n")
	}
	if len(r.deviceLog) > 0 {
		b.WriteString("\nWhat the device logged about the logins of T2 and T2s, lines that name a credential or a typed command withheld:\n\n```\n" +
			strings.Join(r.deviceLog, "\n") + "\n```\n\n")
	}
	b.WriteString("- Break-glass was not tried with port49d running. L4 has that: with `authentication-order tacplus` alone, Junos refuses it " +
		"(`tests/lab/results/L4-juniper_vjunos-router.md`, `L4-juniper_vsrx.md`).\n")
	b.WriteString("- port49d is stopped while the device changes and started again for the readings, with its sessions in memory. " +
		"T2 and T2s are the exception: there `remote` goes back while port49d runs.\n" +
		"- The classes are what `port49 platform export --classes` printed for the newer set, loaded line by line.\n")
	if r.stoppedAt != "" {
		fmt.Fprintf(&b, "\n**The run stopped at %s.**\n", r.stoppedAt)
	}
	if left := r.notRun(); len(left) > 0 {
		why := ""
		if r.partial != "" {
			why = r.partial + " "
		}
		fmt.Fprintf(&b, "\n**%sNot run: %s.** This note says nothing about them.\n", why, strings.Join(left, ", "))
	}
	fmt.Fprintf(&b, "\nEvidence: `tests/lab/evidence/%s-%s/decisions.jsonl` (whitelisted decision records).\n", r.entry(), r.l.p.name)
	claim = "What people and break-glass can do on a Junos device while it moves from platform set 1.0.0 to " + l101NewSet +
		" and back, in the right order and, as far as the steps below go, in wrong ones (spec §15 L101), on " + r.l.p.version + "."
	return claim, b.String()
}
