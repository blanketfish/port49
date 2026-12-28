//go:build lab

package lab

import (
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"
)

// l104Page is an etcd.md with the block the cells run.
const l104Page = "## Make room {#etcd-make-room}\n\nText.\n\n```sh\n" +
	"etcdctl alarm list                          # a comment\n" +
	"rev=$(etcdctl endpoint status -w json | cut -d: -f2)\n" +
	"etcdctl --command-timeout=10m compact --physical \"$rev\"\n" +
	"etcdctl --command-timeout=10m defrag --cluster\n" +
	"etcdctl alarm disarm                        # last\n" +
	"```\n\nMore text.\n"

func l104PageFile(t *testing.T, page string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "etcd.md")
	if err := os.WriteFile(p, []byte(page), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// l104Fake is a device and an etcd on a clock of its own: nothing sleeps. A cell's request takes the time its result says.
type l104Fake struct {
	now   time.Time
	calls []string
	puts  []string

	noSpace            bool          // the fill leaves no NOSPACE alarm
	closeAfter         time.Duration // port49d's close line, after the fill
	closeAfterLogin    time.Duration // and after a login that met the second fill
	openAfter          time.Duration // the opening, after the disarm
	listenBeforeDisarm bool
	bgBeforeCloseIn    bool // break-glass gets in before port49d has closed
	bgAfterCloseRefuse bool // and is refused after it
	bgNoRecord         bool // a refused break-glass leaves no port49 record
	failLine           string
	inAtTry            int // the try of cell B that gets in
	echo               string
	bgTook             time.Duration // how long break-glass takes (default 1 s)
	loginTook          time.Duration // how long the login that meets the second fill takes (default 200 ms)
	tNoRecord          bool          // that login leaves no port49 record
	noSettle           bool          // the decision log never goes quiet
	earlyTries         int           // the first this many tries of T meet a close that came before the login (a scheduled probe)

	fills     int
	fillAt    []time.Time
	disarmAt  map[int]time.Time
	loginAt   map[int]time.Time
	tries     int
	mints     int
	opened    bool // the opening has been reached: a token login works again
	secretSeq int
}

func newL104Fake() *l104Fake {
	return &l104Fake{now: time.Unix(1_800_000_000, 0), closeAfter: 8 * time.Second, closeAfterLogin: 300 * time.Millisecond,
		openAfter: 45 * time.Second, bgBeforeCloseIn: false, inAtTry: 2, disarmAt: map[int]time.Time{}, loginAt: map[int]time.Time{}}
}

func (f *l104Fake) Now() time.Time        { return f.now }
func (f *l104Fake) Sleep(d time.Duration) { f.now = f.now.Add(d) }
func (f *l104Fake) log(s string)          { f.calls = append(f.calls, s) }
func (f *l104Fake) Settle() bool          { f.log("settle"); return !f.noSettle }
func (f *l104Fake) Fill() error {
	f.log("fill")
	f.puts = append(f.puts, l104FillKey)
	f.fills++
	f.opened = false
	f.now = f.now.Add(2 * time.Second)
	f.fillAt = append(f.fillAt, f.now) // the fill is done: port49d's clock starts here
	return nil
}
func (f *l104Fake) Alarms() (string, error) {
	if f.noSpace {
		return "", nil
	}
	return "memberID:1 alarm:NOSPACE", nil
}
func (f *l104Fake) DBSize() (int64, int64, error) { return 1 << 20, 1 << 19, nil }

// closeAt is when port49d said it closed, after fill generation g.
func (f *l104Fake) closeAt(g int) (time.Time, bool) {
	if g > f.fills {
		return time.Time{}, false
	}
	if g >= 2 {
		l, ok := f.loginAt[g]
		d := f.closeAfterLogin
		if g-1 <= f.earlyTries {
			d = -3 * time.Second // a scheduled probe closed port49d before this login reached it
		}
		return l.Add(d), ok
	}
	return f.fillAt[g-1].Add(f.closeAfter), true
}

func (f *l104Fake) state() string {
	if f.fills == 0 || f.opened {
		return "healthy"
	}
	if c, ok := f.closeAt(f.fills); ok && !f.now.Before(c) {
		return "closed"
	}
	return "full"
}

func (f *l104Fake) Run(setup []string, line string) l104Line {
	f.log("run " + line)
	if strings.Contains(line, "alarm disarm") {
		f.disarmAt[f.fills] = f.now
	}
	f.now = f.now.Add(300 * time.Millisecond)
	l := l104Line{Cmd: line, Took: 300 * time.Millisecond, DBFrom: 16 << 20, DBTo: 1 << 20, InFrom: 512 << 10, InTo: 512 << 10}
	if f.failLine != "" && strings.Contains(line, f.failLine) {
		l.Exit = 1
	}
	return l
}

func (f *l104Fake) Mark() l104Mark { return l104Mark{Err: int64(f.fills)} }

type l104FakeWatch struct {
	f    *l104Fake
	g    int
	text string
}

func (f *l104Fake) Watch(m l104Mark, text string) l104Watch {
	return l104FakeWatch{f, int(m.Err) + 1, text}
}

func (w l104FakeWatch) At() (time.Time, bool) {
	f := w.f
	var at time.Time
	var ok bool
	switch w.text {
	case l104Closed:
		at, ok = f.closeAt(w.g)
	case l104Opens, l104Listens:
		if w.text == l104Listens && f.listenBeforeDisarm && w.g <= f.fills {
			at, ok = f.fillAt[w.g-1].Add(time.Second), true
		} else if d, has := f.disarmAt[w.g]; has {
			at, ok = d.Add(f.openAfter), true
		}
	}
	if !ok || f.now.Before(at) {
		return time.Time{}, false
	}
	if w.text == l104Listens && !f.listenBeforeDisarm {
		f.opened = true
	}
	return at, true
}

func (f *l104Fake) Listens() bool { return f.state() != "closed" }

func (f *l104Fake) Mint() (string, string) {
	f.log("mint")
	f.mints++
	if st := f.state(); st != "healthy" {
		f.now = f.now.Add(100 * time.Millisecond)
		return "", "503 store_unavailable"
	}
	f.secretSeq++
	return "SECRET-TOKEN-" + string(rune('a'+f.secretSeq)), ""
}

type l104FakeSession struct{ f *l104Fake }

func (f *l104Fake) Open(tok string) (l104Session, error) {
	f.log("open")
	return l104FakeSession{f}, nil
}
func (s l104FakeSession) Close() { s.f.log("close") }
func (s l104FakeSession) Run(cmd string) l104Result {
	f := s.f
	f.log("session " + cmd)
	f.now = f.now.Add(400 * time.Millisecond)
	if f.state() == "closed" {
		return l104Result{Said: "% Authorization failed. " + f.echo, Took: 400 * time.Millisecond}
	}
	return l104Result{In: true, Said: "Cisco IOS XE", Took: 400 * time.Millisecond, Records: []string{"authorize_command permit"}}
}

func (f *l104Fake) BreakGlass() l104Result {
	f.log("breakglass")
	took := time.Second
	if f.bgTook > 0 {
		took = f.bgTook
	}
	st := f.state()
	f.now = f.now.Add(took)
	switch {
	case st == "closed" && f.bgAfterCloseRefuse:
		return l104Result{Said: "Authentication failed " + f.echo, Took: took}
	case st == "full" && !f.bgBeforeCloseIn:
		r := l104Result{Said: "Authentication failed", Took: took, Records: []string{"redeem deny token_not_found"}}
		if f.bgNoRecord {
			r.Records = nil
		}
		return r
	}
	return l104Result{In: true, Said: "Cisco IOS XE", Took: took}
}

func (f *l104Fake) Login(tok string) l104Result {
	f.log("login")
	switch st := f.state(); {
	case st == "closed":
		f.now = f.now.Add(500 * time.Millisecond)
		return l104Result{Said: "Authentication failed", Took: 500 * time.Millisecond}
	case st == "full" && f.fills >= 2:
		f.loginAt[f.fills] = f.now
		took := 200 * time.Millisecond
		if f.loginTook > 0 {
			took = f.loginTook
		}
		f.now = f.now.Add(took)
		r := l104Result{Said: "Authentication failed", Took: took, Records: []string{"redeem error store_unavailable"},
			RecordAt: f.loginAt[f.fills].Add(100 * time.Millisecond)}
		if f.tNoRecord {
			r.Records, r.RecordAt = nil, time.Time{}
		}
		return r
	}
	f.tries++
	f.now = f.now.Add(time.Second)
	if f.tries >= f.inAtTry {
		return l104Result{In: true, Said: "Cisco IOS XE", Took: time.Second, Records: []string{"redeem permit"}}
	}
	return l104Result{Said: "Authentication failed", Took: time.Second}
}

func l104RunFake(t *testing.T, f *l104Fake) l104Out {
	t.Helper()
	block, err := l104Block(l104PageFile(t, l104Page))
	if err != nil {
		t.Fatal(err)
	}
	secret := regexp.MustCompile(`SECRET-TOKEN-\w`)
	x := &l104Run{rig: f, block: block, mask: func(s string) string { return secret.ReplaceAllString(s, "<token>") }}
	return x.run()
}

func l104Verdicts(o l104Out) string {
	var parts []string
	for _, c := range o.Cells {
		parts = append(parts, c.ID+" "+c.Verdict)
	}
	return strings.Join(parts, ", ")
}

// 1. The cells run in order, and the note has each cell's lines.
func TestL104CellsRunInOrder(t *testing.T) {
	f := newL104Fake()
	o := l104RunFake(t, f)
	if got, want := l104Verdicts(o), "S PASS, W OBSERVED, C OBSERVED, R PASS, B PASS, T PASS"; got != want {
		t.Fatalf("cells: %s, want %s\n%v", got, want, o.Cells)
	}
	var seq []string
	for _, c := range f.calls {
		if c == "fill" || strings.HasPrefix(c, "run ") {
			seq = append(seq, c)
		}
	}
	want := []string{"fill",
		"run etcdctl alarm list", `run etcdctl --command-timeout=10m compact --physical "$rev"`, "run etcdctl --command-timeout=10m defrag --cluster", "run etcdctl alarm disarm",
		"fill",
		"run etcdctl alarm list", `run etcdctl --command-timeout=10m compact --physical "$rev"`, "run etcdctl --command-timeout=10m defrag --cluster", "run etcdctl alarm disarm"}
	if !slices.Equal(seq, want) {
		t.Fatalf("fills and block lines ran as\n%v\nwant\n%v", seq, want)
	}
	for _, id := range []string{"W", "C", "R", "B", "T"} {
		if c := o.cell(id); c == nil || c.Obs == "" {
			t.Errorf("cell %s has no lines", id)
		}
	}
	if !strings.Contains(o.cell("R").Obs, "in use 524288 to 524288 bytes") {
		t.Errorf("R has no DB SIZE IN USE: %s", o.cell("R").Obs)
	}
	if !strings.Contains(o.cell("W").Obs, "close line came") || !strings.Contains(o.cell("R").Obs, "`etcdctl --command-timeout=10m defrag --cluster` exit 0") {
		t.Errorf("W: %s\nR: %s", o.cell("W").Obs, o.cell("R").Obs)
	}
	if i, j := slices.Index(f.calls, "breakglass"), slices.Index(f.calls, "fill"); i < j {
		t.Errorf("break-glass (%d) ran before the first fill (%d)", i, j)
	}
}

// 2. Break-glass refused after the close line is a FAIL; refused before it, OBSERVED.
func TestL104BreakGlassRefusedAfterTheCloseIsAFail(t *testing.T) {
	f := newL104Fake()
	f.bgAfterCloseRefuse = true
	o := l104RunFake(t, f)
	if got := l104Verdicts(o); got != "S PASS, W OBSERVED, C FAIL, R NOT MEASURED, B NOT MEASURED, T NOT MEASURED" {
		t.Fatalf("cells: %s\n%v", got, o.Cells)
	}
	if !strings.Contains(o.cell("W").Obs, "break-glass over SSH, started") || !strings.Contains(o.cell("W").Obs, "before the close line") {
		t.Errorf("W says: %s", o.cell("W").Obs)
	}
	if !strings.Contains(o.cell("C").Obs, "lockout") {
		t.Errorf("C says: %s", o.cell("C").Obs)
	}
	// Refused before the close line, with a port49 record, is not a failure; with no record it is the device's own refusal.
	f = newL104Fake()
	o = l104RunFake(t, f)
	if o.cell("W").Verdict != "OBSERVED" || !strings.Contains(o.cell("W").Obs, "token_not_found") {
		t.Errorf("W: %s %s", o.cell("W").Verdict, o.cell("W").Obs)
	}
	f = newL104Fake()
	f.bgNoRecord = true
	if v := l104RunFake(t, f).cell("W").Verdict; v != "FAIL" {
		t.Errorf("a refusal with no port49 record: W %s, want FAIL", v)
	}
}

// 2b. The close and the opening are timed against the page.
func TestL104TimesAreGradedAgainstThePage(t *testing.T) {
	f := newL104Fake()
	f.closeAfter = 12 * time.Second
	if v := l104RunFake(t, f).cell("W").Verdict; v != "FAIL" {
		t.Errorf("a close 12 s after the fill: W %s, want FAIL", v)
	}
	f = newL104Fake()
	f.openAfter = 90 * time.Second
	o := l104RunFake(t, f)
	if o.cell("R").Verdict != "FAIL" || o.cell("B").Verdict != "NOT MEASURED" {
		t.Errorf("an opening 90 s after the disarm: %s", l104Verdicts(o))
	}
	f = newL104Fake()
	f.closeAfterLogin = 3 * time.Second
	if v := l104RunFake(t, f).cell("T").Verdict; v != "FAIL" {
		t.Errorf("a close 3 s after a refused login: T %s, want FAIL", v)
	}
	f = newL104Fake()
	f.inAtTry = 1000
	if v := l104RunFake(t, f).cell("B").Verdict; v != "FAIL" {
		t.Errorf("nobody in within 3 minutes: B %s, want FAIL", v)
	}
	f = newL104Fake()
	f.failLine = "defrag"
	o = l104RunFake(t, f)
	if o.cell("R").Verdict != "FAIL" || !strings.Contains(o.cell("R").Obs, "failed") {
		t.Errorf("a failing block line: %s %s", o.cell("R").Verdict, o.cell("R").Obs)
	}
}

// 3. A fill without NOSPACE makes every cell after S NOT MEASURED.
func TestL104AFillWithoutNoSpaceMeasuresNothing(t *testing.T) {
	f := newL104Fake()
	f.noSpace = true
	o := l104RunFake(t, f)
	if got := l104Verdicts(o); got != "S PASS, W NOT MEASURED, C NOT MEASURED, R NOT MEASURED, B NOT MEASURED, T NOT MEASURED" {
		t.Fatalf("cells: %s", got)
	}
	if !strings.Contains(o.cell("W").Obs, "NOSPACE") {
		t.Errorf("W says: %s", o.cell("W").Obs)
	}
	if slices.Contains(f.calls, "breakglass") {
		t.Error("a login was tried on an etcd that was not full")
	}
}

// 4. The block is the page's, exactly; a page without it stops the run.
func TestL104TheBlockIsReadFromThePage(t *testing.T) {
	got, err := l104Block(l104PageFile(t, l104Page))
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"etcdctl alarm list", "rev=$(etcdctl endpoint status -w json | cut -d: -f2)", `etcdctl --command-timeout=10m compact --physical "$rev"`,
		"etcdctl --command-timeout=10m defrag --cluster", "etcdctl alarm disarm"}
	if !slices.Equal(got, want) {
		t.Errorf("block %q, want %q", got, want)
	}
	for name, page := range map[string]string{
		"no section":       "## Nothing\n```sh\netcdctl alarm list\n```\n",
		"no block":         "## Make room {#etcd-make-room}\n\nNo block.\n",
		"unclosed":         "## Make room {#etcd-make-room}\n```sh\netcdctl alarm list\n",
		"empty":            "## Make room {#etcd-make-room}\n```sh\n```\n",
		"titled but empty": "## Make room {#etcd-make-room}\n```sh title=\"On an etcd server\"\n```\n",
	} {
		if _, err := l104Block(l104PageFile(t, page)); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
	// A titled, indented block is read, and it is the first one below the anchor: a block above the anchor is not.
	titled := "```sh title=\"On the port49d server\"\nport49d wrong-block\n```\n\n## Make room {#etcd-make-room}\n\n" +
		"=== \"tab\"\n\n    ```sh title=\"On an etcd server\"\n    etcdctl alarm list\n    etcdctl alarm disarm  # last\n    ```\n"
	if got, err := l104Block(l104PageFile(t, titled)); err != nil || !slices.Equal(got, []string{"etcdctl alarm list", "etcdctl alarm disarm"}) {
		t.Errorf("a titled, indented block: %q, %v", got, err)
	}
	if _, err := l104Block(filepath.Join(t.TempDir(), "absent.md")); err == nil {
		t.Error("an absent page: no error")
	}
	// The real page has one, and every line is something the harness can tell apart.
	lines, err := l104Block("../../docs/site/troubleshoot/etcd.md")
	if err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(lines, func(l string) bool { return strings.HasPrefix(l, "etcdctl alarm disarm") }) {
		t.Errorf("the page's block has no alarm disarm: %q", lines)
	}
}

// 5. port49d listening before the disarm is a FAIL.
func TestL104ListeningBeforeTheDisarmIsAFail(t *testing.T) {
	f := newL104Fake()
	f.listenBeforeDisarm = true
	o := l104RunFake(t, f)
	if o.cell("R").Verdict != "FAIL" || !strings.Contains(o.cell("R").Obs, "before the alarm was disarmed") {
		t.Fatalf("R: %s %s", o.cell("R").Verdict, o.cell("R").Obs)
	}
}

// 6. The fill writes only /lab-fill, and says what it could not do.
func TestL104TheFillWritesOnlyItsOwnKey(t *testing.T) {
	var keys []string
	n := 0
	err := l104FillLoop(func(key string, val []byte) error {
		keys = append(keys, key)
		if len(val) != l104FillBytes {
			t.Errorf("a write of %d bytes", len(val))
		}
		if n++; n == 31 {
			return errors.New("etcdserver: mvcc: database space exceeded")
		}
		return nil
	})
	if err != nil || len(keys) != 31 {
		t.Fatalf("fill: %v after %d writes", err, len(keys))
	}
	for _, k := range keys {
		if k != "/lab-fill" {
			t.Fatalf("the fill wrote %q", k)
		}
	}
	if err := l104FillLoop(func(string, []byte) error { return errors.New("permission denied") }); err == nil ||
		!strings.Contains(err.Error(), "permission denied") {
		t.Errorf("another error: %v", err)
	}
	if err := l104FillLoop(func(string, []byte) error { return nil }); err == nil || !strings.Contains(err.Error(), "without refusing") {
		t.Errorf("an etcd that never fills: %v", err)
	}
}

// 7. The note holds no token, password or packet byte: what a cell says goes through the note's mask.
func TestL104TheNoteIsMasked(t *testing.T) {
	f := newL104Fake()
	f.echo = "SECRET-TOKEN-z typed at the prompt"
	f.bgAfterCloseRefuse = true
	o := l104RunFake(t, f)
	text := strings.Join(o.Facts, "\n")
	for _, c := range o.Cells {
		text += "\n" + c.Obs
	}
	if strings.Contains(text, "SECRET-TOKEN") {
		t.Fatalf("a token is in the note:\n%s", text)
	}
	if !strings.Contains(o.cell("C").Obs, "<token>") {
		t.Errorf("the mask did not run on C: %s", o.cell("C").Obs)
	}
}

// 8. The stale-pidfile sweep ends only this etcd on that data dir.
func TestL104TheSweepEndsOnlyThisEtcd(t *testing.T) {
	bin := "/opt/etcd"
	data := "/tmp/TestL104Run1/data"
	for _, tc := range []struct {
		name    string
		cmdline string
		want    bool
	}{
		{"this etcd on this dir", bin + "/etcd\x00--name\x00lab\x00--data-dir\x00" + data + "\x00--client-cert-auth\x00", true},
		{"this etcd on another dir", bin + "/etcd\x00--data-dir\x00/tmp/other\x00", false},
		{"another binary on this dir", "/usr/bin/vim\x00--data-dir\x00" + data + "\x00", false},
		{"another etcd binary", "/usr/local/bin/etcd\x00--data-dir\x00" + data + "\x00", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pid := filepath.Join(t.TempDir(), "etcd.pid")
			if err := l104WritePidfile(pid, 4242, data); err != nil {
				t.Fatal(err)
			}
			var ended []int
			said, err := l104Sweep(pid, bin, t.TempDir(), func(p int) ([]byte, error) {
				if p != 4242 {
					t.Errorf("the sweep read pid %d", p)
				}
				return []byte(tc.cmdline), nil
			}, func(p int) error { ended = append(ended, p); return nil })
			if err != nil || (len(ended) == 1) != tc.want {
				t.Fatalf("ended %v, said %q, err %v; want ended %v", ended, said, err, tc.want)
			}
			if _, err := os.Stat(pid); !os.IsNotExist(err) {
				t.Error("the pidfile stays")
			}
		})
	}
	// No pidfile: nothing. A dead pid: nothing ended.
	if said, err := l104Sweep(filepath.Join(t.TempDir(), "none"), bin, t.TempDir(), nil, nil); said != "" || err != nil {
		t.Errorf("no pidfile: %q %v", said, err)
	}
	pid := filepath.Join(t.TempDir(), "etcd.pid")
	_ = l104WritePidfile(pid, 4243, data)
	if _, err := l104Sweep(pid, bin, t.TempDir(), func(int) ([]byte, error) { return nil, os.ErrNotExist },
		func(int) error { t.Error("ended a process that is gone"); return nil }); err != nil {
		t.Error(err)
	}
}

// Finding 1: a request that takes longer than the wait for the close line must not hide the line: W and T grade the time the
// watcher gave, not "no close within 15 s".
func TestL104ASlowStepDoesNotHideTheCloseLine(t *testing.T) {
	f := newL104Fake()
	f.bgTook = 20 * time.Second // the close line came 8 s after the fill, while break-glass was still in its exchange
	o := l104RunFake(t, f)
	if v := o.cell("W").Verdict; v == "FAIL" && strings.Contains(o.cell("W").Obs, "no close within") {
		t.Fatalf("W: %s %s", v, o.cell("W").Obs)
	}
	f = newL104Fake()
	f.loginTook = 20 * time.Second
	o = l104RunFake(t, f)
	if v := o.cell("T"); v.Verdict == "FAIL" && strings.Contains(v.Obs, "no close within") {
		t.Fatalf("T: %s %s", v.Verdict, v.Obs)
	}
}

// Finding 2: T counts a login only when port49 recorded it, and times the close from that record.
func TestL104CellTNeedsTheLoginsRecord(t *testing.T) {
	f := newL104Fake()
	f.tNoRecord = true
	if c := l104RunFake(t, f).cell("T"); c.Verdict != "NOT MEASURED" {
		t.Errorf("a login port49 never recorded: T %s (%s), want NOT MEASURED", c.Verdict, c.Obs)
	}
	f = newL104Fake()
	f.closeAfterLogin = -3 * time.Second // the scheduled probe closed port49d before the login reached it
	if c := l104RunFake(t, f).cell("T"); c.Verdict != "NOT MEASURED" || !strings.Contains(c.Obs, "before") {
		t.Errorf("a close before the login's record: T %s (%s), want NOT MEASURED", c.Verdict, c.Obs)
	}
	// The time is the record's: a slow SSH handshake before the record does not count against the 2 s.
	f = newL104Fake()
	f.loginTook = 6 * time.Second
	f.closeAfterLogin = 500 * time.Millisecond
	if c := l104RunFake(t, f).cell("T"); c.Verdict != "PASS" {
		t.Errorf("a close 0.4 s after the record, login 6 s: T %s (%s), want PASS", c.Verdict, c.Obs)
	}
}

// Finding 2: before the second fill the session of cell S is closed and port49 has settled, so that no accounting STOP of cell B
// writes to the full etcd instead of the login.
func TestL104NothingFromCellBWritesAtTheSecondFill(t *testing.T) {
	f := newL104Fake()
	l104RunFake(t, f)
	last := func(name string) int { return slices.Index(f.calls, name) }
	fills := 0
	for i, c := range f.calls {
		if c == "fill" {
			if fills++; fills == 2 {
				if !(last("close") >= 0 && last("close") < i && last("settle") > last("close") && last("settle") < i) {
					t.Fatalf("before the second fill: close at %d, settle at %d, fill at %d\n%v", last("close"), last("settle"), i, f.calls)
				}
			}
		}
	}
	if fills != 2 {
		t.Fatalf("%d fills", fills)
	}
}

// Finding 4: a device's refusal is not a command that ran.
func TestL104ARefusalIsNotACommandThatRan(t *testing.T) {
	for out, want := range map[string]bool{
		"Cisco IOS XE Software, Version 17.13.01a": true,
		"% Authorization failed.":                  false,
		"\r\n% Authorization failed.\r\n":          false,
		"% Invalid input detected at '^' marker.":  false,
		"":    false,
		"   ": false,
	} {
		if got := l104Granted(out); got != want {
			t.Errorf("l104Granted(%q) = %v, want %v", out, got, want)
		}
	}
}

// Finding 9: the sweep removes a data dir only when it is a clean path under the test temp folder, and never one that a live
// process (not ours, left running) still uses.
func TestL104TheSweepRemovesOnlyItsOwnTempData(t *testing.T) {
	bin := "/opt/etcd"
	tmp := t.TempDir()
	own := filepath.Join(tmp, "TestL104Run1", "001", "data")
	mk := func(dir string) {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	run := func(dir string, cmdline func(int) ([]byte, error)) {
		pid := filepath.Join(t.TempDir(), "etcd.pid")
		if err := l104WritePidfile(pid, 4242, dir); err != nil {
			t.Fatal(err)
		}
		if _, err := l104Sweep(pid, bin, tmp, cmdline, func(int) error { return nil }); err != nil {
			t.Fatal(err)
		}
	}
	gone := func(int) ([]byte, error) { return nil, os.ErrNotExist }
	mk(own)
	run(own, gone)
	if _, err := os.Stat(own); !os.IsNotExist(err) {
		t.Error("a dead etcd's own temp data dir stays")
	}
	// A path that walks out of the temp folder, though it names TestL104.
	outside := t.TempDir() // another temp tree, not under tmp
	keep := filepath.Join(outside, "keep")
	mk(keep)
	tricky := filepath.Join(tmp, "TestL104", "..", "..") // cleans to tmp's parent
	run(tricky, gone)
	if _, err := os.Stat(keep); err != nil {
		t.Errorf("a path with .. removed what it named: %v", err)
	}
	other := filepath.Join(outside, "TestL104Run2", "data") // clean, names TestL104, but is not under the temp folder
	mk(other)
	run(other, gone)
	if _, err := os.Stat(other); err != nil {
		t.Error("a data dir outside the temp folder was removed")
	}
	// A live process that is not ours keeps its data.
	alive := filepath.Join(tmp, "TestL104Run3", "data")
	mk(alive)
	run(alive, func(int) ([]byte, error) { return []byte("/usr/bin/sleep\x0030\x00"), nil })
	if _, err := os.Stat(alive); err != nil {
		t.Error("the data dir of a live process that is not ours was removed")
	}
}

// Finding 5: the machine is checked before anything boots, and the message says what to do.
func TestL104TheEnvironmentIsCheckedFirst(t *testing.T) {
	bin := t.TempDir()
	for _, n := range []string{"etcd", "etcdctl"} {
		if err := os.WriteFile(filepath.Join(bin, n), []byte("x"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := l104CheckEnv(bin, []string{"PATH=/bin"}); err != nil {
		t.Errorf("a good machine: %v", err)
	}
	for name, tc := range map[string]struct {
		bin     string
		environ []string
		want    string
	}{
		"no directory":     {"", nil, "PORT49_LAB_ETCD_BIN is not set"},
		"no etcdctl":       {t.TempDir(), nil, "holds no etcd"},
		"a stray variable": {bin, []string{"PATH=/bin", "ETCDCTL_ENDPOINTS=x", "ETCDCTL_INSECURE_SKIP_TLS_VERIFY=true"}, "ETCDCTL_ENDPOINTS, ETCDCTL_INSECURE_SKIP_TLS_VERIFY set"},
	} {
		if err := l104CheckEnv(tc.bin, tc.environ); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v, want %q", name, err, tc.want)
		}
	}
	if got := l104WithoutEtcdctlEnv([]string{"A=1", "ETCDCTL_CERT=x", "B=2"}); !slices.Equal(got, []string{"A=1", "B=2"}) {
		t.Errorf("without etcdctl env: %v", got)
	}
}

// R2-1: a login that printed nothing is not a login.
func TestL104ALoginThatPrintedNothingIsNotIn(t *testing.T) {
	for name, tc := range map[string]struct {
		outs []string
		err  error
		want bool
	}{
		"output":         {[]string{"Cisco IOS XE Software"}, nil, true},
		"only a newline": {[]string{"\r\n"}, nil, false},
		"an empty line":  {[]string{""}, nil, false},
		"no output":      {nil, nil, false},
		"a refusal":      {[]string{"% Authorization failed."}, nil, false},
		"an error":       {[]string{"Cisco IOS XE Software"}, errors.New("eof"), false},
	} {
		if got := l104LoggedIn(tc.outs, tc.err); got != tc.want {
			t.Errorf("%s: %v, want %v", name, got, tc.want)
		}
	}
}

// R2-2: when a scheduled probe closed port49d before T's login, T is tried once more in the same run, and says so.
func TestL104CellTIsTriedOnceMoreWhenTheCloseCameFirst(t *testing.T) {
	f := newL104Fake()
	f.earlyTries = 1
	o := l104RunFake(t, f)
	if c := o.cell("T"); c.Verdict != "PASS" {
		t.Fatalf("T after a second try: %s %s", c.Verdict, c.Obs)
	}
	if f.fills != 3 || len(o.Facts) == 0 || !strings.Contains(strings.Join(o.Facts, "\n"), "first try of cell T measured nothing") {
		t.Errorf("fills %d, facts %q", f.fills, o.Facts)
	}
	settles := 0
	for _, c := range f.calls {
		if c == "settle" {
			settles++
		}
	}
	if settles < 2 {
		t.Errorf("the second try did not settle first: %v", f.calls)
	}
	f = newL104Fake()
	f.earlyTries = 2
	o = l104RunFake(t, f)
	if c := o.cell("T"); c.Verdict != "NOT MEASURED" || f.fills != 3 {
		t.Errorf("two tries that measured nothing: T %s after %d fills (%s)", c.Verdict, f.fills, c.Obs)
	}
	// A login that was recorded and closed in time is not tried again.
	f = newL104Fake()
	l104RunFake(t, f)
	if f.fills != 2 {
		t.Errorf("a good first try was repeated: %d fills", f.fills)
	}
}

// R2-3 and R2-5: a close 200 ms before the record is a scheduled one's, and a log that never goes quiet is said.
func TestL104ASmallSlackAndASettleThatFails(t *testing.T) {
	f := newL104Fake()
	f.noSettle = true
	f.earlyTries = 0
	f.closeAfterLogin = -200 * time.Millisecond // record at +100 ms: the close is 300 ms before it
	o := l104RunFake(t, f)
	if c := o.cell("T"); c.Verdict != "NOT MEASURED" {
		t.Errorf("a close 300 ms before the record: T %s (%s)", c.Verdict, c.Obs)
	}
	if !strings.Contains(strings.Join(o.Facts, "\n"), "still growing") {
		t.Errorf("no fact that the log never settled: %q", o.Facts)
	}
}

// R2-4: the last line that starts with | is a table's row.
func TestL104ATablesRowIsItsLastLineWithABar(t *testing.T) {
	table := "+----+----+\n| A  | B  |\n+----+----+\n| 1  | 2  |\n+----+----+"
	if got := l104LastRow(table); got != "| 1  | 2  |" {
		t.Errorf("row %q", got)
	}
	if got := l104LastRow("compacted revision 12"); got != "compacted revision 12" {
		t.Errorf("a plain line: %q", got)
	}
}
