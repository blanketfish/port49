package port49d

import (
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	clientv3 "go.etcd.io/etcd/client/v3"

	"github.com/blanketfish/port49/internal/docblocks"
	"github.com/blanketfish/port49/internal/store/etcd/etcdtest"
	"github.com/blanketfish/port49/internal/tacacs/wire"
)

// fullFleet is a split fleet on an etcd that is full after a few hundred small
// records, with the broker and one port49d running, and the daemon's scheduled
// write probe set to every: a close inside the test then comes from a refused
// write of a request, not from the schedule.
func fullFleet(t *testing.T, every time.Duration, extra string, out, log *syncBuffer) (f *fleet, dev tacacsClient, api string) {
	t.Helper()
	p, e, o := writeProbeEvery, stderr, stdout
	t.Cleanup(func() { writeProbeEvery, stderr, stdout = p, e, o })
	writeProbeEvery, stderr, stdout = every, out, log
	f = splitFleetOpts(t, minimalPolicy, nil, etcdtest.Options{TLS: true, QuotaBytes: 2 << 20})
	f.judged(t)
	if extra != "" {
		appendTo(t, f.daemon, extra)
	}
	api, _ = startBroker(t, f.broker, out, 1)
	tacacs := startSplitDaemon(t, f.daemon, out, 1)
	return f, tacacsClient{t: t, addr: tacacs, key: []byte("run-test-secret")}, api
}

// acctExec sends an accounting record of an exec session: a START or a STOP.
func acctExec(dev tacacsClient, flags uint8, user string) uint8 {
	dev.t.Helper()
	r, err := wire.DecodeAcctReply(dev.exchange(wire.TypeAcct, wire.AcctRequest{Flags: flags,
		AuthenMethod: wire.AuthenMethodTACACSPlus, AuthenType: wire.AuthenTypeASCII, Service: wire.AuthenServiceLogin,
		User: []byte(user), Port: []byte("vty1"),
		Args: [][]byte{[]byte("task_id=42"), []byte("service=shell"), []byte("cmd=")}}.Encode()))
	if err != nil {
		dev.t.Fatal(err)
	}
	return r.Status
}

// opCount is the daemon's port49_store_operations_total for one op and outcome.
func opCount(t *testing.T, out *syncBuffer, op, outcome string) float64 {
	t.Helper()
	return metricAt(t, daemonMetrics(t, out),
		fmt.Sprintf(`port49_store_operations_total{op=%q,outcome=%q}`, op, outcome))
}

// tryExchange is dev.exchange that says a reset or a refusal to connect
// instead of failing: a request that makes a refused write may lose its reply
// to the close that the refusal starts.
func tryExchange(dev tacacsClient, typ wire.Type, body []byte) ([]byte, error) {
	conn, err := net.DialTimeout("tcp", dev.addr, time.Second)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	h := wire.Header{MajorVersion: 0xc, Type: typ, SeqNo: 1, SessionID: 0x5eed, Length: uint32(len(body))}
	if _, err := conn.Write(append(h.Encode(), wire.Obfuscate(h, dev.key, body)...)); err != nil {
		return nil, err
	}
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	hb := make([]byte, wire.HeaderLen)
	if _, err := io.ReadFull(conn, hb); err != nil {
		return nil, err
	}
	rh, _ := wire.DecodeHeader(hb)
	rb := make([]byte, rh.Length)
	if _, err := io.ReadFull(conn, rb); err != nil {
		return nil, err
	}
	return wire.Obfuscate(rh, dev.key, rb), nil
}

func commandRequest(user, cmd string) []byte {
	return wire.AuthorRequest{AuthenMethod: wire.AuthenMethodTACACSPlus, PrivLvl: 15, AuthenType: wire.AuthenTypeASCII,
		Service: wire.AuthenServiceLogin, User: []byte(user), Port: []byte("vty1"),
		Args: [][]byte{[]byte("service=shell"), []byte("cmd=" + cmd), []byte("cmd-arg=<cr>")}}.Encode()
}

// appendTo adds top-level config lines to the file at path.
func appendTo(t *testing.T, path, lines string) {
	t.Helper()
	fh, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer fh.Close()
	if _, err := fh.WriteString("\n" + lines + "\n"); err != nil {
		t.Fatal(err)
	}
}

// E1. A session that is open when etcd fills goes on while its requests need
// no write. A request whose write is refused (the idle touch of a command, an
// accounting START) is decided as it is on an etcd with room, and the refusal
// closes port49d at once: its reply may be lost to that close, so what counts
// is the decision log's verdict, which is written before the reply goes out.
// The refusal never turns a permit into a denial.
func TestAnOpenSessionWorksOnAFullEtcdUntilTheClose(t *testing.T) {
	for _, tc := range []struct {
		name   string
		cfg    string        // the daemon's config lines: a short idle ttl only where the touch is the point
		wait   time.Duration // for the session's idle touch to be due: half of context_idle_ttl
		closes bool          // the request makes a write, so etcd's refusal closes port49d
		send   func(dev tacacsClient) ([]byte, error)
	}{
		{"a command that needs no write", "", 0, false, func(dev tacacsClient) ([]byte, error) {
			return tryExchange(dev, wire.TypeAuthor, commandRequest("alice", "show"))
		}},
		{"a command whose idle touch is refused", "context_idle_ttl: 6s", 3500 * time.Millisecond, true, func(dev tacacsClient) ([]byte, error) {
			return tryExchange(dev, wire.TypeAuthor, commandRequest("alice", "show"))
		}},
		{"an accounting START", "", 0, true, func(dev tacacsClient) ([]byte, error) {
			return tryExchange(dev, wire.TypeAcct, wire.AcctRequest{Flags: wire.AcctFlagStart,
				AuthenMethod: wire.AuthenMethodTACACSPlus, AuthenType: wire.AuthenTypeASCII,
				Service: wire.AuthenServiceLogin, User: []byte("alice"), Port: []byte("vty1"),
				Args: [][]byte{[]byte("task_id=42"), []byte("service=shell"), []byte("cmd=")}}.Encode())
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out, log syncBuffer
			f, dev, api := fullFleet(t, time.Hour, tc.cfg, &out, &log)
			loginSession(t, dev, mintOn(t, api, f.pki, "leaf1"), &log)
			fillEtcd(t, f.srv)
			time.Sleep(tc.wait)
			reply, err := tc.send(dev)
			if err != nil {
				t.Logf("the reply was lost to the close: %v", err)
			} else if tc.name == "an accounting START" && !acctSuccess(reply) ||
				tc.name != "an accounting START" && !passAdd(reply) {
				t.Fatalf("on a full etcd the reply was not the usual one: %x", reply)
			}
			if tc.name != "an accounting START" {
				waitUntil(t, "the command's record", func() bool { return len(records(t, &log, "authorize_command")) > 0 })
				if r := lastCommand(t, &log); r["verdict"] != "permit" {
					t.Fatalf("a command on a full etcd was decided %v (%v)", r["verdict"], r["reason"])
				}
			}
			if !tc.closes {
				time.Sleep(time.Second) // a close that a write started comes a few ms after the reply
				if strings.Contains(out.String(), "closing every listener") {
					t.Fatalf("a command that writes nothing closed port49d:\n%s", out.String())
				}
				return
			}
			waitWithin(t, &out, "closing every listener", 2*time.Second)
		})
	}
}

func passAdd(b []byte) bool {
	r, err := wire.DecodeAuthorResponse(b)
	return err == nil && r.Status == wire.AuthorStatusPassAdd
}

func acctSuccess(b []byte) bool {
	r, err := wire.DecodeAcctReply(b)
	return err == nil && r.Status == wire.AcctStatusSuccess
}

// E2. A token login on a full etcd fails at its write, and the refusal closes
// port49d at once, not at the next scheduled probe (an hour away here), so
// that a device's next try finds a closed port and falls back to its local
// login. The device is answered ERROR or sees the connection reset, whichever
// the close reaches first: the close is a reset that does not wait for a
// reply still owed (E1 says the same of a request's reply), and what the
// device does with either is in L4-error and L28. A PASS is the one answer
// that must never come.
func TestATokenLoginOnAFullEtcdClosesAtOnce(t *testing.T) {
	var out, log syncBuffer
	f, dev, api := fullFleet(t, time.Hour, "", &out, &log)
	tok := mintOn(t, api, f.pki, "leaf1") // the broker cannot mint on a full etcd
	fillEtcd(t, f.srv)
	at := time.Now()
	reply, err := tryExchange(dev, wire.TypeAuthen, wire.AuthenStart{Action: wire.AuthenActionLogin,
		PrivLvl: 1, AuthenType: wire.AuthenTypePAP, Service: wire.AuthenServiceLogin, User: []byte("alice"),
		Port: []byte("ssh"), RemAddr: []byte("198.51.100.4"), Data: []byte(tok)}.Encode())
	if err != nil {
		t.Logf("the ERROR reply was lost to the close: %v", err)
	} else if r, derr := wire.DecodeAuthenReply(reply); derr != nil || r.Status != wire.AuthenStatusError {
		t.Fatalf("a token login on a full etcd: status %d (%v), want ERROR (%d) or a reset", r.Status, derr,
			wire.AuthenStatusError)
	}
	waitWithin(t, &out, "closing every listener", 2*time.Second)
	t.Logf("closed %v after the login was sent", time.Since(at))
	if c, err := net.DialTimeout("tcp", dev.addr, time.Second); err == nil {
		c.Close()
		t.Fatal("TACACS+ still listens after the close")
	}
}

// listens says whether addr takes a connection.
func listens(addr string) bool {
	c, err := net.DialTimeout("tcp", addr, time.Second)
	if err == nil {
		c.Close()
	}
	return err == nil
}

// E3. Two port49d on one etcd both close within one probe interval of the
// fill, and both open again after room is made and the alarm disarmed: the
// quota and the alarm are the cluster's.
func TestTwoDaemonsOnOneFullEtcdBothClose(t *testing.T) {
	const every = 3 * time.Second
	var out, log syncBuffer
	f, devA, _ := fullFleet(t, every, "", &out, &log)
	b := startSplitDaemon(t, f.copyDaemon(t), &out, 2)
	if !listens(devA.addr) || !listens(b) {
		t.Fatal("a daemon does not listen on a healthy etcd")
	}
	at := time.Now()
	fillEtcd(t, f.srv)
	waitCountWithin(t, &out, "closing every listener", 2, 2*every+time.Second) // a probe lost to a slow moment is tried again one interval later
	t.Logf("both closed %v after the fill", time.Since(at))
	if listens(devA.addr) || listens(b) {
		t.Fatalf("a daemon listens on a full etcd:\n%s", out.String())
	}
	makeRoomInEtcd(t, f.srv)
	disarmEtcd(t, f.srv)
	waitCountWithin(t, &out, "port49d: store: 5 consecutive write probes were accepted", 2, 12*every)
	waitCountWithin(t, &out, "port49d: listening on ", 4, 5*every) // each daemon's start and its reopening
}

// makeRoomBlock is the commands of the etcd page's "Make room in a full etcd"
// block, one per line, without the comments after them.
func makeRoomBlock(t *testing.T) []string {
	t.Helper()
	raw, err := os.ReadFile("../../docs/site/troubleshoot/etcd.md")
	if err != nil {
		t.Fatal(err)
	}
	rest, ok := docblocks.After(string(raw), "{#etcd-make-room}")
	if !ok {
		t.Fatal("etcd.md has no section with the anchor etcd-make-room")
	}
	// docblocks reads the block with or without a title (```sh title="On an etcd server") and however it is indented.
	blocks := docblocks.Lang(rest, "sh")
	if len(blocks) == 0 {
		t.Fatal("the section etcd-make-room has no sh block")
	}
	body := blocks[0].Body
	var lines []string
	for _, l := range strings.Split(body, "\n") {
		if cmd, _, _ := strings.Cut(l, "  #"); strings.TrimSpace(cmd) != "" {
			lines = append(lines, strings.TrimSpace(cmd))
		}
	}
	return lines
}

// commandTimeoutFlag is etcdctl's --command-timeout, in either spelling.
var commandTimeoutFlag = regexp.MustCompile(`\s--command-timeout(=|\s+)\S+`)

// runMakeRoom runs the block's commands on srv through the client, as etcd's
// root, in the order the page gives them. A command the test has no client
// equivalent for fails it, so the page cannot gain a step the test does not
// run. It returns what each command said.
func runMakeRoom(t *testing.T, srv *etcdtest.Server, lines []string) (said []string) {
	t.Helper()
	root, ctx := srv.Client(t, "root"), context.Background()
	var rev int64
	for _, l := range lines {
		l = commandTimeoutFlag.ReplaceAllString(l, "") // a limit on the call changes none of what the call does
		switch {
		case l == "etcdctl alarm list":
			resp, err := root.AlarmList(ctx)
			if err != nil {
				t.Fatalf("%s: %v", l, err)
			}
			said = append(said, fmt.Sprintf("%d alarm(s)", len(resp.Alarms)))
		case strings.HasPrefix(l, "rev=$(etcdctl endpoint status -w json"):
			st, err := root.Status(ctx, srv.Endpoint)
			if err != nil {
				t.Fatalf("%s: %v", l, err)
			}
			rev = st.Header.Revision
		case l == `etcdctl compact "$rev"` || l == `etcdctl compact --physical "$rev"`:
			if rev == 0 {
				t.Fatal("the block compacts before it has read the revision")
			}
			// --physical waits until the old data is gone; without it compact returns first.
			var opts []clientv3.CompactOption
			if strings.Contains(l, "--physical") {
				opts = append(opts, clientv3.WithCompactPhysical())
			}
			if _, err := root.Compact(ctx, rev, opts...); err != nil {
				t.Fatalf("%s: %v", l, err)
			}
		case l == "etcdctl defrag --cluster":
			members, err := root.MemberList(ctx)
			if err != nil {
				t.Fatalf("%s: %v", l, err)
			}
			for _, m := range members.Members {
				if _, err := root.Defragment(ctx, m.ClientURLs[0]); err != nil {
					t.Fatalf("%s on %s: %v", l, m.ClientURLs[0], err)
				}
			}
		case l == "etcdctl endpoint status --cluster -w table":
			st, err := root.Status(ctx, srv.Endpoint)
			if err != nil {
				t.Fatalf("%s: %v", l, err)
			}
			said = append(said, fmt.Sprintf("db size %d, in use %d", st.DbSize, st.DbSizeInUse))
		case l == "etcdctl alarm disarm":
			if _, err := root.AlarmDisarm(ctx, &clientv3.AlarmMember{}); err != nil {
				t.Fatalf("%s: %v", l, err)
			}
		default:
			t.Fatalf("the etcd page's block has %q, which the test cannot run", l)
		}
	}
	return said
}

// putRefused says whether etcd refuses a small write for space.
func putRefused(t *testing.T, srv *etcdtest.Server) bool {
	t.Helper()
	_, err := srv.Client(t, "root").Put(context.Background(), "/after/small", "x")
	if err != nil && !strings.Contains(err.Error(), "database space exceeded") {
		t.Fatalf("a small write: %v", err)
	}
	return err != nil
}

// The block on the page makes room when history fills the quota: the writes
// that filled etcd overwrote one key, so compacting frees them.
func TestTheMakeRoomBlockFreesAQuotaFilledByHistory(t *testing.T) {
	_, srv := smallEtcd(t)
	root, ctx, val := srv.Client(t, "root"), context.Background(), strings.Repeat("y", 64<<10)
	// etcd learns its size only when it commits a batch, every 100 ms, so a fast machine gets hundreds of writes in before it refuses one.
	for start := time.Now(); ; {
		if time.Since(start) > 20*time.Second {
			t.Fatal("etcd still takes overwrites of 64 KiB after 20 s under a 2 MiB quota")
		}
		if _, err := root.Put(ctx, "/fill/one", val); err != nil {
			break
		}
	}
	if !putRefused(t, srv) {
		t.Fatal("etcd takes writes after it refused the fill")
	}
	said := runMakeRoom(t, srv, makeRoomBlock(t))
	t.Logf("the block said: %v", said)
	if putRefused(t, srv) {
		t.Fatalf("etcd still refuses a small write after the block ran: %v", said)
	}
}

// dbSize is what the page tells the operator to look at after the block: DB SIZE.
func dbSize(t *testing.T, srv *etcdtest.Server) int64 {
	t.Helper()
	st, err := srv.Client(t, "root").Status(context.Background(), srv.Endpoint)
	if err != nil {
		t.Fatal(err)
	}
	return st.DbSize
}

// fullAgain writes records of 4 KiB until etcd refuses one for space, for up
// to 10 seconds. It counts no records: etcd learns its own size only at a
// commit, about every 100 ms, and takes writes until then.
func fullAgain(t *testing.T, srv *etcdtest.Server) bool {
	t.Helper()
	root, val := srv.Client(t, "root"), strings.Repeat("x", 4096)
	for i := 0; i < 200; i++ {
		if _, err := root.Put(context.Background(), fmt.Sprintf("/fill/more/%d", i%10), val); err != nil {
			if !strings.Contains(err.Error(), "database space exceeded") {
				t.Fatalf("one more record: %v", err)
			}
			return true
		}
		time.Sleep(50 * time.Millisecond)
	}
	return false
}

// E4. When live data fills the quota, the block on the page makes no room to
// speak of: DB SIZE stays near the quota and etcd is soon full again
// (defragmenting may win a page or two), so the page has to say what else to do.
func TestCompactingDoesNotHelpWhenLiveDataFillsTheQuota(t *testing.T) {
	const quota = 2 << 20 // smallEtcd's
	_, srv := smallEtcd(t)
	fillEtcd(t, srv) // 4 KiB under each of many keys: all of it live
	said := runMakeRoom(t, srv, makeRoomBlock(t))
	t.Logf("the block said: %v", said)
	if n := dbSize(t, srv); n < quota*9/10 {
		t.Fatalf("DB SIZE is %d of %d after compacting a quota filled with live data: %v", n, quota, said)
	}
	if !fullAgain(t, srv) {
		t.Fatalf("etcd went on taking records after compacting a quota filled with live data: %v", said)
	}
	// The page's last resort: delete the data (the lab's fill is not port49's),
	// as raising the quota needs a restart that an embedded member cannot do.
	root := srv.Client(t, "root")
	if _, err := root.Delete(context.Background(), "/fill/", clientv3.WithPrefix()); err != nil {
		t.Fatal(err)
	}
	runMakeRoom(t, srv, makeRoomBlock(t))
	if n := dbSize(t, srv); n > quota/4 {
		t.Fatalf("DB SIZE is still %d of %d after the live data was deleted and the block ran", n, quota)
	}
	if putRefused(t, srv) {
		t.Fatal("etcd still refuses writes after the live data was deleted and the block ran")
	}
}

// The pages that tell an operator of a full etcd what to do all lead to the
// block, so that the steps live in one place.
func TestEveryAdviceForAFullEtcdLinksTheMakeRoomBlock(t *testing.T) {
	for _, p := range []struct{ file, want string }{
		{"../../docs/site/troubleshoot/etcd.md", "(#etcd-make-room)"},
		{"../../docs/site/troubleshoot/nobody-can-log-in.md", "etcd.md#etcd-make-room"},
		{"../../docs/site/reference/alerts.md", "troubleshoot/etcd.md#etcd-make-room"},
		{"../../deploy/alerts/port49.rules.yaml", "troubleshoot/etcd/#etcd-make-room"},
		{"writable.go", `etcdPage + "#etcd-make-room."`}, // what port49d says on stderr
		{"store.go", `etcdPage)`}, // what the broker's start says
	} {
		raw, err := os.ReadFile(p.file)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(raw), p.want) {
			t.Errorf("%s does not link the make-room block (%q)", p.file, p.want)
		}
	}
}

func TestTheBlockParserSkipsACommandTimeout(t *testing.T) {
	for in, want := range map[string]string{
		"etcdctl --command-timeout=120s defrag --cluster": "etcdctl defrag --cluster",
		"etcdctl defrag --cluster --command-timeout 2m":   "etcdctl defrag --cluster",
		"etcdctl compact \"$rev\"":                        "etcdctl compact \"$rev\"",
	} {
		if got := commandTimeoutFlag.ReplaceAllString(in, ""); got != want {
			t.Errorf("%q became %q, want %q", in, got, want)
		}
	}
}

// The block keeps the two flags that small databases hide: compact --physical, so that the old data is gone before defrag runs,
// and a command timeout of minutes on compact and defrag, since the default 5 s is shorter than a defrag of a full 2 GB etcd.
func TestTheMakeRoomBlockKeepsItsPhysicalAndItsTimeout(t *testing.T) {
	var compact, defrag string
	for _, l := range makeRoomBlock(t) {
		switch {
		case strings.Contains(l, " compact "):
			compact = l
		case strings.Contains(l, " defrag "):
			defrag = l
		}
	}
	if !strings.Contains(compact, "compact --physical ") {
		t.Errorf("the compact line is %q: without --physical it returns before the old data is gone", compact)
	}
	for _, l := range []string{compact, defrag} {
		m := regexp.MustCompile(`--command-timeout=(\d+)m `).FindStringSubmatch(l)
		if m == nil || m[1] == "0" {
			t.Errorf("%q has no --command-timeout of minutes: etcdctl's default is 5 s", l)
		}
	}
}
