package port49d

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"regexp"
	"strings"
	"testing"
	"time"

	clientv3 "go.etcd.io/etcd/client/v3"

	"github.com/blanketfish/port49/internal/tacacs/wire"
)

// lastDecision is the event and reason of the decision log's last record.
func lastDecision(log *syncBuffer) string {
	lines := strings.Split(strings.TrimSpace(log.String()), "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		var m map[string]any
		if json.Unmarshal([]byte(lines[i]), &m) == nil && m["event"] != nil {
			return fmt.Sprintf("%v/%v", m["event"], m["reason"])
		}
	}
	return "?"
}

func authenName(s uint8) string {
	switch s {
	case wire.AuthenStatusPass:
		return "PASS"
	case wire.AuthenStatusFail:
		return "FAIL"
	case wire.AuthenStatusError:
		return "ERROR"
	}
	return fmt.Sprint(s)
}

func authorName(s uint8) string {
	switch s {
	case wire.AuthorStatusPassAdd, wire.AuthorStatusPassRepl:
		return "PASS"
	case wire.AuthorStatusFail:
		return "FAIL"
	case wire.AuthorStatusError:
		return "ERROR"
	}
	return fmt.Sprint(s)
}

// metricsBody scrapes the last metrics listener out says it opened.
func metricsBody(t *testing.T, out *syncBuffer) string {
	t.Helper()
	ms := regexp.MustCompile(`port49d: metrics on (127\.0\.0\.1:\d+)`).FindAllStringSubmatch(out.String(), -1)
	resp, err := http.Get("http://" + ms[len(ms)-1][1] + "/metrics")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return string(body)
}

// What one refused read breaks, family by family, with real tokens and a real
// etcd under port49's roles in a shared keyspace (issue #236, design section
// 3). The rows are the evidence for which reads close port49d and which are
// only said: a later change to a login that starts reading another family
// breaks this table. The probe stays at its default so that no case closes.
func TestEachRefusedReadBreaksWhatTheDesignSays(t *testing.T) {
	var out, log syncBuffer
	e, o := stderr, stdout
	t.Cleanup(func() { stderr, stdout = e, o })
	stderr, stdout = &out, &log
	f := splitFleet(t)
	api, _ := startBroker(t, f.broker, &out, 1)
	waitFor(t, &out, "runner: recorded bundle ")
	tacacs, _ := runSplitDaemon(t, f.daemon, &out, 1)
	dev := tacacsClient{t: t, addr: tacacs, key: []byte("run-test-secret")}
	root := f.srv.Client(t, "root")
	ctx := context.Background()
	const R = "/port49/v1/"
	type fam struct {
		name, key string
		prefix    bool
		readOnly  bool // the grant is read-only: it is revoked; otherwise it is made write-only
		// what the five requests answer: a command, a session, a repeated
		// login, a password, the first login of a fresh token.
		cmd, sess, replay, pw, first string
	}
	const P, F, E = "PASS", "FAIL", "ERROR"
	fams := []fam{
		{name: "none", cmd: P, sess: P, replay: P, pw: F, first: P},
		{"t/", R + "t/", true, false, P, P, P, E, E},
		{"r/", R + "r/", true, false, P, P, E, E, E},
		{"c/", R + "c/", true, false, F, F, E, F, E},
		{"x/", R + "x/", true, false, P, P, E, F, E},
		{"rv/", R + "rv/", true, true, P, P, P, F, E},
		{"meta/witness", R + "meta/witness", false, true, P, P, P, E, E},
		{"ic/", R + "ic/", true, false, P, P, E, F, P},
		{"ip/", R + "ip/", true, false, P, P, P, F, P},
		{"is/", R + "is/", true, false, P, P, P, F, P},
		{"b/", R + "b/", true, false, P, P, P, F, P},
		{"rp/", R + "rp/", true, false, P, P, P, F, P},
		{"lw/", R + "lw/", true, true, P, P, P, F, P},
	}
	for _, fm := range fams {
		// Healthy: a session, a spent token whose receipt replays, a fresh token.
		loginSession(t, dev, mintOn(t, api, f.pki, "leaf1"), &log)
		replay := mintOn(t, api, f.pki, "leaf1")
		if st := dev.login("alice", replay); st != wire.AuthenStatusPass {
			t.Fatalf("%s: healthy login %d", fm.name, st)
		}
		fresh := mintOn(t, api, f.pki, "leaf1")
		end := ""
		if fm.prefix {
			end = clientv3.GetPrefixRangeEnd(fm.key)
		}
		if fm.key != "" {
			if _, err := root.RoleRevokePermission(ctx, "port49_daemon", fm.key, end); err != nil {
				t.Fatal(err)
			}
			if !fm.readOnly {
				if _, err := root.RoleGrantPermission(ctx, "port49_daemon", fm.key, end,
					clientv3.PermissionType(clientv3.PermWrite)); err != nil {
					t.Fatal(err)
				}
			}
		}
		if fm.name == "meta/witness" {
			time.Sleep(1500 * time.Millisecond) // the restore floor reads it every second
		}
		got := fam{name: fm.name}
		got.cmd = authorName(dev.authorize("alice", "configure").Status)
		got.sess = authorName(dev.authorize("alice").Status)
		got.replay = authenName(dev.login("alice", replay))
		got.pw = authenName(dev.login("alice", "not-a-token-password"))
		got.first = authenName(dev.login("alice", fresh))
		if got.cmd != fm.cmd || got.sess != fm.sess || got.replay != fm.replay || got.pw != fm.pw || got.first != fm.first {
			t.Errorf("%s refused: command %s, session %s, repeated login %s, password %s, first login %s; "+
				"want %s, %s, %s, %s, %s (last decision %s)", fm.name, got.cmd, got.sess, got.replay, got.pw, got.first,
				fm.cmd, fm.sess, fm.replay, fm.pw, fm.first, lastDecision(&log))
		}
		if fm.key != "" {
			if _, err := root.RoleRevokePermission(ctx, "port49_daemon", fm.key, end); err != nil && !fm.readOnly {
				t.Fatal(err)
			}
			perm := clientv3.PermReadWrite
			if fm.readOnly {
				perm = clientv3.PermRead
			}
			if _, err := root.RoleGrantPermission(ctx, "port49_daemon", fm.key, end, clientv3.PermissionType(perm)); err != nil {
				t.Fatal(err)
			}
			if fm.name == "meta/witness" {
				time.Sleep(1500 * time.Millisecond)
			}
		}
	}
	if strings.Contains(out.String(), "closing every listener") {
		t.Errorf("a listener closed during the table:\n%s", out.String())
	}
}

// grantOn changes the daemon's grant on key: write-only, or read and write.
func grantOn(t *testing.T, f *fleet, key string, perm clientv3.PermissionType, revokeFirst bool) {
	t.Helper()
	root, end := f.srv.Client(t, "root"), clientv3.GetPrefixRangeEnd(key)
	if revokeFirst {
		if _, err := root.RoleRevokePermission(context.Background(), "port49_daemon", key, end); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := root.RoleGrantPermission(context.Background(), "port49_daemon", key, end, perm); err != nil {
		t.Fatal(err)
	}
}

// A role that may write and not read the receipts: the probe names it, the
// listeners close after five scheduled probes, and they open by themselves
// after five accepted ones once the grant is back.
func TestARefusedReceiptReadClosesAndReopens(t *testing.T) {
	every := writeProbeEvery
	t.Cleanup(func() { writeProbeEvery = every })
	writeProbeEvery = 200 * time.Millisecond
	var out, log syncBuffer
	e, o := stderr, stdout
	t.Cleanup(func() { stderr, stdout = e, o })
	stderr, stdout = &out, &log
	f := splitFleet(t)
	api, _ := startBroker(t, f.broker, &out, 1)
	waitFor(t, &out, "runner: recorded bundle ")
	tacacs, _ := runSplitDaemon(t, f.daemon, &out, 1)
	dev := tacacsClient{t: t, addr: tacacs, key: []byte("run-test-secret")}
	loginSession(t, dev, mintOn(t, api, f.pki, "leaf1"), &log)

	grantOn(t, f, "/port49/v1/r/", clientv3.PermissionType(clientv3.PermWrite), true)
	waitWithin(t, &out, "etcd refuses port49d's role reading /port49/v1/r/, which every token login needs", 10*time.Second)
	waitWithin(t, &out, "Run: etcdctl role grant-permission port49_daemon readwrite --prefix=true /port49/v1/r/", 10*time.Second)
	waitWithin(t, &out, "closing every listener so that devices use their local method", 10*time.Second)
	if c, err := net.DialTimeout("tcp", tacacs, time.Second); err == nil {
		c.Close()
		t.Fatalf("TACACS+ listens with the receipts unreadable:\n%s", out.String())
	}

	grantOn(t, f, "/port49/v1/r/", clientv3.PermissionType(clientv3.PermReadWrite), true)
	waitWithin(t, &out, "port49d: store: 5 consecutive write probes were accepted", 30*time.Second)
	waitCountWithin(t, &out, "port49d: listening on ", 2, 30*time.Second)
	ls := regexp.MustCompile(`port49d: listening on (127\.0\.0\.1:\d+)`).FindAllStringSubmatch(out.String(), -1)
	dev.addr = ls[len(ls)-1][1]
	if st := dev.login("alice", mintOn(t, api, f.pki, "leaf1")); st != wire.AuthenStatusPass {
		t.Fatalf("a fresh token after the listeners opened: %s", authenName(st))
	}
}

// A role that may not read the certificate lookup: port49d says it and counts
// it, and goes on serving.
func TestARefusedLookupReadIsNamedAndNothingCloses(t *testing.T) {
	every := writeProbeEvery
	t.Cleanup(func() { writeProbeEvery = every })
	writeProbeEvery = 200 * time.Millisecond
	var out, log syncBuffer
	e, o := stderr, stdout
	t.Cleanup(func() { stderr, stdout = e, o })
	stderr, stdout = &out, &log
	f := splitFleet(t)
	api, _ := startBroker(t, f.broker, &out, 1)
	waitFor(t, &out, "runner: recorded bundle ")
	tacacs, _ := runSplitDaemon(t, f.daemon, &out, 1)
	dev := tacacsClient{t: t, addr: tacacs, key: []byte("run-test-secret")}
	waitMetric(t, &out, "port49_store_grants_missing 0")

	grantOn(t, f, "/port49/v1/ic/", clientv3.PermissionType(clientv3.PermWrite), true)
	waitWithin(t, &out, "etcd refuses port49d's role reading /port49/v1/ic/. port49d keeps its listeners open.", 10*time.Second)
	waitWithin(t, &out, "Run: etcdctl role grant-permission port49_daemon readwrite --prefix=true /port49/v1/ic/", 10*time.Second)
	waitMetric(t, &out, "port49_store_grants_missing 1")
	time.Sleep(2 * time.Second)
	if strings.Contains(out.String(), "closing every listener") {
		t.Fatalf("a missing lookup grant closed the listeners:\n%s", out.String())
	}
	if st := dev.login("alice", mintOn(t, api, f.pki, "leaf1")); st != wire.AuthenStatusPass {
		t.Fatalf("a fresh token with ic/ unreadable: %s", authenName(st))
	}
	if !strings.Contains(metricsBody(t, &out), "port49_store_writable 1") {
		t.Fatal("port49_store_writable is not 1 with only a lookup grant missing")
	}

	grantOn(t, f, "/port49/v1/ic/", clientv3.PermissionType(clientv3.PermReadWrite), true)
	waitMetric(t, &out, "port49_store_grants_missing 0")
	waitWithin(t, &out, "port49d: store: etcd answers every read port49d checks again.", 5*time.Second)
}
