//go:build lab

package lab

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	clientv3 "go.etcd.io/etcd/client/v3"
)

// l104Real is the rig on the lab: the device over SSH, port49d's logs and records, and a real etcd run as root.
type l104Real struct {
	t    *testing.T
	e    *l88Env
	re   *realEtcd
	sock string // the agent that mints
	cli  *clientv3.Client
	stop chan struct{}
}

func (r *l104Real) Now() time.Time        { return time.Now() }
func (r *l104Real) Sleep(d time.Duration) { time.Sleep(d) }

func (r *l104Real) etcdCtl() *clientv3.Client {
	if r.cli != nil {
		return r.cli
	}
	cert, err := tls.LoadX509KeyPair(r.re.rootC, r.re.rootK)
	if err != nil {
		r.t.Fatalf("INVALID: etcd's root certificate: %v", err)
	}
	ca, err := os.ReadFile(r.re.ca)
	if err != nil {
		r.t.Fatalf("INVALID: etcd's CA: %v", err)
	}
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(ca)
	cli, err := clientv3.New(clientv3.Config{Endpoints: []string{"https://" + r.re.client}, DialTimeout: 5 * time.Second,
		TLS: &tls.Config{Certificates: []tls.Certificate{cert}, RootCAs: roots, MinVersion: tls.VersionTLS12}})
	if err != nil {
		r.t.Fatalf("INVALID: connecting to etcd as root: %v", err)
	}
	r.t.Cleanup(func() { cli.Close() })
	r.cli = cli
	return cli
}

func (r *l104Real) Fill() error {
	cli := r.etcdCtl()
	return l104FillLoop(func(key string, val []byte) error {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_, err := cli.Put(ctx, key, string(val))
		return err
	})
}

func (r *l104Real) Alarms() (string, error) { return r.re.ctl("alarm", "list") }

// DBSize is the member's DB size and DB SIZE IN USE from `endpoint status`, -1 for both when it cannot be read.
func (r *l104Real) DBSize() (size, inUse int64, err error) {
	out, err := r.re.ctl("endpoint", "status", "-w", "json")
	if err != nil {
		return -1, -1, fmt.Errorf("%v: %s", err, out)
	}
	var st []struct {
		Status struct {
			DbSize      int64 `json:"dbSize"`
			DbSizeInUse int64 `json:"dbSizeInUse"`
		} `json:"Status"`
	}
	if err := json.Unmarshal([]byte(out), &st); err != nil || len(st) != 1 {
		return -1, -1, fmt.Errorf("endpoint status: %v", err)
	}
	return st[0].Status.DbSize, st[0].Status.DbSizeInUse, nil
}

// Run runs one line of the page's block in sh, as etcdctl's own environment names the member, after the lines that set a variable.
// The page's lines are run as the page gives them.
func (r *l104Real) Run(setup []string, line string) l104Line {
	l := l104Line{Cmd: line}
	l.DBFrom, l.InFrom, _ = r.DBSize() // -1 when it cannot be read
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	script := strings.Join(append(append([]string{"set -e"}, setup...), line), "\n")
	cmd := exec.CommandContext(ctx, "sh", "-c", script)
	cmd.Env = append(l104WithoutEtcdctlEnv(os.Environ()),
		"PATH="+os.Getenv("PORT49_LAB_ETCD_BIN")+string(os.PathListSeparator)+os.Getenv("PATH"),
		"ETCDCTL_ENDPOINTS=https://"+r.re.client, "ETCDCTL_CACERT="+r.re.ca, "ETCDCTL_CERT="+r.re.rootC, "ETCDCTL_KEY="+r.re.rootK)
	t0 := time.Now()
	out, err := cmd.CombinedOutput()
	l.Took = time.Since(t0)
	if ee, ok := err.(*exec.ExitError); ok {
		l.Exit = ee.ExitCode()
	} else if err != nil {
		l.Exit = -1
	}
	// Only what these commands print: alarm names, sizes and member lines. Never a key or a value.
	trimmed := strings.Split(strings.TrimSpace(string(out)), "\n")
	l.Output = oneLineMax(trimmed[len(trimmed)-1], 300) // a table's last line is its row
	l.DBTo, l.InTo, _ = r.DBSize()
	r.e.logf("L104 block line %q: exit %d in %s: %s", line, l.Exit, l.Took.Round(time.Millisecond), l.Output)
	return l
}

func (r *l104Real) Mark() l104Mark { return l104Mark{Err: r.e.l.errLogSize(), Rec: r.e.l.mark()} }

// stamp is a Watch: a goroutine looks for the line every 100 ms and keeps the time it first saw it.
type l104Stamp struct {
	mu  sync.Mutex
	at  time.Time
	got bool
}

func (s *l104Stamp) At() (time.Time, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.at, s.got
}

func (r *l104Real) Watch(m l104Mark, text string) l104Watch {
	s := &l104Stamp{}
	go func() {
		for {
			if len(r.e.l.errLinesSince(m.Err, text)) > 0 {
				s.mu.Lock()
				s.at, s.got = time.Now(), true
				s.mu.Unlock()
				return
			}
			select {
			case <-r.stop:
				return
			case <-time.After(100 * time.Millisecond):
			}
		}
	}()
	return s
}

func (r *l104Real) Listens() bool {
	c, err := net.DialTimeout("tcp", tacacsAddr, time.Second)
	if err == nil {
		c.Close()
	}
	return err == nil
}

func (r *l104Real) Mint() (tok, said string) {
	said, tok = l29Mint(r.sock, r.e.l.p.node)
	if tok != "" {
		r.e.n.addSecret(tok)
	}
	return tok, r.e.n.redact(said)
}

// records is what port49 recorded for user since off, as "event verdict reason", waiting a second for a late line, and the time of
// the first (from the record). A record of another user, such as the accounting STOP of an open session, is not the request's.
func (r *l104Real) records(off int64, user string) (out []string, first time.Time) {
	for _, rec := range r.e.l.waitForRecords(off, time.Second, func(rs []map[string]any) bool { return len(rs) > 0 }) {
		if user != "" && l88RecUser(rec) != user {
			continue
		}
		out = append(out, strings.TrimSpace(str(rec, "event")+" "+str(rec, "verdict")+" "+str(rec, "reason")))
		if ts, err := time.Parse(time.RFC3339Nano, str(rec, "ts")); err == nil && first.IsZero() {
			first = ts
		}
	}
	return out, first
}

func (r *l104Real) login(user, secret string) l104Result {
	off := r.e.l.mark()
	t0 := time.Now()
	outs, err := r.e.l.l88LoginWithin(user, secret, 60*time.Second, "show version")
	res := l104Result{Took: time.Since(t0), In: err == nil && l104Granted(firstOut(outs))}
	res.Said = l88Err(err)
	if res.In {
		res.Said = "logged in and ran `show version`"
	} else if err == nil {
		res.Said = "the device printed: " + oneLineMax(oneLine(firstOut(outs)), 100)
	}
	res.Records, res.RecordAt = r.records(off, user)
	return res
}

func (r *l104Real) Login(tok string) l104Result { return r.login(sliceUser, tok) }

func (r *l104Real) BreakGlass() l104Result { return r.login(breakglassUser, breakglassPassword) }

type l104Shell struct {
	r  *l104Real
	sh *labShell
}

func (r *l104Real) Open(tok string) (l104Session, error) {
	sh, err := r.e.l.shell(sliceUser, tok)
	if err != nil {
		return nil, err
	}
	return &l104Shell{r, sh}, nil
}

func (s *l104Shell) Close() { s.sh.Close() }

func (s *l104Shell) Run(cmd string) l104Result {
	off := s.r.e.l.mark()
	out, took, ended, err := s.sh.runOrEnd(cmd, 60*time.Second)
	res := l104Result{Took: took}
	res.Records, res.RecordAt = s.r.records(off, sliceUser)
	switch {
	case err != nil:
		res.Said = "no answer: " + l88Err(err)
	case ended:
		res.Said = "the session ended"
	case !l104Granted(out):
		res.Said = oneLineMax(oneLine(out), 120)
	default:
		res.In, res.Said = true, "printed its output"
	}
	return res
}

// l104Setup starts the real etcd with its quota and the split on it, as L87's cell B does, and returns the rig. The agent that
// mints is the on-call's, as in the split tests.
func l104Setup(e *l88Env) *l104Real {
	t := e.t
	bin := os.Getenv("PORT49_LAB_ETCD_BIN") // checked at the top of TestL104
	logs := filepath.Join(root, "tests", "lab", "logs", "l104")
	if err := os.MkdirAll(logs, 0o755); err != nil {
		t.Fatal(err)
	}
	pidPath := filepath.Join(logs, "etcd.pid")
	said, err := l104Sweep(pidPath, bin, os.TempDir(),
		func(pid int) ([]byte, error) { return os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", pid)) },
		func(pid int) error {
			p, err := os.FindProcess(pid)
			if err != nil {
				return err
			}
			return p.Signal(syscall.SIGTERM)
		})
	if err != nil {
		t.Fatalf("INVALID: sweeping an earlier run's etcd: %v", err)
	}
	if said != "" {
		e.logf("%s", said)
	}
	re := newRealEtcd(t, bin)
	re.quota, re.pidPath, re.logPath = l104Quota, pidPath, filepath.Join(logs, "etcd.log")
	re.start(t, re.data)
	daemonStore := fmt.Sprintf("\nstores:\n  directory:\n    backend: etcd\n    etcd:\n      endpoints: [https://%s]\n      ca_file: %s\n"+
		"      daemon: {cert_file: %s, key_file: %s}\n", re.client, re.ca, re.daemC, re.daemK)
	brokerStore := fmt.Sprintf("\nstores:\n  directory:\n    backend: etcd\n    etcd:\n      endpoints: [https://%s]\n      ca_file: %s\n"+
		"      broker: {cert_file: %s, key_file: %s}\n", re.client, re.ca, re.brokC, re.brokK)
	s := e.l.prepareSplit(t, splitCfg{Store: &splitStore{Daemon: daemonStore, Broker: brokerStore}})
	re.storeRoles(t, s.CfgA, s.CfgBroker)
	s.start(t)
	sock, _, stopAgent := revokeAgent(t)
	t.Cleanup(stopAgent)
	r := &l104Real{t: t, e: e, re: re, sock: sock, stop: make(chan struct{})}
	t.Cleanup(func() { close(r.stop) })
	return r
}

// Settle waits until port49's decision log has grown by nothing for 3 s, at most 30 s: an accounting STOP of a session that just
// ended has been recorded, and so has its write.
func (r *l104Real) Settle() {
	count := func() int { return len(r.e.l.recordsSince(0)) }
	last, quiet := count(), time.Now()
	for deadline := time.Now().Add(30 * time.Second); time.Now().Before(deadline); time.Sleep(500 * time.Millisecond) {
		if n := count(); n != last {
			last, quiet = n, time.Now()
		} else if time.Since(quiet) >= 3*time.Second {
			return
		}
	}
}
