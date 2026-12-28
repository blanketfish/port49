//go:build linux

package port49d

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/blanketfish/port49/internal/broker/api"
	"github.com/blanketfish/port49/internal/store/etcd/etcdtest"
	"github.com/blanketfish/port49/internal/tacacs/wire"
	"github.com/blanketfish/port49/internal/testpki"
	clientv3 "go.etcd.io/etcd/client/v3"
)

// The wiring of key use, through the real port49d and port49-broker on a real
// etcd: a device's packet, the daemon's background pass, the broker's answer
// to the command's call, and the daemon's clean stop. Each part here is a line
// of main.go, brokerd.go or reload.go that no other test names.

// keyStatusPolicy lets alice read the status, and uses minimalPolicy's keys.
var keyStatusPolicy = strings.Replace(minimalPolicy, "username: alice, token_ttl: 60s}",
	"username: alice, token_ttl: 60s, api: [read_key_status]}", 1)

// getKeyStatus is GET /v1/keys/status as the lab's alice, whose client certificate it presents.
func getKeyStatus(t *testing.T, apiAddr, pki string) (int, api.KeyStatus) {
	t.Helper()
	cert, err := tls.LoadX509KeyPair(filepath.Join(pki, testpki.LabClientCert), filepath.Join(pki, testpki.LabClientKey))
	if err != nil {
		t.Fatal(err)
	}
	caPEM, err := os.ReadFile(filepath.Join(pki, testpki.LabCA))
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(caPEM)
	client := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{
		Certificates: []tls.Certificate{cert}, RootCAs: roots, MinVersion: tls.VersionTLS13}}}
	resp, err := client.Get("https://" + apiAddr + "/v1/keys/status")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	var st api.KeyStatus
	if resp.StatusCode == 200 && json.Unmarshal(body, &st) != nil {
		t.Fatalf("not a key status: %s", body)
	}
	return resp.StatusCode, st
}

// untilKeyStatus asks until ok says the answer is the one wanted, and returns it.
func untilKeyStatus(t *testing.T, apiAddr, pki, what string, ok func(api.KeyStatus) bool) api.KeyStatus {
	t.Helper()
	var last api.KeyStatus
	var code int
	for deadline := time.Now().Add(30 * time.Second); time.Now().Before(deadline); time.Sleep(100 * time.Millisecond) {
		code, last = getKeyStatus(t, apiAddr, pki)
		if code == 200 && ok(last) {
			return last
		}
	}
	t.Fatalf("waited for %s; last answer %d: %+v", what, code, last)
	return last
}

// A device's packet reaches the broker's answer, in one region and in two, and a
// clean stop shows as stopped.
func TestAKeyStatusFollowsADevicesPacketThroughTheRealProcesses(t *testing.T) {
	for _, tc := range []struct {
		name      string
		twoStores bool
	}{{"one store", false}, {"a store for each region", true}} {
		t.Run(tc.name, func(t *testing.T) {
			ev := keyUseEvery
			keyUseEvery = 200 * time.Millisecond
			e, o := stderr, stdout
			var out, log syncBuffer
			stderr, stdout = &out, &log
			t.Cleanup(func() { keyUseEvery, stderr, stdout = ev, e, o })
			f := splitFleetOpts(t, keyStatusPolicy, nil, etcdtest.Options{TLS: true})
			f.judged(t)
			if tc.twoStores {
				f.twoStores(t)
			}
			apiAddr, _ := startBroker(t, f.broker, &out, 1)
			tacacs, stopDaemon := runSplitDaemon(t, f.daemon, &out, 1)
			dev := tacacsClient{t: t, addr: tacacs, key: []byte("run-test-secret")}
			if got := acctExec(dev, wire.AcctFlagStart, "alice"); got == 0 {
				t.Fatalf("accounting answered %d", got)
			}
			st := untilKeyStatus(t, apiAddr, f.pki, "the device's use and the daemon's report", func(st api.KeyStatus) bool {
				return len(st.Devices) > 0 && st.Devices[0].State == "current" && len(st.Servers) == 1 && st.Servers[0].State == "reporting"
			})
			if st.OneRegion != tc.twoStores || st.InMemory {
				t.Fatalf("one_region %v in_memory %v, want %v and false", st.OneRegion, st.InMemory, tc.twoStores)
			}
			if tc.twoStores {
				if v := st.Keys[0].Versions[0]; v.Answer != "" {
					t.Fatalf("%+v", v)
				}
			}
			// A reload that takes the version out of the policy deletes its records.
			root := f.srv.Client(t, "root")
			records := func() int64 {
				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				resp, err := root.Get(ctx, "/port49/v1/ku/d/k/1/", clientv3.WithPrefix(), clientv3.WithCountOnly())
				if err != nil {
					t.Fatal(err)
				}
				return resp.Count
			}
			if records() == 0 {
				t.Fatal("the device's use is not in etcd")
			}
			body, err := os.ReadFile(f.policy)
			if err != nil {
				t.Fatal(err)
			}
			next := strings.Replace(string(body), "  k:\n    current: {version: 1,", "  k:\n    current: {version: 2,", 1)
			if next == string(body) {
				t.Fatal("the policy has no key k at version 1")
			}
			f.writePolicyOf(t, f.broker, next)
			raw, err := os.ReadFile(f.daemon)
			if err != nil {
				t.Fatal(err)
			}
			writePolicyFile(t, regexp.MustCompile(`(?m)^policy: \{file: ([^,]+),`).FindStringSubmatch(string(raw))[1], next)
			defer func() {
				if t.Failed() {
					for _, l := range strings.Split(out.String(), "\n") {
						if strings.Contains(l, "policy") || strings.Contains(l, "version") || strings.Contains(l, "bundle") {
							t.Log(l)
						}
					}
				}
			}()
			waitUntil30(t, "the records of the version that left the policy to go", func() bool { return records() == 0 })
			if err := stopDaemon(); err != nil {
				t.Fatal(err)
			}
			untilKeyStatus(t, apiAddr, f.pki, "the stopped mark of a clean stop", func(st api.KeyStatus) bool {
				return len(st.Servers) == 1 && st.Servers[0].State == "stopped"
			})
		})
	}
}

// waitUntil30 is waitUntil with the time a policy takes to reach a daemon.
func waitUntil30(t *testing.T, what string, cond func() bool) {
	t.Helper()
	for deadline := time.Now().Add(40 * time.Second); !cond(); time.Sleep(100 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("waited for %s", what)
		}
	}
}

// With no etcd the broker in the same process reads the port49d's memory, and
// the answer says so.
func TestAKeyStatusOnTheMemoryStoreSaysItIsInMemory(t *testing.T) {
	ev := keyUseEvery
	keyUseEvery = 200 * time.Millisecond
	var out, log syncBuffer
	e, o := stderr, stdout
	stderr, stdout = &out, &log
	t.Cleanup(func() { keyUseEvery, stderr, stdout = ev, e, o })
	b := brokerConfig(t, keyStatusPolicy).Broker
	pki := filepath.Dir(b.TLSCertFile)
	cfgPath := writeRunConfig(t, b)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- run(ctx, cfgPath) }()
	t.Cleanup(func() {
		cancel()
		select {
		case <-done:
		case <-time.After(10 * time.Second):
		}
	})
	waitFor(t, &out, "port49d: broker listening on ")
	addrs := regexp.MustCompile(`listening on (127\.0\.0\.1:\d+)`).FindAllStringSubmatch(out.String(), -1)
	if len(addrs) != 2 {
		t.Fatalf("stderr: %q", out.String())
	}
	dev := tacacsClient{t: t, addr: addrs[0][1], key: []byte("run-test-secret")}
	if got := acctExec(dev, wire.AcctFlagStart, "alice"); got == 0 {
		t.Fatalf("accounting answered %d", got)
	}
	st := untilKeyStatus(t, addrs[1][1], pki, "the device's use in memory", func(st api.KeyStatus) bool {
		return len(st.Devices) > 0 && st.Devices[0].State == "current" && len(st.Servers) == 1 && st.Servers[0].State == "reporting"
	})
	if !st.InMemory || st.OneRegion {
		t.Fatalf("in_memory %v one_region %v, want true and false", st.InMemory, st.OneRegion)
	}
}
