package inventory

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/blanketfish/port49/internal/bundle"
	"github.com/blanketfish/port49/internal/testpki"
)

type apiRig struct {
	*syncRig
	srv                    *httptest.Server
	api                    *API
	ca                     *testpki.CA // client_ca_file
	runs                   *Runs
	runLog                 *lockedBuf
	reader, syncer, nobody *http.Client
}

func (rig *apiRig) client(t *testing.T, l testpki.Leaf) *http.Client {
	return rig.clientOf(t, rig.ca, l)
}

func (rig *apiRig) clientOf(t *testing.T, ca *testpki.CA, l testpki.Leaf) *http.Client {
	t.Helper()
	l.Client, l.NotBefore, l.NotAfter = true, time.Now().Add(-time.Hour), time.Now().Add(time.Hour)
	cert, err := ca.Issue(l)
	if err != nil {
		t.Fatal(err)
	}
	return &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{
		RootCAs: rig.ca.Pool(), Certificates: []tls.Certificate{cert}}}}
}

// testPerson is the person that the rigs' broker names.
const testPerson = "user:alice@example.com"

// lockedBuf is a log that a run and a request write at once.
type lockedBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuf) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}
func (l *lockedBuf) String() string { l.mu.Lock(); defer l.mu.Unlock(); return l.b.String() }

// post sends body as JSON and answers the code and the reply.
func (rig *apiRig) post(t *testing.T, c *http.Client, path string, body any) (int, []byte) {
	t.Helper()
	raw, _ := json.Marshal(body)
	resp, err := c.Post(rig.srv.URL+path, "application/json", bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	out, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<24))
	return resp.StatusCode, out
}

// runAs starts a run as c, which must be accepted, and asks about it until it is done.
func (rig *apiRig) runAs(t *testing.T, c *http.Client, req RunRequest) RunState {
	t.Helper()
	code, body := rig.post(t, c, "/v1/runs", req)
	var st RunState
	if code != 202 || json.Unmarshal(body, &st) != nil {
		t.Fatalf("start: %d %s", code, body)
	}
	for end := time.Now().Add(20 * time.Second); st.State != RunDone; {
		if time.Now().After(end) {
			t.Fatalf("the run does not end: %+v", st)
		}
		time.Sleep(5 * time.Millisecond)
		resp, raw := rig.do(t, c, "GET", "/v1/runs/"+st.Run, nil)
		if resp.StatusCode != 200 || json.Unmarshal(raw, &st) != nil {
			t.Fatalf("ask: %d %s", resp.StatusCode, raw)
		}
	}
	return st
}

func uri(s string) *url.URL { u, _ := url.Parse(s); return u }

func newAPIRig(t *testing.T) *apiRig {
	t.Helper()
	return newAPIRigWith(t, []string{"spiffe://port49.test/port49d"}, []string{brokerID})
}

// brokerID is the name of the broker certificate of the rigs.
const brokerID = "spiffe://port49.test/broker"

// newAPIRigWith is newAPIRig with its own readers and brokers.
func newAPIRigWith(t *testing.T, readers, brokers []string) *apiRig {
	t.Helper()
	rig := &apiRig{syncRig: newSyncRig(t, syncPolicy, devices(3))}
	ca, err := testpki.NewCA("inv test CA", time.Now().Add(-time.Hour), time.Now().Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	rig.ca = ca
	cas, err := NewClientCAs([]*x509.Certificate{ca.Cert})
	if err != nil {
		t.Fatal(err)
	}
	srvCert, _ := ca.Issue(testpki.Leaf{CommonName: "inv", IPs: testpki.Loopback(), NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(time.Hour)})
	rig.runLog = &lockedBuf{}
	rig.runs = NewRuns(rig.s, rig.runLog)
	t.Cleanup(rig.runs.Close)
	api := &API{Syncer: rig.s, Runs: rig.runs, Readers: readers, Brokers: brokers, CAs: cas, Now: time.Now, Log: rig.out,
		Metrics: rig.s.Metrics}
	rig.api = api
	s, err := Server("127.0.0.1:0", srvCert, cas, api.Handler(), log.New(io.Discard, "", 0))
	if err != nil {
		t.Fatal(err)
	}
	rig.srv = httptest.NewUnstartedServer(s.Handler)
	rig.srv.TLS = s.TLSConfig
	rig.srv.Config.ErrorLog = s.ErrorLog
	rig.srv.StartTLS()
	t.Cleanup(rig.srv.Close)
	rig.reader = rig.client(t, testpki.Leaf{CommonName: "d", URIs: []*url.URL{uri("spiffe://port49.test/port49d")}})
	rig.syncer = rig.client(t, testpki.Leaf{CommonName: "b", URIs: []*url.URL{uri(brokerID)}})
	rig.nobody = rig.client(t, testpki.Leaf{CommonName: "x", URIs: []*url.URL{uri("spiffe://port49.test/other")}})
	return rig
}

func (rig *apiRig) do(t *testing.T, c *http.Client, method, path string, hdr map[string]string) (*http.Response, []byte) {
	t.Helper()
	req, _ := http.NewRequest(method, rig.srv.URL+path, nil)
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	return resp, body
}

func TestBeforeTheFirstSyncTheBundleIsNotThere(t *testing.T) {
	rig := newAPIRig(t)
	resp, body := rig.do(t, rig.reader, "GET", "/v1/bundle/version", nil)
	if resp.StatusCode != 503 || !strings.Contains(string(body), `"no_bundle"`) {
		t.Fatalf("%d %s", resp.StatusCode, body)
	}
}

// A bundle is served only once Save has kept it: a sync whose state_dir
// cannot be written serves nothing, not the bundle it could not keep.
func TestABundleNotKeptIsNotServed(t *testing.T) {
	rig := newAPIRig(t)
	blocker := filepath.Join(rig.dir, "blocker")
	if err := os.WriteFile(blocker, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	rig.s.State.Dir = filepath.Join(blocker, "state")
	if res := rig.sync(t); res.Outcome != OutcomeFailed {
		t.Fatalf("%+v", res)
	}
	for _, path := range []string{"/v1/bundle", "/v1/bundle/version"} {
		resp, body := rig.do(t, rig.reader, "GET", path, nil)
		if resp.StatusCode != 503 || !strings.Contains(string(body), `"no_bundle"`) {
			t.Fatalf("%s: %d %s", path, resp.StatusCode, body)
		}
	}
}

func TestAReaderReadsTheBundleWithAnETag(t *testing.T) {
	rig := newAPIRig(t)
	rig.sync(t)
	resp, body := rig.do(t, rig.reader, "GET", "/v1/bundle/version", nil)
	var v VersionInfo
	if resp.StatusCode != 200 || json.Unmarshal(body, &v) != nil || v.Sequence != 1 || v.ETag == "" {
		t.Fatalf("%d %s", resp.StatusCode, body)
	}
	resp, body = rig.do(t, rig.reader, "GET", "/v1/bundle", nil)
	if resp.StatusCode != 200 || resp.Header.Get("ETag") != v.ETag || bundle.ETag(body) != v.ETag {
		t.Fatalf("%d %q %q", resp.StatusCode, resp.Header.Get("ETag"), v.ETag)
	}
	if _, _, err := bundle.Open(body, rig.pubs()); err != nil {
		t.Fatal(err)
	}
	resp, _ = rig.do(t, rig.reader, "GET", "/v1/bundle", map[string]string{"If-None-Match": v.ETag})
	if resp.StatusCode != http.StatusNotModified {
		t.Fatalf("If-None-Match: %d", resp.StatusCode)
	}
}

// Design §17: reading a snapshot is not the right to start a sync.
func TestAReaderCannotStartARunAndABrokerCan(t *testing.T) {
	rig := newAPIRig(t)
	if code, _ := rig.post(t, rig.reader, "/v1/runs", RunRequest{Person: testPerson}); code != 403 {
		t.Fatalf("reader: %d", code)
	}
	st := rig.runAs(t, rig.syncer, RunRequest{Person: testPerson})
	if st.Result == nil || st.Result.Outcome != "published" {
		t.Fatalf("%+v", st)
	}
	if !strings.Contains(rig.runLog.String(), "port49-inventory: sync requested by "+testPerson+" (through "+brokerID+")") {
		t.Fatalf("the request is not said: %s", rig.runLog)
	}
}

// A sync the API runs is counted under the fixed trigger "api", whatever the
// request carries: a trigger is a metric label, and a request value would
// make it unbounded.
func TestAnAPISyncIsCountedUnderTheFixedTrigger(t *testing.T) {
	rig := newAPIRig(t)
	rig.runAs(t, rig.syncer, RunRequest{Person: testPerson})
	if n := testutil.CollectAndCount(rig.s.Metrics.Syncs); n != 1 ||
		testutil.ToFloat64(rig.s.Metrics.Syncs.WithLabelValues("api", OutcomePublished)) != 1 {
		t.Fatalf("%d series; api/published %v", n, testutil.ToFloat64(rig.s.Metrics.Syncs.WithLabelValues("api", OutcomePublished)))
	}
}

// A broker may read too (design §17): the right to start a sync includes the read right.
func TestABrokerMayRead(t *testing.T) {
	rig := newAPIRig(t)
	rig.sync(t)
	if resp, body := rig.do(t, rig.syncer, "GET", "/v1/bundle/version", nil); resp.StatusCode != 200 {
		t.Fatalf("%d %s", resp.StatusCode, body)
	}
}

func TestAnIdentityMatchesExactly(t *testing.T) {
	for _, tc := range []struct {
		name     string
		readers  []string
		brokers  []string
		uris     []string
		method   string
		path     string
		wantCode int
	}{
		{"a URI SAN differing in case", []string{"spiffe://port49.test/port49d"}, nil,
			[]string{"spiffe://port49.test/Port49d"}, "GET", "/v1/bundle/version", 403},
		{"a URI SAN host differing in case", []string{"spiffe://port49.test/port49d"}, nil,
			[]string{"spiffe://PORT49.test/port49d"}, "GET", "/v1/bundle/version", 403},
		{"a literal * reader", []string{"*"}, nil,
			[]string{"spiffe://port49.test/port49d"}, "GET", "/v1/bundle/version", 403},
		{"a literal * broker", nil, []string{"*"},
			[]string{"spiffe://port49.test/broker"}, "GET", "/v1/waiting", 403},
		{"a glob reader", []string{"spiffe://port49.test/*"}, nil,
			[]string{"spiffe://port49.test/port49d"}, "GET", "/v1/bundle/version", 403},
		{"a glob broker", nil, []string{"spiffe://port49.test/*"},
			[]string{"spiffe://port49.test/broker"}, "GET", "/v1/waiting", 403},
		{"the exact reader", []string{"spiffe://port49.test/port49d"}, nil,
			[]string{"spiffe://port49.test/port49d"}, "GET", "/v1/bundle/version", 503},
		{"the exact broker", nil, []string{"spiffe://port49.test/broker"},
			[]string{"spiffe://port49.test/broker"}, "GET", "/v1/waiting", 404},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rig := newAPIRigWith(t, tc.readers, tc.brokers)
			var uris []*url.URL
			for _, u := range tc.uris {
				uris = append(uris, uri(u))
			}
			c := rig.client(t, testpki.Leaf{CommonName: "c", URIs: uris})
			if resp, body := rig.do(t, c, tc.method, tc.path, nil); resp.StatusCode != tc.wantCode {
				t.Fatalf("%d %s", resp.StatusCode, body)
			}
		})
	}
}

// A workload cannot take a person's name: a URI SAN spelled as a person's
// identity names no one, for a run or a read.
func TestAURISANCannotImpersonateAPerson(t *testing.T) {
	rig := newAPIRigWith(t, []string{"user:alice@example.com"}, []string{"user:alice@example.com"})
	forged := rig.client(t, testpki.Leaf{CommonName: "alice", URIs: []*url.URL{uri("user:alice@example.com")}})
	for _, m := range []struct{ method, path string }{{"POST", "/v1/runs"}, {"GET", "/v1/bundle/version"}} {
		if resp, body := rig.do(t, forged, m.method, m.path, nil); resp.StatusCode != 403 {
			t.Fatalf("%s %s: %d %s", m.method, m.path, resp.StatusCode, body)
		}
	}
	if rig.s.Current() != nil {
		t.Fatal("the forged caller ran a sync")
	}
}

// A person never connects: a certificate with an email and no URI SAN names no one, and one with a URI SAN and an email names the workload only.
func TestAnEmailSANNamesNoOne(t *testing.T) {
	rig := newAPIRigWith(t, []string{"spiffe://port49.test/port49d", "cn:alice"}, []string{"user:alice@example.com"})
	person := rig.client(t, testpki.Leaf{CommonName: "alice", Emails: []string{"alice@example.com"}})
	for _, m := range []struct{ method, path string }{{"POST", "/v1/runs"}, {"GET", "/v1/bundle/version"}} {
		if resp, body := rig.do(t, person, m.method, m.path, nil); resp.StatusCode != 403 {
			t.Fatalf("%s %s: %d %s", m.method, m.path, resp.StatusCode, body)
		}
	}
	both := rig.client(t, testpki.Leaf{CommonName: "d", URIs: []*url.URL{uri("spiffe://port49.test/port49d")},
		Emails: []string{"alice@example.com"}})
	if resp, body := rig.do(t, both, "POST", "/v1/runs", nil); resp.StatusCode != 403 {
		t.Fatalf("run: %d %s", resp.StatusCode, body)
	}
	if resp, body := rig.do(t, both, "GET", "/v1/bundle/version", nil); resp.StatusCode != 503 {
		t.Fatalf("read: %d %s", resp.StatusCode, body)
	}
}

// A path that is not canonical is refused 400 before anyone is named, never
// redirected, counted, and said with a fixed label, never the path.
func TestANonCanonicalPathIsRefused(t *testing.T) {
	rig := newAPIRig(t)
	rig.sync(t)
	rig.out.Reset()
	paths := []string{"/v1//bundle", "/v1/x/../bundle", "/v1/./bundle", "/v1/%2e%2e/v1/bundle", "/v1/bundle/",
		"/v1/%2E/runs"}
	for _, p := range paths {
		for _, c := range []*http.Client{rig.reader, rig.nobody} {
			c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
			if resp, body := rig.do(t, c, "GET", p, nil); resp.StatusCode != 400 || !strings.Contains(string(body), `"bad_path"`) {
				t.Fatalf("%s: %d %s", p, resp.StatusCode, body)
			}
		}
	}
	if resp, _ := rig.do(t, rig.syncer, "POST", "/v1/./runs", nil); resp.StatusCode != 400 || rig.s.Current().Doc.Sequence != 1 {
		t.Fatalf("POST /v1/./runs: %d", resp.StatusCode)
	}
	if n := testutil.ToFloat64(rig.s.Metrics.APIRefused.WithLabelValues("bad_path")); n != float64(2*len(paths)+1) {
		t.Fatalf("counted %v", n)
	}
	out := rig.out.String()
	if strings.Count(out, "port49-inventory: api: refused a path that is not canonical") != 1 || strings.Contains(out, "..") ||
		strings.Contains(out, "//") {
		t.Fatalf("%s", out)
	}
}

func TestACallerInNeitherListIsRefusedAndSaidOnce(t *testing.T) {
	rig := newAPIRig(t)
	for i := 0; i < 3; i++ {
		if resp, _ := rig.do(t, rig.nobody, "GET", "/v1/bundle/version", nil); resp.StatusCode != 403 {
			t.Fatalf("%d", resp.StatusCode)
		}
	}
	// Said once per reason and caller, whatever paths it cycles through
	// (pre-flight minor 3), and naming a fixed route, never the path it sent:
	// a decoded path is text the caller chose.
	rig.do(t, rig.nobody, "GET", "/v1/devices/10.0.0.1%0aport49-inventory:%20forged", nil)
	out := rig.out.String()
	if n := strings.Count(out, "port49-inventory: api: refused spiffe://port49.test/other"); n != 1 ||
		strings.Contains(out, "forged") || !strings.Contains(out, "(read)") {
		t.Fatalf("said %d times: %s", n, out)
	}
}

// The refusals remembered as said are bounded: past maxTold distinct
// callers, a refusal is still answered and counted, and not said.
func TestRefusalsSaidAreBounded(t *testing.T) {
	rig := newSyncRig(t, syncPolicy, devices(1))
	a := &API{Syncer: rig.s, Now: time.Now, Log: rig.out, Metrics: rig.s.Metrics}
	for i := 0; i < maxTold+10; i++ {
		w := httptest.NewRecorder()
		a.refuse(w, "forbidden", fmt.Sprintf("spiffe://port49.test/c%d", i), "read")
		if w.Code != 403 {
			t.Fatalf("%d", w.Code)
		}
	}
	if n := strings.Count(rig.out.String(), "api: refused"); n != maxTold || len(a.told) != maxTold {
		t.Fatalf("said %d, remembered %d; want %d", n, len(a.told), maxTold)
	}
}

// A certificate from another CA gets no answer: the anchor is one CA.
func TestACertificateFromAnotherCAGetsNoAnswer(t *testing.T) {
	rig := newAPIRig(t)
	other, err := testpki.NewCA("another CA", time.Now().Add(-time.Hour), time.Now().Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := other.Issue(testpki.Leaf{CommonName: "d", URIs: []*url.URL{uri("spiffe://port49.test/port49d")},
		Client: true, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)})
	c := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{
		RootCAs: rig.ca.Pool(), Certificates: []tls.Certificate{cert}}}}
	if _, err := c.Get(rig.srv.URL + "/v1/bundle/version"); err == nil {
		t.Fatal("answered a certificate from another CA")
	}
}

// What a certificate may do hangs on the lists: port49d only reads, the broker reads and starts runs, and a common name that no list has does neither.
func TestOnlyABrokerStartsARun(t *testing.T) {
	rig := newAPIRigWith(t, DefaultReaders, DefaultBrokers)
	for name, c := range map[string]struct {
		client *http.Client
		read   bool
		run    bool
	}{
		"port49d":      {rig.client(t, testpki.Leaf{CommonName: "port49d"}), true, false},
		"the broker":   {rig.client(t, testpki.Leaf{CommonName: "port49-broker"}), true, true},
		"another host": {rig.client(t, testpki.Leaf{CommonName: "root"}), false, false},
	} {
		if resp, _ := rig.do(t, c.client, "GET", "/v1/bundle/version", nil); (resp.StatusCode != 403) != c.read {
			t.Errorf("%s reads: %d", name, resp.StatusCode)
		}
		for _, call := range [][2]string{{"POST", "/v1/runs"}, {"GET", "/v1/runs/0000000000000000"}, {"GET", "/v1/waiting"}} {
			if resp, _ := rig.do(t, c.client, call[0], call[1], nil); (resp.StatusCode != 403) != c.run {
				t.Errorf("%s %s %s: %d", name, call[0], call[1], resp.StatusCode)
			}
		}
	}
	if !strings.Contains(rig.out.String(), "refused cn:port49d (sync) forbidden") {
		t.Errorf("the reason is not said: %s", rig.out.String())
	}
}

// Ambiguity fails closed: two URI SANs name no one.
func TestTwoURISANsAreRefused(t *testing.T) {
	rig := newAPIRig(t)
	two := rig.client(t, testpki.Leaf{CommonName: "d", URIs: []*url.URL{uri("spiffe://port49.test/port49d"),
		uri("spiffe://port49.test/other")}})
	if resp, _ := rig.do(t, two, "GET", "/v1/bundle/version", nil); resp.StatusCode != 403 {
		t.Fatalf("%d", resp.StatusCode)
	}
}

// Mutual TLS on every path: no certificate, no answer.
func TestNoClientCertificateGetsNoAnswer(t *testing.T) {
	rig := newAPIRig(t)
	bare := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{
		RootCAs: rig.ca.Pool()}}}
	for _, path := range []string{"/v1/bundle/version", "/v1/healthz", "/nowhere"} {
		if _, err := bare.Get(rig.srv.URL + path); err == nil {
			t.Fatalf("%s answered without a client certificate", path)
		}
	}
}

// The API has no health path: /healthz and /readyz are on metrics_listen.
func TestTheAPIHasNoHealthPath(t *testing.T) {
	rig := newAPIRig(t)
	rig.sync(t)
	for _, path := range []string{"/v1/healthz", "/healthz", "/readyz"} {
		if resp, _ := rig.do(t, rig.reader, "GET", path, nil); resp.StatusCode != 404 {
			t.Fatalf("%s: %d", path, resp.StatusCode)
		}
	}
}

func TestADiffNamesTheDevicesNobodyCanLogInToAnyMore(t *testing.T) {
	rig := newAPIRig(t)
	if err := os.WriteFile(filepath.Join(rig.dir, "policy.yaml"), []byte(siteSyncPolicy), 0o600); err != nil {
		t.Fatal(err)
	}
	rig.src.inv = inSite(20, 0, "")
	rig.sync(t)
	rig.src.inv = inSite(20, 1, "lab")
	rig.sync(t)
	resp, body := rig.do(t, rig.reader, "GET", "/v1/bundle/diff?from=1", nil)
	var d DiffResult
	if resp.StatusCode != 200 || json.Unmarshal(body, &d) != nil || !slices.Equal(d.NoAccess, []string{"leaf-01"}) {
		t.Fatalf("%d %s", resp.StatusCode, body)
	}
}

func TestADiffNamesWhatChangedSinceASequence(t *testing.T) {
	rig := newAPIRig(t)
	rig.sync(t)
	rig.src.inv = devices(4)
	rig.sync(t)
	resp, body := rig.do(t, rig.reader, "GET", "/v1/bundle/diff?from=1", nil)
	var d DiffResult
	if resp.StatusCode != 200 || json.Unmarshal(body, &d) != nil || d.From != 1 || d.To != 2 ||
		!strings.Contains(d.Summary, "+1 device(s)") {
		t.Fatalf("%d %s", resp.StatusCode, body)
	}
	if resp, _ := rig.do(t, rig.reader, "GET", "/v1/bundle/diff?from=x", nil); resp.StatusCode != 400 {
		t.Fatalf("from=x: %d", resp.StatusCode)
	}
	if resp, _ := rig.do(t, rig.reader, "GET", "/v1/bundle/diff?from=99", nil); resp.StatusCode != 404 {
		t.Fatalf("from=99: %d", resp.StatusCode)
	}
}

// A diff that fails for any reason but a bundle not kept is a 500 with a
// fixed body; what failed is said in the log, not sent to the reader.
func TestADiffThatFailsIsNotNotKept(t *testing.T) {
	rig := newAPIRig(t)
	if resp, body := rig.do(t, rig.reader, "GET", "/v1/bundle/diff?from=1", nil); resp.StatusCode != 503 ||
		!strings.Contains(string(body), `"no_bundle"`) {
		t.Fatalf("before a bundle: %d %s", resp.StatusCode, body)
	}
	rig.sync(t)
	if err := os.Remove(rig.s.PolicyFile); err != nil {
		t.Fatal(err)
	}
	resp, body := rig.do(t, rig.reader, "GET", "/v1/bundle/diff?from=1", nil)
	if resp.StatusCode != 500 || strings.TrimSpace(string(body)) != `{"error":"internal"}` {
		t.Fatalf("%d %s", resp.StatusCode, body)
	}
	if !strings.Contains(rig.out.String(), "port49-inventory: api: diff from 1:") ||
		!strings.Contains(rig.out.String(), "policy.yaml") {
		t.Fatalf("the failure is not said: %s", rig.out)
	}
	// Said once per caller, not once per request.
	for i := 0; i < 3; i++ {
		rig.do(t, rig.reader, "GET", fmt.Sprintf("/v1/bundle/diff?from=%d", i+1), nil)
	}
	if n := strings.Count(rig.out.String(), "port49-inventory: api: diff from"); n != 1 {
		t.Fatalf("said %d times: %s", n, rig.out)
	}
}

// The diff and its To come from one bundle published.
func TestADiffNamesTheBundleItWasTakenAgainst(t *testing.T) {
	rig := newAPIRig(t)
	rig.sync(t)
	rig.src.inv = devices(4)
	rig.sync(t)
	rep, to, err := rig.s.Diff(1)
	if err != nil || to != 2 || !strings.Contains(rep.Summary(), "+1 device(s)") {
		t.Fatalf("%d %v %s", to, err, rep.Summary())
	}
	if _, _, err := rig.s.Diff(99); !errors.Is(err, ErrNotKept) {
		t.Fatalf("from 99: %v", err)
	}
}

// Server refuses a nil trust anchor: crypto/tls would verify a client
// against the system roots.
func TestServerRefusesANilAnchor(t *testing.T) {
	ca, err := testpki.NewCA("c", time.Now().Add(-time.Hour), time.Now().Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := ca.Issue(testpki.Leaf{CommonName: "inv", IPs: testpki.Loopback(), NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(time.Hour)})
	if s, err := Server("127.0.0.1:0", cert, nil, http.NotFoundHandler(), log.New(io.Discard, "", 0)); err == nil || s != nil {
		t.Fatalf("served with a nil anchor: %v", err)
	}
}

// Server itself, on a real listener: HTTP/1.1 even to a client asking for
// h2, headers bounded, and the timeouts set.
func TestServerServesHTTP1WithBoundedHeaders(t *testing.T) {
	rig := newAPIRig(t)
	srvCert, _ := rig.ca.Issue(testpki.Leaf{CommonName: "inv", IPs: testpki.Loopback(),
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)})
	cas, err := NewClientCAs([]*x509.Certificate{rig.ca.Cert})
	if err != nil {
		t.Fatal(err)
	}
	api := &API{Syncer: rig.s, Readers: []string{"spiffe://port49.test/port49d"}, CAs: cas, Now: time.Now, Log: rig.out,
		Metrics: rig.s.Metrics}
	s, err := Server("127.0.0.1:0", srvCert, cas, api.Handler(), log.New(io.Discard, "", 0))
	if err != nil {
		t.Fatal(err)
	}
	if s.ReadHeaderTimeout != 10*time.Second || s.ReadTimeout != 30*time.Second || s.WriteTimeout != 6*time.Minute ||
		s.IdleTimeout != 2*time.Minute || s.MaxHeaderBytes != 16<<10 {
		t.Fatalf("timeouts or header bound: %+v", s)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go s.ServeTLS(ln, "", "")
	t.Cleanup(func() { s.Close() })
	base := "https://" + ln.Addr().String()
	tr := rig.reader.Transport.(*http.Transport).Clone()
	tr.ForceAttemptHTTP2 = true
	tr.TLSClientConfig.NextProtos = []string{"h2", "http/1.1"}
	c := &http.Client{Timeout: 10 * time.Second, Transport: tr}
	resp, err := c.Get(base + "/v1/bundle/version")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.ProtoMajor != 1 || resp.TLS.NegotiatedProtocol == "h2" || resp.StatusCode != 503 {
		t.Fatalf("%s %q %d", resp.Proto, resp.TLS.NegotiatedProtocol, resp.StatusCode)
	}
	req, _ := http.NewRequest("GET", base+"/v1/bundle/version", nil)
	req.Header.Set("X-Big", strings.Repeat("a", 32<<10))
	resp, err = c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusRequestHeaderFieldsTooLarge {
		t.Fatalf("a 32 KiB header: %d", resp.StatusCode)
	}
	// OPTIONS * reaches the handler, not net/http's ungated 200, and is
	// refused there, for a caller in neither list too.
	for _, cl := range []*http.Client{c, rig.nobody} {
		req, _ = http.NewRequest("OPTIONS", base, nil)
		req.URL.Opaque = "*"
		resp, err = cl.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("OPTIONS *: %d", resp.StatusCode)
		}
	}
}

func TestADeviceIsDescribedByAnyOfItsAddresses(t *testing.T) {
	rig := newAPIRig(t)
	rig.sync(t)
	resp, body := rig.do(t, rig.reader, "GET", "/v1/devices/10.0.0.2", nil)
	var v DeviceView
	if resp.StatusCode != 200 || json.Unmarshal(body, &v) != nil || v.Name != "leaf-02" || v.Admission != "admitted" {
		t.Fatalf("%d %s", resp.StatusCode, body)
	}
	if resp, _ := rig.do(t, rig.reader, "GET", "/v1/devices/192.0.2.1", nil); resp.StatusCode != 404 {
		t.Fatalf("unknown: %d", resp.StatusCode)
	}
}

// Spec §12: inventory export --from reads a bundle from the history, with
// the read right.
func TestABundleFromTheHistoryIsServedToAReader(t *testing.T) {
	rig := newAPIRig(t)
	rig.sync(t)
	rig.src.inv = devices(4)
	rig.sync(t)
	resp, body := rig.do(t, rig.reader, "GET", "/v1/bundle?sequence=1", nil)
	if resp.StatusCode != 200 {
		t.Fatalf("%d %s", resp.StatusCode, body)
	}
	if doc, inv, err := bundle.Open(body, rig.pubs()); err != nil || doc.Sequence != 1 || len(inv.Devices) != 3 {
		t.Fatalf("%v %v", doc.Sequence, err)
	}
	for path, code := range map[string]int{"/v1/bundle?sequence=2": 200, "/v1/bundle?sequence=99": 404,
		"/v1/bundle?sequence=x": 400, "/v1/bundle?sequence=0": 400, "/v1/bundle?sequence=1&x=2": 400} {
		if resp, body := rig.do(t, rig.reader, "GET", path, nil); resp.StatusCode != code {
			t.Errorf("%s: %d %s", path, resp.StatusCode, body)
		}
	}
	if resp, _ := rig.do(t, rig.nobody, "GET", "/v1/bundle?sequence=1", nil); resp.StatusCode != 403 {
		t.Fatalf("nobody: %d", resp.StatusCode)
	}
}

// The query is bounded: sequence alone, once, a positive int64. Nothing
// else widens what a reader may ask for, and before the first bundle a
// history read is no_bundle.
func TestTheBundleQueryTakesOnlyOneSequence(t *testing.T) {
	rig := newAPIRig(t)
	if resp, body := rig.do(t, rig.reader, "GET", "/v1/bundle?sequence=1", nil); resp.StatusCode != 503 ||
		!strings.Contains(string(body), "no_bundle") {
		t.Fatalf("before the first: %d %s", resp.StatusCode, body)
	}
	rig.sync(t)
	for _, path := range []string{"/v1/bundle?sequence=", "/v1/bundle?sequence=-1",
		"/v1/bundle?sequence=9223372036854775808", "/v1/bundle?sequence=1&sequence=1", "/v1/bundle?seq=1",
		"/v1/bundle?sequence=1.0", "/v1/bundle?sequence=0x1", "/v1/bundle?sequence=%2e%2e%2f1",
		"/v1/bundle?sequence=%2B1", "/v1/bundle?sequence=01"} {
		if resp, body := rig.do(t, rig.reader, "GET", path, nil); resp.StatusCode != 400 ||
			!strings.Contains(string(body), "not_a_sequence") {
			t.Errorf("%s: %d %s", path, resp.StatusCode, body)
		}
	}
	if resp, body := rig.do(t, rig.reader, "GET", "/v1/bundle?sequence=9223372036854775807", nil); resp.StatusCode != 404 {
		t.Errorf("max int64: %d %s", resp.StatusCode, body)
	}
}

// A dry run and an approval are runs. Whoever may only read may start neither, and an approval is refused at once for what is wrong with it.
func TestTheAPIPreviewsAndApprovesHeldChanges(t *testing.T) {
	rig := newAPIRig(t)
	rig.s.MaxConnectionChanges = 0
	rig.sync(t)
	inv := devices(3)
	inv.Devices[0].Transport = "tls"
	rig.src.inv = inv
	for _, req := range []RunRequest{{Person: testPerson, DryRun: true}, {Person: testPerson, Approve: &Approval{ID: "0000000000000000", Count: 1}}} {
		if code, body := rig.post(t, rig.reader, "/v1/runs", req); code != http.StatusForbidden {
			t.Errorf("a reader: %d %s", code, body)
		}
	}
	res := *rig.runAs(t, rig.syncer, RunRequest{Person: testPerson, DryRun: true}).Result
	if !res.DryRun || len(res.Held) != 1 || rig.s.Current().Doc.Sequence != 1 {
		t.Fatalf("%+v", res)
	}
	for name, tc := range map[string]struct {
		req  RunRequest
		code int
		want string
	}{
		"no ID":            {RunRequest{Person: testPerson, Approve: &Approval{Count: 1}}, 400, "bad_id"},
		"a bad ID":         {RunRequest{Person: testPerson, Approve: &Approval{ID: "ABC", Count: 1}}, 400, "bad_id"},
		"an unknown ID":    {RunRequest{Person: testPerson, Approve: &Approval{ID: "0000000000000000", Count: 1}}, 409, "unknown_list"},
		"a device not on":  {RunRequest{Person: testPerson, Approve: &Approval{ID: res.HeldID, Count: 1, Devices: []string{"leaf-02"}}}, 409, "not_on_list"},
		"a wrong count":    {RunRequest{Person: testPerson, Approve: &Approval{ID: res.HeldID, Count: 2}}, 409, "wrong_count"},
		"no person":        {RunRequest{Approve: &Approval{ID: res.HeldID, Count: 1}}, 400, "person_required"},
		"a dry approval":   {RunRequest{Person: testPerson, DryRun: true, Approve: &Approval{ID: res.HeldID, Count: 1}}, 400, "bad_request"},
		"a bad device":     {RunRequest{Person: testPerson, Approve: &Approval{ID: res.HeldID, Count: 1, Devices: []string{"a b"}}}, 400, "bad_device"},
		"a person's space": {RunRequest{Person: "user:a b"}, 400, "person_required"},
	} {
		if code, body := rig.post(t, rig.syncer, "/v1/runs", tc.req); code != tc.code || !strings.Contains(string(body), `"`+tc.want+`"`) {
			t.Errorf("%s: %d %s", name, code, body)
		}
	}
	if rig.s.Current().Doc.Sequence != 1 {
		t.Error("a refused approval published")
	}
	// One that fails lets nothing through, and the log has who asked for it.
	rig.src.err = errors.New("the source is down")
	if st := rig.runAs(t, rig.syncer, RunRequest{Person: testPerson, Approve: &Approval{ID: res.HeldID, Count: 1}}); st.Result == nil ||
		st.Result.Outcome != OutcomeFailed || !strings.Contains(rig.runLog.String(), testPerson+" (through "+brokerID+") asked to approve list "+res.HeldID+": 1 device (run "+st.Run+")") {
		t.Errorf("%+v\n%s", st, rig.runLog)
	}
	rig.src.err = nil
	if st := rig.runAs(t, rig.syncer, RunRequest{Person: testPerson, Approve: &Approval{ID: res.HeldID, Count: 1, Devices: []string{"leaf-01"}}}); st.Result == nil || rig.s.Current().Doc.Sequence != 2 {
		t.Errorf("%+v", st)
	}
	if !strings.Contains(rig.out.String(), testPerson+" (through "+brokerID+") approved") {
		t.Errorf("%s", rig.out)
	}
}

// A request from the broker names a person; the local socket names none.
func TestARunNamesThePersonOnlyThroughABroker(t *testing.T) {
	rig := newAPIRig(t)
	if code, body := rig.post(t, rig.syncer, "/v1/runs", RunRequest{}); code != 400 || !strings.Contains(string(body), "person_required") {
		t.Errorf("%d %s", code, body)
	}
	h := httptest.NewRecorder()
	req := httptest.NewRequest("POST", "/v1/runs", strings.NewReader(`{"person":"user:alice@example.com"}`))
	req = req.WithContext(context.WithValue(req.Context(), localUser{}, uint32(0)))
	rig.api.LocalHandler().ServeHTTP(h, req)
	if h.Code != 400 || !strings.Contains(h.Body.String(), "person_not_allowed") {
		t.Errorf("%d %s", h.Code, h.Body)
	}
	h = httptest.NewRecorder()
	req = httptest.NewRequest("POST", "/v1/runs", strings.NewReader(`{}`))
	req = req.WithContext(context.WithValue(req.Context(), localUser{}, uint32(0)))
	rig.api.LocalHandler().ServeHTTP(h, req)
	if h.Code != 202 {
		t.Errorf("%d %s", h.Code, h.Body)
	}
	for end := time.Now().Add(20 * time.Second); rig.s.Current() == nil && time.Now().Before(end); {
		time.Sleep(5 * time.Millisecond)
	}
	if !strings.Contains(rig.runLog.String(), "sync requested by local (user 0)") {
		t.Errorf("%s", rig.runLog)
	}
}
