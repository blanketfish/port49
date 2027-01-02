package port49d

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/blanketfish/port49/internal/broker/api"
	"github.com/blanketfish/port49/internal/config"
	"github.com/blanketfish/port49/internal/decision"
	"github.com/blanketfish/port49/internal/edkey"
	"github.com/blanketfish/port49/internal/tacacs/wire"
	"github.com/blanketfish/port49/internal/testpki"
)

// tacacsClient is the smallest TACACS+ client that can log in and ask for
// authorization: one exchange per connection, as the lab's devices use.
type tacacsClient struct {
	t    *testing.T
	addr string
	key  []byte
}

func (c tacacsClient) exchange(typ wire.Type, body []byte) []byte {
	c.t.Helper()
	conn, err := net.Dial("tcp", c.addr)
	if err != nil {
		c.t.Fatal(err)
	}
	defer conn.Close()
	h := wire.Header{MajorVersion: 0xc, Type: typ, SeqNo: 1, SessionID: 0x5eed, Length: uint32(len(body))}
	if _, err := conn.Write(append(h.Encode(), wire.Obfuscate(h, c.key, body)...)); err != nil {
		c.t.Fatal(err)
	}
	conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	hb := make([]byte, wire.HeaderLen)
	if _, err := io.ReadFull(conn, hb); err != nil {
		c.t.Fatalf("%v; port49d said last:\n%s", err, lastSaid())
	}
	rh, _ := wire.DecodeHeader(hb)
	rb := make([]byte, rh.Length)
	if _, err := io.ReadFull(conn, rb); err != nil {
		c.t.Fatal(err)
	}
	return wire.Obfuscate(rh, c.key, rb)
}

// lastSaid is the end of what the daemons of a test wrote, when the test keeps it: why a connection was dropped is there.
func lastSaid() string {
	b, ok := stderr.(*syncBuffer)
	if !ok {
		return "(not kept by this test)"
	}
	s := b.String()
	s = s[max(0, len(s)-4000):]
	// The decision log says why a connection was reset: a key miss, a
	// withdrawn admission and a strike are recorded there and nowhere else.
	if d, ok := stdout.(*syncBuffer); ok {
		s += "\ndecision log, the last records:\n" + recordsInShort(d.String(), 20)
	}
	return s
}

// recordsInShort is the last n records of a decision log, by their fixed
// fields alone: CI's logs are public, and nothing else of a record goes there.
func recordsInShort(log string, n int) string {
	lines := strings.Split(strings.TrimSpace(log), "\n")
	var out strings.Builder
	for _, l := range lines[max(0, len(lines)-n):] {
		var r struct{ TS, Event, Verdict, Reason string }
		if json.Unmarshal([]byte(l), &r) == nil {
			fmt.Fprintf(&out, "%s %s %s %s\n", r.TS, r.Event, r.Verdict, r.Reason)
		}
	}
	return out.String()
}

func TestRecordsInShortHoldsOnlyTheFixedFields(t *testing.T) {
	log := `{"ts":"t1","event":"login","verdict":"deny","reason":"token_not_found","principal":"user:alice@example.com"}
{"ts":"t2","event":"author","verdict":"permit","reason":"grants_matched","command":"show version"}
not a record
`
	if got, want := recordsInShort(log, 20), "t1 login deny token_not_found\nt2 author permit grants_matched\n"; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}

func (c tacacsClient) login(user, password string) uint8 {
	c.t.Helper()
	r, err := wire.DecodeAuthenReply(c.exchange(wire.TypeAuthen, wire.AuthenStart{Action: wire.AuthenActionLogin,
		PrivLvl: 1, AuthenType: wire.AuthenTypePAP, Service: wire.AuthenServiceLogin, User: []byte(user),
		Port: []byte("ssh"), RemAddr: []byte("198.51.100.4"), Data: []byte(password)}.Encode()))
	if err != nil {
		c.t.Fatal(err)
	}
	return r.Status
}

// authorize asks for a session (no words) or a command. A session is asked at
// the login's priv-lvl 1 and a command at 15, as vEOS does once the session
// reply has granted 15 (tests/lab/results/L1-arista_eos.md).
func (c tacacsClient) authorize(user string, words ...string) wire.AuthorResponse {
	c.t.Helper()
	return c.authorizeAt(15, user, words...)
}

// authorizeAt is authorize with a command asked at priv.
func (c tacacsClient) authorizeAt(priv uint8, user string, words ...string) wire.AuthorResponse {
	c.t.Helper()
	args := [][]byte{[]byte("service=shell")}
	if len(words) == 0 {
		args = append(args, []byte("cmd="))
		priv = 1
	} else {
		args = append(args, []byte("cmd="+words[0]))
		for _, w := range words[1:] {
			args = append(args, []byte("cmd-arg="+w))
		}
		args = append(args, []byte("cmd-arg=<cr>"))
	}
	r, err := wire.DecodeAuthorResponse(c.exchange(wire.TypeAuthor, wire.AuthorRequest{
		AuthenMethod: wire.AuthenMethodTACACSPlus, PrivLvl: priv, AuthenType: wire.AuthenTypeASCII,
		Service: wire.AuthenServiceLogin, User: []byte(user), Port: []byte("vty1"), Args: args}.Encode()))
	if err != nil {
		c.t.Fatal(err)
	}
	return r
}

func (c tacacsClient) permits(user string, words ...string) bool {
	c.t.Helper()
	return c.permitsAt(15, user, words...)
}

func (c tacacsClient) permitsAt(priv uint8, user string, words ...string) bool {
	c.t.Helper()
	s := c.authorizeAt(priv, user, words...).Status
	return s == wire.AuthorStatusPassAdd || s == wire.AuthorStatusPassRepl
}

// mint asks the broker for alice's token on device, over mutual TLS with the
// lab client certificate testpki.WriteLab left beside the broker's.
func mint(t *testing.T, brokerAddr, pkiDir, device string) string {
	t.Helper()
	return mintKeyed(t, brokerAddr, pkiDir, device, "")
}

// mintKeyed is mint with an Idempotency-Key, when key is not empty.
func mintKeyed(t *testing.T, brokerAddr, pkiDir, device, key string) string {
	t.Helper()
	return mintWith(t, brokerAddr, pkiDir, device, key, testpki.LabClientCert, testpki.LabClientKey)
}

// mintAs is mint as email, with the client certificate brokerConfigWith
// wrote for it.
func mintAs(t *testing.T, brokerAddr, pkiDir, device, email string) string {
	t.Helper()
	certFile, keyFile := testpki.LabClientFiles(email)
	return mintWith(t, brokerAddr, pkiDir, device, "", certFile, keyFile)
}

// mintWith is mintKeyed with the client certificate and key at certFile
// and keyFile in pkiDir. A 503 store_unavailable, the mint gate's, is
// tried again for up to 30s, as port49 workload retries it (the agent does
// not; port49 token exits saying to retry):
// a port49-broker's start holds every mint until a takeover judges its
// bundle (decision 36). Each retry is logged with its count and elapsed
// time, so a slow gate shows in -v output; on a fleet that was pre-judged
// (fleet.judged) there is no gate to wait for, and a retry fails the test.
// A test of the gate posts once (postMint).
func mintWith(t *testing.T, brokerAddr, pkiDir, device, key, certFile, keyFile string) string {
	t.Helper()
	var raw []byte
	var status int
	begin, retries := time.Now(), 0
	var took time.Duration // the last request alone: a store call that missed call_timeout shows near it
	for deadline := begin.Add(30 * time.Second); ; time.Sleep(200 * time.Millisecond) {
		sent := time.Now()
		resp := postMint(t, brokerAddr, pkiDir, device, key, certFile, keyFile)
		var err error
		raw, err = io.ReadAll(resp.Body)
		resp.Body.Close()
		took = time.Since(sent)
		if err != nil {
			t.Fatal(err)
		}
		status = resp.StatusCode
		if status != http.StatusServiceUnavailable || !bytes.Contains(raw, []byte(`"store_unavailable"`)) ||
			time.Now().After(deadline) {
			break
		}
		if _, pre := judgedFleets.Load(pkiDir); pre {
			t.Fatalf("mint on a pre-judged fleet met 503 store_unavailable: no start gate should hold it")
		}
		retries++
		t.Logf("mint: 503 store_unavailable, retry %d after %s", retries, time.Since(begin).Round(time.Millisecond))
	}
	var out api.MintResponse
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatal(err)
	}
	if len(out.Results) != 1 || out.Results[0].Login == "" {
		// A mint answer carries tokens and is not printed: the status, the error code and, for each item, what it
		// says of itself (verdict, reason, error, detail), which are the broker's own words and hold no credential.
		var e api.Error
		_ = json.Unmarshal(raw, &e)
		words := noLoginWords(status, e, out, took)
		if log, ok := stdout.(*syncBuffer); ok {
			words += mintCauseWords(log.String(), device)
		}
		t.Fatalf("mint: %s", words)
	}
	return out.Results[0].Login
}

// noLoginWords says why a mint gave no login: how many results, the status, the top-level error, and for each item
// its device, verdict, reason, error and detail, and how long the last request took (a store call past call_timeout shows near
// it). Never an item's login or enable token, and never the raw answer.
func noLoginWords(status int, e api.Error, out api.MintResponse, took time.Duration) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%d result(s); status %d; last request took %d ms", len(out.Results), status, took.Milliseconds())
	if e.Error != "" || e.Detail != "" {
		fmt.Fprintf(&b, "; error %s %s", e.Error, e.Detail)
	}
	for i, it := range out.Results {
		fmt.Fprintf(&b, "; item %d: device %s verdict %s reason %s error %s detail %s",
			i, it.Device, it.Verdict, it.Reason, it.Error, it.Detail)
	}
	return b.String()
}

// mintCauseWords is, from log, the decision log a fleet test set, the latest mint record for device: its verdict, reason,
// store_call and store_outcome, which name the store call that failed and how it ended (timeout: no answer within
// call_timeout; circuit_open: refused at once after earlier failures). Nothing else from the record is printed.
func mintCauseWords(log, device string) string {
	var last *struct{ Verdict, Reason, StoreCall, StoreOutcome string }
	for _, line := range strings.Split(log, "\n") {
		var r struct {
			Event        string                `json:"event"`
			Verdict      string                `json:"verdict"`
			Reason       string                `json:"reason"`
			Device       struct{ Name string } `json:"device"`
			StoreCall    string                `json:"store_call"`
			StoreOutcome string                `json:"store_outcome"`
		}
		if json.Unmarshal([]byte(line), &r) != nil || r.Event != decision.EventMint || r.Device.Name != device {
			continue
		}
		last = &struct{ Verdict, Reason, StoreCall, StoreOutcome string }{r.Verdict, r.Reason, r.StoreCall, r.StoreOutcome}
	}
	if last == nil {
		return "; no mint record for " + device + " in the decision log"
	}
	return fmt.Sprintf("; decision record for %s: verdict %s reason %s store_call %s store_outcome %s",
		device, last.Verdict, last.Reason, last.StoreCall, last.StoreOutcome)
}

// postMint posts mintWith's request and returns the answer unread.
func postMint(t *testing.T, brokerAddr, pkiDir, device, key, certFile, keyFile string) *http.Response {
	t.Helper()
	cert, err := tls.LoadX509KeyPair(filepath.Join(pkiDir, certFile), filepath.Join(pkiDir, keyFile))
	if err != nil {
		t.Fatal(err)
	}
	caPEM, err := os.ReadFile(filepath.Join(pkiDir, testpki.LabCA))
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(caPEM)
	client := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{
		Certificates: []tls.Certificate{cert}, RootCAs: roots, MinVersion: tls.VersionTLS13}}}
	req, err := http.NewRequest(http.MethodPost, "https://"+brokerAddr+"/v1/tokens",
		bytes.NewReader([]byte(`{"devices":["`+device+`"]}`)))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	if key != "" {
		req.Header.Set("Idempotency-Key", key)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("%v%s", err, brokerLines())
	}
	return resp
}

// brokerLines is the broker's own non-secret lines about its connections,
// from the stderr buffer the fleet test set, so a mint that fails with a
// reset names its cause (Task 15d review M-6). It never prints anything
// else: a token is never in these lines, and the rest of the buffer is
// left out.
func brokerLines() string {
	buf, ok := stderr.(*syncBuffer)
	if !ok {
		return ""
	}
	var keep []string
	for _, line := range strings.Split(buf.String(), "\n") {
		for _, m := range []string{"broker: reset a connection", "TLS handshake from", "draining", "drained"} {
			if strings.Contains(line, m) {
				keep = append(keep, line)
				break
			}
		}
	}
	if len(keep) == 0 {
		return "\n(no broker connection lines said)"
	}
	return "\nbroker lines:\n" + strings.Join(keep, "\n")
}

// waitFor polls buf until it holds want, or fails the test.
func waitFor(t *testing.T, buf *syncBuffer, want string) {
	t.Helper()
	waitForCount(t, buf, want, 1)
}

// waitForCount polls buf until it holds want n times, or fails the test.
func waitForCount(t *testing.T, buf *syncBuffer, want string, n int) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for strings.Count(buf.String(), want) < n {
		if time.Now().After(deadline) {
			t.Fatalf("waited for %q; have %q", want, buf.String())
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// records are the decision log's records of one event, in order.
func records(t *testing.T, log *syncBuffer, event string) []map[string]any {
	t.Helper()
	var out []map[string]any
	for _, line := range strings.Split(strings.TrimSpace(log.String()), "\n") {
		var m map[string]any
		if json.Unmarshal([]byte(line), &m) == nil && m["event"] == event {
			out = append(out, m)
		}
	}
	return out
}

// lastCommand is the decision log's last authorize_command record, or fails
// the test with the log when there is none.
func lastCommand(t *testing.T, log *syncBuffer) map[string]any {
	t.Helper()
	cmds := records(t, log, "authorize_command")
	if len(cmds) == 0 {
		t.Fatalf("no authorize_command record; decision log %s", log.String())
	}
	return cmds[len(cmds)-1]
}

func ctxID(m map[string]any) any {
	s, _ := m["session"].(map[string]any)
	return s["ctx_id"]
}

// port49d as it ships — no lab: block, the broker in the process — end to end
// through a live policy change (plan 4b; the end-to-end test plan 4 carried
// here). alice mints and logs in once. Narrowing her role takes her next
// `configure` away in the session she has; lowering her max_privilege lowers
// the level she holds, and her next command above it is denied
// privilege_exceeded; a policy that does not load leaves her as she was;
// withdrawing her grant revokes the context, and her next command is denied
// credential_revoked. She never logs in again, and every command is decided in
// the one context her login created.
func TestRunServesAPolicyEditToALiveSessionWithNoLogout(t *testing.T) {
	var out, log syncBuffer
	e, o := stderr, stdout
	t.Cleanup(func() { stderr, stdout = e, o })
	stderr, stdout = &out, &log

	b := brokerConfig(t, minimalPolicy).Broker
	pkiDir := filepath.Dir(b.TLSCertFile)
	cfgPath := writeRunConfig(t, b)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- run(ctx, cfgPath) }()
	// Cleanups run last-registered first: run has returned before stderr and
	// stdout are put back, whether the test passed or failed.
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
	// The production shape: no lab: block, so nothing says LAB MODE.
	if strings.Contains(out.String(), "LAB MODE") {
		t.Fatalf("a run with no lab: block warned of lab mode: %q", out.String())
	}
	dev := tacacsClient{t: t, addr: addrs[0][1], key: []byte("run-test-secret")}

	if st := dev.login("alice", mint(t, addrs[1][1], pkiDir, "leaf1")); st != wire.AuthenStatusPass {
		t.Fatalf("login: status %d; decision log %s", st, log.String())
	}
	if r := dev.authorize("alice"); r.Status != wire.AuthorStatusPassAdd || len(r.Args) != 2 || string(r.Args[0]) != "priv-lvl=15" ||
		string(r.Args[1]) != "roles=network-admin" {
		t.Fatalf("session authorization: %+v", r)
	}
	if !dev.permits("alice", "configure") {
		t.Fatal("before the edit alice may configure")
	}

	// Narrow: show only. The watch reads the file within two intervals.
	if err := os.WriteFile(b.PolicyFile, []byte(showOnly), 0o600); err != nil {
		t.Fatal(err)
	}
	waitFor(t, &out, "port49d: policy refresh: 1 live context(s) updated")
	if dev.permits("alice", "configure") || !dev.permits("alice", "show", "version") {
		t.Fatal("after the edit alice's configure is denied and show is permitted, in the same session")
	}

	// Lower the ceiling to readonly, priv-lvl 1 on EOS: the level alice holds
	// comes down to it, and a command asked at 15 is above it (spec §14).
	lowered := strings.Replace(showOnly, "roles: [r]}", "roles: [r], max_privilege: readonly}", 1)
	if err := os.WriteFile(b.PolicyFile, []byte(lowered), 0o600); err != nil {
		t.Fatal(err)
	}
	waitForCount(t, &out, "port49d: policy refresh: 1 live context(s) updated", 2)
	if dev.permits("alice", "show", "version") {
		t.Fatal("after the ceiling is lowered a command at 15 is above the level alice holds")
	}
	if last := lastCommand(t, &log); last["reason"] != "privilege_exceeded" {
		t.Fatalf("the command above the lowered level: %v", last)
	}
	if !dev.permitsAt(1, "alice", "show", "version") {
		t.Fatal("at the lowered level alice's show is still permitted")
	}

	// A typo is refused and the policy in force keeps serving.
	if err := os.WriteFile(b.PolicyFile, []byte(strings.Replace(lowered, "privilege: readonly", "privilege: root", 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	waitFor(t, &out, "refused; still serving ")
	if dev.permits("alice", "show", "version") {
		t.Fatal("after a refused file the lowered ceiling still holds: a command at 15 is above it")
	}
	if last := lastCommand(t, &log); last["reason"] != "privilege_exceeded" {
		t.Fatalf("the command above the level the lowered policy still holds: %v", last)
	}
	if !dev.permitsAt(1, "alice", "show", "version") || dev.permitsAt(1, "alice", "configure") {
		t.Fatal("after a refused file the lowered policy keeps serving: show is permitted and configure denied")
	}

	// Withdraw alice's grant, to carol: alice's context is revoked, not
	// deleted.
	withdrawn := strings.Replace(showOnly, "grants: [{subject: s,", "grants: [{subject: c,", 1)
	withdrawn = strings.Replace(withdrawn, "subjects: [", `subjects: [{name: c, principal: ["user:carol@example.com"], username: carol, token_ttl: 60s}, `, 1)
	if err := os.WriteFile(b.PolicyFile, []byte(withdrawn), 0o600); err != nil {
		t.Fatal(err)
	}
	waitFor(t, &out, "1 revoked")
	r := dev.authorizeAt(1, "alice", "show", "version")
	if r.Status != wire.AuthorStatusFail || !strings.Contains(string(r.ServerMsg), "revoked") {
		t.Fatalf("after the grant is withdrawn: %+v", r)
	}

	// One login, one context: every command above was decided in it, and the
	// refresh records name it too.
	redeems := records(t, &log, "redeem")
	if len(redeems) != 1 {
		t.Fatalf("alice logged in %d times", len(redeems))
	}
	id := ctxID(redeems[0])
	if id == nil || id == "" {
		t.Fatalf("the redeem record names no context: %v", redeems[0])
	}
	for _, event := range []string{"authorize_session", "authorize_command", "refresh"} {
		for _, rec := range records(t, &log, event) {
			if ctxID(rec) != id {
				t.Fatalf("a %s record names another context: %v", event, rec)
			}
		}
	}
	if last := lastCommand(t, &log); last["reason"] != "credential_revoked" {
		t.Fatalf("the last command: %v", last)
	}
	// The revocation is on the record before the command it denied: a refresh
	// deny, no_grants_matched, then the credential_revoked command.
	revoked, denied := -1, -1
	for i, line := range strings.Split(strings.TrimSpace(log.String()), "\n") {
		var m map[string]any
		if json.Unmarshal([]byte(line), &m) != nil {
			continue
		}
		switch {
		case m["event"] == "refresh" && m["verdict"] == "deny" && m["reason"] == "no_grants_matched":
			revoked = i
		case m["event"] == "authorize_command" && m["reason"] == "credential_revoked":
			denied = i
		}
	}
	if revoked < 0 || denied < revoked {
		t.Fatalf("no refresh deny before the credential_revoked command: %s", log.String())
	}

	cancel()
	select {
	case err := <-done:
		done <- err // for the cleanup
		if err != nil {
			t.Fatalf("run: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("run did not return when its context ended")
	}
	if !strings.Contains(out.String(), "port49d: accounting spool drained, exiting") {
		t.Fatalf("stderr: %q", out.String())
	}
}

// keyPath writes key's public half where verify_key_files can name it, in a
// directory only its owner can write.
func keyPath(t *testing.T, key ed25519.PrivateKey) string {
	t.Helper()
	_, pubPEM, err := edkey.EncodeEd25519(key)
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(safeDir(t), "signing.pub") // read behind the fence, as config.VerifyKeys reads it
	if err := os.WriteFile(p, pubPEM, 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

// writeServiceRunConfig is writeRunConfig with inventory.service in place of
// inventory_file: svc's url, state_dir and mirror_dir, pki's inventory PKI
// for its TLS files — the service's own, so the two verify each other, or a
// fresh one when pki is "" (pre-flight M8) — and pubFile as its one verify
// key (a fresh key's when "").
func writeServiceRunConfig(t *testing.T, b *config.BrokerConfig, svc *config.InventoryServiceConfig,
	pki, pubFile string) string {
	t.Helper()
	cfgPath := writeRunConfig(t, b)
	raw, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if pki == "" {
		pki = filepath.Join(safeDir(t), "inv-pki")
		if err := testpki.WriteInventoryLab(pki, time.Now()); err != nil {
			t.Fatal(err)
		}
	}
	if pubFile == "" {
		_, key, _ := ed25519.GenerateKey(rand.Reader)
		pubFile = keyPath(t, key)
	}
	mirror := ""
	if svc.MirrorDir != "" {
		mirror = "    mirror_dir: " + svc.MirrorDir + "\n"
	}
	body := regexp.MustCompile(`(?m)^inventory_file: .*\n`).ReplaceAllString(string(raw), "") +
		fmt.Sprintf("inventory:\n  service:\n    url: %s\n    ca_file: %s\n    tls_cert_file: %s\n"+
			"    tls_key_file: %s\n    verify_key_files: [%s]\n    poll_interval: 5s\n    state_dir: %s\n%s",
			svc.URL, filepath.Join(pki, testpki.InvCA), filepath.Join(pki, testpki.InvDaemonCert),
			filepath.Join(pki, testpki.InvDaemonKey), pubFile, svc.StateDir, mirror)
	if err := os.WriteFile(cfgPath, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return cfgPath
}

// Spec §10, cold start: no copy, no service — port49d serves no TACACS+ and
// is not ready, and says why.
func TestRunWithNoBundleServesNoTACACSAndIsNotReady(t *testing.T) {
	var out, log syncBuffer
	e, o := stderr, stdout
	t.Cleanup(func() { stderr, stdout = e, o })
	stderr, stdout = &out, &log
	b := brokerConfig(t, minimalPolicy+"key_groups: [{match: {cidr: 127.0.0.0/8}, key_ref: k}]\n").Broker
	svc, _, _ := coldRig(t)
	svc.URL, svc.MirrorDir = "https://127.0.0.1:1", ""
	cfgPath := writeServiceRunConfig(t, b, svc, "", "")
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- run(ctx, cfgPath) }()
	t.Cleanup(func() { cancel(); <-done })
	waitFor(t, &out, "port49d: inventory: there is no inventory yet")
	metrics := regexp.MustCompile(`metrics on (127\.0\.0\.1:\d+)`).FindStringSubmatch(out.String())
	if metrics == nil {
		t.Fatalf("the metrics address is not said: %s", out.String())
	}
	resp, err := http.Get("http://" + metrics[1] + "/readyz")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 503 || strings.TrimSpace(string(body)) != "waiting for a first bundle from the inventory service" {
		t.Fatalf("readyz: %d %q", resp.StatusCode, body)
	}
	// No snapshot, no age: NaN, never the 0 that reads as fresh.
	resp, err = http.Get("http://" + metrics[1] + "/metrics")
	if err != nil {
		t.Fatal(err)
	}
	body, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if !strings.Contains(string(body), "\nport49_inventory_snapshot_age_seconds NaN\n") {
		t.Fatalf("snapshot age during the wait:\n%s", body)
	}
	if strings.Contains(out.String(), "port49d: listening on") {
		t.Fatal("TACACS+ is listening with no bundle")
	}
}

// A restart in place with the service down starts from the persisted copy.
func TestRunStartsFromThePersistedCopyWithTheServiceDown(t *testing.T) {
	var out, log syncBuffer
	e, o := stderr, stdout
	t.Cleanup(func() { stderr, stdout = e, o })
	stderr, stdout = &out, &log
	b := brokerConfig(t, minimalPolicy+"key_groups: [{match: {cidr: 10.0.0.0/8}, key_ref: k}]\n").Broker
	svc, key, _ := coldRig(t)
	svc.URL, svc.MirrorDir = "https://127.0.0.1:1", ""
	mustPersist(t, svc.StateDir, sealedDoc(t, key, 7, 2))
	cfgPath := writeServiceRunConfig(t, b, svc, "", keyPath(t, key))
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- run(ctx, cfgPath) }()
	t.Cleanup(func() { cancel(); <-done })
	waitFor(t, &out, "port49d: listening on")
	if !strings.Contains(out.String(), "port49d: inventory: starting from bundle 7 (") ||
		!strings.Contains(out.String(), "the persisted copy") {
		t.Fatalf("the start line: %s", out.String())
	}
	metrics := regexp.MustCompile(`metrics on (127\.0\.0\.1:\d+)`).FindStringSubmatch(out.String())
	if resp, err := http.Get("http://" + metrics[1] + "/readyz"); err != nil || resp.StatusCode != 200 {
		t.Fatalf("readyz: %v %v", resp, err)
	}
}

// brokerLines names the broker's connection lines and nothing else.
func TestBrokerLinesKeepsOnlyTheConnectionLines(t *testing.T) {
	var buf syncBuffer
	e := stderr
	t.Cleanup(func() { stderr = e })
	stderr = &buf
	buf.Write([]byte("port49-broker: reset a connection: source_cap\nsomething else\nport49-broker: TLS handshake from 10.0.0.1: timeout\n"))
	got := brokerLines()
	if !strings.Contains(got, "reset a connection") || !strings.Contains(got, "TLS handshake from") ||
		strings.Contains(got, "something else") {
		t.Fatalf("%q", got)
	}
}
