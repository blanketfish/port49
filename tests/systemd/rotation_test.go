//go:build systemd

package systemd

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/blanketfish/port49/internal/oidc/oidctest"
	"github.com/blanketfish/port49/internal/tacacs/wire"
	"github.com/blanketfish/port49/internal/testpki"
	"github.com/blanketfish/port49/tests/shapes/shapetest"
)

// sshShim stands in for ssh to the other servers of a page's steps: the other server is this one. It drops ssh's options and the host and
// runs the command in the shell, in the directory the page's command runs in, which is the home of the person who types it.
const sshShim = `#!/bin/sh
while [ $# -gt 0 ]; do case "$1" in -*) shift ;; *) break ;; esac; done
shift
exec sh -c "$*"
`

// pageHome is where the cells run a page's commands: the folder the page's `ssh host 'cat > file'` lines write to.
const pageHome = "/root"

var (
	hiddenWordRE = regexp.MustCompile(`(?i)password|token|secret`)
	longHexRE    = regexp.MustCompile(`[0-9a-fA-F]{16,}`)
)

// lastLine is the last line a command printed, for a failure message that CI's filter would otherwise empty: long hex runs are masked and the words
// the filter hides are replaced, so what is left is the refusal's wording, not a value.
func lastLine(out string) string {
	lines := strings.Split(strings.TrimSpace(out), "\n")
	l := strings.TrimSpace(lines[len(lines)-1])
	l = longHexRE.ReplaceAllString(l, "<hex>")
	return hiddenWordRE.ReplaceAllString(l, "<word>")
}

// runPage runs one block of a page as written, in pageHome, and stops the test with the output, filtered, when the block fails. A failing
// page command is the result: the test does not change the command to make it pass.
func (b box) runPage(page, what, block string) {
	b.t.Helper()
	if out, err := b.exec("", "sh", "-c", "set -e; cd "+pageHome+"; "+block); err != nil {
		b.t.Fatalf("the command of %s (%s) failed: %v\n%s\n%s\nlast line, masked: %s", page, what, err, block, filter(out), lastLine(out))
	}
}

// runRestart runs a block that restarts services and then asks them whether they are ready, as the pages write it. The ask comes right after the restart,
// and the page says to wait a few seconds before it (docs/final-review has the sentence): so the lines that are not `curl` run once, and each
// `curl` line is repeated for up to a minute. Blocks that hold only the ask are repeated the same way.
func (b box) runRestart(page, what, block string) {
	b.t.Helper()
	var once, ask []string
	for _, l := range strings.Split(strings.TrimSpace(block), "\n") {
		if strings.HasPrefix(strings.TrimSpace(l), "curl ") {
			ask = append(ask, l)
		} else {
			once = append(once, l)
		}
	}
	if len(once) > 0 {
		b.runPage(page, what, strings.Join(once, "\n"))
	}
	for _, l := range ask {
		shapetest.WaitFor(b.t, what+": "+firstLine(l), time.Minute, func() bool {
			_, err := b.exec("", "sh", "-c", l)
			return err == nil
		})
	}
}

// installShim puts the ssh stand-in in place.
func (b box) installShim() { b.put("/usr/local/bin/ssh", "root:root", "0755", sshShim) }

var issuingAsRE = regexp.MustCompile(`issuing as .*\(sha256:([0-9a-f]+)\)`)

// issuingAs is the fingerprint the broker's last start said it issues as.
func issuingAs(b box) string {
	b.t.Helper()
	all := issuingAsRE.FindAllStringSubmatch(b.journal("port49-broker", 0), -1)
	if len(all) == 0 {
		b.t.Fatal("the broker's journal has no `issuing as ... (sha256:...)` line")
	}
	return all[len(all)-1][1]
}

// stateFile is the owner, group and mode of a file of the broker's state directory, or "" when it is not there.
func stateFile(b box, name string) string {
	out, _ := b.exec("", "stat", "-c", "%U:%G %a", "/var/lib/port49-broker/"+name)
	if strings.Contains(out, "No such file") {
		return ""
	}
	return strings.TrimSpace(out)
}

// idpPort is where the cell's identity provider listens on the host, so that the broker in the container reaches it at the bridge's gateway.
const idpPort = "18444"

// startIdentityProvider serves the identity provider that alice signs in at, with a certificate of its own CA, and puts that CA in the box.
func startIdentityProvider(t *testing.T, b box) (idp *oidctest.Issuer, caPath string) {
	t.Helper()
	from, until := time.Now().Add(-time.Hour), time.Now().Add(24*time.Hour)
	ca, err := testpki.NewCA("systemd smoke identity provider CA", from, until)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := ca.Issue(testpki.Leaf{CommonName: "idp", IPs: []net.IP{net.ParseIP(gateway)}, NotBefore: from, NotAfter: until})
	if err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("tcp", net.JoinHostPort(gateway, idpPort))
	if err != nil {
		t.Fatalf("an identity provider at %s:%s: %v", gateway, idpPort, err)
	}
	idp = oidctest.NewIssuerOn(t, l, cert)
	caPath = "/etc/port49/broker/idp-ca.pem"
	b.put(caPath, "root:root", "0644", string(ca.PEM()))
	return idp, caPath
}

// withSignIn is the broker's config with a sign-in through the identity provider at url, and the issuing CA's `issuance: {}`.
func withSignIn(t *testing.T, cfg, url, idpCA string) string {
	t.Helper()
	const humans, identity = "    humans:\n", "\n  identity:\n"
	if strings.Count(cfg, humans) != 1 || strings.Count(cfg, identity) != 1 {
		t.Fatal("the broker config has no single `identity:` block with `humans:`")
	}
	cfg = strings.Replace(cfg, humans, humans+"      - {type: oidc, issuer: "+url+", client_id: port49-cli, principal_claim: email, principal_domains: [example.com], ca_file: "+idpCA+"}\n", 1)
	return strings.Replace(cfg, identity, identity+"    issuance: {}\n", 1)
}

// issuingCARotationCell is operate/keys/issuing-ca.md's systemd steps, as the page writes them, on a broker that signs people in with OIDC.
// alice has a certificate from the first CA (C1) before the rotation. After stage and a restart the broker trusts the next CA; after switch and a restart it
// signs with the new one, and C1 still gets a token; after the last step and a restart C1 is refused, and a new sign-in works.
func issuingCARotationCell(t *testing.T, u stack) {
	t.Helper()
	b := u.b
	b.installShim()
	page := docPage(t, issuingCAPage)
	blocks, text := systemdBlocks(t, page, rotateHeading)
	if len(blocks) != 3 {
		t.Fatalf("the systemd tab of %s has %d blocks, want 3", issuingCAPage, len(blocks))
	}
	restart := inlineCommand(t, text, "sudo systemctl restart port49-broker")

	// The broker as the install guide leaves it for OIDC: the sign-in, the CA made by step 7 of the README, and the broker restarted.
	idp := oidcBroker(t, u).idp
	first := issuingAs(b)

	signIn := func() shapetest.Person {
		t.Helper()
		return shapetest.SignIn(t, idp, u.brokerDir, "127.0.0.1:8443", "alice@example.com")
	}
	mints := func(p shapetest.Person) bool {
		a := shapetest.MintAnswerWith(t, u.brokerDir, p, "127.0.0.1:8443", "smoke1")
		return a.Status == 200 && a.Login
	}
	c1 := signIn()
	if !mints(c1) {
		t.Fatal("C1, a certificate of the first CA, got no token before the rotation")
	}
	restartAndWait := func() {
		t.Helper()
		b.runPage(issuingCAPage, "the restart", restart)
		shapetest.Ready(t, "127.0.0.1:9050")
	}

	// 1. Make the new CA, copy its certificate. Only the certificate goes to the other server.
	b.runPage(issuingCAPage, "step 1", blocks[0])
	if got := stateFile(b, "issuing-ca-next.pem"); got != "port49-broker:port49-broker 600" {
		t.Fatalf("issuing-ca-next.pem is %q, want port49-broker:port49-broker 600", got)
	}
	// 2. Restart: the broker says it trusts the staged CA, and still signs with the first.
	since := b.epoch()
	restartAndWait()
	if !strings.Contains(b.journal("port49-broker", since), "trusting the staged next CA too") {
		t.Fatal("after step 2 the broker's journal lacks `trusting the staged next CA too`")
	}
	if now := issuingAs(b); now != first {
		t.Fatalf("after step 2 the broker issues as %s, want the first CA %s", now, first)
	}

	// 3. Switch, copy three files. 4. Restart again.
	b.runPage(issuingCAPage, "step 3", blocks[1])
	for _, f := range []string{"issuing-ca.pem", "issuing-ca.key", "issuing-ca-previous.pem"} {
		if got := stateFile(b, f); got != "port49-broker:port49-broker 600" {
			t.Fatalf("%s is %q after the switch, want port49-broker:port49-broker 600", f, got)
		}
	}
	if got := stateFile(b, "issuing-ca-next.pem"); got != "" {
		t.Fatalf("issuing-ca-next.pem is still there after the switch: %q", got)
	}
	if left := strings.TrimSpace(b.sh("ls " + pageHome + "/issuing-ca* 2>/dev/null || true")); left != "" {
		t.Fatalf("the page's copies are still in %s after its shred: %s", pageHome, left)
	}
	restartAndWait()
	second := issuingAs(b)
	if second == first {
		t.Fatalf("after step 4 the broker still issues as the first CA %s", first)
	}
	if !mints(c1) {
		t.Fatal("C1 got no token after the switch: people lose their session before the old CA is removed")
	}
	c2 := signIn()
	if !mints(c2) {
		t.Fatal("a certificate of the new CA got no token after the switch")
	}

	// 5. A day later (the wait is not run; the state after it is): remove the old CA and restart.
	if !strings.Contains(text, "restart") {
		t.Fatal("the page's step 5 no longer says to restart the brokers")
	}
	b.runPage(issuingCAPage, "step 5", blocks[2])
	restartAndWait()
	if now := issuingAs(b); now != second {
		t.Fatalf("after step 5 the broker issues as %s, want %s", now, second)
	}
	if got := stateFile(b, "issuing-ca-previous.pem"); got != "" {
		t.Fatalf("issuing-ca-previous.pem is still there after step 5: %q", got)
	}
	// The ending is a login that works and an old certificate that does not. A control comes first: a refusal during a failed connection
	// would prove nothing.
	if !mints(signIn()) {
		t.Fatal("a new sign-in got no token after the old CA was removed")
	}
	if mints(c1) {
		t.Fatal("C1, a certificate of the first CA, still gets a token after the old CA was removed")
	}
	if !mints(c2) {
		t.Fatal("C2, a certificate of the new CA, got no token after the old CA was removed")
	}
}

var encryptionBlockRE = regexp.MustCompile(`(?m)^encryption:\n(  .*\n)+`)
var swapRE = regexp.MustCompile(`(?m)^  current: (\{.*\})\n  previous: (\{.*\})\n`)

// setEncryption puts block in place of the `encryption:` block of the config at path, and says what it was.
func (b box) setEncryption(path, block string) {
	b.t.Helper()
	cfg := b.sh("cat " + path)
	if !encryptionBlockRE.MatchString(cfg) {
		b.t.Fatalf("%s has no `encryption:` block", path)
	}
	b.put(path, "root:root", "0644", encryptionBlockRE.ReplaceAllLiteralString(cfg, block))
}

// brokerFiles is the page's block for port49d's config with the broker's key files: "In port49-broker.yaml the files are broker-encryption.key and
// broker-encryption-e2.key".
func brokerFiles(block string) string {
	return strings.ReplaceAll(block, "/secrets/encryption", "/secrets/broker-encryption")
}

// encryptionKeyCell is operate/keys/encryption-key.md's systemd steps, as the page writes them, up to the day's wait. A device login works before,
// after each step, and at the end with the old key's files gone and its name out of both configs.
func encryptionKeyCell(t *testing.T, u stack) {
	t.Helper()
	b := u.b
	b.installShim()
	page := docPage(t, encryptionPage)
	one, text := systemdBlocks(t, page, "## Step 1")
	three, _ := systemdBlocks(t, page, "## Step 3")
	var made string
	var restarts []string
	for _, blk := range one {
		switch {
		case strings.Contains(blk, "--import"):
			made = blk
		case strings.Contains(blk, "systemctl restart") || strings.Contains(blk, "readyz"):
			restarts = append(restarts, blk)
		}
	}
	if made == "" || len(restarts) == 0 || len(three) != 1 {
		t.Fatalf("the systemd tabs of %s have the blocks:\n%s\n--\nand step 3's %d", encryptionPage, strings.Join(one, "\n--\n"), len(three))
	}
	restart := func(what string) {
		t.Helper()
		for _, r := range restarts {
			b.runRestart(encryptionPage, what, r)
		}
	}
	step1 := yamlBlock(t, text)
	const daemon, broker = "/etc/port49/port49d.yaml", "/etc/port49/port49-broker.yaml"
	origD, origB := b.sh("cat "+daemon), b.sh("cat "+broker)
	t.Cleanup(func() {
		b.put(daemon, "root:root", "0644", origD)
		b.put(broker, "root:root", "0644", origB)
		b.exec("", "sh", "-c", "rm -f /etc/port49/secrets/*e2.key; systemctl restart port49d port49-broker")
	})
	loginWorks := func(when string) {
		t.Helper()
		if st := u.dev.Login("alice", u.mint()); st != wire.AuthenStatusPass {
			t.Fatalf("%s: a device login got status %d", when, st)
		}
	}
	loginWorks("before the rotation")

	// Step 1: make the key, copy it to "another server", and import it there. The other server is this one, so the files are moved away first,
	// as they are not on the other server, and the import must make the same two files.
	lines := strings.Split(strings.TrimSpace(made), "\n")
	if len(lines) != 3 || !strings.Contains(lines[2], "--import") {
		t.Fatalf("step 1's first block is not make, copy, import:\n%s", made)
	}
	b.runPage(encryptionPage, "step 1, make and copy", strings.Join(lines[:2], "\n"))
	const aside = "/root/e2-made"
	sums := b.sh("cd /etc/port49/secrets && sha256sum encryption-e2.key broker-encryption-e2.key && mkdir -p " + aside +
		" && mv encryption-e2.key broker-encryption-e2.key " + aside + "/")
	b.runPage(encryptionPage, "step 1, import", lines[2])
	if got := b.sh("cd /etc/port49/secrets && sha256sum encryption-e2.key broker-encryption-e2.key && rm -rf " + aside); got != sums {
		t.Fatalf("the import on the other server made other files than the first server's: %q, then %q", sums, got)
	}
	if got := strings.TrimSpace(b.sh("stat -c '%U %a' /etc/port49/secrets/encryption-e2.key /etc/port49/secrets/broker-encryption-e2.key")); got != "port49d 400\nport49-broker 400" {
		t.Fatalf("the new key files are %q, want port49d 400 and port49-broker 400", got)
	}
	b.setEncryption(daemon, step1)
	b.setEncryption(broker, brokerFiles(step1))
	restart("step 1, check and restart")
	loginWorks("after step 1")

	// Step 2: swap current and previous in both files, restart in the same way.
	if !strings.Contains(section(t, page, "## Step 2"), "Swap `current` and `previous`") {
		t.Fatal("the page's step 2 no longer says to swap current and previous")
	}
	swapped := swapRE.ReplaceAllString(step1, "  current: $2\n  previous: $1\n")
	if swapped == step1 || !strings.Contains(swapped, "current: {id: e2,") {
		t.Fatalf("the cell could not swap the page's block:\n%s", step1)
	}
	b.setEncryption(daemon, swapped)
	b.setEncryption(broker, brokerFiles(swapped))
	restart("step 2, check and restart")
	loginWorks("after step 2")

	// Step 3, with no day's wait: the page says that done too early it costs people their sessions, so the sessions the cells before made are
	// gone, and only a login made after it is asked to work. Delete the previous line, restart, delete the old files.
	final := regexp.MustCompile(`(?m)^  previous: .*\n`).ReplaceAllString(swapped, "")
	b.setEncryption(daemon, final)
	b.setEncryption(broker, brokerFiles(final))
	restart("step 3, check and restart")
	b.runPage(encryptionPage, "step 3, remove the old files", three[0])
	loginWorks("after step 3")
	if _, err := b.exec("", "sh", "-c", "test -e /etc/port49/secrets/encryption.key || test -e /etc/port49/secrets/broker-encryption.key"); err == nil {
		t.Fatal("the old key's files are still there after step 3")
	}
	for _, f := range []string{"/etc/port49/port49d.yaml", "/etc/port49/port49-broker.yaml"} {
		if cfg := b.sh("cat " + f); strings.Contains(cfg, "id: e1") || strings.Contains(cfg, "previous:") {
			t.Fatalf("%s still names the old key after step 3", f)
		}
	}
}

// deviceKeyCell is operate/keys/device-key.md's systemd steps 1 to 6, as the page writes them. The policy starts as the smoke's (the key set k, version 1 in
// tacacs_v1): the page's names `example` and `example-v1` are the page's own ("use your own names"), so the cell reads them as k and tacacs_v1, and
// the last day (a date in the page) as tomorrow. Each login is a device login with the key it names. At the end the new key logs in, the old
// one is refused, port49d never restarted, and the smoke's own key and policy are back for the cells after.
func deviceKeyCell(t *testing.T, u stack) {
	t.Helper()
	b := u.b
	b.installShim()
	page := docPage(t, deviceKeyPage)
	one, _ := systemdBlocks(t, page, "## 1. Make the new key")
	five, _ := systemdBlocks(t, page, "## 5. See who")
	six, _ := systemdBlocks(t, page, "## 6. Take the old key away")
	if len(one) != 2 || len(five) != 1 || len(six) != 1 {
		t.Fatalf("the systemd tabs of %s have %d, %d and %d blocks, want 2, 1 and 1", deviceKeyPage, len(one), len(five), len(six))
	}
	yml := yamlBlock(t, section(t, page, "## 2. Name it in the policy"))
	own := strings.NewReplacer("example-v1", "tacacs_v1", "  example:", "  k:")
	tomorrow := time.Now().UTC().Add(24 * time.Hour).Format("2006-01-02")
	withAccept := regexp.MustCompile(`retire_after: "[0-9-]+"`).ReplaceAllString(own.Replace(yml), `retire_after: "`+tomorrow+`"`)
	// The smoke's port49d has held version 2 (the file tacacs_v2, from the rotation cell before this one) since it started, and a version's file never
	// changes: a policy that names another file for version 2 is refused ("add a new version instead", internal/port49d/livekeys.go). The page's
	// version 2 is "the next number" for a person at version 1, so here it is 3. (This is also why the page should say "the next number".)
	const newVersion = "3"
	if !strings.Contains(withAccept, "current: {version: 2,") {
		t.Fatalf("the page's policy block no longer has `current: {version: 2,`:\n%s", withAccept)
	}
	withAccept = strings.Replace(withAccept, "current: {version: 2,", "current: {version: "+newVersion+",", 1)
	if strings.Contains(withAccept, "example") && !strings.Contains(withAccept, "example-v2") {
		t.Fatalf("the cell could not read the page's names as its own:\n%s", withAccept)
	}
	v1Key := []byte(readHost(t, filepath.Join(u.pki, "keys", "tacacs_v1")))
	restore := func() {
		b.putFile("/etc/port49/keys/tacacs_v1", "root:port49d", "0440", filepath.Join(u.pki, "keys", "tacacs_v1"))
		b.put("/etc/port49/policy.yaml", "root:root", "0644", u.policy)
	}
	t.Cleanup(func() { restore(); b.exec("", "sh", "-c", "rm -f /etc/port49/keys/example-v2") })
	restore()
	started := b.show("port49d", "ExecMainStartTimestamp")["ExecMainStartTimestamp"]
	// A token that a wrong key refused is not used up, so a wait mints once and tries the same token until the answer comes: a token for every try
	// would reach the cap of unused tokens (token.candidate_cap).
	try := func(key []byte, tok string) bool {
		st, err := shapetest.Device{T: t, Addr: "127.0.0.1:49", Key: key}.TryLogin("alice", tok)
		return err == nil && st == wire.AuthenStatusPass
	}
	waitLogin := func(what string, key []byte, within time.Duration) {
		t.Helper()
		tok := u.mint()
		shapetest.WaitFor(t, what, within, func() bool { return try(key, tok) })
	}
	waitLogin("a login with the first key at the start of the cell", v1Key, 30*time.Second)

	// 1. The new key: a new file with a new name, copied to "another server".
	b.runPage(deviceKeyPage, "step 1, make", one[0])
	b.runPage(deviceKeyPage, "step 1, copy", one[1])
	if got := strings.TrimSpace(b.sh("stat -c '%U:%G %a' /etc/port49/keys/example-v2")); got != "root:port49d 440" {
		t.Fatalf("the new key file is %q, want root:port49d 440", got)
	}
	if left := strings.TrimSpace(b.sh("ls " + pageHome + "/example-v2 2>/dev/null || true")); left != "" {
		t.Fatalf("the copy of the key is still in %s after the page's shred", pageHome)
	}
	// `port49d key device` writes 32 characters and a newline, and a secret reference drops exactly one trailing newline when it reads a file
	// (internal/secretref: trimOneNewline), so the key a device must use is the file without that one newline. The first key's file has none.
	v2Key := []byte(strings.TrimSuffix(b.sh("cat /etc/port49/keys/example-v2"), "\n"))

	// 2 and 3. Name it in the policy, put the policy in place: port49d logs `version 2 added`, and the old key still works until its last day.
	since := b.epoch()
	pol := keysBlockRE.ReplaceAllLiteralString(u.policy, withAccept)
	if pol == u.policy {
		t.Fatal("the smoke's policy has no keys: block to put the page's in place of")
	}
	b.put("/etc/port49/policy.yaml", "root:root", "0644", pol)
	// The page says port49d logs it. The key is tried after that line and not before: each try with a key the policy does not hold yet is a strike
	// against the source (internal/daemon/limits/limits.go), which holds its next connections for at most malformed_backoff_max (5 s); a try made
	// while it is held is refused at Accept and counts for nothing (internal/daemon/server/server.go), so waiting costs seconds, not minutes.
	shapetest.WaitFor(t, "port49d to log `version "+newVersion+" added`", 60*time.Second, func() bool {
		return strings.Contains(b.journal("port49d", since), "version "+newVersion+" added")
	})
	waitLogin("the new key to log in", v2Key, 60*time.Second)
	waitLogin("the old key to log in while it is accepted", v1Key, 30*time.Second)

	// 5. The log of who used which version, as the page saves it.
	b.runPage(deviceKeyPage, "step 5, the log", five[0])
	if n := strings.TrimSpace(b.sh("wc -l < " + pageHome + "/port49d-a.log")); n == "0" {
		t.Fatal("the page's command saved an empty log")
	}

	// 6. Take the accept lines out, put the policy in place, delete the old file.
	since = b.epoch()
	only := strings.Split(withAccept, "    accept:")[0]
	b.put("/etc/port49/policy.yaml", "root:root", "0644", keysBlockRE.ReplaceAllLiteralString(u.policy, only))
	shapetest.WaitFor(t, "port49d to log `version 1 removed`", 60*time.Second, func() bool {
		return strings.Contains(b.journal("port49d", since), "version 1 removed")
	})
	b.runPage(deviceKeyPage, "step 6", strings.ReplaceAll(six[0], "example-v1", "tacacs_v1"))
	// A login with a key the policy no longer holds is a strike (the source waits a few seconds), so the new key is tried first and again after.
	waitLogin("the new key to log in at the end", v2Key, 30*time.Second)
	if try(v1Key, u.mint()) {
		t.Fatal("the old key still logs in after step 6")
	}
	waitLogin("the new key to log in after the old one was refused", v2Key, 30*time.Second)
	if got := b.show("port49d", "ExecMainStartTimestamp")["ExecMainStartTimestamp"]; got != started {
		t.Fatalf("port49d restarted during the rotation: started %s, then %s", started, got)
	}
	restore()
	waitLogin("the smoke's key to log in once its key and policy are back", v1Key, 60*time.Second)
}

// etcdCertificatesCell is operate/keys/etcd-certificates.md's systemd steps. First the renewal from the same CA (new files, the CA as it is, port49d and
// the broker restarted, each store answering, a backup by hand with root's new certificate). Then the replacement of the CA: trust both CAs and restart the
// members, renew every certificate from the new CA and restart port49d and the broker, take the old CA out and restart again. The new PKI is a second
// testpki.WriteCompose. The commands are the pages': the listing of when they end, the restarts, store-status for both, the backup by hand.
// At the end both say 3/3 members, a device login works, a login of the old CA's root certificate is refused, and the new PKI's files replace the
// old one's in u.pki, so the cells after (port49-inventory's certificate) use the CA the stack now has.
func etcdCertificatesCell(t *testing.T, u stack) {
	t.Helper()
	b := u.b
	page := docPage(t, etcdCertsPage)
	see, _ := systemdBlocks(t, page, "## See when they end")
	renew, _ := systemdBlocks(t, page, "## Renew the certificates")
	_, replace := systemdBlocks(t, page, "## Replace the CA")
	health, _ := systemdBlocks(t, docPage(t, checkHealthPage), "{#store-status}")
	backup, _ := systemdBlocks(t, docPage(t, backupsPage), "## 1. Back up etcd")
	if len(see) != 1 || len(renew) < 1 || len(health) != 2 {
		t.Fatalf("the systemd tabs have %d, %d and %d blocks, want 1, at least 1 and 2", len(see), len(renew), len(health))
	}
	restartServices := func(what string) {
		t.Helper()
		for _, r := range renew {
			b.runRestart(etcdCertsPage, what, r)
		}
	}
	restartMember := inlineCommand(t, replace, "sudo systemctl restart etcd@etcd-1")
	var startBackup string
	for _, blk := range backup {
		for _, l := range strings.Split(blk, "\n") {
			if l == "systemctl start port49-etcd-snapshot.service" {
				startBackup = l
			}
		}
	}
	if startBackup == "" {
		t.Fatal("the backup page's systemd tab has no line `systemctl start port49-etcd-snapshot.service`")
	}

	// The listing: every certificate, not a key, with its end.
	if out := b.sh(see[0]); strings.Count(out, "notAfter=") < 5 {
		t.Fatalf("the page's listing shows %d certificate ends, want at least 5 (3 members, the CA, root):\n%s", strings.Count(out, "notAfter="), out)
	}

	next := t.TempDir()
	if err := testpki.WriteCompose(next, "alice@example.com", time.Now()); err != nil {
		t.Fatal(err)
	}
	oldCA, newCA := readHost(t, filepath.Join(u.pki, "etcd", "ca.pem")), readHost(t, filepath.Join(next, "etcd", "ca.pem"))
	oldDir := "/root/old-etcd-pki"
	b.sh("mkdir -p -m 0700 " + oldDir)
	for _, f := range []string{"ca.pem", "root.pem", "root-key.pem"} {
		b.putFile(oldDir+"/"+f, "root:root", "0400", filepath.Join(u.pki, "etcd", f))
	}
	ctl := func(dir string) []string {
		return []string{"env", "ETCDCTL_ENDPOINTS=" + strings.Join(members, ","), "ETCDCTL_CACERT=" + dir + "/ca.pem",
			"ETCDCTL_CERT=" + dir + "/root.pem", "ETCDCTL_KEY=" + dir + "/root-key.pem", "etcdctl", "endpoint", "health"}
	}
	healthy := func(dir string) bool { _, err := b.exec("", ctl(dir)...); return err == nil }
	restartMembers := func() {
		t.Helper()
		for _, m := range []string{"etcd-1", "etcd-2", "etcd-3"} {
			b.runPage(etcdCertsPage, "the restart of "+m, strings.ReplaceAll(restartMember, "etcd-1", m))
			shapetest.WaitFor(t, m+" to be healthy before the next member", 2*time.Minute, func() bool { return healthy("/etc/etcd/pki") })
		}
	}
	storeStatus := func(when string) {
		t.Helper()
		// A store answers a little after the service says it is ready, so the page's command is repeated for up to a minute.
		for i, blk := range health {
			var out string
			shapetest.WaitFor(t, fmt.Sprintf("%s: store-status (command %d of the page) to say 3/3 members", when, i+1), time.Minute, func() bool {
				out, _ = b.exec("", "sh", "-c", blk)
				return strings.Contains(out, "3/3 members")
			})
		}
	}
	login := func(when string) {
		t.Helper()
		if st := u.dev.Login("alice", u.mint()); st != wire.AuthenStatusPass {
			t.Fatalf("%s: a device login got status %d", when, st)
		}
	}
	// install puts the certificates and keys of an etcd folder where each server reads them, with the owner and mode of the install.
	install := func(dir string) {
		t.Helper()
		nw := func(name string) string { return filepath.Join(dir, name) }
		for _, n := range []string{"etcd-1", "etcd-2", "etcd-3"} {
			b.putFile("/etc/etcd/pki/"+n+".pem", "root:root", "0644", nw(n+".pem"))
			b.putFile("/etc/etcd/pki/"+n+"-key.pem", "etcd:etcd", "0400", nw(n+"-key.pem"))
		}
		b.putFile("/etc/etcd/pki/root.pem", "root:root", "0644", nw("root.pem"))
		b.putFile("/etc/etcd/pki/root-key.pem", "root:root", "0400", nw("root-key.pem"))
		b.putFile("/etc/port49/etcd/port49d.pem", "root:root", "0644", nw("port49d.pem"))
		b.putFile("/etc/port49/etcd/port49d-key.pem", "port49d:port49d", "0400", nw("port49d-key.pem"))
		b.putFile("/etc/port49/etcd/port49-broker.pem", "root:root", "0644", nw("port49-broker.pem"))
		b.putFile("/etc/port49/etcd/port49-broker-key.pem", "port49-broker:port49-broker", "0400", nw("port49-broker-key.pem"))
	}
	snapshotsMade := func() int { return len(listed(b, "/var/backups/port49")) }
	byHand := func(when string) {
		t.Helper()
		snaps := snapshotsMade()
		b.runPage(backupsPage, "the backup by hand, "+when, startBackup)
		if got := snapshotsMade(); got != snaps+1 {
			t.Fatalf("%s: the backup by hand with root's certificate left %d files in /var/backups/port49, want %d", when, got, snaps+1)
		}
	}
	login("before the certificates are renewed")
	storeStatus("before the certificates are renewed")

	// Renew from the same CA, as every year: new certificates and keys for the same names, the CA as it is. The listing shows later ends; etcd needs
	// no restart; port49d and the broker restart; each store answers; root's new certificate takes a backup. The old certificates are still valid
	// (the same CA signed them), so there is nothing to show refused here: the replacement of the CA below shows that.
	endOf := func(listing, file string) string {
		for _, l := range strings.Split(listing, "\n") {
			if strings.HasPrefix(l, file+" ") {
				return l
			}
		}
		t.Fatalf("the page's listing has no line for %s:\n%s", file, listing)
		return ""
	}
	listed1 := b.sh(see[0])
	if err := u.cas.RenewEtcd(u.pki, time.Now(), 23*time.Hour); err != nil {
		t.Fatal(err)
	}
	install(filepath.Join(u.pki, "etcd"))
	if endOf(b.sh(see[0]), "/etc/etcd/pki/etcd-2.pem") == endOf(listed1, "/etc/etcd/pki/etcd-2.pem") {
		t.Fatal("the page's listing shows the same end for etcd-2's certificate after the renewal")
	}
	restartServices("the restart after the renewal")
	storeStatus("after the renewal from the same CA")
	byHand("after the renewal from the same CA")
	login("after the renewal from the same CA")

	login("before the CA is replaced")
	storeStatus("before the CA is replaced")

	// 1. Trust both, restart the members, then port49d and the broker (the page's block).
	both := oldCA + newCA
	b.put("/etc/etcd/pki/ca.pem", "root:root", "0644", both)
	b.put("/etc/port49/etcd/ca.pem", "root:root", "0644", both)
	restartMembers()
	restartServices("the restart of port49d and the broker")
	storeStatus("with both CAs trusted")

	// 2. Renew every certificate from the new CA. etcd reads them by itself; port49d and the broker restart.
	install(filepath.Join(next, "etcd"))
	restartServices("the restart of port49d and the broker")
	storeStatus("after the renewal")
	byHand("after the CA is replaced and both are trusted")

	// 3. Take the old CA out, restart in the same order.
	b.put("/etc/etcd/pki/ca.pem", "root:root", "0644", newCA)
	b.put("/etc/port49/etcd/ca.pem", "root:root", "0644", newCA)
	restartMembers()
	restartServices("the restart of port49d and the broker")
	storeStatus("at the end")
	login("at the end")
	if !healthy("/etc/etcd/pki") {
		t.Fatal("etcd does not answer root's new certificate at the end")
	}
	if healthy(oldDir) {
		t.Fatal("etcd still answers root's certificate from the old CA")
	}
	b.sh("rm -rf " + oldDir)

	// The cells after use the new PKI's files.
	files, err := filepath.Glob(filepath.Join(next, "etcd", "*"))
	if err != nil || len(files) == 0 {
		t.Fatalf("the new PKI has no files: %v", err)
	}
	for _, f := range files {
		body, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(u.pki, "etcd", filepath.Base(f)), body, 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// oidcState is the broker's OIDC sign-in once a cell has put it in place: the identity provider that people sign in at.
type oidcState struct{ idp *oidctest.Issuer }

// oidcBroker puts the broker where an install that signs people in with OIDC leaves it, once for the whole smoke: the identity provider, the broker's
// config with the sign-in and `issuance: {}`, the issuing CA made by step 7 of the README, and the broker restarted and ready. The config is put back
// when the smoke ends. A cell after the first gets what the first made.
func oidcBroker(t *testing.T, u stack) *oidcState {
	t.Helper()
	if u.oidc.idp != nil {
		return u.oidc
	}
	b := u.b
	b.installShim()
	idp, idpCA := startIdentityProvider(t, b)
	u.oidc.idp = idp
	orig := b.sh("cat /etc/port49/port49-broker.yaml")
	t.Cleanup(func() {
		b.put("/etc/port49/port49-broker.yaml", "root:root", "0644", orig)
		b.exec("", "sh", "-c", "systemctl restart port49-broker")
	})
	b.put("/etc/port49/port49-broker.yaml", "root:root", "0644", withSignIn(t, orig, idp.URL, idpCA))
	readme := readHost(t, filepath.Join(u.root, "deploy", "systemd", "README.md"))
	// Step 7 is the commands that make the CA and restart the broker and, in the same block or in one after "Wait a few seconds", the look in the
	// journal for `issuing as`. The look comes before the broker has said it when it follows the restart at once, and finds nothing: the first CI run
	// stopped there with grep's exit 1. So the lines that are not the look run once, and the look is repeated until it finds the line.
	var once, look []string
	for _, blk := range shBlocks(section(t, readme, "7. Make the issuing CA")) {
		for _, l := range strings.Split(strings.TrimSpace(blk), "\n") {
			if strings.Contains(l, "grep 'issuing as'") {
				look = append(look, l)
			} else {
				once = append(once, l)
			}
		}
	}
	if len(look) != 1 || len(once) < 2 || !strings.Contains(strings.Join(once, "\n"), "port49-broker init-issuing-ca") {
		t.Fatalf("step 7 of the README has %d lines that look for `issuing as` and %d others, want 1 and the commands that run init-issuing-ca and restart", len(look), len(once))
	}
	b.runPage("deploy/systemd/README.md", "step 7", strings.Join(once, "\n"))
	shapetest.WaitFor(t, "the broker's journal to say `issuing as` (step 7's look)", 2*time.Minute, func() bool {
		_, err := b.exec("", "sh", "-c", look[0])
		return err == nil
	})
	shapetest.Ready(t, "127.0.0.1:9050")
	return u.oidc
}
