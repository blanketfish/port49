//go:build lab

package lab

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/blanketfish/port49/internal/agent"
	"github.com/blanketfish/port49/internal/hwkey/hwfake"
	"github.com/blanketfish/port49/internal/pivattest"
	"github.com/blanketfish/port49/internal/testpki"
)

// The admin operations go over the broker API with a security key press (spec
// §5.1.6), and the lab has no key to press. A labAdmin is one operator's agent
// running in the test process, holding a software touch key on a throwaway
// attestation hierarchy (testpki.NewPIV) that the broker under test trusts
// (adminTouchRoots). `port49 revoke` is then run as the operator runs it, at
// that agent's socket, so the report it prints is the one the lab notes quote.
// Nothing here touches a real YubiKey or TPM, and nothing is secret: every key
// is generated for the run.

// adminRolesFile is the PEM roots file the lab brokers read.
const adminRolesFile = "admin-attestation-roots.pem"

// adminTouchRoots writes a fresh test attestation root into dir and returns
// the hierarchy and the roots file's path.
func adminTouchRoots(t *testing.T, dir string) (*testpki.PIV, string) {
	t.Helper()
	piv, err := testpki.NewPIV(time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, adminRolesFile)
	if err := os.WriteFile(p, piv.Anchors(), 0o600); err != nil {
		t.Fatal(err)
	}
	return piv, p
}

// clientCAPrefix and clientCASuffix wrap the path of the CA of people's client certificates, as the lab's broker
// configs write it: one line, which the lab's edits find and swap.
const (
	clientCAPrefix = "  identity: {humans: [{type: certificate, client_ca_file: "
	clientCASuffix = "}]}"
)

// clientCAConfigLine is the broker config's one line that names the CA at path.
func clientCAConfigLine(path string) string { return clientCAPrefix + path + clientCASuffix }

var clientCALine = regexp.MustCompile(`(?m)^` + regexp.QuoteMeta(clientCAPrefix) + `(.+)` + regexp.QuoteMeta(clientCASuffix) + `$`)

// withAdminTouch adds to a broker config's identity line (clientCALine) per_login_mfa and the attestation roots a touch is verified
// against: the two forms cannot be set together. The config must hold exactly
// one client_ca_file line.
func withAdminTouch(brokerYAML, rootsFile string) (string, error) {
	if n := len(clientCALine.FindAllString(brokerYAML, -1)); n != 1 {
		return "", fmt.Errorf("the broker config has %d client_ca_file lines, want exactly 1, so the admin touch roots "+
			"cannot be added beside it", n)
	}
	return clientCALine.ReplaceAllString(brokerYAML, "  identity:\n    humans:\n      - {type: certificate, client_ca_file: $1}\n"+
		"    per_login_mfa:\n      hardware_key_touch: {attestation_roots_file: "+rootsFile+"}"), nil
}

// labAdmin is an operator's agent with a software touch key.
type labAdmin struct {
	sock string
	env  []string
}

// startLabAdmin logs the operator in at brokerURL with certFile and keyFile
// (PEM files; the key must be ECDSA, as the lab's are) and serves their agent
// on a private socket until the test ends. caFile is the broker's CA. piv is
// the hierarchy the broker's attestation roots came from (adminTouchRoots).
func startLabAdmin(t *testing.T, piv *testpki.PIV, brokerURL, caFile, certFile, keyFile string) *labAdmin {
	t.Helper()
	return startLabAdminFor(t, t, piv, brokerURL, caFile, certFile, keyFile)
}

// startLabAdminFor is startLabAdmin with the agent kept until owner ends, not t.
func startLabAdminFor(t, owner *testing.T, piv *testpki.PIV, brokerURL, caFile, certFile, keyFile string) *labAdmin {
	t.Helper()
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		t.Fatalf("the operator's certificate: %v", err)
	}
	sessionKey, ok := cert.PrivateKey.(*ecdsa.PrivateKey)
	if !ok {
		t.Fatalf("the operator's key in %s is not ECDSA", filepath.Base(keyFile))
	}
	touchKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	session := hwfake.New(sessionKey, "/lab/software.so", "LAB-TOKEN")
	touch := hwfake.New(touchKey, "/lab/software.so", "LAB-TOKEN")
	sessionAtt, err := piv.Slot(&sessionKey.PublicKey, pivattest.TouchNever)
	if err != nil {
		t.Fatal(err)
	}
	touchAtt, err := piv.Slot(&touchKey.PublicKey, pivattest.TouchAlways)
	if err != nil {
		t.Fatal(err)
	}
	touch.SetCertificates(sessionAtt, piv.Device, touchAtt)
	cert.PrivateKey = session
	caPEM, err := os.ReadFile(caFile)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		t.Fatalf("%s holds no certificate", filepath.Base(caFile))
	}
	a := agent.New(agent.Config{BrokerURL: brokerURL, BrokerCA: pool, BrokerCAPEM: caPEM, Cert: cert, TouchKey: touch,
		Log: io.Discard})
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	if _, err := a.Connect(ctx); err != nil {
		t.Fatalf("INVALID: the operator's agent could not log in at %s, error kept in %s", brokerURL, l67Kept("agent-login", err.Error()))
	}
	return serveLabAgent(t, owner, a)
}

// serveLabAgent serves a on a private socket until owner ends. owner is the test that outlives the agent's
// users: an agent a broker keeps for several cells must not end with the cell that started it.
func serveLabAgent(t, owner *testing.T, a *agent.Agent) *labAdmin {
	t.Helper()
	// A short path: a Unix socket's has a length limit.
	dir, err := os.MkdirTemp("", "p49adm")
	if err != nil {
		t.Fatal(err)
	}
	sock := filepath.Join(dir, "agent.sock")
	ln, err := agent.Listen(sock)
	if err != nil {
		os.RemoveAll(dir)
		t.Fatal(err)
	}
	srv := &http.Server{Handler: a.Handler(), ConnContext: agent.ConnContext}
	go srv.Serve(ln)
	owner.Cleanup(func() {
		srv.Close()
		os.RemoveAll(dir)
	})
	return &labAdmin{sock: sock, env: append(os.Environ(), "PORT49_TEST_AGENT_SOCKET="+sock)}
}

// run is `port49 revoke args…` as this operator runs it: its output and exit
// code. A revocation of a principal asks first, so --yes goes with it.
func (a *labAdmin) run(args ...string) (string, int) {
	full := append([]string{"revoke"}, args...)
	if hasArg(args, "--principal") && !hasArg(args, "--undo") && !hasArg(args, "--list") {
		full = append(full, "--yes")
	}
	return a.runCmd(full...)
}

// runCmd is `port49 args…` as this operator runs it: its output and exit code.
func (a *labAdmin) runCmd(full ...string) (string, int) {
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	repo := labRepo()
	cmd := exec.CommandContext(ctx, filepath.Join(repo, "bin", "port49"), full...)
	// From the repository root, so a --cert path relative to it is what the
	// note quotes, not this machine's checkout.
	cmd.Dir = repo
	cmd.Env = a.env
	out, err := cmd.CombinedOutput()
	code := 0
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		code = ee.ExitCode()
	} else if err != nil {
		// The command never ran: say why, as initEnrollments does.
		return strings.TrimSpace(string(out) + " " + err.Error()), -1
	}
	return withoutTouchPrompt(string(out)), code
}

// labRepo is the repository root: the global the tests that need it fill in, or the checkout this test
// binary runs in, so a test that did not set it still finds bin/.
func labRepo() string {
	if root != "" {
		return root
	}
	if d, err := repoRoot(); err == nil {
		return d
	}
	return "."
}

// cli is run with the answer reduced to whether the command exited 0, as
// revokeCLI answered.
func (a *labAdmin) cli(args ...string) (string, bool) {
	out, code := a.run(args...)
	return out, code == 0
}

func hasArg(args []string, want string) bool {
	for _, a := range args {
		if a == want {
			return true
		}
	}
	return false
}

// withoutTouchPrompt is out without the agent's "touch your key to ..." lines, which the CLI prints
// on stderr before it waits for the key: they come first in the combined output, and a cell that
// quotes the first line, or looks for the broker's refusal there, would record the prompt instead.
func withoutTouchPrompt(out string) string {
	var kept []string
	for _, l := range strings.Split(out, "\n") {
		if !strings.HasPrefix(strings.TrimSpace(l), "touch your key to ") {
			kept = append(kept, l)
		}
	}
	return strings.TrimSpace(strings.Join(kept, "\n"))
}
