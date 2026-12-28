//go:build kind

package kind

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/blanketfish/port49/tests/kind/kindtest"
	"github.com/blanketfish/port49/tests/shapes/shapetest"
)

// The cells of the group issuer: the issuing CA as a Kubernetes Secret that every broker reads. The key of the CA goes only through pipes
// between port49d and kubectl, or sits in the memory of the test; no file in the working folder holds it, and nothing prints it.

const caSecret = "port49-issuing-ca"
const person = "alice@example.com"

var issuingAs = regexp.MustCompile(`issuing as .*\((sha256:[0-9a-f]{64})\)`)

// pipe runs the commands with each one's output as the next one's input and fails the test with the commands' stderr, filtered, when one fails.
// What the last prints is returned. It is for the keys' pipelines: nothing in between is read or logged.
func (s *smoke) pipe(cmds ...*exec.Cmd) (string, error) {
	s.t.Helper()
	var errs, out bytes.Buffer
	for i, c := range cmds {
		c.Stderr = &errs
		if i+1 < len(cmds) {
			p, err := c.StdoutPipe()
			if err != nil {
				s.t.Fatal(err)
			}
			cmds[i+1].Stdin = p
		}
	}
	cmds[len(cmds)-1].Stdout = &out
	for _, c := range cmds {
		if err := c.Start(); err != nil {
			s.t.Fatal(err)
		}
	}
	var first error
	for _, c := range cmds {
		if err := c.Wait(); err != nil && first == nil {
			first = err
		}
	}
	if first != nil {
		return out.String(), &pipeError{first, kindtest.Filter(errs.String())}
	}
	return out.String(), nil
}

type pipeError struct {
	err    error
	stderr string
}

func (e *pipeError) Error() string { return e.err.Error() + "\n" + e.stderr }

func (s *smoke) kubectlCmd(args ...string) *exec.Cmd {
	return exec.Command(kindtest.Bin(s.t, "KUBECTL_BIN"), append([]string{"--kubeconfig", s.c.Kubeconfig, "--context", s.c.Context(), "-n", ns}, args...)...)
}

// scriptEnv is the environment of a chart script: the cluster's kubeconfig and the pinned kubectl first on the path.
func (s *smoke) scriptEnv() []string {
	return append(os.Environ(), "KUBECONFIG="+s.c.Kubeconfig, "PATH="+filepath.Dir(kindtest.Bin(s.t, "KUBECTL_BIN"))+":"+os.Getenv("PATH"))
}

func (s *smoke) port49dCmd(args ...string) *exec.Cmd {
	return exec.Command(filepath.Join(s.root, "bin", "port49d"), append([]string{"key", "issuing-ca"}, args...)...)
}

// step is the page's one command for a step of the rotation: the Secret as kubectl prints it, through port49d key issuing-ca <step>, back with replace.
func (s *smoke) step(name string) error {
	s.t.Helper()
	_, err := s.pipe(s.kubectlCmd("get", "secret", caSecret, "-o", "json"), s.port49dCmd(name), s.kubectlCmd("replace", "-f", "-"))
	return err
}

// replaceWithNewCA is the page's two commands for a lost CA: delete the Secret, then create it from `new`. a forced replace would copy
// its standard input, the new key, into a file in the temporary folder, so it is never used for a key.
func (s *smoke) replaceWithNewCA() error {
	s.t.Helper()
	s.c.Kubectl("-n", ns, "delete", "secret", caSecret, "--ignore-not-found")
	_, err := s.pipe(s.port49dCmd("new"), s.kubectlCmd("create", "-f", "-"))
	return err
}

// podUID is the pod's identity: a pod the StatefulSet makes again under the same name has another one.
func (s *smoke) podUID(pod string) string {
	return strings.TrimSpace(s.c.Kubectl("-n", ns, "get", "pod", pod, "-o", "jsonpath={.metadata.uid}"))
}

// newPodCrashLoops waits for a pod that is not the one with oldUID to crash-loop, and returns its log. The pod from the step before may
// still be crash-looping, so the name alone proves nothing: the old pod's state must not pass for the new one's.
func (s *smoke) newPodCrashLoops(pod, oldUID string, within time.Duration) (string, bool) {
	s.t.Helper()
	deadline := time.Now().Add(within)
	for time.Now().Before(deadline) {
		if uid, err := s.c.KubectlTry("", "-n", ns, "get", "pod", pod, "-o", "jsonpath={.metadata.uid}"); err == nil && strings.TrimSpace(uid) != "" &&
			strings.TrimSpace(uid) != oldUID {
			if p, err := s.c.Pod(ns, pod); err == nil && (p.Waiting == "CrashLoopBackOff" || p.Restarts >= 2) {
				if again, _ := s.c.KubectlTry("", "-n", ns, "get", "pod", pod, "-o", "jsonpath={.metadata.uid}"); strings.TrimSpace(again) == strings.TrimSpace(uid) {
					log, err := s.c.KubectlTry("", "-n", ns, "logs", pod, "--previous")
					if err != nil || strings.TrimSpace(log) == "" {
						log, _ = s.c.KubectlTry("", "-n", ns, "logs", pod)
					}
					return log, true
				}
			}
		}
		time.Sleep(3 * time.Second)
	}
	return "", false
}

// files is the names of the files in the CA's Secret, never what is in them.
func (s *smoke) caFiles() string {
	return strings.TrimSpace(s.c.Kubectl("-n", ns, "get", "secret", caSecret, "-o", `go-template={{range $k, $v := .data}}{{$k}} {{end}}`))
}

func (s *smoke) resourceVersion() string {
	return s.c.Kubectl("-n", ns, "get", "secret", caSecret, "-o", "jsonpath={.metadata.resourceVersion}")
}

// fingerprint is the CA a broker says it issues as.
func (s *smoke) fingerprint(pod string) string {
	s.t.Helper()
	m := issuingAs.FindAllStringSubmatch(s.c.Kubectl("-n", ns, "logs", pod), -1)
	if len(m) == 0 {
		s.t.Fatalf("%s's log has no line `issuing as ... (sha256:...)`", pod)
	}
	return m[len(m)-1][1]
}

func (s *smoke) restarts(pod string) string {
	return s.c.Kubectl("-n", ns, "get", "pod", pod, "-o", "jsonpath={.status.containerStatuses[0].restartCount}")
}

// restartBrokers restarts the StatefulSet, one pod after the other, and waits until every pod is Ready on the new generation.
func (s *smoke) restartBrokers(pods ...string) {
	s.t.Helper()
	s.c.Kubectl("-n", ns, "rollout", "restart", "statefulset/"+release+"-broker")
	s.c.Kubectl("-n", ns, "rollout", "status", "statefulset/"+release+"-broker", "--timeout=6m")
	for _, p := range pods {
		s.c.WaitReady(ns, p, 4*time.Minute)
	}
}

// mintAt is a token request at a broker with a certificate that a broker issued: the status (0 is a refused handshake) and whether a token came.
func (s *smoke) mintAt(pod string, p shapetest.Person) (int, bool) {
	s.t.Helper()
	a := shapetest.MintAnswerWith(s.t, s.brokerDir, p, s.forward("pod/"+pod, 8443), "smoke1")
	return a.Status, a.Login
}

func (s *smoke) signInAt(pod string) shapetest.Person {
	s.t.Helper()
	return shapetest.SignIn(s.t, s.idp, s.brokerDir, s.forward("pod/"+pod, 8443), person)
}

// wantRefused is a certificate that the broker's CAs no longer cover. A refusal that comes with a failed connection proves nothing, so the same
// broker takes a new certificate first: the answer is the old certificate's alone.
func (s *smoke) wantRefused(pod string, old shapetest.Person, why string) {
	s.t.Helper()
	s.wantMint(pod, s.signInAt(pod), why+" (control: a new certificate at the same broker)")
	if status, ok := s.mintAt(pod, old); status == 200 || ok {
		s.t.Fatalf("%s: %s took the old certificate (status %d)", why, pod, status)
	}
}

func (s *smoke) wantMint(pod string, p shapetest.Person, why string) {
	s.t.Helper()
	// The answer's codes are said, never the login: a 200 with no login is a refusal of the person or a fault, and the reason says which. No retry: no
	// text of the product gives a time for a mint to come right after a start, so a wait here would only hide a late answer.
	if a := shapetest.MintAnswerWith(s.t, s.brokerDir, p, s.forward("pod/"+pod, 8443), "smoke1"); a.Status != 200 || !a.Login {
		s.t.Fatalf("%s: %s did not give a login (status %d): %s", why, pod, a.Status, a.Why())
	}
}

// Cell issuer_scale: both brokers logged the same CA and never restarted. A third broker, from --set broker.replicas=3 and nothing else,
// issues a certificate, and a token comes at broker-0 for it. Then back to two.
func (s *smoke) cellIssuerScale(t *testing.T) {
	a, b := s.fingerprint("t-broker-0"), s.fingerprint("t-broker-1")
	if a != b {
		t.Fatalf("the two brokers issue as different CAs: %s and %s", a, b)
	}
	for _, p := range []string{"t-broker-0", "t-broker-1"} {
		if n := s.restarts(p); n != "0" {
			t.Errorf("%s restarted %s times", p, n)
		}
	}
	s.install("--set", "broker.replicas=3")
	s.c.WaitReady(ns, "t-broker-2", 6*time.Minute)
	if c := s.fingerprint("t-broker-2"); c != a {
		t.Fatalf("the third broker issues as %s, the first two as %s", c, a)
	}
	p := s.signInAt("t-broker-2")
	s.wantMint("t-broker-0", p, "a certificate issued at the third broker")
	s.install("--set", "broker.replicas=2")
	shapetest.WaitFor(t, "t-broker-2 to go", 3*time.Minute, func() bool {
		_, err := s.c.Pod(ns, "t-broker-2")
		return err != nil
	})
}

// Cell issuer_rotate: the three steps with the commands of the page. C1 is made before. After stage and a restart; after switch and a restart of
// one pod only, certificates of either broker are taken by both; after the rest, C1 still gets a token; after finish and a restart C1 is
// refused and the record is the new CA. A second stage is a repeat: it exits 0 and leaves the Secret as it was.
func (s *smoke) cellIssuerRotate(t *testing.T) {
	old := s.fingerprint("t-broker-0")
	c1 := s.signInAt("t-broker-0")
	s.wantMint("t-broker-1", c1, "C1 before the rotation")

	if err := s.step("stage"); err != nil {
		t.Fatalf("stage: %v", err)
	}
	if got := s.caFiles(); !strings.Contains(got, "issuing-ca-next.pem") || !strings.Contains(got, "issuing-ca-next.key") {
		t.Fatalf("after stage the Secret has the files %q", got)
	}
	rv := s.resourceVersion()
	// A second stage is a repeat: it exits 0, says it is staged already, and leaves the Secret as it was (the restart after it still comes).
	if err := s.step("stage"); err != nil {
		t.Fatalf("a second stage failed: %v", err)
	}
	if s.resourceVersion() != rv {
		t.Fatal("the repeated stage changed the Secret")
	}
	s.restartBrokers("t-broker-0", "t-broker-1")

	if err := s.step("switch"); err != nil {
		t.Fatalf("switch: %v", err)
	}
	s.c.Kubectl("-n", ns, "delete", "pod", "t-broker-0")
	s.c.WaitReady(ns, "t-broker-0", 4*time.Minute)
	fresh, stale := s.fingerprint("t-broker-0"), s.fingerprint("t-broker-1")
	if fresh == old || stale != old {
		t.Fatalf("after one restart broker-0 issues as the new CA and broker-1 as the old: %s, %s (old %s)", fresh, stale, old)
	}
	n0, n1 := s.signInAt("t-broker-0"), s.signInAt("t-broker-1")
	s.wantMint("t-broker-1", n0, "a certificate of the new CA at the broker that still runs the old one")
	s.wantMint("t-broker-0", n1, "a certificate of the old CA at the broker with the new one")
	s.restartBrokers("t-broker-0", "t-broker-1")
	s.wantMint("t-broker-0", c1, "C1 after the switch")

	if err := s.step("finish"); err != nil {
		t.Fatalf("finish: %v", err)
	}
	if got := s.caFiles(); strings.Contains(got, "next") || strings.Contains(got, "previous") {
		t.Fatalf("after finish the Secret has the files %q", got)
	}
	s.restartBrokers("t-broker-0", "t-broker-1")
	s.wantRefused("t-broker-0", c1, "C1 after finish")
	if a, b := s.fingerprint("t-broker-0"), s.fingerprint("t-broker-1"); a != fresh || b != fresh {
		t.Fatalf("after finish the brokers issue as %s and %s, want the new CA %s", a, b, fresh)
	}
}

// Cell issuer_wrong_secret: the Secret replaced by another CA, by one without the key, by none; the brokers that still run keep signing people in; the one
// that starts is refused or waits; with the good Secret back it is Ready with no other action, and the record is as it was.
func (s *smoke) cellIssuerWrongSecret(t *testing.T) {
	good := s.c.Kubectl("-n", ns, "get", "secret", caSecret, "-o", "json")
	var doc map[string]any
	if err := json.Unmarshal([]byte(good), &doc); err != nil {
		t.Fatal("the Secret's JSON did not parse")
	}
	meta := doc["metadata"].(map[string]any)
	for _, k := range []string{"resourceVersion", "uid", "creationTimestamp", "managedFields"} {
		delete(meta, k)
	}
	data := doc["data"].(map[string]any)
	original := s.fingerprint("t-broker-1")
	put := func(verb string, d map[string]any) {
		t.Helper()
		doc["data"] = d
		b, err := json.Marshal(doc)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := s.c.KubectlTry(string(b), append([]string{"-n", ns}, append(strings.Fields(verb), "-f", "-")...)...); err != nil {
			t.Fatal(err)
		}
	}
	without := map[string]any{}
	for k, v := range data {
		if k != "issuing-ca.key" {
			without[k] = v
		}
	}
	stillSignsIn := func(why string) {
		t.Helper()
		if n := s.restarts("t-broker-0"); n != "0" {
			t.Fatalf("%s: t-broker-0 restarted %s times", why, n)
		}
		s.wantMint("t-broker-0", s.signInAt("t-broker-0"), why)
	}

	// another CA: the restart rolls from the highest pod, the first to start crash-loops and the rollout stops there
	if err := s.replaceWithNewCA(); err != nil {
		t.Fatalf("a second CA: %v", err)
	}
	before := s.podUID("t-broker-1")
	s.c.Kubectl("-n", ns, "rollout", "restart", "statefulset/"+release+"-broker")
	log, ok := s.newPodCrashLoops("t-broker-1", before, 5*time.Minute)
	if !ok {
		t.Fatal("a new t-broker-1 does not crash-loop with another CA in the Secret")
	}
	if got := regexp.MustCompile(`sha256:[0-9a-f]{64}`).FindAllString(log, -1); len(got) < 2 || !strings.Contains(log, original) {
		t.Fatalf("the refusal names %d fingerprints, want the Secret's and the store's (%s)", len(got), original)
	}
	stillSignsIn("another CA in the Secret")

	// a Secret without the key
	s.c.Kubectl("-n", ns, "delete", "secret", caSecret, "--ignore-not-found")
	put("create", without)
	before = s.podUID("t-broker-1")
	s.c.Kubectl("-n", ns, "delete", "pod", "t-broker-1", "--wait=false")
	noKeyLog, ok := s.newPodCrashLoops("t-broker-1", before, 5*time.Minute)
	if !ok {
		t.Fatal("a new t-broker-1 does not crash-loop with no key in the Secret")
	}
	if !strings.Contains(noKeyLog, "can't be used") || !strings.Contains(noKeyLog, "issuing-ca.key") {
		t.Fatalf("the new pod's log does not say that the CA can't be used and name issuing-ca.key: %q", kindtest.Filter(noKeyLog))
	}
	stillSignsIn("a Secret without the key")

	// no Secret: the pod waits, its events name the Secret, and the break-glass revoke lists
	s.c.Kubectl("-n", ns, "delete", "secret", caSecret)
	s.c.Kubectl("-n", ns, "delete", "pod", "t-broker-1", "--wait=false")
	shapetest.WaitFor(t, "an event that names the missing Secret", 3*time.Minute, func() bool {
		out, _ := s.c.KubectlTry("", "-n", ns, "get", "events", "--field-selector", "involvedObject.name=t-broker-1", "-o", "jsonpath={.items[*].message}")
		return strings.Contains(out, caSecret)
	})
	cmd := exec.Command("bash", filepath.Join(s.chart, "scripts", "revoke-offline.sh"), ns, release, "--", "--list")
	cmd.Env = s.scriptEnv()
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("revoke-offline.sh --list with no issuing CA Secret: %v\n%s", err, kindtest.Filter(string(out)))
	}

	// the good one back: the pods are Ready with nothing else done
	put("create", data)
	for _, p := range []string{"t-broker-0", "t-broker-1"} {
		s.c.WaitReady(ns, p, 6*time.Minute)
	}
	if got := s.fingerprint("t-broker-1"); got != original {
		t.Fatalf("t-broker-1 issues as %s, the record is %s", got, original)
	}
}

// Cell issuer_forget, last: a new CA and forget-issuing-ca.sh with the old fingerprint. The brokers start and a sign-in works.
func (s *smoke) cellIssuerForget(t *testing.T) {
	old := s.fingerprint("t-broker-0")
	if err := s.replaceWithNewCA(); err != nil {
		t.Fatalf("a new CA: %v", err)
	}
	cmd := exec.Command("bash", filepath.Join(s.chart, "scripts", "forget-issuing-ca.sh"), ns, release, "--current", old)
	cmd.Env = s.scriptEnv()
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("forget-issuing-ca.sh: %v\n%s", err, kindtest.Filter(string(out)))
	}
	s.restartBrokers("t-broker-0", "t-broker-1")
	if got := s.fingerprint("t-broker-0"); got == old {
		t.Fatalf("the brokers issue as the forgotten CA %s", got)
	}
	s.wantMint("t-broker-1", s.signInAt("t-broker-0"), "a certificate of the new CA after forget")
}

// Cell eso_issuing_ca, on the cluster whose Secrets External Secrets made from the shipped examples: the tool refuses the Secret that the operator fills and
// leaves it as it was. A certificate is issued, the brokers go from two to three, and the CA is rotated in the store (the fake provider stands for the
// secrets manager) with the tool on the store's copy: stage, switch, finish, each followed by a sync and a restart. The files of the rotation come
// and go in the Secret without an edit of the ExternalSecret. Keys are in the test's memory and in pipes, and never printed.
func (s *smoke) cellESOIssuingCA(t *testing.T) {
	const remote = "port49/issuing-ca"
	// the tool on the Secret that the operator fills
	rv := s.resourceVersion()
	if err := s.step("stage"); err == nil {
		t.Fatal("the tool changed a Secret that External Secrets fills")
	}
	if s.resourceVersion() != rv {
		t.Fatal("the refused tool changed the Secret")
	}

	old := s.fingerprint("t-broker-0")
	c1 := s.signInAt("t-broker-0")
	s.install("--set", "broker.replicas=3")
	s.c.WaitReady(ns, "t-broker-2", 6*time.Minute)
	s.wantMint("t-broker-0", s.signInAt("t-broker-2"), "a certificate issued at the third broker")
	if got := s.fingerprint("t-broker-2"); got != old {
		t.Fatalf("the third broker issues as %s, the others as %s", got, old)
	}
	pods := []string{"t-broker-0", "t-broker-1", "t-broker-2"}

	// one step on the store's copy: flat JSON through the tool, back into the store, then a sync of the ExternalSecret
	step := func(name string) {
		t.Helper()
		in, err := json.Marshal(s.esoData[remote])
		if err != nil {
			t.Fatal(err)
		}
		cmd := s.port49dCmd(name)
		var out, errb bytes.Buffer
		cmd.Stdin, cmd.Stdout, cmd.Stderr = bytes.NewReader(in), &out, &errb
		if err := cmd.Run(); err != nil {
			t.Fatalf("%s on the store's copy: %v\n%s", name, err, kindtest.Filter(errb.String()))
		}
		var fields map[string]string
		if err := json.Unmarshal(out.Bytes(), &fields); err != nil {
			t.Fatalf("%s printed no JSON object of text", name)
		}
		s.esoData[remote] = fields
		s.applyStore()
		s.c.Kubectl("-n", ns, "annotate", "externalsecret", caSecret, "force-sync="+time.Now().Format("150405.000"), "--overwrite")
		want := map[string]bool{}
		for k := range fields {
			want[k] = true
		}
		shapetest.WaitFor(t, "the Secret to hold the files of "+name, 3*time.Minute, func() bool {
			got := strings.Fields(s.caFiles())
			if len(got) != len(want) {
				return false
			}
			for _, k := range got {
				if !want[k] {
					return false
				}
			}
			return true
		})
		s.restartBrokers(pods...)
	}

	step("stage")
	step("switch")
	if got := s.fingerprint("t-broker-0"); got == old {
		t.Fatalf("after switch the brokers still issue as the old CA %s", got)
	}
	s.wantMint("t-broker-1", c1, "C1 after the switch")
	step("finish")
	if got := s.caFiles(); strings.Contains(got, "next") || strings.Contains(got, "previous") {
		t.Fatalf("after finish the Secret still has the files %q: External Secrets keeps what the store dropped, so the page needs a kubectl patch to remove them", got)
	}
	s.wantRefused("t-broker-0", c1, "C1 after finish")
	s.wantMint("t-broker-2", s.signInAt("t-broker-1"), "a certificate of the new CA")
}
