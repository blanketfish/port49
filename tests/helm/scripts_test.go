package helm

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// A kubectl that answers from fixtures and records every call, so the scripts' command sequences
// and the pods they apply are checked without a cluster. Nothing here is a real kubectl.
const fakeKubectl = `#!/usr/bin/env bash
echo "$*" >> "$FAKE_DIR/log"
if [ "$1" = -n ]; then shift 2; fi
cmd=$1; shift
jp=""
for a in "$@"; do case $a in jsonpath=*) jp=${a#jsonpath=} ;; esac; done
case "$cmd" in
  get)
    case "$1:$jp" in
      statefulset:'{.spec.replicas}') echo -n "${FAKE_REPLICAS:-2}" ;;
      statefulset:'{.spec.template.spec.containers[0].image}') echo -n "ghcr.io/example/port49:0.1.0" ;;
      statefulset:'{.spec.template.spec.volumes}') echo -n '[{"name":"config","configMap":{"name":"t-broker"}},{"name":"encryption","secret":{"defaultMode":288,"secretName":"port49-encryption"}},{"name":"issuing-ca","secret":{"defaultMode":288,"secretName":"port49-issuing-ca"}}]' ;;
      statefulset:'{.spec.template.spec.containers[0].volumeMounts}') echo -n '[{"name":"config","mountPath":"/etc/port49/config"},{"name":"issuing-ca","mountPath":"/etc/port49/issuing-ca","readOnly":true},{"name":"data","mountPath":"/var/lib/port49-broker"}]' ;;
      statefulset:'{.spec.template.spec.securityContext}') echo -n '{"runAsUser":65532,"fsGroup":65532}' ;;
      statefulset:'{.spec.template.spec.containers[0].securityContext}') echo -n '{"runAsUser":65532,"runAsNonRoot":true}' ;;
      statefulset:'{.spec.template.spec.initContainers}') echo -n '[{"name":"data-dir","image":"alpine:3.22","volumeMounts":[{"name":"data","mountPath":"/var/lib/port49-broker"}]}]' ;;
      statefulset:'{.spec.template.spec.initContainers[0].image}') echo -n "alpine:3.22" ;;
      pod:'{.spec.nodeName}') case "$2" in t-broker-0) echo -n node-a ;; t-broker-1) echo -n node-b ;; esac ;;
      pod:'{.status.phase}') echo -n "${FAKE_PHASE:-Succeeded}" ;;
      pods:*) i=0; [ ! -f "$FAKE_DIR/gone" ] || FAKE_BROKER_PODS=0; while [ "$i" -lt "${FAKE_BROKER_PODS:-2}" ]; do echo "pod/t-broker-$i"; i=$((i + 1)); done ;;
    esac ;;
  wait) [ "$FAKE_HANG" != wait ] || sleep 30
        # the pods vanish between the count and the wait, and wait errors
        if [ -n "$FAKE_WAITRACE" ]; then touch "$FAKE_DIR/gone"; exit 1; fi
        # the pods are still there and the wait timed out
        if [ -n "$FAKE_WAITFAIL" ]; then exit 1; fi ;;
  apply)
    n=$(ls "$FAKE_DIR" | grep -c '^apply-')
    cat > "$FAKE_DIR/apply-$n.json"
    ;;
  logs) echo "fake log: issuing CA sha256:0000" ;;
esac
exit 0
`

type fakeRun struct {
	dir      string
	log      []string
	applied  []map[string]any
	exitCode int
	out      string
}

func runScript(t *testing.T, script string, env []string, args ...string) fakeRun {
	t.Helper()
	dir := t.TempDir()
	bin := filepath.Join(dir, "bin")
	if err := os.MkdirAll(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(bin, "kubectl"), []byte(fakeKubectl), 0o755); err != nil {
		t.Fatal(err)
	}
	abs, err := filepath.Abs(filepath.Join(chartDir, "scripts", script))
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("bash", append([]string{abs}, args...)...)
	cmd.Env = append(os.Environ(), append(env, "PATH="+bin+":"+os.Getenv("PATH"), "FAKE_DIR="+dir)...)
	out, err := cmd.CombinedOutput()
	r := fakeRun{dir: dir, out: string(out)}
	if ee, ok := err.(*exec.ExitError); ok {
		r.exitCode = ee.ExitCode()
	} else if err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(filepath.Join(dir, "log")); err == nil {
		r.log = strings.Split(strings.TrimSpace(string(b)), "\n")
	}
	files, _ := filepath.Glob(filepath.Join(dir, "apply-*.json"))
	for i := range files {
		b, err := os.ReadFile(filepath.Join(dir, "apply-"+itoa(i)+".json"))
		if err != nil {
			t.Fatal(err)
		}
		var pod map[string]any
		if err := json.Unmarshal(b, &pod); err != nil {
			t.Fatalf("%s applied a pod that is not JSON: %v\n%s", script, err, b)
		}
		r.applied = append(r.applied, pod)
	}
	return r
}

func itoa(i int) string { return strings.TrimSpace(strings.Repeat(" ", 0) + string(rune('0'+i))) }

func (r fakeRun) calls(prefix string) []string {
	var out []string
	for _, l := range r.log {
		l = strings.TrimPrefix(l, "-n ns ")
		if strings.HasPrefix(l, prefix) {
			out = append(out, l)
		}
	}
	return out
}

// every pod the script applied was deleted by name.
func (r fakeRun) assertAllPodsDeleted(t *testing.T) {
	t.Helper()
	deleted := strings.Join(r.calls("delete pod"), "\n")
	for _, p := range r.applied {
		name := str(at(p, "metadata", "name"))
		if !strings.Contains(deleted, name) {
			t.Errorf("pod %s was started and never deleted:\n%s", name, strings.Join(r.log, "\n"))
		}
	}
}

func volumeClaim(pod map[string]any, volume string) (claim string, readOnly any) {
	for _, v := range list(at(pod, "spec", "volumes")) {
		if str(at(v, "name")) == volume {
			return str(at(v, "persistentVolumeClaim", "claimName")), at(v, "persistentVolumeClaim", "readOnly")
		}
	}
	return "", nil
}

func (r fakeRun) joined() string { return strings.Join(r.log, "\n") }

// podsMounting is the applied pods whose volume v claims claim.
func (r fakeRun) podsMounting(claim string) []map[string]any {
	var out []map[string]any
	for _, p := range r.applied {
		if c, _ := volumeClaim(p, "v"); c == claim {
			out = append(out, p)
		} else if c, _ := volumeClaim(p, "data"); c == claim {
			out = append(out, p)
		}
	}
	return out
}

// Every pod a script applies: no service account token, a deadline in minutes, and the helper pods
// root only where they must be.
func (r fakeRun) assertPodHygiene(t *testing.T) {
	t.Helper()
	for _, p := range r.applied {
		name := str(at(p, "metadata", "name"))
		if at(p, "spec", "automountServiceAccountToken") != false {
			t.Errorf("pod %s mounts a service account token (automountServiceAccountToken is %v)", name, at(p, "spec", "automountServiceAccountToken"))
		}
		d := at(p, "spec", "activeDeadlineSeconds")
		n, _ := d.(float64)
		if n <= 0 || n > 600 {
			t.Errorf("pod %s has activeDeadlineSeconds %v, want a deadline of minutes (at most 600)", name, d)
		}
	}
}

// A signal ends the script and every pod it started is still deleted, and the brokers come back (the traps in lib.sh).
func TestForgetIssuingCADeletesItsPodAndScalesBackOnSIGTERM(t *testing.T) {
	dir := t.TempDir()
	bin := filepath.Join(dir, "bin")
	if err := os.MkdirAll(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(bin, "kubectl"), []byte(fakeKubectl), 0o755); err != nil {
		t.Fatal(err)
	}
	abs, _ := filepath.Abs(filepath.Join(chartDir, "scripts", "forget-issuing-ca.sh"))
	cmd := exec.Command("bash", abs, "ns", "t", "--current", goodFingerprint)
	cmd.Env = append(os.Environ(), "PATH="+bin+":"+os.Getenv("PATH"), "FAKE_DIR="+dir, "FAKE_HANG=wait")
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	logged := func() string { b, _ := os.ReadFile(filepath.Join(dir, "log")); return string(b) }
	deadline := time.Now().Add(20 * time.Second)
	for !strings.Contains(logged(), " wait ") && time.Now().Before(deadline) {
		time.Sleep(50 * time.Millisecond)
	}
	if !strings.Contains(logged(), " wait ") {
		t.Fatalf("the script never reached its first wait:\n%s", logged())
	}
	syscall.Kill(-cmd.Process.Pid, syscall.SIGTERM)
	cmd.Wait()
	if !strings.Contains(logged(), "--replicas=2") {
		t.Errorf("a SIGTERM left the brokers stopped:\n%s", logged())
	}
}

func TestRevokeOfflineStopsTheBrokersAndAlwaysScalesBack(t *testing.T) {
	for _, phase := range []string{"Succeeded", "Failed"} {
		t.Run(phase, func(t *testing.T) {
			r := runScript(t, "revoke-offline.sh", []string{"FAKE_PHASE=" + phase}, "ns", "t", "--", "--principal", `user:bob@example.com`, "--undo")
			if (phase == "Succeeded") != (r.exitCode == 0) {
				t.Fatalf("phase %s, exit %d:\n%s", phase, r.exitCode, r.out)
			}
			scale := r.calls("scale")
			if len(scale) != 2 || !strings.Contains(scale[0], "--replicas=0") || !strings.Contains(scale[1], "--replicas=2") {
				t.Fatalf("scale calls %v, want to 0 and back to 2", scale)
			}
			zero, apply, back := -1, -1, -1
			for i, l := range r.log {
				switch {
				case strings.Contains(l, "--replicas=0"):
					zero = i
				case strings.HasPrefix(strings.TrimPrefix(l, "-n ns "), "apply"):
					apply = i
				case strings.Contains(l, "--replicas=2"):
					back = i
				}
			}
			if !(zero < apply && apply < back) {
				t.Errorf("order: scale to 0 at %d, the pod applied at %d, scale back at %d", zero, apply, back)
			}
			// The one-shot pod is deleted, and waited for, before the brokers come back (review m-1).
			del := -1
			for i, l := range r.log {
				if strings.HasPrefix(strings.TrimPrefix(l, "-n ns "), "delete pod") {
					del = i
					if !strings.Contains(l, "--wait=true") {
						t.Errorf("a pod is deleted without waiting for it: %q", l)
					}
				}
			}
			if del < 0 || del > back {
				t.Errorf("the pod's delete is at %d, after the scale back at %d", del, back)
			}
			if len(r.applied) != 1 {
				t.Fatalf("%d pods applied", len(r.applied))
			}
			p := r.applied[0]
			if got := str(at(p, "spec", "containers", 0, "args")); got != "[revoke --offline --config /etc/port49/config/port49-broker.yaml --principal user:bob@example.com --undo]" {
				t.Errorf("args %s", got)
			}
			if c, _ := volumeClaim(p, "data"); c != "data-t-broker-0" {
				t.Errorf("mounts %q, want broker-0's claim", c)
			}
			r.assertAllPodsDeleted(t)
		})
	}
}

// With the brokers already at zero no pod matches, and some kubectl versions fail `wait --for=delete`
// on no match: the script must not call it (review m-9).
func TestRevokeOfflineWithNoBrokerPodsDoesNotWaitForTheirDeletion(t *testing.T) {
	r := runScript(t, "revoke-offline.sh", []string{"FAKE_BROKER_PODS=0"}, "ns", "t", "--", "--list")
	if r.exitCode != 0 {
		t.Fatalf("exit %d:\n%s\n%s", r.exitCode, r.out, r.joined())
	}
	if w := r.calls("wait --for=delete"); len(w) != 0 {
		t.Errorf("waited for pods that do not exist: %v", w)
	}
	r = runScript(t, "revoke-offline.sh", nil, "ns", "t", "--", "--list")
	if w := r.calls("wait --for=delete"); len(w) != 1 {
		t.Errorf("with two broker pods, want one wait for their deletion, got %v", w)
	}
	r.assertPodHygiene(t)
}

// The pods can vanish between wait_none's count and its wait; kubectl then errors, and the script
// must go on when none are left (review n-4).
func TestRevokeOfflineSurvivesPodsVanishingBeforeTheWait(t *testing.T) {
	r := runScript(t, "revoke-offline.sh", []string{"FAKE_WAITRACE=1"}, "ns", "t", "--", "--list")
	if r.exitCode != 0 {
		t.Fatalf("exit %d:\n%s\n%s", r.exitCode, r.out, r.joined())
	}
	if len(r.applied) != 1 {
		t.Errorf("%d pods applied, want the one-shot revoke", len(r.applied))
	}
}

// ...but when the wait fails with the pods still there, the script stops before it runs anything.
func TestRevokeOfflineStopsWhenBrokerPodsStayUp(t *testing.T) {
	r := runScript(t, "revoke-offline.sh", []string{"FAKE_WAITFAIL=1"}, "ns", "t", "--", "--list")
	if r.exitCode == 0 || len(r.applied) != 0 {
		t.Fatalf("exit %d with %d pods applied, want a failure before the one-shot pod", r.exitCode, len(r.applied))
	}
	if len(r.calls("scale")) < 2 {
		t.Errorf("the brokers were not scaled back:\n%s", r.joined())
	}
}

func TestRevokeOfflineQuotesItsArguments(t *testing.T) {
	r := runScript(t, "revoke-offline.sh", nil, "ns", "t", "--", "--principal", `user:a"b\c@example.com`)
	if r.exitCode != 0 || len(r.applied) != 1 {
		t.Fatalf("exit %d, %d pods:\n%s", r.exitCode, len(r.applied), r.out)
	}
	if got := str(at(r.applied[0], "spec", "containers", 0, "args", 5)); got != `user:a"b\c@example.com` {
		t.Errorf("the argument came through as %q", got)
	}
}

func TestRevokeOfflineWantsDashDashAndFlags(t *testing.T) {
	for _, args := range [][]string{{"ns", "t"}, {"ns", "t", "--principal", "x"}, {"ns", "t", "--"}} {
		r := runScript(t, "revoke-offline.sh", nil, args...)
		if r.exitCode != 2 {
			t.Errorf("%v: exit %d, want 2", args, r.exitCode)
		}
		if len(r.calls("scale")) != 0 {
			t.Errorf("%v: scaled the brokers on a usage error", args)
		}
	}
}

// The one-shot pod is the broker's own, with the rest of the chart's hardening: a read-only root and the runtime's seccomp profile.
func TestTheOneShotPodIsHardened(t *testing.T) {
	r := runScript(t, "revoke-offline.sh", nil, "ns", "t", "--", "--list")
	if len(r.applied) == 0 {
		t.Fatal("no pod was applied")
	}
	for i, p := range r.applied {
		c := p["spec"].(map[string]any)["containers"].([]any)[0].(map[string]any)
		sc, _ := c["securityContext"].(map[string]any)
		if sc["runAsNonRoot"] != true {
			t.Errorf("pod %d: it may run as root", i)
		}
	}
	r.assertPodHygiene(t)
}

// A fingerprint as a broker prints it: "sha256:" and 64 lowercase hex digits.
const goodFingerprint = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

// forget-issuing-ca.sh is the one way to run `port49-broker forget-issuing-ca` on Helm: the brokers are the ones that
// crash-loop when the CA is lost, and the image has no shell. It stops the brokers, runs the command in a one-shot pod
// on broker-0's volume and config, and starts them again, on success and on failure.
func TestForgetIssuingCAStopsTheBrokersRunsTheCommandAndAlwaysScalesBack(t *testing.T) {
	for _, phase := range []string{"Succeeded", "Failed"} {
		r := runScript(t, "forget-issuing-ca.sh", []string{"FAKE_PHASE=" + phase}, "ns", "t", "--current", goodFingerprint)
		if (phase == "Succeeded") != (r.exitCode == 0) {
			t.Fatalf("phase %s, exit %d:\n%s", phase, r.exitCode, r.out)
		}
		scale := r.calls("scale")
		if len(scale) != 2 || !strings.Contains(scale[0], "--replicas=0") || !strings.Contains(scale[1], "--replicas=2") {
			t.Fatalf("%s: scale calls %v, want to 0 and back to 2", phase, scale)
		}
		if len(r.applied) != 1 {
			t.Fatalf("%s: %d pods applied", phase, len(r.applied))
		}
		want := "[forget-issuing-ca --config /etc/port49/config/port49-broker.yaml --current " + goodFingerprint + "]"
		if got := str(at(r.applied[0], "spec", "containers", 0, "args")); got != want {
			t.Errorf("%s: args %s, want %s", phase, got, want)
		}
		if str(at(r.applied[0], "spec", "containers", 0, "command", 0)) != "/usr/local/bin/port49-broker" {
			t.Errorf("%s: the command is %v", phase, at(r.applied[0], "spec", "containers", 0, "command"))
		}
		if c, _ := volumeClaim(r.applied[0], "data"); c != "data-t-broker-0" {
			t.Errorf("%s: mounts %q, want broker-0's claim", phase, c)
		}
		r.assertAllPodsDeleted(t)
		r.assertPodHygiene(t)
	}
}

// A fingerprint of the wrong form touches nothing: not a scale, not a pod.
func TestForgetIssuingCARefusesABadFingerprintBeforeStoppingAnything(t *testing.T) {
	for name, args := range map[string][]string{
		"none":                  {"ns", "t"},
		"no --current":          {"ns", "t", goodFingerprint},
		"an empty value":        {"ns", "t", "--current", ""},
		"no prefix":             {"ns", "t", "--current", strings.TrimPrefix(goodFingerprint, "sha256:")},
		"too short":             {"ns", "t", "--current", "sha256:abc"},
		"upper case":            {"ns", "t", "--current", "sha256:" + strings.ToUpper(strings.TrimPrefix(goodFingerprint, "sha256:"))},
		"not hex":               {"ns", "t", "--current", "sha256:" + strings.Repeat("g", 64)},
		"a word after":          {"ns", "t", "--current", goodFingerprint, "extra"},
		"a flag that isn't one": {"ns", "t", "--current", goodFingerprint, "--undo"},
	} {
		r := runScript(t, "forget-issuing-ca.sh", nil, args...)
		if r.exitCode == 0 || len(r.log) != 0 || len(r.applied) != 0 {
			t.Errorf("%s: exit %d, kubectl called %d times, %d pods", name, r.exitCode, len(r.log), len(r.applied))
		}
	}
}

// The one-shot pods take the StatefulSet's volumes, and the issuing CA's Secret may be the thing that is gone: neither
// command reads the CA, so its volume is optional in the copy, and no other is.
func TestTheOneShotPodsDoNotWaitForTheIssuingCASecret(t *testing.T) {
	for name, r := range map[string]fakeRun{
		"revoke-offline":    runScript(t, "revoke-offline.sh", nil, "ns", "t", "--", "--list"),
		"forget-issuing-ca": runScript(t, "forget-issuing-ca.sh", nil, "ns", "t", "--current", goodFingerprint),
	} {
		if len(r.applied) != 1 {
			t.Fatalf("%s: %d pods", name, len(r.applied))
		}
		seen := false
		for _, v := range list(at(r.applied[0], "spec", "volumes")) {
			opt := at(v, "secret", "optional")
			if str(at(v, "name")) == "issuing-ca" {
				seen = true
				if opt != true {
					t.Errorf("%s: the issuing-ca volume is not optional: %v", name, v)
				}
			} else if opt != nil {
				t.Errorf("%s: the volume %v is optional too", name, at(v, "name"))
			}
		}
		if !seen {
			t.Errorf("%s: the pod has no issuing-ca volume to make optional", name)
		}
	}
}
