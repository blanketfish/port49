//go:build compose

package compose

import (
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/blanketfish/port49/tests/shapes/shapetest"
)

// A broker.state_dir volume filled by hand and owned by root (spec decision
// 63): the broker's owner check passes it, since root's is kept, and the
// broker's user 65532 cannot write it. The broker refuses to start, and its
// log names the chown that fixes it, instead of failing at its first write
// after etcd was reached.
func TestComposeBrokerRefusesARootOwnedStateVolume(t *testing.T) {
	s := newStack(t)
	s.run("build")
	// Create the stack's containers and volumes without starting them, then
	// hand the broker's volume to root, mode 0755: the shape of a volume a
	// restore or a `docker run` as root leaves.
	s.run("up", "--no-start")
	out, err := exec.Command("docker", "run", "--rm", "-v", project+"_broker-state:/s", "--entrypoint", "sh",
		"port49-setup:dev", "-c", "rm -rf /s/* /s/.[!.]* ; chown 0:0 /s && chmod 0755 /s").CombinedOutput()
	if err != nil {
		t.Fatalf("making the volume root-owned: %v\n%s", err, out)
	}
	s.run("up", "-d")

	const dir = "/var/lib/port49-broker"
	var logs string
	shapetest.WaitFor(t, "the broker's refusal in its log", 2*time.Minute, func() bool {
		logs, _ = s.try("logs", "--no-color", "port49-broker")
		return strings.Contains(logs, "cannot be written by this process")
	})
	logs = shapetest.Filtered("../..", logs)
	for _, want := range []string{
		"broker.state_dir " + dir + " cannot be written by this process (uid 65532)",
		"as root, run chown 65532:65532 " + dir + " and chmod 0700 " + dir,
	} {
		if !strings.Contains(logs, want) {
			t.Errorf("the broker's log lacks %q:\n%s", want, logs)
		}
	}
	// The broker exits 1 (compose restarts it, so a poll sees the exit code
	// of the last run while it waits to start again).
	shapetest.WaitFor(t, "the broker's exit code is 1", time.Minute, func() bool {
		id := strings.TrimSpace(s.run("ps", "-aq", "port49-broker"))
		if id == "" {
			return false
		}
		out, err := exec.Command("docker", "inspect", "-f", "{{.State.ExitCode}}", id).CombinedOutput()
		return err == nil && strings.TrimSpace(string(out)) == "1"
	})
}
