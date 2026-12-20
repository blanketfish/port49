//go:build kind

package kind

import (
	"context"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/blanketfish/port49/internal/tacacs/wire"
	"github.com/blanketfish/port49/tests/kind/kindtest"
)

// Cells 11 and 12: stopping every port49d the way the break-glass page of the troubleshooting guide says, with its commands, without
// and then with the chart's autoscaler. The page's two blocks are run as they stand, under a shim that is kubectl for this cluster.
// What the cell shows: the pods stay away for a minute; what a client's connection to port 49 does on every worker meanwhile
// (logged, never judged: it depends on the cluster's proxy and load balancer, and only an answer fails the cell); and, after the
// page's start block, a login passes again.
const stopHold = time.Minute

func (s *smoke) cellStopPort49d(t *testing.T)            { s.stopPort49d(t, false) }
func (s *smoke) cellStopPort49dAutoscaling(t *testing.T) { s.stopPort49d(t, true) }

func (s *smoke) stopPort49d(t *testing.T, autoscaling bool) {
	page := readFile(t, filepath.Join(s.root, "docs", "site", "operate", "troubleshooting", "index.md"))
	blocks := stopTabBlocks(page, release)
	if len(blocks) != 2 {
		t.Fatalf("the page's Kubernetes tab has %d blocks of commands, want 2", len(blocks))
	}
	sel := "app.kubernetes.io/name=port49,app.kubernetes.io/instance=" + release + ",app.kubernetes.io/component=port49d"
	pods := func() string {
		t.Helper()
		return strings.TrimSpace(s.c.Kubectl("-n", ns, "get", "pods", "-l", sel, "-o", "name"))
	}
	specReplicas := func() string {
		t.Helper()
		return strings.TrimSpace(s.c.Kubectl("-n", ns, "get", "statefulset/"+release+"-port49d", "-o", "jsonpath={.spec.replicas}"))
	}
	if autoscaling {
		s.helmRun("upgrade", release, s.chart, "--reuse-values", "--set", "autoscaling.enabled=true")
		defer s.helmRun("upgrade", release, s.chart, "--reuse-values", "--set", "autoscaling.enabled=false")
		s.c.Kubectl("-n", ns, "get", "hpa/"+release+"-port49d")
		// The chart sets no replicas with the autoscaler on, so the StatefulSet may sit at the default for a moment: make it two.
		s.c.Kubectl("-n", ns, "scale", "statefulset/"+release+"-port49d", "--replicas=2")
	}
	for _, p := range []string{"t-port49d-0", "t-port49d-1"} {
		s.c.WaitReady(ns, p, 4*time.Minute)
	}

	// The page's stop block: its first line is the number to write down.
	out := s.runPageBlock(t, blocks[0])
	noted, err := strconv.Atoi(strings.TrimSpace(strings.SplitN(out, "\n", 2)[0]))
	if err != nil || noted < 1 {
		t.Fatalf("the page's first command printed %q, want the number of replicas: %s", strings.SplitN(out, "\n", 2)[0], kindtest.Filter(out))
	}
	if left := pods(); left != "" {
		t.Fatalf("the page's wait returned with pods left: %s", left)
	}

	// The pods stay away for a minute, and with the autoscaler on it does not put them back.
	targets := s.workerTargets(t)
	var dialed bool
	for end := time.Now().Add(stopHold); time.Now().Before(end); time.Sleep(5 * time.Second) {
		if left := pods(); left != "" {
			t.Fatalf("pods came back while port49d was stopped (autoscaling %v): %s", autoscaling, left)
		}
		if r := specReplicas(); r != "0" {
			t.Fatalf("the StatefulSet's replicas are %q while port49d is stopped (autoscaling %v), want 0", r, autoscaling)
		}
		if !dialed { // once, early: a refusal or a timeout is the same at any time of the minute
			dialed = true
			for _, addr := range targets {
				what, took, answered := dialOutcome(addr, 15*time.Second)
				t.Logf("port 49 (NodePort) on %s with no port49d pod: %s after %v (autoscaling %v)", addr, what, took, autoscaling)
				if answered {
					t.Fatalf("port 49 answered on %s with every port49d stopped", addr)
				}
			}
		}
	}
	if autoscaling {
		t.Logf("the autoscaler: %s", strings.TrimSpace(s.c.Kubectl("-n", ns, "get", "hpa/"+release+"-port49d",
			"-o", `jsonpath={range .status.conditions[*]}{.type}={.status}({.reason}) {end}`)))
	}

	// The page's start block, with the number it printed, then a login.
	began := time.Now()
	s.runPageBlock(t, strings.ReplaceAll(blocks[1], "<replicas>", strconv.Itoa(noted)))
	for _, p := range []string{"t-port49d-0", "t-port49d-1"}[:min(noted, 2)] {
		s.c.WaitReady(ns, p, 4*time.Minute)
	}
	dev := s.device("t-port49d-0")
	if st := dev.Login("alice", s.mint(s.forward("pod/t-broker-0", 8443))()); st != wire.AuthenStatusPass {
		t.Fatalf("a login after the page's start block: status %d", st)
	}
	t.Logf("port 49 answered a login %v after the start block began (autoscaling %v)", time.Since(began).Round(time.Second), autoscaling)
}

// workerTargets are the NodePort addresses of the workers: with the chart's externalTrafficPolicy Local, the address a device dials.
func (s *smoke) workerTargets(t *testing.T) []string {
	t.Helper()
	port := strings.TrimSpace(s.c.Kubectl("-n", ns, "get", "svc", release+"-port49d", "-o", "jsonpath={.spec.ports[0].nodePort}"))
	ips := strings.Fields(s.c.Kubectl("get", "nodes", "-l", "!node-role.kubernetes.io/control-plane",
		"-o", `jsonpath={.items[*].status.addresses[?(@.type=="InternalIP")].address}`))
	if len(ips) == 0 {
		t.Fatal("no worker node address")
	}
	var out []string
	for _, ip := range ips {
		out = append(out, net.JoinHostPort(ip, port))
	}
	return out
}

// runPageBlock runs one block of the page's commands, from the repository root, with a kubectl for this cluster first on the path,
// and gives what it printed.
func (s *smoke) runPageBlock(t *testing.T, block string) string {
	t.Helper()
	bin := t.TempDir()
	shim := "#!/bin/sh\nexec '" + kindtest.Bin(t, "KUBECTL_BIN") + "' --kubeconfig '" + s.c.Kubeconfig + "' --context '" + s.c.Context() + "' \"$@\"\n"
	if err := os.WriteFile(filepath.Join(bin, "kubectl"), []byte(shim), 0o700); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, "sh", "-ec", block)
	cmd.Dir, cmd.WaitDelay = s.root, 10*time.Second
	cmd.Env = append(os.Environ(), "HOME="+t.TempDir(), "PATH="+bin+":"+os.Getenv("PATH"))
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("the page's commands: %v\n%s\n%s", err, block, kindtest.Filter(string(out)))
	}
	return string(out)
}
