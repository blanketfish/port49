package port49d

import (
	"bytes"
	"fmt"
	"os"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"testing"

	"github.com/blanketfish/port49/internal/broker"
	"github.com/blanketfish/port49/internal/config"
	"github.com/blanketfish/port49/internal/daemon/connlimit"
	"github.com/blanketfish/port49/internal/daemon/server"
)

func TestConnectionCap(t *testing.T) {
	for _, c := range []struct {
		set    int
		nofile uint64
		want   int
	}{
		{0, 1 << 20, 984726},
		{0, 1024, 480},
		{0, 1 << 40, 1 << 20}, // effectively unlimited: bounded
		{5000, 1 << 20, 5000},
	} {
		if got := budgetFor(c.set, c.nofile); got.Cap != c.want || got.Lowered != "" {
			t.Errorf("%+v: %d, %q", c, got.Cap, got.Lowered)
		}
	}
}

// v0.1.0 started whenever the value left 256 of the open-file limit, and kept
// it. So does this port49d, for every such value, with 1024 open files and
// with 65536: the pool for unlisted addresses and the listeners' shares take
// what is left.
func TestEveryValueV010KeptIsKept(t *testing.T) {
	for _, c := range []struct {
		set    int
		nofile uint64
	}{{64, 1024}, {512, 1024}, {768, 1024}, {2048, 4096}, {8192, 8448}, {8192, 10240}, {60235, 65536},
		{60236, 65536}, {62000, 65536}, {65280, 65536}, {1500, 2048}} {
		b := budgetFor(c.set, c.nofile)
		if b.Cap != c.set || b.Lowered != "" {
			t.Errorf("max_connections %d with %d open files was %d, %q: v0.1.0 kept it", c.set, c.nofile, b.Cap, b.Lowered)
		}
		if b.Pool < 8 || b.Cap+b.Pool > int(c.nofile)-256+8 {
			t.Errorf("max_connections %d, %d open files: the pool of %d leaves %d of the limit", c.set, c.nofile, b.Pool, int(c.nofile)-b.Cap-b.Pool)
		}
	}
}

// A value v0.1.0 refused (it left fewer than 256) is taken down to what fits
// and explained, and check-config warns. Nothing stops the start.
func TestAValueV010RefusedIsTakenDown(t *testing.T) {
	for _, c := range []struct {
		set    int
		nofile uint64
	}{{1000, 1024}, {65281, 65536}, {8192, 8192}, {64, 300}} {
		b := budgetFor(c.set, c.nofile)
		if b.Cap < 1 || b.Cap > c.set || (b.Cap == c.set && c.set != 64) {
			t.Errorf("%+v: the cap used is %d", c, b.Cap)
		}
		for _, want := range []string{"limits.max_connections " + strconv.Itoa(c.set), "uses " + strconv.Itoa(b.Cap),
			"LimitNOFILE=", strconv.FormatUint(c.nofile, 10)} {
			if !strings.Contains(b.Lowered, want) {
				t.Errorf("%+v: the line lacks %q: %q", c, want, b.Lowered)
			}
		}
	}
}

// What the cap, its pool and the two listeners can hold at once leaves the
// spool, the store and the logs their descriptors, at 1024 open files and at
// 2048 as at 65536. The broker's API never gets fewer than 256.
func TestTheCapAndTheListenersFitTheOpenFileLimit(t *testing.T) {
	for _, nofile := range []uint64{1024, 2048, 4096, 8192, 65536, 524288, 1 << 20} {
		b := budgetFor(0, nofile)
		held := uint64(b.Cap + b.Pool + b.Broker + b.Metrics)
		if nofile-held < 192 {
			t.Errorf("open-file limit %d: the cap %d, pool %d, broker %d and metrics %d hold %d, leaving %d", nofile, b.Cap, b.Pool, b.Broker, b.Metrics, held, nofile-held)
		}
		if b.Broker < 256 || b.Metrics < 64 {
			t.Errorf("open-file limit %d: broker %d, metrics %d", nofile, b.Broker, b.Metrics)
		}
		if (b.Broker < broker.MaxConns || b.Metrics < connlimit.Metrics.Total || b.Pool < server.StrangerSlots(b.Cap)) && b.Shares == "" {
			t.Errorf("open-file limit %d: a share was cut and no line says so", nofile)
		}
		if nofile >= 65536 && (b.Shares != "" || b.Broker != broker.MaxConns) {
			t.Errorf("open-file limit %d: shares cut: %q", nofile, b.Shares)
		}
	}
	b := budgetFor(0, 1024)
	if b.Broker != 256 || b.Metrics != 64 || b.Cap+b.Pool != 512 {
		t.Errorf("at 1024: broker %d metrics %d cap %d pool %d, want 256, 64 and 512 for devices and pool", b.Broker, b.Metrics, b.Cap, b.Pool)
	}
}

// port49d's start sizes the cap, says it, and publishes it: the wiring the
// server tests cannot see (pre-flight I11).
func TestTheStartSaysAndPublishesTheCap(t *testing.T) {
	var out syncBuffer
	e := stderr
	t.Cleanup(func() { stderr = e })
	stderr = &out
	cfgPath, _ := policyOnlyRun(t)
	f, err := os.OpenFile(cfgPath, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	_, err = f.WriteString("limits: {max_connections: 64}\n")
	f.Close()
	if err != nil {
		t.Fatal(err)
	}
	startSplitDaemon(t, cfgPath, &out, 1)
	waitFor(t, &out, "at most 64 TACACS+ connections from devices in the inventory at once")
	ms := regexp.MustCompile(`port49d: metrics on (127\.0\.0\.1:\d+)`).FindStringSubmatch(out.String())
	if ms == nil {
		t.Fatalf("no metrics line:\n%s", out.String())
	}
	if got := scrapeGauge(t, ms[1], "port49_connections_max"); got != 64 {
		t.Fatalf("port49_connections_max = %v", got)
	}
}

// When the open-file limit cannot be read the cap is sized from the 4096
// default, and the start line says so rather than naming a limit of 0.
func TestTheCapSourceSaysAnUnreadableLimit(t *testing.T) {
	if got := capSource(0, 0); !strings.Contains(got, "could not be read") || !strings.Contains(got, "4096") ||
		strings.Contains(got, "limit 0") {
		t.Fatalf("%q", got)
	}
	if got := capSource(0, 1<<20); !strings.Contains(got, "open-file limit 1048576") {
		t.Fatalf("%q", got)
	}
	if got := capSource(64, 0); got != "limits.max_connections" {
		t.Fatalf("%q", got)
	}
}

// lowerOpenFiles sets the open-file limit of this process to n until the test
// ends.
func lowerOpenFiles(t *testing.T, n uint64) {
	t.Helper()
	var was syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_NOFILE, &was); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Setrlimit(syscall.RLIMIT_NOFILE, &syscall.Rlimit{Cur: n, Max: was.Max}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = syscall.Setrlimit(syscall.RLIMIT_NOFILE, &was) })
}

// withMaxConnections appends limits.max_connections: n to the config at path.
func withMaxConnections(t *testing.T, path string, n int) {
	t.Helper()
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := fmt.Fprintf(f, "limits: {max_connections: %d}\n", n); err != nil {
		t.Fatal(err)
	}
}

// 1500 with 2048 open files started v0.1.0, and starts now with 1500: the
// pool and the listeners take what is left, and the start says what it took.
func TestAPort49dThatStartedBeforeStillStarts(t *testing.T) {
	lowerOpenFiles(t, 2048)
	var out syncBuffer
	e := stderr
	t.Cleanup(func() { stderr = e })
	stderr = &out
	cfgPath, _ := policyOnlyRun(t)
	withMaxConnections(t, cfgPath, 1500)
	tacacs := startSplitDaemon(t, cfgPath, &out, 1)
	waitFor(t, &out, "at most 1500 TACACS+ connections from devices in the inventory at once")
	waitFor(t, &out, "leaves room for")
	if strings.Contains(out.String(), "port49d uses") {
		t.Fatalf("the start took the value down:\n%s", &out)
	}
	if !answeredFrom(t, tacacs, leaf1Addr) {
		t.Fatal("a device was not answered")
	}
	ms := regexp.MustCompile(`port49d: metrics on (127\.0\.0\.1:\d+)`).FindStringSubmatch(out.String())
	if got := scrapeGauge(t, ms[1], "port49_connections_max"); got != 1500 {
		t.Fatalf("port49_connections_max = %v, want 1500", got)
	}
}

// A value v0.1.0 refused starts too, taken down, with the line.
func TestAPort49dWithAValueV010RefusedStartsTakenDown(t *testing.T) {
	lowerOpenFiles(t, 2048)
	var out syncBuffer
	e := stderr
	t.Cleanup(func() { stderr = e })
	stderr = &out
	cfgPath, _ := policyOnlyRun(t)
	withMaxConnections(t, cfgPath, 2000)
	tacacs := startSplitDaemon(t, cfgPath, &out, 1)
	want := budgetFor(2000, 2048).Cap
	waitFor(t, &out, "limits.max_connections 2000 needs an open-file limit of 2256")
	waitFor(t, &out, fmt.Sprintf("port49d uses %d.", want))
	if !answeredFrom(t, tacacs, leaf1Addr) {
		t.Fatal("a device was not answered")
	}
}

// check-config warns of a value that would be taken down under the shipped
// unit's limit, and gives no refusal.
func TestCheckConfigWarnsOfACapThatNoLongerFits(t *testing.T) {
	cfgPath, _ := policyOnlyRun(t)
	withMaxConnections(t, cfgPath, 65400)
	var out bytes.Buffer
	if n := checkConfig(cfgPath, config.RoleDaemon, &out); n != 0 {
		t.Fatalf("%d refusals:\n%s", n, &out)
	}
	if !strings.Contains(out.String(), "check-config: warning: limits.max_connections 65400 needs an open-file limit of") ||
		!strings.Contains(out.String(), "the shipped unit gives 65536") || !strings.Contains(out.String(), "LimitNOFILE=") {
		t.Fatalf("no warning:\n%s", &out)
	}
}

// A value that fits gets no warning.
func TestCheckConfigSaysNothingOfACapThatFits(t *testing.T) {
	cfgPath, _ := policyOnlyRun(t)
	withMaxConnections(t, cfgPath, 62000) // v0.1.0 kept it
	var out bytes.Buffer
	checkConfig(cfgPath, config.RoleDaemon, &out)
	if strings.Contains(out.String(), "max_connections") {
		t.Fatalf("a warning for a value that fits:\n%s", &out)
	}
}

// An explicit value that v0.1.0 kept still leaves the spool, the store and the
// logs their descriptors when everything is full, up to the values where v0.1.0
// itself left only its 256.
func TestAnExplicitValueLeavesTheRestItsDescriptors(t *testing.T) {
	for _, set := range []int{1000, 30000, 59512, 60236, 61200, 62000, 63000, 64000, 64992} {
		b := budgetFor(set, 65536)
		if b.Cap != set {
			t.Fatalf("max_connections %d: cap %d", set, b.Cap)
		}
		if left := 65536 - (b.Cap + b.Pool + b.Broker + b.Metrics); left < restFDs {
			t.Errorf("max_connections %d: cap %d, pool %d, broker %d and metrics %d leave %d, want at least %d", set, b.Cap, b.Pool, b.Broker, b.Metrics, left, restFDs)
		}
	}
}
