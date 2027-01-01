package port49d

import (
	"io"
	"net"
	"net/http"
	"regexp"
	"strconv"
	"testing"
	"time"
)

// refusedOn is port49_connections_refused_total{listener="metrics"}
// of the daemon at addr, summed over reasons, read from an address of its own.
func refusedOn(t *testing.T, addr string) float64 {
	t.Helper()
	resp, err := http.Get("http://" + addr + "/metrics")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	var sum float64
	found := false
	for _, m := range regexp.MustCompile(`(?m)^port49_connections_refused_total\{listener="metrics",reason="\w+"\} (\S+)$`).
		FindAllSubmatch(body, -1) {
		v, err := strconv.ParseFloat(string(m[1]), 64)
		if err != nil {
			t.Fatal(err)
		}
		sum += v
		found = true
	}
	if !found {
		t.Fatalf("/metrics at %s has no port49_connections_refused_total for the metrics port", addr)
	}
	return sum
}

// holdSilent opens n connections to addr from the loopback address from and
// sends nothing; the test closes them.
func holdSilent(t *testing.T, addr, from string, n int) {
	t.Helper()
	for i := 0; i < n; i++ {
		d := net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP(from)}, Timeout: 5 * time.Second}
		c, err := d.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
	}
}

// healthzFrom is the status of GET /healthz at addr, sent from the loopback
// address from, over a connection of its own.
func healthzFrom(t *testing.T, addr, from string) int {
	t.Helper()
	c := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{DisableKeepAlives: true,
		DialContext: (&net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP(from)}}).DialContext}}
	resp, err := c.Get("http://" + addr + "/healthz")
	if err != nil {
		t.Fatalf("/healthz from %s: %v", from, err)
	}
	resp.Body.Close()
	return resp.StatusCode
}

// waitRefused polls the counter until it reaches want: the accept loop is
// asynchronous, and the counter is what says it has seen the connections.
func waitRefused(t *testing.T, addr string, want float64) {
	t.Helper()
	end := time.Now().Add(30 * time.Second)
	for {
		got := refusedOn(t, addr)
		if got >= want {
			return
		}
		if time.Now().After(end) {
			t.Fatalf("the metrics port refused %v connections, want at least %v", got, want)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// One address holds the metrics port with silent connections: the daemon
// keeps 16 of them, closes the rest, and answers /healthz to another address
// meanwhile, and devices go on being answered.
func TestPort49dMetricsPortHoldsAnAddressToItsShare(t *testing.T) {
	var out syncBuffer
	e := stderr
	t.Cleanup(func() { stderr = e })
	stderr = &out
	cfgPath, _ := policyOnlyRun(t)
	tacacs := startSplitDaemon(t, cfgPath, &out, 1)
	ms := regexp.MustCompile(`port49d: metrics on (127\.0\.0\.1:\d+)`).FindStringSubmatch(out.String())
	if ms == nil {
		t.Fatalf("no metrics line:\n%s", out.String())
	}
	holdSilent(t, ms[1], "127.0.0.9", 300)
	waitRefused(t, ms[1], 300-16)
	if got := healthzFrom(t, ms[1], "127.0.0.1"); got != 200 {
		t.Fatalf("/healthz = %d while one address held the port", got)
	}
	if !answeredFrom(t, tacacs, leaf1Addr) {
		t.Fatal("a device was not answered while one address held the metrics port")
	}
}

// The broker's own metrics port holds the same limits.
func TestBrokerMetricsPortHoldsAnAddressToItsShare(t *testing.T) {
	var out syncBuffer
	e := stderr
	t.Cleanup(func() { stderr = e })
	stderr = &out
	f := splitFleet(t)
	metrics, _ := startBrokerNoWait(t, f.broker, &out, 1)
	holdSilent(t, metrics, "127.0.0.9", 300)
	waitRefused(t, metrics, 300-16)
	if got := healthzFrom(t, metrics, "127.0.0.1"); got != 200 {
		t.Fatalf("/healthz = %d while one address held the port", got)
	}
}
