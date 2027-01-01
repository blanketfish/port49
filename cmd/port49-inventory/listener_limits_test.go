package main

import (
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"os"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/blanketfish/port49/internal/testpki"
)

// holdSilent opens n connections to addr from the loopback address from and
// sends nothing; the test closes them.
func holdSilent(t *testing.T, addr, from string, n int) {
	t.Helper()
	for i := 0; i < n; i++ {
		d := net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP(from)}, Timeout: 5 * time.Second}
		c, err := d.Dial("tcp", addr)
		if errors.Is(err, syscall.ECONNRESET) {
			continue // closed for its address's share before the dial returned
		}
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
	}
}

// refused is the sum of port49_connections_refused_total for one
// listener, read from the metrics port.
func refused(t *testing.T, metrics, listener string) float64 {
	t.Helper()
	_, body := get(t, http.DefaultClient, "http://"+metrics+"/metrics")
	re := regexp.MustCompile(`(?m)^port49_connections_refused_total\{listener="` + listener + `",reason="\w+"\} (\S+)$`)
	var sum float64
	for _, m := range re.FindAllStringSubmatch(body, -1) {
		v, err := strconv.ParseFloat(m[1], 64)
		if err != nil {
			t.Fatal(err)
		}
		sum += v
	}
	return sum
}

func waitRefused(t *testing.T, metrics, listener string, want float64) {
	t.Helper()
	end := time.Now().Add(30 * time.Second)
	for refused(t, metrics, listener) < want {
		if time.Now().After(end) {
			t.Fatalf("%s refused %v connections, want at least %v", listener, refused(t, metrics, listener), want)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// One address holds the metrics port with silent connections: it keeps 16,
// closes the rest, and /readyz and /healthz are answered to another address.
func TestTheMetricsPortHoldsAnAddressToItsShare(t *testing.T) {
	f := newFixture(t, 0o600)
	var out syncBuffer
	_, metrics, _ := start(t, f, &out, make(chan os.Signal, 1))
	waitFor(t, &out, "port49-inventory: sync (startup): published bundle 1 ")
	holdSilent(t, metrics, "127.0.0.9", 300)
	waitRefused(t, metrics, "metrics", 300-16)
	for _, p := range []string{"/healthz", "/readyz"} {
		if code, _ := get(t, http.DefaultClient, "http://"+metrics+p); code != 200 {
			t.Fatalf("%s %d while one address held the port", p, code)
		}
	}
}

// One address holds the API with silent connections: it keeps 64 of the 512
// places, the rest are closed, and a caller from another address is served.
func TestOneAddressCannotHoldTheInventoryAPI(t *testing.T) {
	f := newFixture(t, 0o600)
	var out syncBuffer
	api, metrics, _ := start(t, f, &out, make(chan os.Signal, 1))
	waitFor(t, &out, "port49-inventory: sync (startup): published bundle 1 ")
	holdSilent(t, api, "127.0.0.9", maxConns+8)
	waitRefused(t, metrics, "inventory_api", float64(maxConns+8-maxConnsPerAddr))
	reader := f.client(t, testpki.InvDaemonCert, testpki.InvDaemonKey)
	if code, body := get(t, reader, "https://"+api+"/v1/bundle/version"); code != 200 || !strings.Contains(body, `"sequence":1`) {
		t.Fatalf("another address was not served while one held the API: %d %s", code, body)
	}
}

// The same for the webhook listener: 16 of its 64 places per address.
func TestOneAddressCannotHoldTheWebhookListener(t *testing.T) {
	f, _ := hookFixture(t, "127.0.0.1:0", time.Hour, time.Hour)
	var out syncBuffer
	addr, metrics := startHooked(t, f, &out, make(chan os.Signal, 1))
	holdSilent(t, addr, "127.0.0.9", maxWebhookConns+8)
	waitRefused(t, metrics, "inventory_webhook", float64(maxWebhookConns+8-maxWebhookConnsPerAddr))
	c := f.client(t, testpki.InvBrokerCert, testpki.InvBrokerKey)
	if code := postHook(t, c, addr, ""); code != http.StatusAccepted {
		t.Fatalf("a delivery from another address was not taken while one held the listener: %d", code)
	}
}

// A source of truth with many workers, or a proxy, delivers from one address:
// 48 deliveries at once, each on a connection of its own, are all taken.
func TestManyWorkersDeliverFromOneAddress(t *testing.T) {
	if maxWebhookConns != 256 || maxWebhookConnsPerAddr != 64 {
		t.Fatalf("the webhook listener holds %d in all and %d per address, want 256 and 64", maxWebhookConns, maxWebhookConnsPerAddr)
	}
	f, _ := hookFixture(t, "127.0.0.1:0", time.Hour, time.Hour)
	var out syncBuffer
	addr, _ := startHooked(t, f, &out, make(chan os.Signal, 1))
	var conns []*tls.Conn
	for i := 0; i < 48; i++ {
		c, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", addr, &tls.Config{InsecureSkipVerify: true})
		if err != nil {
			t.Fatalf("worker %d of 48 from one address was refused: %v", i+1, err)
		}
		conns = append(conns, c)
	}
	for _, c := range conns {
		c.Close()
	}
}
