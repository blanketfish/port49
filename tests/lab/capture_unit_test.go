//go:build lab

package lab

import "testing"

func TestTcpdumpCommand(t *testing.T) {
	for big, want := range map[bool]string{
		false: "echo $$ > '/c/x.pid'; exec tcpdump --immediate-mode -i any -U -n -s 0 -w '/c/x' 'tcp port 49'",
		true:  "echo $$ > '/c/x.pid'; exec tcpdump --immediate-mode -i any -U -n -s 65600 -B 65536 -w '/c/x' 'tcp port 49'",
	} {
		if got := tcpdumpCommand("/c/x.pid", "/c/x", "tcp port 49", big); got != want {
			t.Errorf("big %v:\n%s\nwant\n%s", big, got, want)
		}
	}
}

func TestDroppedPackets(t *testing.T) {
	const head = "tcpdump: listening on any\n15261 packets captured\n15300 packets received by filter\n"
	for _, c := range []struct {
		stderr string
		n      int
		said   bool
	}{
		{head + "39 packets dropped by kernel\n", 39, true},
		{head + "1 packet dropped by kernel\n", 1, true},
		{head + "0 packets dropped by kernel\n", 0, true},
		{head, 0, false},
		{"", 0, false},
	} {
		if n, said := droppedPackets(c.stderr); n != c.n || said != c.said {
			t.Errorf("%q: %d, %v", c.stderr, n, said)
		}
	}
}
