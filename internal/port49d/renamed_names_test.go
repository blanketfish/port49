package port49d

import (
	"bytes"
	"strings"
	"testing"
)

// An old key command or flag of port49d says its new name, in one line, and makes nothing.
func TestAnOldKeyCommandOrFlagSaysTheNewOne(t *testing.T) {
	for _, c := range []struct {
		args []string
		want string
	}{
		{[]string{"sealing"}, "port49d key: `sealing` is now called `encryption`"},
		{[]string{"device", "--device-group", "x", "leafs-v1"}, "`--device-group` is now called `--group`"},
		{[]string{"device", "--device-owner", "x", "leafs-v1"}, "`--device-owner` is now called `--owner`"},
		{[]string{"encryption", "--daemon-user", "x"}, "port49d key encryption: `--daemon-user` is now called `--port49d-user`"},
	} {
		var out, errw bytes.Buffer
		if code := keyCmd(c.args, &out, &errw); code != 2 || !strings.Contains(errw.String(), c.want) {
			t.Errorf("%v: exit %d, printed %q, want %q", c.args, code, errw.String(), c.want)
		}
	}
}

// An old command word of a program says its new name and starts nothing.
func TestAnOldCommandWordSaysTheNewOne(t *testing.T) {
	for _, c := range []struct{ bin, word, want string }{
		{"port49d", "keys-diagnose", "port49d: `keys-diagnose` is now called `key diagnose`. Run port49d --help to see the commands\n"},
		{"port49-broker", "init-issuer", "port49-broker: `init-issuer` is now called `init-issuing-ca`. Run port49-broker --help to see the commands\n"},
		{"port49-broker", "rotate-issuer", "port49-broker: `rotate-issuer` is now called `rotate-issuing-ca`. Run port49-broker --help to see the commands\n"},
		{"port49-broker", "forget-issuer", "port49-broker: `forget-issuer` is now called `forget-issuing-ca`. Run port49-broker --help to see the commands\n"},
	} {
		var b bytes.Buffer
		if code := unexpectedWord(c.bin, c.word, nil, &b); code != 2 || b.String() != c.want {
			t.Errorf("%s %s: exit %d, printed %q", c.bin, c.word, code, b.String())
		}
	}
}
