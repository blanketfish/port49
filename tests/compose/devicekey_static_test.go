package compose

import (
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/blanketfish/port49/internal/docblocks"
)

// keyRotationPage is the page whose Containers tab makes a new device key and saves a copy of it.
const keyRotationPage = "../../docs/site/operate/keys/device-key.md"

// keysFromLogsPage has the way to see who still has the old key without the broker.
const keysFromLogsPage = "../../docs/site/agents/operate.md"

// The saved copy of the new device key, as the page's command names it, relative to deploy/compose.
const savedDeviceKey = "local/tacacs_v2.tar"

// newDeviceKeyCommands are the shell commands of the Containers tab under "Make the new key" on the key
// rotation page, in the page's order and as written there: the one that makes the key in the volume, then
// the one that saves a copy of it.
func newDeviceKeyCommands(t *testing.T) (makeKey, saveKey string) {
	t.Helper()
	b, err := os.ReadFile(keyRotationPage)
	if err != nil {
		t.Fatal(err)
	}
	for _, tab := range strings.Split(string(b), `=== "`)[1:] {
		if !strings.HasPrefix(tab, `Containers"`) || !strings.Contains(tab, "key device ") {
			continue
		}
		var blocks []string
		for _, b := range docblocks.Lang(tab, "sh") {
			var lines []string
			for _, l := range strings.Split(strings.TrimRight(b.Body, " \n"), "\n") {
				lines = append(lines, strings.TrimSpace(l))
			}
			blocks = append(blocks, strings.Join(lines, "\n"))
		}
		if len(blocks) != 2 {
			t.Fatalf("%s: the Containers tab that makes a TACACS+ key has %d shell blocks, want 2: one that makes "+
				"the key and one that saves a copy of it off the stack, as the systemd and Helm tabs offer",
				keyRotationPage, len(blocks))
		}
		return blocks[0], blocks[1]
	}
	t.Fatalf("%s: no Containers tab runs `port49d key device`", keyRotationPage)
	return "", ""
}

// The Containers tab saves the new device key into deploy/compose/local, which git and the image build
// ignore, in a file only its owner can read, and through no command that would show the key.
func TestTheKeyRotationPageSavesTheNewDeviceKeyInLocal(t *testing.T) {
	makeKey, saveKey := newDeviceKeyCommands(t)
	if !strings.Contains(makeKey, "key device tacacs_v2 ") {
		t.Errorf("the first command no longer makes tacacs_v2: %q", makeKey)
	}
	want := "(umask 077; docker compose cp port49d:/etc/port49/keys/tacacs_v2 - > " + savedDeviceKey + ")"
	if saveKey != want {
		t.Errorf("the command that saves the key is\n  %s\nwant\n  %s\nThe umask makes the copy readable by "+
			"its owner alone, and the redirect keeps the key off the terminal.", saveKey, want)
	}
	if exec.Command("git", "-C", "../../deploy/compose", "check-ignore", "-q", "--no-index", savedDeviceKey).Run() != nil {
		t.Errorf("git does not ignore deploy/compose/%s: `git add .` would take the key", savedDeviceKey)
	}
}
