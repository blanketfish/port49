package lab

import (
	"crypto/rand"
	"errors"
	"fmt"
	"os/exec"
	"strings"
)

// l98HashPlaceholder stands in the committed EOS startup file for the enable password's crypt hash. The harness makes the
// real line when it stages the file, so no hash is ever committed.
const l98HashPlaceholder = "<ENABLE_HASH>"

const l98SaltChars = "./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"

// l98StageEOSStartup returns the startup file with the placeholder replaced by the SHA-512 crypt of password under a random
// 16-character salt made now. The hash is made by openssl, with the password on its standard input.
func l98StageEOSStartup(committed []byte, password string) ([]byte, error) {
	line := "enable password sha512 " + l98HashPlaceholder
	if strings.Count(string(committed), line) != 1 {
		return nil, errors.New("the committed startup file does not hold the enable-password placeholder exactly once")
	}
	buf := make([]byte, 16)
	if _, err := rand.Read(buf); err != nil {
		return nil, err
	}
	salt := make([]byte, 16)
	for i, b := range buf {
		salt[i] = l98SaltChars[int(b)%len(l98SaltChars)]
	}
	cmd := exec.Command("openssl", "passwd", "-6", "-salt", string(salt), "-stdin")
	cmd.Stdin = strings.NewReader(password)
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("openssl passwd: %w", err)
	}
	hash := strings.TrimSpace(string(out))
	if !strings.HasPrefix(hash, "$6$"+string(salt)+"$") {
		return nil, errors.New("openssl passwd did not return a sha512 crypt hash")
	}
	return []byte(strings.Replace(string(committed), line, "enable password sha512 "+hash, 1)), nil
}

// l98StageTopology returns the topology with its startup-config pointing at the staged file.
func l98StageTopology(topo []byte, startup string) ([]byte, error) {
	lines := strings.Split(string(topo), "\n")
	n := 0
	for i, ln := range lines {
		if strings.HasPrefix(strings.TrimSpace(ln), "startup-config:") {
			lines[i] = ln[:len(ln)-len(strings.TrimLeft(ln, " \t"))] + "startup-config: " + startup
			n++
		}
	}
	if n != 1 {
		return nil, fmt.Errorf("the topology names %d startup-config lines, want 1", n)
	}
	return []byte(strings.Join(lines, "\n")), nil
}
