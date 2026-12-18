package lab

import (
	"crypto/rand"
	"errors"
	"fmt"
	"os/exec"
	"regexp"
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

// l98PortUserFor is the port49 user for the n-th login on one deployed router (n from 0): the lab seeds alice01 to alice09
// for each router, and each login spends its user's token, so no two logins share one. It says false when they are used up.
func l98PortUserFor(n int) (string, bool) {
	if n < 0 || n >= 9 {
		return "", false
	}
	return fmt.Sprintf("alice%02d", n+1), true
}

// l98StagedHash is the crypt hash on the staged file's enable-password line, "" when there is none.
func l98StagedHash(staged []byte) string {
	for _, ln := range strings.Split(string(staged), "\n") {
		if h, ok := strings.CutPrefix(ln, "enable password sha512 "); ok && strings.HasPrefix(h, "$6$") {
			return h
		}
	}
	return ""
}

// l98ArrivalAction reads where a new SSH session stands: whether `enable` must be typed (the user prompt), and an error when
// it stands at neither the privileged nor the user prompt.
func l98ArrivalAction(node, transcript string) (needEnable bool, err error) {
	switch l96LastPrompt(node, transcript) {
	case "#":
		return false, nil
	case ">":
		return true, nil
	}
	return false, fmt.Errorf("the session arrived at neither %s# nor %s>", node, node)
}

// l98ArrivalFact is the note's sentence about where break-glass arrived over SSH: a switch with no `aaa authorization exec`
// line may give the user prompt, and `enable` (with the startup file's password) then raises it. outcome is the enable flow's
// ("" when `enable` was not typed).
func l98ArrivalFact(arrival, outcome string) string {
	switch {
	case arrival == "#":
		return "Break-glass over SSH arrived at the privileged prompt; `enable` was not needed."
	case outcome == "raised":
		return "Break-glass over SSH arrived at the user prompt; `enable` was needed and raised it, with the startup file's enable password."
	}
	return fmt.Sprintf("Break-glass over SSH arrived at the user prompt; `enable` did not raise it (%s).", outcome)
}

// l98TearDown puts a lab down and only then removes its staged files: the destroy reads the staged topology, so removing
// it first would leave the switch up and the next run refusing to start.
// down reports whether the destroy worked; when it did not, the files stay so the switch can still be destroyed by hand.
func l98TearDown(down func() bool, remove func()) {
	if down() {
		remove()
	}
}

var l98HashRE = regexp.MustCompile(`\$(?:aes1|14|1|5|6|8|9)\$\S*`)

// l98MaskHashes hides every crypt hash in text: the switch's launcher logs each startup line it types, the enable password's
// hash among them, and a failed deploy prints that log.
func l98MaskHashes(text string) string { return l98HashRE.ReplaceAllString(text, "<hash>") }

// l98CommentFact is the note's sentence about comment lines in the one-write paste, "" when no comment follows the last
// command (IOS XE's file ends on its last command). Nothing else is typed in the window, so at most one record can be the
// line that turned command authorization on; more than one means the device asked port49 about a comment.
//
// finished is whether the device came back to its prompt and refused nothing: with a paste that stopped early, or an
// authorization line that was refused, the count says nothing about comments, and the note says it was not measured.
func l98CommentFact(trailing, asked, denied int, finished bool) string {
	if trailing == 0 {
		return ""
	}
	// More than one record is proof by itself, whatever was refused: in order D only comments follow the line that turns
	// command authorization on, and the paste is made as break-glass, so a refused comment is exactly what F is there to find.
	// Only "did not ask" needs a paste that finished cleanly.
	if !finished && asked <= 1 {
		return fmt.Sprintf("F, comment lines: NOT MEASURED. The one-write paste did not finish cleanly (the device did not come back to its prompt, or it refused a line), so port49's %d command authorizations in the window (at most the line that turns authorization on) say nothing about the %d comment lines that follow the file's last command.", asked, trailing)
	}
	verdict := "the device did NOT ask port49 about the comment lines"
	if asked > 1 {
		verdict = "the device ASKED port49 about comment lines, so the file we ship must end at the line that turns command authorization on"
	}
	return fmt.Sprintf("F, comment lines: %d comment lines follow the file's last command, the line that turns command authorization on. port49 recorded %d command authorizations in the paste's window, %d of them not permitted; one of them may be that line itself, so %s.", trailing, asked, denied, verdict)
}

// l98PasteFinished is whether the one-write paste came back to the prompt (any verdict but no_answer) and the device refused
// nothing, neither as the paste's verdict nor as a command in it.
func l98PasteFinished(verdict string, refusedCommands int) bool {
	return verdict != "no_answer" && verdict != "refused" && refusedCommands == 0
}

// l98TrailingComments counts the comment lines after the last command of a file (blank lines are not counted).
func l98TrailingComments(raw []string) int {
	n := 0
	for i := len(raw) - 1; i >= 0; i-- {
		t := strings.TrimSpace(raw[i])
		switch {
		case t == "":
		case strings.HasPrefix(t, "!") || strings.HasPrefix(t, "#"):
			n++
		default:
			return n
		}
	}
	return n
}

// l98AtExecPrompt is whether the text ends at node's exec prompt (`xe1#`): the one place an exec command such as
// `clear line console 0` can be typed. A configuration prompt (`xe1(config)#`) and the user prompt (`xe1>`) are not it.
func l98AtExecPrompt(node, text string) bool {
	lines := strings.Split(strings.TrimRight(strings.ReplaceAll(text, "\r", ""), " \n"), "\n")
	return strings.TrimSpace(lines[len(lines)-1]) == node+"#" || strings.HasSuffix(strings.TrimSpace(lines[len(lines)-1]), node+"#") && !strings.Contains(lines[len(lines)-1], "(")
}

var l98DeviceLine = regexp.MustCompile(`\{\s*name:\s*[A-Za-z0-9_.-]+\s*,`)

// l98InventoryDevices counts the devices an inventory file holds (one `- {name: ..., ...}` line each).
func l98InventoryDevices(text string) int { return len(l98DeviceLine.FindAllString(text, -1)) }

var l98AdmittedRE = regexp.MustCompile(`(\d+) devices admitted`)

// l98AdmittedIs is whether port49d's last "N devices admitted" line says want.
func l98AdmittedIs(lines []string, want int) bool {
	last := -1
	for _, l := range lines {
		if m := l98AdmittedRE.FindStringSubmatch(l); m != nil {
			n := 0
			for _, c := range m[1] {
				n = n*10 + int(c-'0')
			}
			last = n
		}
	}
	return last == want
}
