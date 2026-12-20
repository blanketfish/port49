package lab

import (
	"os/exec"
	"strings"
)

// l98FileCommit is the short hash of the last commit that changed deploy/device-aaa/<ref>.cfg itself. A note names it so that
// the file as it is in that commit is the one that was pasted; the folder's last commit would name a change to another file.
func l98FileCommit(root, ref string) string {
	out, err := exec.Command("git", "-C", root, "log", "-1", "--format=%h", "--", "deploy/device-aaa/"+ref+".cfg").Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}
