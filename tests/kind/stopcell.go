package kind

import (
	"errors"
	"net"
	"strings"
	"syscall"
	"time"

	"github.com/blanketfish/port49/internal/docblocks"
)

// stopTabBlocks is the commands of the Helm tab of step 3 on the break-glass page of the troubleshooting guide, with the
// release the page calls port49 named release: the block that writes the replicas down, stops the pods and waits, then the
// block that starts them again (its <replicas> is the number the first one printed). The tab ends at the first line
// indented less than its content.
func stopTabBlocks(page, release string) []string {
	_, after, _ := strings.Cut(page, "\n    === \"Helm\"\n")
	var tab []string
	for _, l := range strings.SplitAfter(after, "\n") {
		if strings.TrimSpace(l) != "" && !strings.HasPrefix(l, "        ") {
			break
		}
		tab = append(tab, l)
	}
	// The page names the release port49, as the install guide does; the cell's release has another name.
	rename := strings.NewReplacer("statefulset/port49-port49d", "statefulset/"+release+"-port49d", "instance=port49,", "instance="+release+",")
	var blocks []string
	for _, blk := range docblocks.Lang(strings.Join(tab, ""), "sh") {
		blocks = append(blocks, rename.Replace(strings.TrimSuffix(blk.Body, "\n")))
	}
	return blocks
}

// dialOutcome is what one connection to addr did: answered, refused (the peer or a router said no at once), timed out, or
// failed some other way, and how long it took.
func dialOutcome(addr string, limit time.Duration) (what string, took time.Duration, answered bool) {
	start := time.Now()
	c, err := net.DialTimeout("tcp", addr, limit)
	took = time.Since(start).Round(10 * time.Millisecond)
	if err == nil {
		c.Close()
		return "answered", took, true
	}
	var ne net.Error
	switch {
	case errors.Is(err, syscall.ECONNREFUSED):
		return "refused", took, false
	case errors.As(err, &ne) && ne.Timeout():
		return "timed out", took, false
	}
	return "failed: " + err.Error(), took, false
}
