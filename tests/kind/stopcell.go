package kind

import (
	"errors"
	"net"
	"regexp"
	"strings"
	"syscall"
	"time"
)

// stopTabBlocks is the commands of the Kubernetes tab of step 3 on the break-glass page of the troubleshooting guide, with the
// release the page calls <release> named release: the block that writes the replicas down, stops the pods and waits, then the
// block that starts them again (its <replicas> is the number the first one printed). The tab ends at the first line
// indented less than its content.
func stopTabBlocks(page, release string) []string {
	_, after, _ := strings.Cut(page, "\n    === \"Kubernetes\"\n")
	var tab []string
	for _, l := range strings.SplitAfter(after, "\n") {
		if strings.TrimSpace(l) != "" && !strings.HasPrefix(l, "        ") {
			break
		}
		tab = append(tab, l)
	}
	var blocks []string
	for _, m := range regexp.MustCompile("(?s)\n        ```sh\n(.*?)\n        ```").FindAllStringSubmatch("\n"+strings.Join(tab, ""), -1) {
		b := strings.ReplaceAll("\n"+m[1], "\n        ", "\n")[1:]
		blocks = append(blocks, strings.ReplaceAll(b, "<release>", release))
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
