package etcd

import (
	"os"
	"strings"
	"testing"
)

// The log-lines pages tell an operator how a mark's key is written in etcd when they must remove one by hand; the three examples there
// are what esc() writes, and a name that stands as it is does stand as it is.
func TestTheLogLinesPagesSayHowAKeyIsWritten(t *testing.T) {
	for _, page := range []string{"../../../docs/site/reference/log-lines.md", "../../../docs/site/agents/reference/log-lines.md"} {
		b, err := os.ReadFile(page)
		if err != nil {
			t.Fatal(err)
		}
		text := string(b)
		for _, c := range []struct{ in, want string }{{"\n", "%0A"}, {" ", "%20"}, {"/", "%2F"}, {"user:alice@example.com", "user:alice@example.com"}} {
			if got := esc(c.in); got != c.want {
				t.Fatalf("esc(%q) is %q, the page says %q", c.in, got, c.want)
			}
		}
		for _, say := range []string{"a line break is `%0A`", "a space `%20`", "a slash `%2F`", "most names stand there as they are"} {
			if !strings.Contains(text, say) {
				t.Fatalf("%s no longer says %q", page, say)
			}
		}
	}
}
