package ci

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/blanketfish/port49/internal/docblocks"
)

// `kubectl replace -f -` calls an empty input a success, unlike apply and create. So a block that pipes a command into it and goes on after it goes on
// when that command refused, too: the brokers restart, and the refusal is far up on the screen.
var pipedReplace = regexp.MustCompile(`(?s)port49d [^|;&)]*\|\s*kubectl [^|&;]*replace -f -[^&]*&&`)

func TestNoPageGoesOnAfterARefusedStep(t *testing.T) {
	bad := "kubectl get x -o json | port49d key issuing-ca stage | kubectl replace -f - &&\n  kubectl rollout restart y\n"
	good := "(new=$(kubectl get x -o json | port49d key issuing-ca stage) &&\n  printf '%s\\n' \"$new\" | kubectl replace -f -) &&\n  kubectl rollout restart y\n"
	if !pipedReplace.MatchString(bad) || pipedReplace.MatchString(good) {
		t.Fatal("the pattern no longer tells the two forms apart")
	}
	pages := []string{filepath.Join("..", "..", "deploy", "helm", "port49", "README.md")}
	err := filepath.WalkDir(filepath.Join("..", "..", "docs", "site"), func(p string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() && strings.HasSuffix(p, ".md") {
			pages = append(pages, p)
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range pages {
		body, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		for _, b := range docblocks.Lang(string(body), "sh") {
			if pipedReplace.MatchString(b.Body) {
				t.Errorf("%s pipes a port49d command into `kubectl replace` and goes on after it. A refusal must stop the block: take the command's output with new=$(...) && first:\n%s", p, b.Body)
			}
		}
	}
}
