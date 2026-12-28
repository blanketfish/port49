package shapetest

import (
	"fmt"
	"strings"
)

// Replace is body with each old text made the new one; oldnew is pairs of them, done in order. An old text that body doesn't
// have is an error: a shipped file or page that changed must not run with the wrong value in it.
func Replace(body string, oldnew ...string) (string, error) {
	if len(oldnew)%2 != 0 {
		return "", fmt.Errorf("shapetest: %d texts to replace, want pairs of old and new", len(oldnew))
	}
	for i := 0; i < len(oldnew); i += 2 {
		if !strings.Contains(body, oldnew[i]) {
			return "", fmt.Errorf("shapetest: there is no %q to replace. If the shipped file or page changed, change the test's text too", oldnew[i])
		}
		body = strings.ReplaceAll(body, oldnew[i], oldnew[i+1])
	}
	return body, nil
}
