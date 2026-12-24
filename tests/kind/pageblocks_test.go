package kind

import (
	"strings"
	"testing"
)

// The page checks read shell blocks whatever their title and indent, and say so when there is none.
func TestPageBlocksReadTitledAndIndentedBlocks(t *testing.T) {
	page := "=== \"Helm\"\n\n    ```sh title=\"Where you run kubectl and helm\"\n    helm upgrade port49 x\n    ```\n\n```sh\nkubectl get pods\n```\n"
	got := pageBlocks(page)
	if len(got) != 2 || !strings.HasPrefix(got[0], "helm upgrade t x") || !strings.HasPrefix(got[1], "kubectl get pods") {
		t.Fatalf("pageBlocks = %q: want the titled, indented block and the plain one", got)
	}
	if got := pageBlocks("```text\nnot shell\n```\n"); len(got) != 0 {
		t.Errorf("pageBlocks read a text block: %q", got)
	}
}

func TestStopTabBlocksReadTitledBlocks(t *testing.T) {
	page := "\n" + stopHeading + "\n\n=== \"Helm\"\n\n    ```sh title=\"Where you run kubectl and helm\"\n    kubectl scale statefulset/port49-port49d --replicas=0\n    ```\n\n" +
		"## Put things back\n\n- Way 3:\n\n    ```sh title=\"Where you run kubectl and helm\"\n    kubectl start\n    ```\n\n## Other\n\n```sh\nnot this\n```\n"
	got := stopTabBlocks(page, "t")
	if len(got) != 2 || got[0] != "kubectl scale statefulset/t-port49d --replicas=0" || got[1] != "kubectl start" {
		t.Fatalf("stopTabBlocks = %q", got)
	}
}
