package kind

import (
	"reflect"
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

// An edit of values.yaml comes with the commands under it. A map in braces takes the place of the old one, any other adds to it.
func TestAPagesValuesGoIntoTheFileAsAReaderWritesThem(t *testing.T) {
	page := "```yaml title=\"values.yaml\"\na:\n  x: 2       # mark\nb: {z: 3}\n```\n\n```sh\nhelm upgrade port49 x -f values.yaml\n```\n\n```sh\nother\n```\n"
	steps := valuesSteps(page)
	if len(steps) != 1 || steps[0].Commands != "helm upgrade t x -f values.yaml\n" {
		t.Fatalf("valuesSteps = %q", steps)
	}
	step, err := oneStep(steps, "mark", "helm upgrade")
	if err != nil {
		t.Fatal(err)
	}
	values := map[string]any{"a": map[string]any{"x": 1, "y": 1}, "b": map[string]any{"y": 1}, "c": 1}
	if err := applyValues(values, step.Values); err != nil {
		t.Fatal(err)
	}
	want := map[string]any{"a": map[string]any{"x": 2, "y": 1}, "b": map[string]any{"z": 3}, "c": 1}
	if !reflect.DeepEqual(values, want) {
		t.Errorf("values %v, want %v", values, want)
	}
	if _, err := oneStep(steps, "mark", "nothing like it"); err == nil {
		t.Error("a step that isn't there was found")
	}
}
