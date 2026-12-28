package kind

import (
	"fmt"
	"regexp"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/blanketfish/port49/internal/docblocks"
)

// pageRelease turns the pages' release, port49, into the smoke's, t. A Secret's name begins with port49- too and stays.
var pageRelease = []struct {
	from *regexp.Regexp
	to   string
}{
	{regexp.MustCompile(`(helm upgrade |helm template |helm get values )port49 `), "${1}t "},
	{regexp.MustCompile(`port49-((?:port49d|broker|inventory)-\d)`), "t-$1"},
	{regexp.MustCompile(`(statefulset/|configmap |https://)port49-`), "${1}t-"},
	{regexp.MustCompile(`(configmap t-\S+ )port49-`), "${1}t-"},
}

// pageBlocks is the blocks of shell commands in text, for the smoke's release.
func pageBlocks(text string) []string {
	var blocks []string
	for _, blk := range docblocks.Lang(text, "sh") {
		b := blk.Body
		for _, r := range pageRelease {
			b = r.from.ReplaceAllString(b, r.to)
		}
		blocks = append(blocks, b)
	}
	return blocks
}

// helmTab is the text of the first Helm tab below a heading of a page.
func helmTab(page, heading string) string {
	_, after, _ := strings.Cut(page, "\n"+heading+"\n")
	_, after, _ = strings.Cut(after, "\n=== \"Helm\"\n")
	var tab strings.Builder
	for _, l := range strings.SplitAfter(after, "\n") {
		if strings.TrimSpace(l) != "" && !strings.HasPrefix(l, "    ") {
			break // the tab ends where the indent does
		}
		tab.WriteString(l)
	}
	return tab.String()
}

// helmTabs is every Helm tab of a page, one after the other, for a page whose steps have a tab set each.
func helmTabs(page string) string {
	const start = "\n=== \"Helm\"\n"
	var tabs strings.Builder
	for i := strings.Index(page, start); i >= 0; i = strings.Index(page, start) {
		tabs.WriteString(helmTab("\n# x\n"+page[i:], "# x"))
		page = page[i+len(start):]
	}
	return tabs.String()
}

// valuesStep is an edit of values.yaml that a page shows, and the commands under it.
type valuesStep struct{ Values, Commands string }

// valuesSteps is every values.yaml block of text with the next helm upgrade, for the smoke's release.
func valuesSteps(text string) []valuesStep {
	var steps []valuesStep
	values := ""
	for _, blk := range docblocks.Blocks(text) {
		switch {
		case blk.Lang == "yaml" && blk.Title == "values.yaml":
			values = blk.Body
		case blk.Lang == "sh" && values != "" && strings.Contains(blk.Body, "helm upgrade "):
			steps = append(steps, valuesStep{values, pageBlocks("```sh\n" + blk.Body + "```\n")[0]})
			values = ""
		}
	}
	return steps
}

// oneStep is the one step with mark in its values and cmd in its commands.
func oneStep(steps []valuesStep, mark, cmd string) (valuesStep, error) {
	var found []valuesStep
	for _, s := range steps {
		if strings.Contains(s.Values, mark) && strings.Contains(s.Commands, cmd) {
			found = append(found, s)
		}
	}
	if len(found) != 1 {
		return valuesStep{}, fmt.Errorf("the docs have %d edits of values.yaml with %q and commands with %q, want one", len(found), mark, cmd)
	}
	return found[0], nil
}

// applyValues writes a page's values.yaml block into values as a reader does: a map on lines of its own adds to what is there, and one
// written in braces on one line takes its place.
func applyValues(values map[string]any, block string) error {
	var doc yaml.Node
	if err := yaml.Unmarshal([]byte(block), &doc); err != nil {
		return err
	}
	if len(doc.Content) != 1 || doc.Content[0].Kind != yaml.MappingNode {
		return fmt.Errorf("the values.yaml block is no map")
	}
	return applyNode(values, doc.Content[0])
}

func applyNode(into map[string]any, n *yaml.Node) error {
	for i := 0; i+1 < len(n.Content); i += 2 {
		key, v := n.Content[i].Value, n.Content[i+1]
		if v.Kind == yaml.MappingNode && v.Style&yaml.FlowStyle == 0 {
			old, _ := into[key].(map[string]any)
			if old == nil {
				old = map[string]any{}
			}
			into[key] = old
			if err := applyNode(old, v); err != nil {
				return err
			}
			continue
		}
		var out any
		if err := v.Decode(&out); err != nil {
			return err
		}
		into[key] = out
	}
	return nil
}

// nestedHelm is the text of every Helm tab of a page, at any depth: a tab inside a numbered step is indented, and helmTabs reads only the first level.
func nestedHelm(t *testing.T, page string) string {
	t.Helper()
	text, ok := docblocks.Tabs(page, "Helm")
	if !ok {
		t.Fatal("the page has no Helm tab")
	}
	return text
}

// nested is the map at the end of keys in values, if every step is a map.
func nested(values map[string]any, keys ...string) (map[string]any, bool) {
	cur := values
	for _, k := range keys {
		next, ok := cur[k].(map[string]any)
		if !ok {
			return nil, false
		}
		cur = next
	}
	return cur, true
}
