package docgen

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

// The Helm chart's reference: its two scripts, and every value of deploy/helm/port49/values.yaml with its
// default and what it does. The values come from the file itself, in its order, so a value added there
// and not described in descriptions/helm_values.yaml fails the build of the page, and a description for
// a value that is gone does too. Which values are required comes from values.schema.json.

const (
	helmChartPage   = "docs/site/reference/helm-chart.md"
	helmValuesFile  = "deploy/helm/port49/values.yaml"
	helmSchemaFile  = "deploy/helm/port49/values.schema.json"
	helmScriptsDir  = "deploy/helm/port49/scripts"
	helmDescription = "internal/docgen/descriptions/helm_values.yaml"
)

// HelmValue is one value of the chart: its dotted path, and its default as values.yaml writes it.
type HelmValue struct{ Path, Default string }

// HelmValues lists the leaves of values.yaml in file order. A map with entries is walked into; an empty
// map or list, a scalar and a string is one value.
func HelmValues(valuesYAML []byte) ([]HelmValue, error) {
	var doc yaml.Node
	if err := yaml.Unmarshal(valuesYAML, &doc); err != nil {
		return nil, err
	}
	if len(doc.Content) != 1 || doc.Content[0].Kind != yaml.MappingNode {
		return nil, fmt.Errorf("%s is not a mapping", helmValuesFile)
	}
	var out []HelmValue
	var walk func(path string, n *yaml.Node)
	walk = func(path string, n *yaml.Node) {
		if n.Kind == yaml.MappingNode && len(n.Content) > 0 {
			for i := 0; i+1 < len(n.Content); i += 2 {
				walk(join(path, n.Content[i].Value), n.Content[i+1])
			}
			return
		}
		out = append(out, HelmValue{Path: path, Default: helmDefault(n)})
	}
	walk("", doc.Content[0])
	return out, nil
}

func helmDefault(n *yaml.Node) string {
	switch n.Kind {
	case yaml.MappingNode:
		return "{}"
	case yaml.SequenceNode:
		return "[]"
	}
	if n.Tag == "!!str" {
		return `"` + digestHex.ReplaceAllString(n.Value, "@sha256:<digest>") + `"`
	}
	return n.Value
}

// digestHex is an image digest: 64 hex digits that a reader can't use as they are, so the page shows where it goes.
var digestHex = regexp.MustCompile(`@sha256:[0-9a-f]{64}`)

// requiredValues is the paths a schema's required lists name, as a chart user must set them.
func requiredValues(schemaJSON []byte) (map[string]bool, error) {
	var s map[string]any
	if err := json.Unmarshal(schemaJSON, &s); err != nil {
		return nil, err
	}
	out := map[string]bool{}
	var walk func(path string, n map[string]any)
	walk = func(path string, n map[string]any) {
		props, _ := n["properties"].(map[string]any)
		if req, ok := n["required"].([]any); ok {
			for _, r := range req {
				name, _ := r.(string)
				if child, ok := props[name].(map[string]any); ok {
					if _, leaf := child["properties"]; !leaf {
						out[join(path, name)] = true
					}
				}
			}
		}
		for name, c := range props {
			if child, ok := c.(map[string]any); ok {
				walk(join(path, name), child)
			}
		}
	}
	walk("", s)
	return out, nil
}

// chartScript is one script of deploy/helm/port49/scripts, in words for the person who runs it.
type chartScript struct {
	Name, Purpose, Usage string
	// Args are the words of the usage line, with what each one is.
	Args [][2]string
	// Notes are paragraphs after the table; Example is one command.
	Notes   []string
	Example string
}

var chartScripts = []chartScript{
	{Name: "forget-issuing-ca.sh",
		Purpose: "Let the brokers start with a new issuing CA, after the old one is lost for good.",
		Usage:   "forget-issuing-ca.sh NAMESPACE RELEASE --current sha256:FINGERPRINT",
		Args: [][2]string{
			{"NAMESPACE", "The Kubernetes namespace of the release."},
			{"RELEASE", "The Helm release name."},
			{"--current sha256:FINGERPRINT", "The fingerprint of the old CA, which the log of a broker that can't start prints as the one the store records: `sha256:` and 64 lowercase hex digits. The script checks its form before it stops anything."},
		},
		Notes: []string{
			"Use it only when no Secret, no secrets manager and no backup has the old CA. Every certificate that CA signed stops working, and people sign in again. Make the new CA first with [`port49d key issuing-ca new`](commands/port49d.md#port49d-key-issuing-ca-new).",
			"The brokers that start with another CA than the store records crash-loop, and the image has no shell, so the script does it for you: it scales the brokers to 0, runs [`port49-broker forget-issuing-ca`](commands/port49-broker.md#port49-broker-forget-issuing-ca) in a one-shot pod on broker-0's volume, and scales them back to the count it found, on every exit. The command never reads the CA, so the pod doesn't wait for the issuing CA's Secret.",
			"If a controller (a GitOps tool, an HPA) holds the replica count, it scales the brokers back itself.",
		},
		Example: "deploy/helm/port49/scripts/forget-issuing-ca.sh port49 port49 --current sha256:FINGERPRINT"},
	{Name: "revoke-offline.sh",
		Purpose: "Lock someone out, or undo that, while every broker is stopped.",
		Usage:   "revoke-offline.sh NAMESPACE RELEASE -- REVOKE_FLAGS",
		Args: [][2]string{
			{"NAMESPACE", "The Kubernetes namespace of the release."},
			{"RELEASE", "The Helm release name."},
			{"REVOKE_FLAGS", "Everything after `--` goes to [`port49-broker revoke`](commands/port49-broker.md#port49-broker-revoke), which the script runs with `--offline`. You give `--principal NAME` or a certificate, with `--lift` to undo, or `--list`. It can't be empty."},
		},
		Notes: []string{
			"It scales the broker StatefulSet to 0, so no broker answers while it runs. It then runs `port49-broker revoke --offline` in a one-shot pod on broker-0's volume and config.",
			"It scales the brokers back to the count it found, on every exit. If a controller such as a GitOps tool or an autoscaler holds the replica count, it scales them back by itself.",
			"Use it only when no admin can reach the API. Otherwise run [`port49 revoke`](commands/port49.md#port49-revoke).",
		},
		Example: "deploy/helm/port49/scripts/revoke-offline.sh port49 port49 -- --principal user:bob@example.com"},
}

// HelmChartPage is the reference page for the chart in its two forms: its scripts, then its values. desc holds each
// value's description by path, and the entries _description and _intro.
func HelmChartPage(valuesYAML, schemaJSON []byte, desc map[string]Text) (Renders, error) {
	vals, err := HelmValues(valuesYAML)
	if err != nil {
		return Renders{}, err
	}
	required, err := requiredValues(schemaJSON)
	if err != nil {
		return Renders{}, err
	}
	var problems []string
	have := map[string]bool{descDescription: true, descIntro: true}
	for _, v := range vals {
		have[v.Path] = true
		d := strings.TrimSpace(desc[v.Path].Full)
		switch {
		case d == "":
			problems = append(problems, "no description for "+v.Path)
		case strings.HasPrefix(d, draftPrefix):
			problems = append(problems, v.Path+" is still a DRAFT")
		}
	}
	for _, r := range []string{descDescription, descIntro} {
		if strings.TrimSpace(desc[r].Full) == "" {
			problems = append(problems, "no description for "+r)
		}
	}
	var extra []string
	for p := range desc {
		if !have[p] {
			extra = append(extra, p)
		}
	}
	sort.Strings(extra)
	for _, p := range extra {
		problems = append(problems, "no value for description "+p)
	}
	for r := range required {
		if !have[r] {
			problems = append(problems, "the schema requires "+r+", which values.yaml does not have")
		}
	}
	if len(problems) > 0 {
		return Renders{}, fmt.Errorf("%s: %s", helmDescription, strings.Join(problems, "; "))
	}

	what := oneLine(desc[descDescription].Full)
	page := func(text func(Text) string) string {
		var b strings.Builder
		b.WriteString("\n## Scripts\n\nTwo scripts come with the chart, in `deploy/helm/port49/scripts/` of the port49 repository.\n")
		for _, s := range chartScripts {
			fmt.Fprintf(&b, "\n### %s {#%s}\n\n%s\n\nRun it on: %s.\n\n```text title=\"Usage\"\n%s\n```\n",
				s.Name, strings.ReplaceAll(s.Name, ".", "-"), s.Purpose, onKubeAndHelm.Phrase, s.Usage)
			b.WriteString("\n| Argument | Meaning |\n|---|---|\n")
			for _, a := range s.Args {
				fmt.Fprintf(&b, "| `%s` | %s |\n", a[0], cell(a[1]))
			}
			for _, n := range s.Notes {
				fmt.Fprintf(&b, "\n%s\n", n)
			}
			fmt.Fprintf(&b, "\nExample:\n\n```sh title=\"%s\"\n%s\n```\n", onKubeAndHelm.Title, s.Example)
		}

		b.WriteString("\n## Values\n")
		var order []string
		groups := map[string][]HelmValue{}
		for _, v := range vals {
			g := "Top-level values"
			if i := strings.Index(v.Path, "."); i >= 0 {
				g = "`" + v.Path[:i] + "`"
			}
			if _, ok := groups[g]; !ok {
				order = append(order, g)
			}
			groups[g] = append(groups[g], v)
		}
		for _, g := range order {
			fmt.Fprintf(&b, "\n### %s\n\n| Value | Default | What it does |\n|---|---|---|\n", g)
			for _, v := range groups[g] {
				d := strings.TrimSpace(text(desc[v.Path]))
				// A value with a default is required by the schema only to stay present, not for you to set it.
				if required[v.Path] && (v.Default == `""` || v.Default == "[]") {
					d = "Required. " + d
				}
				fmt.Fprintf(&b, "| <a id=\"%s\"></a>`%s` | `%s` | %s |\n", helmAnchor(v.Path), v.Path, cellCode(v.Default), cell(d))
			}
		}
		return b.String()
	}
	head := fmt.Sprintf("---\ntitle: Helm chart reference\ndescription: %s\n---\n\n%s\n\n# Helm chart\n\n%s\n\nEvery case of a value is in "+
		"the [complete entries](%s), under the same anchor.\n", jsonString(what), Header, strings.TrimSpace(desc[descIntro].ForPeople()),
		fullLink(helmChartPage))
	return Renders{People: head + page(Text.ForPeople),
		Agents: agentsHead("Helm chart", helmChartPage, what, desc[descIntro].Full) + page(func(t Text) string { return t.Full })}, nil
}

// helmAnchor is the id of a value's row.
func helmAnchor(path string) string { return "value-" + strings.ReplaceAll(path, ".", "-") }

// cellCode is a default inside a code span in a table cell: a pipe is escaped.
func cellCode(s string) string { return strings.ReplaceAll(s, "|", `\|`) }

// LoadHelmDescriptions reads the chart's descriptions file under root.
func LoadHelmDescriptions(root string) (map[string]Text, error) {
	return loadText(root, helmDescription)
}

// helmChart is the page, read from the repository under root.
func helmChart(root string) (Renders, error) {
	vals, err := os.ReadFile(filepath.Join(root, helmValuesFile))
	if err != nil {
		return Renders{}, err
	}
	schema, err := os.ReadFile(filepath.Join(root, helmSchemaFile))
	if err != nil {
		return Renders{}, err
	}
	desc, err := LoadHelmDescriptions(root)
	if err != nil {
		return Renders{}, err
	}
	return HelmChartPage(vals, schema, desc)
}
