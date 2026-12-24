package docgen

import (
	"fmt"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"

	"gopkg.in/yaml.v3"
)

// The reference has one source and two renders. A page under docs/site/reference is for a person who looks one thing
// up: a line or two for each entry. The page of the same name under docs/site/agents/reference holds the complete
// entries, with the same anchors, for an AI agent or a deep look. Nothing in a source may be in neither: see
// renders_test.go.

// Text is what a descriptions file says about one entry.
type Text struct {
	// Full is the complete entry. A plain string in the file is this.
	Full string `yaml:"full"`
	// Short is what the page for people says in its place. Empty: Full is short enough.
	Short string `yaml:"short"`
	// Do and Dont are what to do about it and what to leave alone. Both pages show them.
	Do   string `yaml:"do"`
	Dont string `yaml:"dont"`
	// Family is the group an alert is shown in.
	Family string `yaml:"family"`
	// Default is the default a setting's row shows, where Full has it in words that defaultOf can't read.
	Default string `yaml:"default"`
}

// UnmarshalYAML reads a plain string as Full, and a mapping field by field.
func (t *Text) UnmarshalYAML(n *yaml.Node) error {
	if n.Kind == yaml.AliasNode {
		n = n.Alias
	}
	if n.Kind == yaml.ScalarNode {
		return n.Decode(&t.Full)
	}
	for i := 0; i+1 < len(n.Content); i += 2 {
		switch k := n.Content[i].Value; k {
		case "full", "short", "do", "dont", "family", "default":
		default:
			return fmt.Errorf("line %d: %q is no part of an entry", n.Content[i].Line, k)
		}
	}
	type plain Text
	return n.Decode((*plain)(t))
}

// ForPeople is the entry on the page for people.
func (t Text) ForPeople() string {
	if t.Short != "" {
		return t.Short
	}
	return t.Full
}

func loadText(root, name string) (map[string]Text, error) {
	b, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(name)))
	if err != nil {
		return nil, err
	}
	out := map[string]Text{}
	if err := yaml.Unmarshal(b, &out); err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	return out, nil
}

// Renders is one reference page in its two forms.
type Renders struct{ People, Agents string }

const (
	peopleDir = "docs/site/reference/"
	agentsDir = "docs/site/agents/reference/"
)

// agentsPage is the page with the complete entries of a page for people.
func agentsPage(people string) string { return agentsDir + strings.TrimPrefix(people, peopleDir) }

// fullLink is the link from a page for people to its complete one.
func fullLink(people string) string {
	rel, err := filepath.Rel(path.Dir(people), agentsPage(people))
	if err != nil {
		return "" // both are constants of this package
	}
	return filepath.ToSlash(rel)
}

// agentsHead is the start of a page with the complete entries. The link is written from the page for people, like every
// link of a source, and relocate leaves a link to that page itself alone. The search shows the page for people first.
func agentsHead(title, people, what, intro string) string {
	return fmt.Sprintf("---\ntitle: %s\ndescription: %s\nsearch:\n  boost: 0.3\n---\n\n%s\n\n# %s: every case\n\n"+
		"The complete entries of [%s](%s), under the same anchors.\n\n%s\n",
		jsonString(title+": every case"), jsonString(what), Header, title, title, path.Base(people), strings.TrimSpace(intro))
}

var mdLink = regexp.MustCompile(`\]\(([^)\s]+)\)`)

// relocate is the text of a page for people with each relative link rewritten for its complete page. A link to a page
// of the reference that has a complete one leads there, if hasFull says so.
func relocate(md, people string, hasFull func(page string) bool) string {
	return mdLink.ReplaceAllStringFunc(md, func(m string) string {
		link := m[2 : len(m)-1]
		if strings.HasPrefix(link, "#") || strings.Contains(link, "://") || strings.HasPrefix(link, "mailto:") {
			return m
		}
		file, frag, _ := strings.Cut(link, "#")
		target := path.Join(path.Dir(people), file)
		if target != people && hasFull(target) {
			target = agentsPage(target)
		}
		rel, err := filepath.Rel(path.Dir(agentsPage(people)), target)
		if err != nil {
			return m
		}
		if frag != "" {
			rel += "#" + frag
		}
		return "](" + filepath.ToSlash(rel) + ")"
	})
}
