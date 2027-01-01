package policy

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"sort"
	"strings"
	"unicode/utf16"

	"gopkg.in/yaml.v3"
)

// CharacterIssue is a character in the policy file that makes it read as
// something it is not (spec §12): a letter that only looks like an ASCII one,
// a character nobody can see, or one that reverses text or hides a line break.
// The file loads with it, so `policy test` and `policy diff` are where it is
// found; port49d and the broker only log it. The message names the line, the
// place and the code point, and quotes neither a rule nor a raw character: a
// rule may hold a secret, and a log may not carry the character itself.
//
// A Note does not fail: it is a name that cannot be told from an ASCII one.
type CharacterIssue struct {
	Line    int
	Note    bool
	Message string
}

// Characters reports, in the order of the file:
//   - in a word or regex of a permit, deny or pipe rule and in a test's
//     command: a word that reads as another (typedOffenders);
//   - in a value or key of a scope's match or of key_groups, in a group, and
//     in the name of a role, scope or subject: a name that reads as another
//     (nameOffenders), and two names that read the same;
//   - anywhere, comments included: a character that reverses the reading
//     direction (U+202A to U+202E, U+2066 to U+2069), and a line break YAML
//     honours and many editors do not show (U+0085, U+2028, U+2029, a carriage
//     return with no line feed).
//
// A placeholder (`*`, `**`) and a description or banner that `**` covers keep
// any letter, and so do comments and reason: text.
func (p *Policy) Characters() []CharacterIssue {
	raw := bytes.TrimPrefix(utf8Text(p.raw), []byte("\ufeff"))
	var root yaml.Node
	if yaml.Unmarshal(raw, &root) != nil || len(root.Content) == 0 {
		return nil
	}
	// What the loader read, so a tagged scalar, an alias or a merge key is
	// checked as the loader saw it; the tree only says where.
	f, err := decodeFile(p.raw)
	if err != nil {
		return nil
	}
	c := &characters{text: string(raw), lines: yamlLines(string(raw)), claimed: map[[2]int]bool{}}
	doc := root.Content[0]
	c.file(f, doc)
	c.breaks(doc)
	sort.SliceStable(c.out, func(i, j int) bool { return c.out[i].Line < c.out[j].Line })
	return c.out
}

// utf8Text is raw as UTF-8: YAML may be UTF-16 with a byte order mark, as PowerShell 5 writes it.
func utf8Text(raw []byte) []byte {
	var order binary.ByteOrder
	switch {
	case bytes.HasPrefix(raw, []byte{0xff, 0xfe}):
		order = binary.LittleEndian
	case bytes.HasPrefix(raw, []byte{0xfe, 0xff}):
		order = binary.BigEndian
	default:
		return raw
	}
	units := make([]uint16, 0, len(raw)/2)
	for i := 0; i+1 < len(raw); i += 2 {
		units = append(units, order.Uint16(raw[i:]))
	}
	return []byte(string(utf16.Decode(units)))
}

type characters struct {
	out     []CharacterIssue
	text    string
	lines   []string
	claimed map[[2]int]bool // a line and a character already reported
}

// label is how a message names a role, scope or subject: by its name when the
// name is printable ASCII, and by its place in the file otherwise. The name of
// a look-alike is never printed: a redacting log reads `c\u043e` as a secret's
// keyword, and the character must not be printed raw.
func label(kind string, i int, name string) string {
	if name != "" && escaped(name) == name {
		return kind + " `" + name + "`"
	}
	return fmt.Sprintf("%s %d", kind, i+1)
}

func (c *characters) file(f file, doc *yaml.Node) {
	roles := yamlItems(yamlField(doc, "roles"))
	for i, r := range f.Roles {
		n := nodeAt(roles, i)
		role := label("role", i, r.Name)
		c.own(role+", name", r.Name, yamlField(n, "name"))
		for j, rule := range r.Permit {
			c.rule(fmt.Sprintf("%s, permit rule %d", role, j+1), rule, nodeAt(yamlItems(yamlField(n, "permit")), j), ruleTail)
		}
		for j, rule := range r.Deny {
			c.rule(fmt.Sprintf("%s, deny rule %d", role, j+1), rule, nodeAt(yamlItems(yamlField(n, "deny")), j), ruleTail)
		}
		if r.Pipe != nil {
			for j, rule := range r.Pipe.Permit {
				c.rule(fmt.Sprintf("%s, pipe permit rule %d", role, j+1), rule,
					nodeAt(yamlItems(yamlField(yamlField(n, "pipe"), "permit")), j), ruleTail)
			}
		}
	}
	scopes := yamlItems(yamlField(doc, "scopes"))
	for i, s := range f.Scopes {
		n := nodeAt(scopes, i)
		scope := label("scope", i, s.Name)
		c.own(scope+", name", s.Name, yamlField(n, "name"))
		match := yamlField(n, "match")
		for k, key := range sortedKeys(s.Match) {
			kn, v := yamlPair(match, key)
			keyPlace := fmt.Sprintf("%s, match key %d", scope, k+1)
			c.name(keyPlace, key, kn)
			at := fmt.Sprintf("%s, match `%s`", scope, key)
			if escaped(key) != key {
				at = keyPlace
			}
			mv := s.Match[key]
			for j, val := range mv.Equal {
				node := v
				if v != nil && v.Kind == yaml.SequenceNode {
					node = nodeAt(v.Content, j)
				}
				c.name(fmt.Sprintf("%s, value %d", at, j+1), val, node)
			}
			for _, op := range sortedKeys(mv.Cmp) {
				c.name(fmt.Sprintf("%s, %s", at, op), mv.Cmp[op], yamlField(v, op))
			}
		}
	}
	groups := yamlItems(yamlField(doc, "key_groups"))
	for i, g := range f.KeyGroups {
		n := yamlField(nodeAt(groups, i), "match")
		place := fmt.Sprintf("key_groups entry %d, match", i+1)
		c.name(place+" name", g.Match.Name, yamlField(n, "name"))
		c.name(place+" cidr", g.Match.CIDR, yamlField(n, "cidr"))
		attrs := yamlField(n, "attributes")
		for k, key := range sortedKeys(g.Match.Attributes) {
			kn, v := yamlPair(attrs, key)
			c.name(fmt.Sprintf("%s attribute key %d", place, k+1), key, kn)
			c.name(fmt.Sprintf("%s attribute %d", place, k+1), g.Match.Attributes[key], v)
		}
	}
	subjects := yamlItems(yamlField(doc, "subjects"))
	for i, s := range f.Subjects {
		n := nodeAt(subjects, i)
		subject := label("subject", i, s.Name)
		c.own(subject+", name", s.Name, yamlField(n, "name"))
		c.name(subject+", group", s.Group, yamlField(n, "group"))
		c.name(subject+", workload_group", s.WorkloadGroup, yamlField(n, "workload_group"))
	}
	tests := yamlItems(yamlField(doc, "tests"))
	for i, t := range f.Tests {
		c.rule(fmt.Sprintf("test %d, command", i+1), t.Command, yamlField(nodeAt(tests, i), "command"),
			"The test then proves nothing about the command a device sends. Type the command again.")
	}
	c.same("role", names(f.Roles, func(r fileRole) string { return r.Name }), yamlItems(yamlField(doc, "roles")))
	c.same("scope", names(f.Scopes, func(s fileScope) string { return s.Name }), scopes)
	c.same("subject", names(f.Subjects, func(s fileSubject) string { return s.Name }), subjects)
}

func names[T any](list []T, name func(T) string) []string {
	out := make([]string, len(list))
	for i, e := range list {
		out[i] = name(e)
	}
	return out
}

// same fails a name that reads the same as an earlier one of its kind.
func (c *characters) same(kind string, list []string, nodes []*yaml.Node) {
	seen := map[string]int{}
	for i, name := range list {
		sk := skeleton(name)
		j, dup := seen[sk]
		if !dup {
			seen[sk] = i
			continue
		}
		line := c.lineOf(yamlField(nodeAt(nodes, i), "name"), firstOdd(name))
		c.out = append(c.out, CharacterIssue{Line: line, Message: fmt.Sprintf("line %d: %s reads the same as %s. Two names that read "+
			"the same hide one of them. Type the name again.", line, label(kind, i, name)+", name", label(kind, j, list[j])+"'s name")})
	}
}

// firstOdd is the first character of name that is not printable ASCII, or its first.
func firstOdd(name string) rune {
	for _, r := range name {
		if r < ' ' || r >= 0x7f {
			return r
		}
	}
	return 0
}

// The ends of a sentence, by what was written.
const (
	ruleTail  = "No device sends it, so this word never matches. Type the word again."
	valueTail = "Type the value again."
	nameTail  = "Type the name again."
)

// rule checks each whitespace-separated term of text typed for a device; the
// place says which one. `*` and `**` are ASCII and never misleading.
func (c *characters) rule(place, text string, n *yaml.Node, tail string) {
	for i, term := range strings.Fields(text) {
		if bad := typedOffenders(term); len(bad) > 0 {
			c.report(fmt.Sprintf("%s, word %d", place, i+1), bad, n, tail)
		}
	}
}

// name checks a name, a value or a key that the inventory or the directory
// spells.
func (c *characters) name(place, text string, n *yaml.Node) { c.spelled(place, text, n, true) }

// own checks a name that neither the inventory nor the directory spells, the name of a role, a scope or a subject: a
// look-alike fails, and there is no notice to give.
func (c *characters) own(place, text string, n *yaml.Node) { c.spelled(place, text, n, false) }

func (c *characters) spelled(place, text string, n *yaml.Node, notice bool) {
	bad, lookAlike := nameOffenders(text)
	lookAlike = lookAlike && notice
	switch {
	case len(bad) > 0:
		c.report(place, bad, n, nameTail)
	case lookAlike:
		line := c.lineOf(n, firstOdd(text))
		c.out = append(c.out, CharacterIssue{Line: line, Note: true, Message: fmt.Sprintf("line %d: %s is written with letters of "+
			"another alphabet that look like ASCII ones. If the inventory or the directory spells it the same way, nothing is wrong; "+
			"if it has ASCII letters, this matches nothing.", line, place)})
	}
}

func (c *characters) report(place string, bad []rune, n *yaml.Node, tail string) {
	line := c.lineOf(n, bad[0])
	what := make([]string, len(bad))
	for i, r := range bad {
		what[i] = describeRune(r)
		c.claimed[[2]int{line, int(r)}] = true
	}
	c.out = append(c.out, CharacterIssue{Line: line, Message: fmt.Sprintf("line %d: %s has %s. %s", line, place,
		strings.Join(what, " and "), tail)})
}

// lineOf is the line the character is on: the scalar's own line, or, for a
// block scalar that holds it on a later line, that line.
func (c *characters) lineOf(n *yaml.Node, r rune) int {
	n = yamlDeref(n)
	if n == nil || n.Line < 1 || n.Line > len(c.lines) {
		return 1
	}
	if strings.ContainsRune(c.lines[n.Line-1], r) || n.Style&(yaml.LiteralStyle|yaml.FoldedStyle) == 0 {
		return n.Line
	}
	indent := func(s string) int { return len(s) - len(strings.TrimLeft(s, " \t")) }
	head := indent(c.lines[n.Line-1])
	for i := n.Line; i < len(c.lines); i++ {
		if strings.TrimSpace(c.lines[i]) != "" && indent(c.lines[i]) <= head {
			break
		}
		if strings.ContainsRune(c.lines[i], r) {
			return i + 1
		}
	}
	return n.Line
}

// breaks finds the characters that fail the file wherever they are: in the
// text itself, and in a scalar a YAML escape wrote.
func (c *characters) breaks(doc *yaml.Node) {
	rs := []rune(c.text)
	line := 1
	for i, r := range rs {
		switch {
		case r == '\n':
			line++
		case r == '\r' && i+1 < len(rs) && rs[i+1] == '\n':
		case r == '\r' || r == '\u0085' || r == '\u2028' || r == '\u2029':
			c.breakIssue(line, r)
			line++
		case reorders(r):
			c.breakIssue(line, r)
		}
	}
	var walk func(n *yaml.Node)
	walk = func(n *yaml.Node) {
		if n.Kind == yaml.ScalarNode {
			for _, r := range n.Value {
				if (reorders(r) || isBreak(r)) && !strings.ContainsRune(c.text, r) {
					c.breakIssue(n.Line, r)
				}
			}
		}
		for _, k := range n.Content {
			walk(k)
		}
	}
	walk(doc)
}

func (c *characters) breakIssue(line int, r rune) {
	if c.claimed[[2]int{line, int(r)}] {
		return
	}
	c.claimed[[2]int{line, int(r)}] = true
	tail := "A line can read differently from what it says. Delete it."
	if isBreak(r) {
		tail = "Many editors show one line here, and port49 reads two. Delete it."
	}
	c.out = append(c.out, CharacterIssue{Line: line, Message: fmt.Sprintf("line %d: the file has %s. %s", line,
		describeRune(r), tail)})
}

func isBreak(r rune) bool { return r == '\r' || r == '\u0085' || r == '\u2028' || r == '\u2029' }

// reorders is a character that changes the reading direction of the text
// around it: the embeddings, overrides and isolates. The plain direction
// marks that right-to-left languages use in honest text are not.
func reorders(r rune) bool { return r >= '\u202a' && r <= '\u202e' || r >= '\u2066' && r <= '\u2069' }

// yamlLines splits text where YAML ends a line: LF, CR LF, a lone CR, NEL,
// LS and PS. The line numbers of the tree count them so.
func yamlLines(text string) []string {
	var out []string
	start := 0
	rs := []rune(text)
	flush := func(end int) { out = append(out, string(rs[start:end])) }
	for i := 0; i < len(rs); i++ {
		switch rs[i] {
		case '\r':
			flush(i)
			if i+1 < len(rs) && rs[i+1] == '\n' {
				i++
			}
			start = i + 1
		case '\n', '\u0085', '\u2028', '\u2029':
			flush(i)
			start = i + 1
		}
	}
	flush(len(rs))
	return out
}

// escaped writes every character outside printable ASCII as \uXXXX, so the
// output never carries one raw.
func escaped(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r >= ' ' && r < 0x7f:
			b.WriteRune(r)
		case r > 0xffff:
			fmt.Fprintf(&b, "\\U%08X", r)
		default:
			fmt.Fprintf(&b, "\\u%04x", r)
		}
	}
	return b.String()
}

// The tree of the file: where a value sits. A key may be an alias and a
// mapping may take its keys from a merge key, as the loader reads them.

func yamlDeref(n *yaml.Node) *yaml.Node {
	for n != nil && n.Kind == yaml.AliasNode {
		n = n.Alias
	}
	return n
}

// yamlPair is the key node and the value node of key in a mapping.
func yamlPair(m *yaml.Node, key string) (k, v *yaml.Node) {
	m = yamlDeref(m)
	if m == nil || m.Kind != yaml.MappingNode {
		return nil, nil
	}
	var merged [2]*yaml.Node
	for i := 0; i+1 < len(m.Content); i += 2 {
		kn := yamlDeref(m.Content[i])
		switch {
		case kn.Kind == yaml.ScalarNode && kn.Value == key && kn.Tag != "!!merge":
			return kn, yamlDeref(m.Content[i+1])
		case kn.Tag == "!!merge" && merged[1] == nil:
			from := yamlDeref(m.Content[i+1])
			if from != nil && from.Kind == yaml.SequenceNode {
				for _, e := range from.Content {
					if mk, mv := yamlPair(e, key); mv != nil {
						merged = [2]*yaml.Node{mk, mv}
						break
					}
				}
			} else if mk, mv := yamlPair(from, key); mv != nil {
				merged = [2]*yaml.Node{mk, mv}
			}
		}
	}
	return merged[0], merged[1]
}

func yamlField(m *yaml.Node, key string) *yaml.Node {
	_, v := yamlPair(m, key)
	return v
}

func yamlItems(n *yaml.Node) []*yaml.Node {
	if n = yamlDeref(n); n == nil || n.Kind != yaml.SequenceNode {
		return nil
	}
	return n.Content
}

func nodeAt(items []*yaml.Node, i int) *yaml.Node {
	if i < len(items) {
		return yamlDeref(items[i])
	}
	return nil
}
