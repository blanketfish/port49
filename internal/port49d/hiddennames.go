package port49d

import (
	"fmt"
	"io"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/blanketfish/port49/internal/admission"
	"github.com/blanketfish/port49/internal/config"
	"github.com/blanketfish/port49/internal/platform"
	"github.com/blanketfish/port49/internal/policy"
)

// hiddenName is a name port49 prints with a part hidden, as what comes after a word like `psk` may be a secret
// (platform.HideSecrets). kind is what it names. line is where the policy file has it; an inventory name's is looked
// up when it is said. address is the first one of the first device that has an inventory name, if any.
type hiddenName struct {
	kind, name string
	line       int
	address    string
}

// policyNames is each section of a policy file that names something, and what.
var policyNames = [][2]string{{"scopes", "scope"}, {"roles", "role"}, {"subjects", "subject"},
	{"privilege_levels", "privilege level"}}

// inventoryKinds is each key of an inventory file's device that the filter reads, as hiddenName's kind.
var inventoryKinds = [][2]string{{"name", "device"}, {"platform", "platform"}}

// hiddenNames is each such name in the inventory and in the policy file, once, in the order they are written.
func hiddenNames(devices []admission.Device, policyFile []byte) []hiddenName {
	var out []hiddenName
	seen := map[[2]string]bool{}
	add := func(n hiddenName) {
		if k := [2]string{n.kind, n.name}; !seen[k] {
			seen[k] = true
			if platform.HideSecrets(n.name) != n.name {
				out = append(out, n)
			}
		}
	}
	for _, d := range devices {
		address := ""
		if len(d.Addresses) > 0 {
			address = d.Addresses[0].String()
		}
		add(hiddenName{kind: "device", name: d.Name, address: address})
		add(hiddenName{kind: "platform", name: d.Platform, address: address})
	}
	for _, s := range policyNames {
		eachItem(policyFile, s[0], func(item *yaml.Node) {
			if n := valueOf(item, "name"); n != nil {
				add(hiddenName{kind: s[1], name: n.Value, line: n.Line})
			}
		})
	}
	return out
}

// eachItem calls f with each item of the list at a YAML file's top-level key.
func eachItem(file []byte, key string, f func(item *yaml.Node)) {
	var doc yaml.Node
	if yaml.Unmarshal(file, &doc) != nil || len(doc.Content) == 0 {
		return
	}
	if list := valueOf(doc.Content[0], key); list != nil {
		for _, item := range list.Content {
			f(item)
		}
	}
}

// valueOf is the value at key in the mapping m, an alias followed, or nil.
func valueOf(m *yaml.Node, key string) *yaml.Node {
	if m.Kind == yaml.AliasNode {
		m = m.Alias
	}
	if m.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			if v := m.Content[i+1]; v.Kind != yaml.AliasNode {
				return v
			}
			return m.Content[i+1].Alias
		}
	}
	return nil
}

// hiddenNameLines is the notice for names, one for each file that has any, without the process's name. noun is what
// each is called, "name" or "new name".
func hiddenNameLines(cfg config.Config, names []hiddenName, noun string) []string {
	inventory, inPolicy := byFile(names)
	var out []string
	if len(inventory) > 0 {
		from := "the inventory from port49-inventory"
		if cfg.InventoryService == nil {
			from = "inventory_file " + cfg.InventoryFile
			inventory = inventoryLines(cfg.InventoryFile, inventory)
		}
		it := itOrOne(inventory)
		out = append(out, fmt.Sprintf("%s: %s hidden in port49's output and in most log records, in case it is a secret: %s. "+
			"The log can still hold %s whole, in a blob record or a session's reply. If %s contains a secret, change that "+
			"secret and rename the device or platform; if not, nothing needs doing", from, partOf(inventory, noun),
			hiddenList(inventory), it, it))
	}
	if len(inPolicy) > 0 {
		them := "it"
		if len(inPolicy) > 1 {
			them = "them"
		}
		out = append(out, fmt.Sprintf("%s %s: %s hidden in port49's output, in case it is a secret: %s. The log's decision "+
			"records still hold %s whole. If %s contains a secret, change that secret and the name; if not, nothing needs "+
			"doing", policyKey(cfg), cfg.Policy.File, partOf(inPolicy, noun), hiddenList(inPolicy), them, itOrOne(inPolicy)))
	}
	return out
}

// inventoryLines is names with the line of the inventory file at path that has each first. One the file no longer
// has, or all where it does not read, has none.
func inventoryLines(path string, names []hiddenName) []hiddenName {
	raw, err := readInventoryFile(path)
	if err != nil {
		return names
	}
	at := map[[2]string]int{}
	eachItem(raw, "devices", func(d *yaml.Node) {
		for _, k := range inventoryKinds {
			if v := valueOf(d, k[0]); v != nil && at[[2]string{k[1], v.Value}] == 0 {
				at[[2]string{k[1], v.Value}] = v.Line
			}
		}
	})
	names = slices.Clone(names)
	for i, n := range names {
		names[i].line = at[[2]string{n.kind, n.name}]
	}
	return names
}

func partOf(names []hiddenName, noun string) string {
	if len(names) == 1 {
		return "part of 1 " + noun + " is"
	}
	return fmt.Sprintf("part of %d %ss is", len(names), noun)
}

func itOrOne(names []hiddenName) string {
	if len(names) == 1 {
		return "it"
	}
	return "one"
}

// hiddenList is names as a line shows them, the first ten: never the part that is hidden.
func hiddenList(names []hiddenName) string {
	const most = 10
	var shown []string
	for _, n := range names[:min(len(names), most)] {
		s := n.kind + " " + platform.Name(n.name)
		switch {
		case n.line > 0:
			s += fmt.Sprintf(" (line %d)", n.line)
		case n.address != "" && n.kind == "device":
			s += " (address " + n.address + ")"
		case n.address != "":
			s += " (device address " + n.address + ")"
		}
		shown = append(shown, s)
	}
	list := strings.Join(shown, ", ")
	if len(names) > most {
		list += fmt.Sprintf(" and %d more", len(names)-most)
	}
	return list
}

// startHiddenNames is the notice for what a start of cfg runs from, pol nil with no policy.
func startHiddenNames(cfg config.Config, pol *policy.Policy) []string {
	var file []byte
	if pol != nil {
		file = pol.Raw()
	}
	return hiddenNameLines(cfg, hiddenNames(cfg.Inventory.Devices, file), "name")
}

// sayHiddenNames says pol's hidden names that was, the policy a swap replaced, did not have. An ordinary name can be
// one for good, so those there before are not said again: the new one would be lost among them.
func sayHiddenNames(w io.Writer, cfg config.Config, proc string, was, pol *policy.Policy) {
	before := map[[2]string]bool{}
	for _, n := range hiddenNames(was.Devices(), was.Raw()) {
		before[[2]string{n.kind, n.name}] = true
	}
	added := slices.DeleteFunc(hiddenNames(pol.Devices(), pol.Raw()),
		func(n hiddenName) bool { return before[[2]string{n.kind, n.name}] })
	for _, l := range hiddenNameLines(cfg, added, "new name") {
		fmt.Fprintf(w, "%s: %s\n", proc, l)
	}
}

// byFile is the names of the inventory and those of the policy.
func byFile(names []hiddenName) (inventory, inPolicy []hiddenName) {
	for _, n := range names {
		if n.kind == "device" || n.kind == "platform" {
			inventory = append(inventory, n)
		} else {
			inPolicy = append(inPolicy, n)
		}
	}
	return inventory, inPolicy
}
