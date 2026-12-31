package config

import (
	"fmt"
	"strings"

	"gopkg.in/yaml.v3"
)

// A block that is written with nothing under it decodes to the same as no block, and for some the two mean different
// things: an `inventory.service:` whose lines are still commented would read the file of an earlier install, and a
// `stores.directory.etcd:` with no endpoints would run on the memory store. Each is refused where it stands, with what
// goes in it. A block whose presence changes nothing is not in the list.
var emptyBlocks = []struct{ path, hint string }{
	{"inventory", "name inventory.service, or a limit such as max_removed_percent, or remove the key"},
	{"inventory.service", "name url and verify_key_files, or remove the key to read the devices from the inventory file"},
	{"stores", "name stores.directory, with an etcd block that has endpoints, or remove the key for the memory store"},
	{"stores.directory", "name etcd, with endpoints, or backend: memory, or remove the key"},
	{"stores.session", "name etcd, with endpoints, or remove the key so that stores.directory holds the sessions too"},
	{"stores.directory.etcd", "name endpoints: every member's URL"},
	{"stores.session.etcd", "name endpoints: every member's URL"},
	{"broker", "name what the broker needs (certificates, identity, policy_file), or remove the key"},
	{"broker.identity", "name humans and workloads, or remove the key"},
	{"broker.identity.issuance", "write issuance: {} to turn on issuing with its defaults, or remove the key"},
	{"broker.directory", "name servers, bind and base_dn, or remove the key"},
}

// nullMeansNone is the one block that may be written null: the chart takes inventory.service out with `service: null`.
const nullMeansNone = "inventory.service"

// emptyBlockOf is the refusal for a block of emptyBlocks that raw writes with nothing under it, or nil.
func emptyBlockOf(raw []byte) error {
	var doc yaml.Node
	if yaml.Unmarshal(raw, &doc) != nil || doc.Kind != yaml.DocumentNode || len(doc.Content) != 1 {
		return nil // decode says what is wrong with it
	}
	for _, b := range emptyBlocks {
		if isNullKey(doc.Content[0], strings.Split(b.path, "."), b.path == nullMeansNone) {
			return fmt.Errorf("%s is empty: %s", b.path, b.hint)
		}
	}
	return nil
}

// isNullKey is whether the mapping n holds path, and the last key's value is empty.
func isNullKey(n *yaml.Node, path []string, nullOK bool) bool {
	for n != nil && n.Kind == yaml.MappingNode {
		var next *yaml.Node
		for i := 0; i+1 < len(n.Content); i += 2 {
			if n.Content[i].Value == path[0] {
				next = n.Content[i+1]
			}
		}
		if next == nil {
			return false
		}
		if len(path) == 1 {
			// Nothing written is a mistake. null or ~ written is a decision only where it has a use.
			return next.Kind == yaml.ScalarNode && next.Tag == "!!null" && (!nullOK || next.Value == "")
		}
		n, path = next, path[1:]
	}
	return false
}
