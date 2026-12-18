// Command inventory-switch prints a port49d.yaml or port49-broker.yaml that takes the devices from port49-inventory in place
// of inventory_file. setup.sh runs it on its copies when compose.inventory.yaml is in use; the file itself stays as it is.
package main

import (
	"bytes"
	"errors"
	"fmt"
	"os"

	"gopkg.in/yaml.v3"
)

const serviceURL = "https://port49-inventory:8443"

// setup.sh writes both: the current key, and the one before while the key is being replaced.
var verifyKeys = []string{"/etc/port49/inventory-signing.pub", "/etc/port49/inventory-signing-old.pub"}

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: inventory-switch FILE")
		os.Exit(2)
	}
	raw, err := os.ReadFile(os.Args[1])
	if err == nil {
		raw, err = use(raw)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "inventory-switch: %s: %v\n", os.Args[1], err)
		os.Exit(1)
	}
	os.Stdout.Write(raw)
}

// use is raw without inventory_file and with inventory.service. Every other key stays, the limits under inventory: too, and so
// does an inventory.service that the file has already.
func use(raw []byte) ([]byte, error) {
	var doc yaml.Node
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		return nil, errors.New("it isn't YAML; run check-config on it to see the line") // the parser's error can quote the file
	}
	if len(doc.Content) != 1 || doc.Content[0].Kind != yaml.MappingNode {
		return nil, errors.New("it isn't a list of settings")
	}
	top := doc.Content[0]
	for i := 0; i+1 < len(top.Content); i += 2 {
		if top.Content[i].Value == "inventory_file" {
			top.Content = append(top.Content[:i], top.Content[i+2:]...)
			break
		}
	}
	inv := child(top, "inventory")
	if inv == nil || inv.Kind != yaml.MappingNode {
		return nil, errors.New("its inventory: holds no settings")
	}
	if svc := child(inv, "service"); len(svc.Content) == 0 {
		var want yaml.Node
		if err := want.Encode(struct {
			URL  string   `yaml:"url"`
			Keys []string `yaml:"verify_key_files"`
		}{serviceURL, verifyKeys}); err != nil {
			return nil, err
		}
		*svc = want
	}
	var out bytes.Buffer
	enc := yaml.NewEncoder(&out)
	enc.SetIndent(2)
	if err := enc.Encode(&doc); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

// child is the value of key in m, added as an empty mapping if m has no such key or an empty one.
func child(m *yaml.Node, key string) *yaml.Node {
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			if v := m.Content[i+1]; v.Tag == "!!null" {
				*v = yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
			}
			return m.Content[i+1]
		}
	}
	v := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
	m.Content = append(m.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: key}, v)
	return v
}
