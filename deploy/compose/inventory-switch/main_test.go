package main

import (
	"os"
	"reflect"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

func TestTheSwitchChangesOnlyWhereTheDevicesComeFrom(t *testing.T) {
	service := map[string]any{"url": serviceURL, "verify_key_files": []any{verifyKeys[0], verifyKeys[1]}}
	for name, c := range map[string]struct {
		in   string
		want map[string]any
	}{
		"a file": {"listen: 1\ninventory_file: /x\npolicy: {file: /p}\n",
			map[string]any{"listen": 1, "policy": map[string]any{"file": "/p"}, "inventory": map[string]any{"service": service}}},
		"limits stay": {"inventory_file: /x\ninventory: {max_removed_percent: 20}\n",
			map[string]any{"inventory": map[string]any{"max_removed_percent": 20, "service": service}}},
		"an empty block": {"inventory_file: /x\ninventory:\n", map[string]any{"inventory": map[string]any{"service": service}}},
		"a service of its own": {"inventory: {service: {url: https://mine}}\n",
			map[string]any{"inventory": map[string]any{"service": map[string]any{"url": "https://mine"}}}},
	} {
		out, err := use([]byte(c.in))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		var got map[string]any
		if err := yaml.Unmarshal(out, &got); err != nil || !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: %v %v, want %v", name, got, err, c.want)
		}
	}
	for name, in := range map[string]string{"no YAML": "token: [hunter2", "a list": "- a\n", "no file": "", "inventory is a word": "inventory: hunter2\n"} {
		if out, err := use([]byte(in)); err == nil || strings.Contains(err.Error(), "hunter2") {
			t.Errorf("%s: %s %v", name, out, err)
		}
	}
}

// The shipped files keep everything else, their comments too.
func TestTheShippedConfigsSwitch(t *testing.T) {
	for _, name := range []string{"port49d.yaml", "port49-broker.yaml"} {
		raw, err := os.ReadFile("../config/" + name)
		if err != nil {
			t.Fatal(err)
		}
		out, err := use(raw)
		if err != nil {
			t.Fatal(err)
		}
		var was, is map[string]any
		if yaml.Unmarshal(raw, &was) != nil || yaml.Unmarshal(out, &is) != nil {
			t.Fatal("not YAML")
		}
		// The shipped files leave inventory_file to its default, so the switch only adds the service.
		if was["inventory_file"] != nil || is["inventory_file"] != nil || is["inventory"] == nil {
			t.Fatalf("%s: %v, then %v", name, was["inventory_file"], is["inventory"])
		}
		delete(is, "inventory")
		if !reflect.DeepEqual(was, is) {
			t.Errorf("%s: something else changed", name)
		}
	}
}
