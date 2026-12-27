package kind

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"sort"

	"gopkg.in/yaml.v3"
)

// esoStore is the SecretStore that every shipped ExternalSecret names (examples/external-secret.yaml). The smoke
// replaces the store's provider with the fake one under this same name, so the ExternalSecrets run as shipped.
const esoStore = "port49-vault"

// ESOEntry is one file of a Secret that a shipped ExternalSecret asks the store for.
type ESOEntry struct{ Secret, Key, Remote string }

// ESOExample is what the smoke takes from one shipped example file: what each ExternalSecret asks for, and the
// ExternalSecrets themselves as JSON, exactly as shipped. The file's SecretStore is left out: the fake replaces it.
type ESOExample struct {
	Entries         []ESOEntry
	ExternalSecrets [][]byte
}

// ParseESOExample reads an example file. It refuses an ExternalSecret that doesn't name the namespaced SecretStore
// port49-vault, one that names a namespace (the smoke applies it with -n), and an entry without a remote key,
// so a shipped example that the smoke could not run as it is fails here.
func ParseESOExample(file string, body []byte) (ESOExample, error) {
	var out ESOExample
	dec := yaml.NewDecoder(bytes.NewReader(body))
	for {
		var d map[string]any
		if err := dec.Decode(&d); err == io.EOF {
			break
		} else if err != nil {
			return out, fmt.Errorf("%s: %w", file, err)
		}
		if d["kind"] != "ExternalSecret" {
			continue
		}
		meta, _ := d["metadata"].(map[string]any)
		spec, _ := d["spec"].(map[string]any)
		ref, _ := spec["secretStoreRef"].(map[string]any)
		if ref["kind"] != "SecretStore" || ref["name"] != esoStore {
			return out, fmt.Errorf("%s: an ExternalSecret names the store %v, want the SecretStore %s", file, ref, esoStore)
		}
		if meta["namespace"] != nil {
			return out, fmt.Errorf("%s: an ExternalSecret names a namespace", file)
		}
		target, _ := spec["target"].(map[string]any)
		name, _ := target["name"].(string)
		if name == "" {
			name, _ = meta["name"].(string)
		}
		data, _ := spec["data"].([]any)
		if len(data) == 0 {
			return out, fmt.Errorf("%s: the ExternalSecret for %s has no data", file, name)
		}
		for _, e := range data {
			m, _ := e.(map[string]any)
			remote, _ := m["remoteRef"].(map[string]any)
			key, _ := m["secretKey"].(string)
			rk, _ := remote["key"].(string)
			if key == "" || rk == "" {
				return out, fmt.Errorf("%s: an entry of %s has no secretKey or remote key", file, name)
			}
			out.Entries = append(out.Entries, ESOEntry{name, key, rk})
		}
		b, err := json.Marshal(d)
		if err != nil {
			return out, err
		}
		out.ExternalSecrets = append(out.ExternalSecrets, b)
	}
	if len(out.Entries) == 0 {
		return out, fmt.Errorf("%s: no ExternalSecret", file)
	}
	return out, nil
}

// ESOPlan matches the entries of the examples with the files the stack has: have is Secret name -> key -> file path.
// extra names the keys the stack has no file for and makes up (a second device-key version). It returns the fake
// store's data, remote key -> file path ("" for a made-up one), and the keys each Secret must end with. It refuses an
// entry that has no file and is not made up, one remote key that two files would fill, and a Secret in have that no
// entry makes, so an example that drifts from what the install needs fails before the cluster is touched.
func ESOPlan(entries []ESOEntry, have map[string]map[string]string, madeUp func(secret, key string) bool) (store map[string]string, keys map[string][]string, err error) {
	store, keys = map[string]string{}, map[string][]string{}
	for _, e := range entries {
		path, ok := have[e.Secret][e.Key]
		switch {
		case ok:
		case madeUp != nil && madeUp(e.Secret, e.Key):
			path = ""
		default:
			return nil, nil, fmt.Errorf("an example makes %s with the file %s, which the stack has no file for", e.Secret, e.Key)
		}
		if old, dup := store[e.Remote]; dup && old != path {
			return nil, nil, fmt.Errorf("the remote key %s fills two different files", e.Remote)
		}
		store[e.Remote] = path
		keys[e.Secret] = append(keys[e.Secret], e.Key)
	}
	for s := range have {
		if keys[s] == nil {
			return nil, nil, fmt.Errorf("no example makes %s, which the install reads", s)
		}
	}
	for s := range keys {
		sort.Strings(keys[s])
	}
	return store, keys, nil
}
