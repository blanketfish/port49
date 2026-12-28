package kind

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"slices"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

// esoStore is the SecretStore that every shipped ExternalSecret names (examples/external-secret.yaml). The smoke
// replaces the store's provider with the fake one under this same name, so the ExternalSecrets run as shipped.
const esoStore = "port49-vault"

// ESOEntry is one file of a Secret that a shipped ExternalSecret asks the store for: the field Property of the Vault secret Remote, decoded from
// base64 when Base64 is set (the encryption key, which is raw bytes).
type ESOEntry struct {
	Secret, Key, Remote, Property string
	Base64                        bool
}

// esoAll is the Key and the Property of an entry for `dataFrom: [{extract: {key: ...}}]`: every field of the Vault secret Remote is a file of
// the Secret, whatever the fields are (the issuing CA's, whose rotation adds and removes some).
const esoAll = "*"

// ESOValue is what the fake store holds for one field: the stack's file, which is stored as base64 when the entry decodes it. Path is empty for
// a value the stack makes up.
type ESOValue struct {
	Path   string
	Base64 bool
}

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
		from, _ := spec["dataFrom"].([]any)
		if len(data) == 0 && len(from) == 0 {
			return out, fmt.Errorf("%s: the ExternalSecret for %s has no data", file, name)
		}
		for _, f := range from {
			m, _ := f.(map[string]any)
			ex, _ := m["extract"].(map[string]any)
			rk, _ := ex["key"].(string)
			if rk == "" || len(m) != 1 || len(ex) != 1 {
				return out, fmt.Errorf("%s: the dataFrom of %s is not one extract of a remote key alone, which is all the smoke runs", file, name)
			}
			out.Entries = append(out.Entries, ESOEntry{name, esoAll, rk, esoAll, false})
		}
		for _, e := range data {
			m, _ := e.(map[string]any)
			remote, _ := m["remoteRef"].(map[string]any)
			key, _ := m["secretKey"].(string)
			rk, _ := remote["key"].(string)
			prop, _ := remote["property"].(string)
			dec, _ := remote["decodingStrategy"].(string)
			if key == "" || rk == "" || prop == "" {
				return out, fmt.Errorf("%s: an entry of %s has no secretKey, remote key or property", file, name)
			}
			if dec != "" && dec != "Base64" {
				return out, fmt.Errorf("%s: the entry %s of %s decodes with %q, which the smoke does not know", file, key, name, dec)
			}
			out.Entries = append(out.Entries, ESOEntry{name, key, rk, prop, dec == "Base64"})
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
// madeUp names the keys the stack has no file for and makes up (a second device-key version). It returns the fake
// store's data, remote key -> field -> value, and the keys each Secret must end with. It refuses an
// entry that has no file and is not made up, one field that two files would fill, and a Secret in have that no
// entry makes, so an example that drifts from what the install needs fails before the cluster is touched.
func ESOPlan(entries []ESOEntry, have map[string]map[string]string, madeUp func(secret, key string) bool) (store map[string]map[string]ESOValue, keys map[string][]string, err error) {
	store, keys = map[string]map[string]ESOValue{}, map[string][]string{}
	for _, e := range entries {
		if e.Key == esoAll {
			// every file the stack has for the Secret is a field of the one Vault secret
			if len(have[e.Secret]) == 0 {
				return nil, nil, fmt.Errorf("an example takes every field of %s into %s, which the stack has no files for", e.Remote, e.Secret)
			}
			if store[e.Remote] == nil {
				store[e.Remote] = map[string]ESOValue{}
			}
			for k, path := range have[e.Secret] {
				store[e.Remote][k] = ESOValue{Path: path}
				keys[e.Secret] = append(keys[e.Secret], k)
			}
			continue
		}
		path, ok := have[e.Secret][e.Key]
		switch {
		case ok:
		case madeUp != nil && madeUp(e.Secret, e.Key):
			path = ""
		default:
			return nil, nil, fmt.Errorf("an example makes %s with the file %s, which the stack has no file for", e.Secret, e.Key)
		}
		if store[e.Remote] == nil {
			store[e.Remote] = map[string]ESOValue{}
		}
		v := ESOValue{path, e.Base64}
		if old, dup := store[e.Remote][e.Property]; dup && old != v {
			return nil, nil, fmt.Errorf("the remote key %s, field %s, fills two different files", e.Remote, e.Property)
		}
		store[e.Remote][e.Property] = v
		keys[e.Secret] = append(keys[e.Secret], e.Key)
	}
	for s := range have {
		if keys[s] == nil {
			return nil, nil, fmt.Errorf("no example makes %s, which the install reads", s)
		}
	}
	for s, files := range have {
		for k := range files {
			if !slices.Contains(keys[s], k) {
				return nil, nil, fmt.Errorf("no entry of an example makes the file %s of %s, which the install reads", k, s)
			}
		}
	}
	for s := range keys {
		sort.Strings(keys[s])
	}
	return store, keys, nil
}

// commentedEntries are the entries that an example ships commented out, with the comment's own words, and that the stack uses: the group does what
// the comment tells a person to do, which proves the comment. Each is the secretKey and the remote key.
var commentedEntries = map[string][][2]string{
	"external-secret-install.yaml": {{"idp-ca.pem", "port49/broker/idp-ca"}},
}

// UseCommentedEntries removes the `#` before the commented entries that the stack needs. An entry that the example no longer has fails by name.
func UseCommentedEntries(file, body string) (string, error) {
	for _, e := range commentedEntries[file] {
		off := "    # - secretKey: " + e[0] + "\n    #   remoteRef: {key: " + e[1] + ", property: value}\n"
		on := "    - secretKey: " + e[0] + "\n      remoteRef: {key: " + e[1] + ", property: value}\n"
		if !strings.Contains(body, off) {
			return "", fmt.Errorf("%s has no commented entry for %s from %s", file, e[0], e[1])
		}
		body = strings.Replace(body, off, on, 1)
	}
	return body, nil
}
