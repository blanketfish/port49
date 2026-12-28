package kind

// The Secrets of the install from the shipped External Secrets examples, through the operator's fake provider
// (the smoke's group eso). The examples are applied as shipped: only the store is swapped, a SecretStore named
// port49-vault whose provider is the fake one and whose data is the stack's own files. So what runs is what an
// operator copies, down to the Vault paths, the creationPolicy and the refresh policy.
//
// Nothing here prints a value: a file's bytes go to kubectl on its standard input, and a Secret is read for the
// names of its keys only.

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/blanketfish/port49/tests/kind/kindtest"
	"github.com/blanketfish/port49/tests/shapes/shapetest"
)

// esoGroup is the group of cells whose cluster has its Secrets made by the examples.
const esoGroup = "eso"

// exampleCells are the cells of that group: they need such a cluster, so the run of every cell on one cluster leaves them out.
func exampleCells() map[string]bool {
	out := map[string]bool{}
	for _, g := range SmokeGroups {
		if g.Name == esoGroup {
			for _, c := range g.Cells {
				out[c] = true
			}
		}
	}
	return out
}

var versionedKey = regexp.MustCompile(`^[a-z0-9_]+_v[0-9]+$`)

// installESO installs the operator from the pinned chart (Makefile: ESO_VERSION, ESO_CHART_SHA256), as L82 does.
func (s *smoke) installESO() {
	t := s.t
	t.Helper()
	helm := exec.Command(kindtest.Bin(t, "HELM_BIN"), "--kubeconfig", s.c.Kubeconfig, "--kube-context", s.c.Context(),
		"upgrade", "--install", "external-secrets", kindtest.Bin(t, "ESO_CHART"), "-n", "external-secrets", "--create-namespace",
		"--set", "installCRDs=true", "--set", "bitwarden-sdk-server.enabled=false", "--wait", "--timeout", "6m")
	if out, err := helm.CombinedOutput(); err != nil {
		t.Fatalf("helm install of the External Secrets Operator: %v\n%s", err, kindtest.Filter(string(out)))
	}
}

// fillFromExamples applies the example files and waits for the Secrets they make. have is Secret name -> key -> the
// stack's file for it. A file of the install that no example makes, or a key that an example makes and the stack has
// no file for, fails by name before anything is applied; so does a Secret that ends with other keys than the
// examples' entries.
func (s *smoke) fillFromExamples(have map[string]map[string]string, files ...string) {
	t := s.t
	t.Helper()
	var entries []ESOEntry
	var manifests [][]byte
	for _, f := range files {
		body, err := UseCommentedEntries(f, readFile(t, filepath.Join(s.root, "deploy", "helm", "port49", "examples", f)))
		if err != nil {
			t.Fatal(err)
		}
		ex, err := ParseESOExample(f, []byte(body))
		if err != nil {
			t.Fatal(err)
		}
		entries = append(entries, ex.Entries...)
		manifests = append(manifests, ex.ExternalSecrets...)
	}
	store, want, err := ESOPlan(entries, have, func(secret, key string) bool {
		return secret == "port49-device-keys" && versionedKey.MatchString(key) // a second version, which no file of the stack is
	})
	if err != nil {
		t.Fatal(err)
	}
	if s.esoData == nil {
		s.esoData = map[string]map[string]string{}
	}
	for r, fields := range store {
		if s.esoData[r] == nil {
			s.esoData[r] = map[string]string{}
		}
		for prop, v := range fields {
			switch {
			case v.Path == "":
				b := make([]byte, 32)
				if _, err := rand.Read(b); err != nil {
					t.Fatal(err)
				}
				s.esoData[r][prop] = hex.EncodeToString(b)
			case v.Base64:
				raw, err := os.ReadFile(v.Path)
				if err != nil {
					t.Fatal(err)
				}
				s.esoData[r][prop] = base64.StdEncoding.EncodeToString(raw)
			default:
				s.esoData[r][prop] = readFile(t, v.Path)
			}
		}
	}
	s.applyStore()
	for _, m := range manifests {
		if _, err := s.c.KubectlTry(string(m), "-n", ns, "apply", "-f", "-"); err != nil {
			t.Fatalf("applying a shipped ExternalSecret: %v", err)
		}
	}
	s.c.Kubectl("-n", ns, "wait", "--for=condition=Ready", "externalsecret", "--all", "--timeout=240s")
	for name, keys := range want {
		got := strings.Fields(s.c.Kubectl("-n", ns, "get", "secret", name, "-o", `go-template={{range $k, $v := .data}}{{$k}} {{end}}`))
		sort.Strings(got)
		if strings.Join(got, " ") != strings.Join(keys, " ") {
			t.Fatalf("the example made the Secret %s with the keys %v, want %v", name, got, keys)
		}
	}
	// What the Secret holds is the stack's file, byte for byte (compared as base64, as kubectl returns it, and never printed): the encryption key is
	// raw bytes, which went through the store as base64.
	for name, files := range have {
		for key, path := range files {
			raw, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			got := s.c.Kubectl("-n", ns, "get", "secret", name, "-o", "jsonpath={.data."+strings.ReplaceAll(key, ".", `\.`)+"}")
			if got != base64.StdEncoding.EncodeToString(raw) {
				if got == "" {
					t.Fatalf("the Secret %s lacks %s, which the stack's config names", name, key)
				}
				t.Fatalf("the Secret %s holds other bytes in %s than the stack's file (%d bytes expected)", name, key, len(raw))
			}
		}
	}
	// No owner on any of them (CreateOrMerge): deleting an ExternalSecret must leave its Secret. And the template's one annotation reached the Secret.
	for name := range want {
		if owner := s.c.Kubectl("-n", ns, "get", "secret", name, "-o", `jsonpath={.metadata.ownerReferences[0].kind}`); owner != "" {
			t.Fatalf("the Secret %s is owned by %q: with creationPolicy CreateOrMerge it has no owner", name, owner)
		}
		if got := s.c.Kubectl("-n", ns, "get", "secret", name, "-o", `jsonpath={.metadata.annotations.argocd\.argoproj\.io/sync-options}`); got != "Prune=false" {
			t.Fatalf("the Secret %s has the annotation sync-options %q, want Prune=false from the ExternalSecret's template", name, got)
		}
	}
}

// applyStore (re)applies the fake store with everything s.esoData holds. The store keeps what an earlier call put in it: the operator reads
// the store again, and a Secret made before must find its values.
func (s *smoke) applyStore() {
	t := s.t
	t.Helper()
	var remotes []string
	for r := range s.esoData {
		remotes = append(remotes, r)
	}
	sort.Strings(remotes)
	var data []map[string]any
	for _, r := range remotes {
		// each Vault secret is a JSON object of its fields: the provider looks `property` up in it
		fields, err := json.Marshal(s.esoData[r])
		if err != nil {
			t.Fatal(err)
		}
		data = append(data, map[string]any{"key": r, "value": string(fields)})
	}
	fake, err := json.Marshal(map[string]any{"apiVersion": "external-secrets.io/v1", "kind": "SecretStore",
		"metadata": map[string]any{"name": esoStore, "namespace": ns},
		"spec":     map[string]any{"provider": map[string]any{"fake": map[string]any{"data": data}}}})
	if err != nil {
		t.Fatal(err)
	}
	// The operator's webhook takes a moment after its pods are Ready.
	shapetest.WaitFor(t, "the SecretStore to be accepted", 3*time.Minute, func() bool {
		_, err := s.c.KubectlTry(string(fake), "apply", "-f", "-")
		return err == nil
	})
}

// setStoreValue changes one value in the fake store, as someone changing a value in Vault would.
func (s *smoke) setStoreValue(remote, field, value string) {
	s.t.Helper()
	if _, ok := s.esoData[remote][field]; !ok {
		s.t.Fatalf("the fake store has no %s field %s", remote, field)
	}
	s.esoData[remote][field] = value
	s.applyStore()
}
