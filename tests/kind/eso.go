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
	"encoding/hex"
	"encoding/json"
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
		ex, err := ParseESOExample(f, []byte(readFile(t, filepath.Join(s.root, "deploy", "helm", "port49", "examples", f))))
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
		s.esoData = map[string]string{}
	}
	for r, path := range store {
		if path == "" {
			b := make([]byte, 32)
			if _, err := rand.Read(b); err != nil {
				t.Fatal(err)
			}
			s.esoData[r] = hex.EncodeToString(b)
		} else {
			s.esoData[r] = readFile(t, path)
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
	// Owner, as shipped: the operator owns what it made.
	for name := range want {
		if owner := s.c.Kubectl("-n", ns, "get", "secret", name, "-o", `jsonpath={.metadata.ownerReferences[0].kind}`); owner != "ExternalSecret" {
			t.Fatalf("the Secret %s is owned by %q, want an ExternalSecret (creationPolicy: Owner)", name, owner)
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
		data = append(data, map[string]any{"key": r, "value": s.esoData[r]})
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
func (s *smoke) setStoreValue(remote, value string) {
	s.t.Helper()
	if _, ok := s.esoData[remote]; !ok {
		s.t.Fatalf("the fake store has no %s", remote)
	}
	s.esoData[remote] = value
	s.applyStore()
}
