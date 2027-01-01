package helm

import (
	"path/filepath"
	"testing"
)

// covers reports whether every label of a policy's podSelector is on the pod.
func covers(selector, labels any) bool {
	want, _ := selector.(map[string]any)
	for k, v := range want {
		if str(at(labels, k)) != str(v) {
			return false
		}
	}
	return true
}

// The example policy lets every port of every pod through, and none that no pod has. An empty from would let everyone in.
func TestTheExampleNetworkPolicyFitsTheChart(t *testing.T) {
	_, pub := signingKey(t)
	pods := render(t, goRender, inventoryValues(t, map[string]any{"signingPublicKey": pub})+"tlsListener: {enabled: true, existingSecret: devices-tls}\n")
	etcd := decodeDocs(t, "statefulset.yaml", []byte(read(t, "deploy/helm/port49/examples/etcd/statefulset.yaml")))
	policies := decodeDocs(t, "network-policy.yaml", []byte(read(t, filepath.Join("deploy", "helm", "port49", "examples", "network-policy.yaml"))))
	if len(policies) == 0 {
		t.Fatal("the example holds no policy")
	}
	used := map[string]bool{}
	seen := 0
	for ns, sets := range map[string][]doc{"port49": of(pods, "StatefulSet"), "port49-etcd": of(etcd, "StatefulSet")} {
		for _, s := range sets {
			seen++
			open := map[string]bool{}
			for _, p := range policies {
				if str(at(p, "metadata", "namespace")) != ns || !covers(at(p, "spec", "podSelector", "matchLabels"), at(s, "spec", "template", "metadata", "labels")) {
					continue
				}
				for _, rule := range list(at(p, "spec", "ingress")) {
					if len(list(at(rule, "from"))) == 0 || len(list(at(rule, "ports"))) == 0 {
						t.Errorf("%s: a rule without from or ports lets everyone in", nameOf(p))
					}
					for _, port := range list(at(rule, "ports")) {
						open[str(at(port, "port"))] = true
					}
				}
			}
			for _, c := range list(at(s, "spec", "template", "spec", "containers")) {
				for _, port := range list(at(c, "ports")) {
					n := str(at(port, "containerPort"))
					used[n] = true
					if !open[n] {
						t.Errorf("%s listens on %s, and the example lets nobody reach it", nameOf(s), n)
					}
				}
			}
		}
	}
	if seen != 4 {
		t.Errorf("checked %d StatefulSets, want port49d, the broker, port49-inventory and etcd", seen)
	}
	for _, p := range policies {
		for _, rule := range list(at(p, "spec", "ingress")) {
			for _, port := range list(at(rule, "ports")) {
				if n := str(at(port, "port")); !used[n] {
					t.Errorf("%s opens %s, and no pod listens there", nameOf(p), n)
				}
			}
		}
	}
	for _, d := range pods {
		if kindOf(d) == "NetworkPolicy" {
			t.Error("the chart makes a NetworkPolicy by itself")
		}
	}
}
