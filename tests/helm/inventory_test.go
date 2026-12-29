package helm

import (
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"net"
	"net/url"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/blanketfish/port49/internal/edkey"
	"github.com/blanketfish/port49/internal/inventory"
)

// signingKey is a new signing key and its public half, as `port49d key inventory` writes them.
func signingKey(t *testing.T) (key, pub string) {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	k, p, err := edkey.EncodeEd25519(priv)
	if err != nil {
		t.Fatal(err)
	}
	return string(k), string(p)
}

// inventoryValues is examples/values-inventory.yaml with more values under inventoryService.
func inventoryValues(t *testing.T, more map[string]any) string {
	t.Helper()
	v := parseValuesFile(t, filepath.Join(chartDir, "examples", "values-inventory.yaml"))
	mergeInto(v, map[string]any{"inventoryService": more})
	b, err := yaml.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func inventoryOn(t *testing.T) string {
	_, pub := signingKey(t)
	return inventoryValues(t, map[string]any{"signingPublicKey": pub})
}

// With sync filled, port49d and the brokers ask the service, and its config loads. With sync empty, nothing is there.
func checkInventoryService(t *testing.T, r renderer) {
	for _, d := range render(t, r, "") {
		if strings.Contains(nameOf(d), "inventory") {
			t.Errorf("%s %s renders with no sync", kindOf(d), nameOf(d))
		}
	}
	key, pub := signingKey(t)
	docs := render(t, r, inventoryValues(t, map[string]any{"signingPublicKey": pub})+
		"config: {port49d: {inventory: {max_removed_percent: 20}}, inventory: {interval: 5m}}\n")
	tr := newTree(t)
	d, b := tr.load(docs)
	if d.InventoryFile != "" || b.InventoryFile != "" || d.InventoryService == nil || b.InventoryService == nil {
		t.Fatalf("port49d and the broker must ask the service alone: files %q %q", d.InventoryFile, b.InventoryFile)
	}
	if d.InventoryLimits.MaxRemovedPercent != 20 {
		t.Errorf("a limit in config.port49d is lost: %d", d.InventoryLimits.MaxRemovedPercent)
	}
	for who, c := range map[string][2]string{
		"port49d": {d.InventoryService.StateDir, "/var/spool/port49d/data/inventory"},
		"broker":  {b.InventoryService.StateDir, "/var/lib/port49-broker/inventory"},
	} {
		if got := strings.TrimPrefix(c[0], tr.dir); got != c[1] {
			t.Errorf("%s keeps its copy in %s, want %s", who, got, c[1])
		}
	}

	// The volume's root is not private, so the two init containers make and repair each directory.
	for i, want := range []string{"install -d -m 0700 -o 65532 -g 65532 %s ", "chmod -R go-rwx %s "} {
		cmd := str(at(pod(one(t, docs, "StatefulSet", "t-broker")), "initContainers", i, "command", 2))
		for _, dir := range []string{"/var/lib/port49-broker/state", "/var/lib/port49-broker/inventory"} {
			if !strings.Contains(cmd, fmt.Sprintf(want, dir)) {
				t.Errorf("the broker's init container %d leaves out %s: %s", i, dir, cmd)
			}
		}
	}

	// Another name for the service, after its certificate leaked, as the page about its keys sets it.
	const other = "https://t-inventory.port49.svc.cluster.local:8443"
	renamed := newTree(t)
	d2, b2 := renamed.load(render(t, r, inventoryValues(t, map[string]any{"signingPublicKey": pub, "url": other})))
	if d2.InventoryService.URL != other || b2.InventoryService.URL != other || len(d2.InventoryService.VerifyKeyFiles) != 1 ||
		len(b2.InventoryService.VerifyKeyFiles) != 1 || strings.TrimPrefix(b2.InventoryService.StateDir, renamed.dir) != "/var/lib/port49-broker/inventory" {
		t.Errorf("another name for the service: port49d %+v, the broker %+v", d2.InventoryService, b2.InventoryService)
	}
	// Without another name nothing changes, also after an upgrade from a chart that didn't have the value. So no pod restarts.
	for name, url := range map[string]any{"empty": "", "missing": nil, "the same": "https://t-inventory.port49.svc:8445"} {
		same := render(t, r, inventoryValues(t, map[string]any{"signingPublicKey": pub, "url": url})+
			"config: {port49d: {inventory: {max_removed_percent: 20}}, inventory: {interval: 5m}}\n")
		if !reflect.DeepEqual(docs, same) {
			t.Errorf("inventoryService.url %s: the chart renders something else", name)
		}
	}
	// --reuse-values keeps the name. Back on the file, or with the service started alone, port49d and the broker refused to start with both.
	for name, more := range map[string]map[string]any{"sync is empty again": {"sync": []any{}}, "startOnly": {"startOnly": true}} {
		d, b := newTree(t).load(render(t, r, inventoryValues(t, mergeInto(map[string]any{"signingPublicKey": pub, "url": other}, more))))
		if d.InventoryService != nil || b.InventoryService != nil || d.InventoryFile == "" || b.InventoryFile == "" {
			t.Errorf("another name for the service, and %s: port49d and the broker must be on the file alone", name)
		}
	}

	for name, body := range map[string]string{"inventory/signing.key": key, "inventory/source-token": "not-a-real-token",
		"inventory/source-ca.pem": "not-a-real-pem\n", "inventory-tls/tls.crt": "not-a-real-pem\n", "inventory-tls/tls.key": "not-a-real-pem\n"} {
		tr.write("/etc/port49/"+name, body, 0o440)
	}
	data := at(one(t, docs, "ConfigMap", "t-inventory"), "data")
	tr.write("/etc/port49-inventory/policy.yaml", str(at(data, "policy.yaml")), 0o644)
	svc, err := inventory.Load(tr.write("/etc/port49-inventory/port49-inventory.yaml", tr.move(str(at(data, "port49-inventory.yaml"))), 0o644))
	if err != nil {
		t.Fatalf("the rendered port49-inventory.yaml does not load: %v", err)
	}
	if svc.Interval.String() != "5m0s" {
		t.Errorf("config.inventory is lost: interval %s", svc.Interval)
	}

	// The config is where the commands look for it by default, so that `kubectl exec ... port49-inventory sync` needs no --config.
	for _, m := range list(at(pod(one(t, docs, "StatefulSet", "t-inventory")), "containers", 0, "volumeMounts")) {
		if str(at(m, "name")) == "config" && str(at(m, "mountPath")) != "/etc/port49-inventory" {
			t.Errorf("the config is mounted at %s", str(at(m, "mountPath")))
		}
	}

	// The address that the readers ask is the Service's, and its port the one that the pod listens on.
	u, err := url.Parse(d.InventoryService.URL)
	if err != nil || u.Scheme != "https" || u.Hostname() != "t-inventory.port49.svc" || d.InventoryService.URL != b.InventoryService.URL {
		t.Errorf("port49d asks %s and the broker %s", d.InventoryService.URL, b.InventoryService.URL)
	}
	s := one(t, docs, "Service", "t-inventory")
	sts := one(t, docs, "StatefulSet", "t-inventory")
	_, listen, _ := net.SplitHostPort(svc.Listen)
	if str(at(s, "spec", "ports", 0, "port")) != u.Port() || str(at(pod(sts), "containers", 0, "ports", 0, "containerPort")) != listen ||
		at(s, "spec", "publishNotReadyAddresses") != true {
		t.Errorf("the Service is %v, the pod listens on %s and the readers ask %s", at(s, "spec"), listen, u.Port())
	}
	if !reflect.DeepEqual(at(s, "spec", "selector"), at(sts, "spec", "selector", "matchLabels")) {
		t.Error("the Service selects other pods than the StatefulSet's")
	}
	if str(at(sts, "spec", "replicas")) != "1" || len(list(at(sts, "spec", "volumeClaimTemplates"))) != 1 {
		t.Error("the service must be one replica with a volume of its own")
	}
	if at(sts, "spec", "podManagementPolicy") != "Parallel" {
		t.Error("a corrected setting doesn't reach a pod that isn't ready: Kubernetes waits for it under OrderedReady")
	}
}

// startOnly adds the service and leaves port49d and the brokers alone: not even their pods restart.
func checkInventoryStartOnly(t *testing.T, r renderer) {
	_, pub := signingKey(t)
	before := render(t, r, "")
	docs := render(t, r, inventoryValues(t, map[string]any{"signingPublicKey": pub, "startOnly": true}))
	one(t, docs, "StatefulSet", "t-inventory")
	for _, name := range []string{"t-port49d", "t-broker"} {
		if !reflect.DeepEqual(one(t, before, "StatefulSet", name), one(t, docs, "StatefulSet", name)) {
			t.Errorf("startOnly changes %s", name)
		}
	}
	if d, _ := newTree(t).load(docs); d.InventoryService != nil || d.InventoryFile == "" {
		t.Error("with startOnly, port49d must stay on its inventory file")
	}
	if str(at(one(t, docs, "ConfigMap", "t-port49d"), "data", "inventory-signing.pub")) != pub {
		t.Error("port49d's pod needs the public key for `port49 inventory export`")
	}
}

// `helm upgrade --reuse-values`, which the docs tell people to run, keeps the values of the chart before: one without
// inventoryService. The chart must render all the same, and the first switch works with its defaults.
func TestValuesOfAnOlderChartStillRender(t *testing.T) {
	templates, err := filepath.Glob(filepath.Join(chartDir, "templates", "*"))
	if err != nil || len(templates) == 0 {
		t.Fatal("no templates", err)
	}
	for _, f := range templates {
		if b := read(t, strings.TrimPrefix(f, "../../")); strings.Contains(b, ".Values.inventoryService.") || strings.Contains(b, ".Values.config.inventory") {
			t.Errorf("%s reads a value that an older release doesn't have: use port49.inventoryValues", filepath.Base(f))
		}
	}
	// null takes a key out, as in helm
	for _, d := range render(t, goRender, "inventoryService: null\nconfig: {inventory: null}\n") {
		if strings.Contains(nameOf(d), "inventory") {
			t.Errorf("%s %s renders", kindOf(d), nameOf(d))
		}
	}
	_, pub := signingKey(t)
	docs := goRender(t, append(baseValues(t, "inventoryService: null\n"), baseValues(t, inventoryValues(t, map[string]any{"signingPublicKey": pub}))...)...)
	if size := at(one(t, docs, "StatefulSet", "t-inventory"), "spec", "volumeClaimTemplates", 0, "spec", "resources", "requests", "storage"); size != "1Gi" {
		t.Errorf("the volume's size is %v without the new defaults", size)
	}
}

// Whoever has the signing key can make an inventory, so no other pod mounts the service's Secrets, and no ConfigMap has more
// than the public key.
func checkInventorySecrets(t *testing.T, r renderer) {
	docs := render(t, r, enrollmentsOn+inventoryOn(t))
	mounted := 0
	for _, d := range docs {
		body, err := yaml.Marshal(d)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(body), "PRIVATE KEY") {
			t.Errorf("%s %s holds a private key", kindOf(d), nameOf(d))
		}
		for _, secret := range []string{"port49-inventory", "port49-inventory-tls"} {
			if !strings.Contains(string(body), "secretName: "+secret+"\n") {
				continue
			}
			if mounted++; kindOf(d) != "StatefulSet" || nameOf(d) != "t-inventory" {
				t.Errorf("%s %s mounts the Secret %s", kindOf(d), nameOf(d), secret)
			}
		}
	}
	if mounted != 2 {
		t.Errorf("the service's two Secrets are mounted %d times, want each once", mounted)
	}
	if got := secretsOf(pod(one(t, docs, "StatefulSet", "t-inventory"))); len(got) != 3 || !got["port49-etcd-ca"] {
		t.Errorf("the service's pod mounts %v, want its own two Secrets and etcd's CA", got)
	}
}

// While the key is replaced, only the service accepts the old public key too. Then a changed key restarts port49d and the brokers,
// which have no other way to read it: the image has no shell to send a SIGHUP with.
func checkInventoryKeyChange(t *testing.T, r renderer) {
	_, first := signingKey(t)
	_, second := signingKey(t)
	values := func(public, backup string) string {
		return inventoryValues(t, map[string]any{"signingPublicKey": public, "previousSigningPublicKey": backup})
	}
	docs := render(t, r, values(second, first))
	tr := newTree(t)
	if d, b := tr.load(docs); len(d.InventoryService.VerifyKeyFiles) != 1 || len(b.InventoryService.VerifyKeyFiles) != 1 {
		t.Error("port49d or the broker accepts the old key")
	}
	if cm := at(one(t, docs, "ConfigMap", "t-inventory"), "data"); str(at(cm, "inventory-signing-previous.pub")) != first ||
		!strings.Contains(str(at(cm, "port49-inventory.yaml")), "/etc/port49-inventory/inventory-signing-previous.pub") {
		t.Error("the service can't open what it saved with the old key")
	}
	template := func(values, name string) any {
		return at(one(t, render(t, r, values), "StatefulSet", name), "spec", "template")
	}
	for _, name := range []string{"t-port49d", "t-broker"} {
		if reflect.DeepEqual(template(values(first, ""), name), template(values(second, ""), name)) {
			t.Errorf("another signing key doesn't restart %s, so it would go on with the old one", name)
		}
		if !reflect.DeepEqual(template(values(first, ""), name), template(values(first, first), name)) {
			t.Errorf("the service's old key restarts %s", name)
		}
	}
}

type inventoryRefusal struct{ values, want string }

// inventoryRefusals are values that are missing or wrong. Each stops the install, and the message names it and prints none.
func inventoryRefusals(t *testing.T) map[string]inventoryRefusal {
	t.Helper()
	key, pub := signingKey(t)
	on := func(more map[string]any) string {
		v := map[string]any{"signingPublicKey": pub}
		return inventoryValues(t, mergeInto(v, more))
	}
	return map[string]inventoryRefusal{
		"no Secret":                            {on(map[string]any{"existingSecret": ""}), "inventoryService.existingSecret"},
		"no certificate":                       {on(map[string]any{"tls": map[string]any{"existingSecret": ""}}), "inventoryService.tls.existingSecret"},
		"no public key":                        {on(map[string]any{"signingPublicKey": ""}), "the text of signing.pub"},
		"the private key":                      {on(map[string]any{"signingPublicKey": key}), "inventoryService.signingPublicKey isn't a public key"},
		"both keys":                            {on(map[string]any{"signingPublicKey": pub + key}), "inventoryService.signingPublicKey isn't a public key"},
		"no https":                             {on(map[string]any{"url": "port49-inventory.port49.svc.cluster.local:8443"}), "inventoryService.url has to begin with https://"},
		"a path":                               {on(map[string]any{"previousSigningPublicKey": "signing.pub"}), "inventoryService.previousSigningPublicKey isn't a public key"},
		"the old name of the previous key":     {on(map[string]any{"backupSigningPublicKey": pub}), "backupSigningPublicKey is now called inventoryService.previousSigningPublicKey"},
		"a file beside it":                     {on(nil) + "config: {port49d: {inventory_file: /x}}\n", "can't name an inventory_file"},
		"the broker's file":                    {on(nil) + "config: {broker: {inventory_file: /x}}\n", "can't name an inventory_file"},
		"port49d's service beside the file":    {"config: {port49d: {inventory: {service: {url: 'https://x:8443'}}}}\n", "--reset-then-reuse-values --set config.port49d.inventory.service=null"},
		"the broker's service beside the file": {"config: {broker: {inventory: {service: {url: 'https://x:8443'}}}}\n", "--reset-then-reuse-values --set config.broker.inventory.service=null"},
		"an empty service beside the file":     {"config: {port49d: {inventory: {service: {}}}}\n", "--reset-then-reuse-values --set config.port49d.inventory.service=null"},
		"a service of one's own, with startOnly": {on(map[string]any{"startOnly": true}) + "config: {broker: {inventory: {service: {url: 'https://x:8443'}}}}\n",
			"--reset-then-reuse-values --set config.broker.inventory.service=null"},
	}
}

func checkRefused(t *testing.T, name, want, out string, err error) {
	t.Helper()
	if err == nil || !strings.Contains(out, want) {
		t.Errorf("%s: want a message with %q", name, want)
	}
	if strings.Contains(out, "PRIVATE KEY") {
		t.Errorf("%s: the message has the key in it", name)
	}
}

func TestAHalfFilledInventoryServiceIsRefused(t *testing.T) {
	for name, c := range inventoryRefusals(t) {
		_, err := goRenderErr(t, baseValues(t, c.values)...)
		checkRefused(t, name, c.want, fmt.Sprint(err), err)
	}
}

// The message of inventoryOneSource says to take the service out with null. The limits beside it stay.
func TestAnInventoryServiceTakenOutIsTheFile(t *testing.T) {
	const own = "{inventory: {max_removed_percent: 20, service: null}}"
	d, b := newTree(t).load(render(t, goRender, "config: {port49d: "+own+", broker: "+own+"}\n"))
	if d.InventoryService != nil || b.InventoryService != nil || d.InventoryFile == "" || d.InventoryLimits.MaxRemovedPercent != 20 {
		t.Errorf("service: null: port49d %+v", d.InventoryLimits)
	}
}

// port49d and the brokers can ask a port49-inventory that runs elsewhere, if the values take the file out.
func TestAnInventoryServiceElsewhereStillRenders(t *testing.T) {
	const own = "{inventory_file: '', inventory: {service: {url: 'https://x:8443'}}}"
	docs := render(t, goRender, "config: {port49d: "+own+", broker: "+own+"}\n")
	for cm, file := range map[string]string{"t-port49d": "port49d.yaml", "t-broker": "port49-broker.yaml"} {
		if got := str(at(one(t, docs, "ConfigMap", cm), "data", file)); !strings.Contains(got, "url: https://x:8443") {
			t.Errorf("%s has no service: %s", file, got)
		}
	}
}

// The inventory service listens on 8445: 8443 is the broker's port and 8444 the webhook's. The service's own listen setting, its
// container port, its Service and the address that port49d and the brokers ask are one port, checked against each other, and the broker
// stays on 8443.
func checkInventoryPort(t *testing.T, r renderer) {
	docs := render(t, r, inventoryOn(t))
	const port = "8445"
	var cfgListen string
	var inv map[string]any
	if err := yaml.Unmarshal([]byte(str(at(one(t, docs, "ConfigMap", "t-inventory"), "data", "port49-inventory.yaml"))), &inv); err != nil {
		t.Fatal(err)
	}
	cfgListen = str(inv["listen"])
	if cfgListen != ":"+port {
		t.Errorf("the service's listen is %q, want :%s", cfgListen, port)
	}
	sts := pod(one(t, docs, "StatefulSet", "t-inventory"))
	var api any
	for _, p := range list(at(sts, "containers", 0, "ports")) {
		if str(at(p, "name")) == "api" {
			api = p
		}
	}
	if str(at(api, "containerPort")) != port {
		t.Errorf("the service's container port is %v, want %s", at(api, "containerPort"), port)
	}
	svc := one(t, docs, "Service", "t-inventory")
	var svcPort any
	for _, p := range list(at(svc, "spec", "ports")) {
		if str(at(p, "name")) == "api" {
			svcPort = p
		}
	}
	if str(at(svcPort, "port")) != port || str(at(svcPort, "targetPort")) != "api" {
		t.Errorf("the service's Service is %v, want port %s to the container port api", svcPort, port)
	}
	d, b := newTree(t).load(docs)
	want := "https://t-inventory.port49.svc:" + port
	if d.InventoryService == nil || b.InventoryService == nil {
		t.Fatal("port49d or the broker has no inventory service")
	}
	if d.InventoryService.URL != want || b.InventoryService.URL != want {
		t.Errorf("port49d asks %s and the brokers ask %s, want %s", d.InventoryService.URL, b.InventoryService.URL, want)
	}
	// The broker is on 8443, in its container, its Service and its config.
	brokerPorts := list(at(pod(one(t, docs, "StatefulSet", "t-broker")), "containers", 0, "ports"))
	if len(brokerPorts) == 0 || str(at(brokerPorts[0], "containerPort")) != "8443" {
		t.Errorf("the broker's ports are %v, want 8443 first", brokerPorts)
	}
	if got := str(at(cfg(t, docs, "broker"), "broker", "listen")); got != ":8443" {
		t.Errorf("the broker listens on %q, want :8443", got)
	}
	for _, p := range list(at(one(t, docs, "Service", "t-broker"), "spec", "ports")) {
		if str(at(p, "port")) != "8443" {
			t.Errorf("the broker's Service port is %v, want 8443", at(p, "port"))
		}
	}
}
