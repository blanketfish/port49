package kind

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The cells run shipped examples with a few texts changed. An example that changed fails here, without a cluster: in the cell, a Job would call an
// address that isn't there and only time out.
func TestTheSmokesChangesFitTheShippedExamples(t *testing.T) {
	chart := filepath.Join("deploy", "helm", "port49", "examples")
	for name, c := range map[string]struct {
		file   string
		change func(string) (string, error)
		has    []string
		not    []string
	}{
		"the script's CronJob": {filepath.Join("examples", "kubernetes", "backup-cronjob.yaml"),
			func(b string) (string, error) { return workloadExample(b, "https://t-broker.port49.svc:8443", "other") },
			[]string{`"--broker", "https://t-broker.port49.svc:8443"`, "image: port49:dev", "configMap: {name: other}", "namespace: " + ns},
			[]string{"example.com", "netops", "port49:local", "{name: port49-backup}"}},
		"the backup CronJobs": {filepath.Join(chart, "backup-cronjob.yaml"), func(b string) (string, error) { return smokeExample(b) },
			[]string{"namespace: " + ns, "." + ns + ".svc"}, []string{"port49-etcd.svc", "ghcr.io/blanketfish/port49:"}},
		"the enrollments Job": {filepath.Join(chart, "init-enrollments-job.yaml"), func(b string) (string, error) { return smokeExample(b) },
			[]string{"port49:dev", "{name: t-broker}"}, []string{"ghcr.io/blanketfish/port49:", "{name: port49-broker}"}},
		"etcd's Job": {filepath.Join(chart, "etcd", "etcd-init-job.yaml"), func(b string) (string, error) { return etcdExample(b) },
			[]string{"namespace: " + ns + "\n", "." + ns + ".svc"}, []string{"port49-etcd.svc", "namespace: port49-etcd"}},
		"etcd's Service": {filepath.Join(chart, "etcd", "service.yaml"), func(b string) (string, error) { return etcdExample(b) },
			[]string{"namespace: " + ns}, []string{"namespace: port49-etcd"}},
		"etcd's StatefulSet": {filepath.Join(chart, "etcd", "statefulset.yaml"), func(b string) (string, error) { return etcdExample(b, localVolumes()...) },
			[]string{"storageClassName: " + scName, "." + ns + ".svc"}, []string{"port49-etcd.svc", "namespace: port49-etcd"}},
		"the policy": {filepath.Join("deploy", "compose", "config", "policy.yaml"), func(b string) (string, error) { return smokePolicy(b, "10.1.0.0/16", true) },
			[]string{"cidr: 10.1.0.0/16", "file:/etc/port49/keys/core_v1", "subject: svc_backup"}, []string{"172.30.49.0/24", "tacacs_v1"}},
	} {
		raw, err := os.ReadFile(filepath.Join("..", "..", c.file))
		if err != nil {
			t.Fatal(err)
		}
		body, err := c.change(string(raw))
		if err != nil {
			t.Errorf("%s, %s: %v", name, c.file, err)
			continue
		}
		for _, w := range c.has {
			if !strings.Contains(body, w) {
				t.Errorf("%s: %s lacks %q after the changes", name, c.file, w)
			}
		}
		for _, w := range c.not {
			if strings.Contains(body, w) {
				t.Errorf("%s: %s still has %q after the changes", name, c.file, w)
			}
		}
	}
}
