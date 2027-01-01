package kind

import (
	"regexp"
	"strings"

	"github.com/blanketfish/port49/tests/shapes/shapetest"
)

// What the smoke changes in shipped files, apart from the cluster, so that examples_static_test.go runs every change on today's files.

// releasedImage is the image of any release, as the examples name it.
var releasedImage = regexp.MustCompile(`ghcr\.io/blanketfish/port49:[0-9]+\.[0-9]+\.[0-9]+`)

// smokeExample is a shipped example for the smoke's namespace, release and image, with the pairs of old and new text in repl. The names it
// always looks for are in some examples only; a text of repl has to be there.
func smokeExample(body string, repl ...string) (string, error) {
	body = strings.ReplaceAll(body, "port49-etcd.svc", ns+".svc")
	body = releasedImage.ReplaceAllString(body, "port49:dev")
	body = strings.ReplaceAll(body, "{name: port49-broker}", "{name: "+release+"-broker}")
	body, err := shapetest.Replace(body, repl...)
	if err != nil {
		return "", err
	}
	if strings.Contains(body, "kind: CronJob\n") && !strings.Contains(body, "namespace:") {
		return shapetest.Replace(body, "kind: CronJob\nmetadata:\n", "kind: CronJob\nmetadata:\n  namespace: "+ns+"\n")
	}
	return body, nil
}

// workloadExample is examples/kubernetes/backup-cronjob.yaml against broker, with its CA and devices from the ConfigMap named configMap.
func workloadExample(body, broker, configMap string) (string, error) {
	return smokeExample(body, "namespace: netops", "namespace: "+ns,
		"https://broker.example.com:8443", broker, "port49:local", "port49:dev",
		"configMap: {name: port49-backup}", "configMap: {name: "+configMap+"}")
}

// etcdExample is one of the chart's etcd examples in the smoke's namespace.
func etcdExample(body string, repl ...string) (string, error) {
	body = strings.ReplaceAll(body, "port49-etcd.svc", ns+".svc")
	return shapetest.Replace(body, append([]string{"namespace: port49-etcd", "namespace: " + ns}, repl...)...)
}

// localVolumes are the pairs that give the example etcd the smoke's own storage class.
func localVolumes() []string {
	return []string{"accessModes: [ReadWriteOnce]", "accessModes: [ReadWriteOnce]\n        storageClassName: " + scName}
}

// smokePolicy is the shipped Compose policy (after shapetest.AdminPolicy) for devices in deviceNet, with a grant for the backup script. coreKeys
// names the keys as the shipped External Secrets example does, core_v1 and core_v2.
func smokePolicy(pol, deviceNet string, coreKeys bool) (string, error) {
	repl := []string{"172.30.49.0/24", deviceNet,
		"\ngrants:\n", "\ngrants:\n  - {subject: svc_backup, scope: all_devices, roles: [network_admin]}\n"}
	if coreKeys {
		repl = append(repl, "keys/tacacs_v1", "keys/core_v1")
	}
	return shapetest.Replace(pol, repl...)
}
