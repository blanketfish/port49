{{/* port49's image: the tag defaults to the chart's appVersion. */}}
{{- define "port49.image" -}}
{{ .Values.image.repository }}:{{ .Values.image.tag | default .Chart.AppVersion }}
{{- end }}

{{/* The labels that pick a component's pods. Called with (dict "root" . "component" "port49d"). */}}
{{- define "port49.selector" -}}
app.kubernetes.io/name: port49
app.kubernetes.io/instance: {{ .root.Release.Name }}
app.kubernetes.io/component: {{ .component }}
{{- end }}

{{- define "port49.labels" -}}
{{ include "port49.selector" . }}
app.kubernetes.io/managed-by: {{ .root.Release.Service }}
helm.sh/chart: {{ printf "%s-%s" .root.Chart.Name .root.Chart.Version }}
{{- end }}

{{/*
The pod-level placement: one replica per node where it can, spread across zones where the
cluster has them, and a cluster with no zone labels still schedules (ScheduleAnyway).
*/}}
{{- define "port49.placement" -}}
affinity:
  podAntiAffinity:
    preferredDuringSchedulingIgnoredDuringExecution:
      - weight: 100
        podAffinityTerm:
          topologyKey: kubernetes.io/hostname
          labelSelector:
            matchLabels:
              {{- include "port49.selector" . | nindent 14 }}
topologySpreadConstraints:
  - maxSkew: 1
    topologyKey: topology.kubernetes.io/zone
    whenUnsatisfiable: ScheduleAnyway
    labelSelector:
      matchLabels:
        {{- include "port49.selector" . | nindent 8 }}
{{- end }}

{{/* The container hardening both components share. */}}
{{- define "port49.containerSecurity" -}}
runAsNonRoot: true
runAsUser: 65532
runAsGroup: 65532
privileged: false
allowPrivilegeEscalation: false
# Neither process writes outside its volumes (no temporary files: none in the code); the kind smoke
# is the check, and an emptyDir at /tmp is the fix if it finds one.
readOnlyRootFilesystem: true
capabilities:
  drop: [ALL]
seccompProfile:
  type: RuntimeDefault
{{- end }}

{{/*
A data directory's two initContainers, in this order: data-dir (root, the inodes) and data-dir-owner
(65532, the descent). Each is called with (dict "root" . "dirs" (list "/var/lib/port49-broker/state")
"mount" "/var/lib/port49-broker"), and makes every directory in dirs.
*/}}
{{- /*
Why the root is made 3770 and the directory repaired (fsgroup-analysis.md, kubelet v1.33.1
pkg/volume/volume_linux.go:192-233). With fsGroup and OnRootMismatch the kubelet skips its recursive
walk only while the volume root has gid = fsGroup, perms including 0770, and setgid. A root left
2755 (group write removed) is a mismatch at every later mount: the walk then makes the data
directory 2770 and its files 0660, and the fence refuses the directory. So the root init, before the
process starts: sets the root to root:65532 3770 (setgid for the kubelet's test, sticky so the fence
excuses a group-writable ancestor, fence_linux.go:403-405) and makes the data directory with an
explicit chmod (BusyBox install -d -m 0700 does repair an existing directory's mode, measured in the pinned alpine; the chmod makes that explicit, and chmod g-s drops the setgid the walk adds); it refuses a data directory that is
a symlink (65532 may rename its own entry in the sticky root) and uses chown -h. It touches inodes only (the root,
the directory), never descends, so it needs CHOWN, FOWNER and FSETID and nothing else: all three are
in Pod Security baseline's list, DAC_READ_SEARCH (what a descent into a 0700 directory it does not
own would need) is not, and the chart must run in a baseline namespace. The tree below the directory
is repaired by the second init, as 65532 with no capability: it owns those files, so it needs none.
If a file there belongs to another uid (a restore done as root), it cannot chown it; it stops and
names the path and the one command that fixes it, instead of leaving the fence to crash-loop later.
CAP_FSETID keeps the setgid bit when chmod runs as root outside the directory's group. Checked against
a real kubelet by the kind smoke's two-generation cell.
*/ -}}
{{- define "port49.dataInit" -}}
{{- $cmd := printf "chown 0:65532 %s && chmod 3770 %s" .mount .mount -}}
{{- range .dirs -}}
{{- $cmd = printf "%s && { [ ! -L %s ] || { echo \"data-dir: %s is a symlink; refusing\" >&2; exit 1; }; } && install -d -m 0700 -o 65532 -g 65532 %s && chown -h 65532:65532 %s && chmod 0700 %s && chmod g-s %s" $cmd . . . . . . -}}
{{- end -}}
name: data-dir
image: {{ .root.Values.initImage }}
command: [sh, -c, {{ $cmd | quote }}]
securityContext:
  runAsNonRoot: false
  runAsUser: 0
  runAsGroup: 0
  privileged: false
  allowPrivilegeEscalation: false
  # Writes only to the PVC; every command changes owner, mode or bits, never file contents.
  readOnlyRootFilesystem: true
  capabilities:
    drop: [ALL]
    # CHOWN: chown 0:65532 and chown 65532:65532. FOWNER: chmod on the directory once it is 65532's.
    # FSETID: keeps setgid on the root's chmod. No DAC_READ_SEARCH and no DAC_OVERRIDE: root owns the
    # mount root, so creating the directory in it is the owner's write, and nothing here descends.
    add: [CHOWN, FOWNER, FSETID]
  seccompProfile:
    type: RuntimeDefault
volumeMounts:
  - {name: data, mountPath: {{ .mount }}}
{{- end }}

{{- define "port49.dataInitOwner" -}}
{{- $cmd := "set -o pipefail" -}}
{{- $then := ";" -}}
{{- range .dirs -}}
{{- $cmd = printf "%s%s { bad=$(find %s ! -user 65532 | head -n 1); if [ -n \"$bad\" ]; then echo \"data-dir-owner: $bad is not owned by uid 65532 (a restore done as root?), so the fence would refuse it. As root on the volume run: chown -R 65532:65532 %s\"; exit 1; fi; chmod -R go-rwx %s && chmod -R g-s %s || { echo \"data-dir-owner: chmod failed inside %s; a directory there may be mode 0000 (find or chmod named it above): chmod u+rwx it, then restart\"; exit 1; }; } 2>&1 | sed 's/[^[:print:]]/?/g' >&2" $cmd $then . . . . . -}}
{{- $then = " &&" -}}
{{- end -}}
name: data-dir-owner
image: {{ .root.Values.initImage }}
command: [sh, -c, {{ $cmd | quote }}]
securityContext:
  {{- include "port49.containerSecurity" .root | nindent 2 }}
volumeMounts:
  - {name: data, mountPath: {{ .mount }}}
{{- end }}

{{/*
inventoryService with its defaults, as YAML. After an upgrade with --reuse-values from a chart that didn't have it, .Values
doesn't either, so no template reads .Values.inventoryService itself.
*/}}
{{- define "port49.inventoryValues" -}}
{{- toYaml (mustMergeOverwrite (dict "sync" list "startOnly" false "existingSecret" "port49-inventory" "tls" (dict "existingSecret" "port49-inventory-tls") "signingPublicKey" "" "previousSigningPublicKey" "" "url" "" "resources" dict "state" (dict "size" "1Gi" "storageClassName" "")) (index .Values "inventoryService" | default dict)) -}}
{{- end }}

{{/*
port49-inventory, on with inventoryService.sync. Each value that is missing or wrong is named, and no value is printed.
*/}}
{{- define "port49.inventoryCheck" -}}
{{- $s := include "port49.inventoryValues" . | fromYaml -}}
{{- if hasKey $s "backupSigningPublicKey" }}{{ fail "inventoryService.backupSigningPublicKey is now called inventoryService.previousSigningPublicKey" }}{{ end }}
{{- if $s.sync }}
{{- if not $s.existingSecret }}{{ fail "inventoryService.sync needs inventoryService.existingSecret: the Secret with signing.key, and the token and the CA of each source" }}{{ end }}
{{- if not $s.tls.existingSecret }}{{ fail "inventoryService.sync needs inventoryService.tls.existingSecret: the Secret with the service's certificate (tls.crt, tls.key)" }}{{ end }}
{{- if not $s.signingPublicKey }}{{ fail "inventoryService.sync needs inventoryService.signingPublicKey: the text of signing.pub" }}{{ end }}
{{- range $name, $key := dict "signingPublicKey" $s.signingPublicKey "previousSigningPublicKey" $s.previousSigningPublicKey }}
{{- if and $key (or (contains "PRIVATE" $key) (not (contains "BEGIN PUBLIC KEY" $key))) }}{{ fail (printf "inventoryService.%s isn't a public key. Give it the text of signing.pub. signing.key belongs only into inventoryService.existingSecret" $name) }}{{ end }}
{{- end }}
{{- if and $s.url (not (hasPrefix "https://" $s.url)) }}{{ fail "inventoryService.url has to begin with https://, as in https://port49-inventory.port49.svc.cluster.local:8445. Without it, port49d and the brokers don't start" }}{{ end }}
{{- if and (not $s.startOnly) (or (index .Values.config.port49d "inventory_file") (index .Values.config.broker "inventory_file")) }}{{ fail "inventoryService.sync is on, so config.port49d and config.broker can't name an inventory_file: remove it" }}{{ end }}
{{- end }}
{{- end }}

{{/* Whether port49d and the brokers ask the service: "true" or empty. */}}
{{- define "port49.inventoryUsed" -}}
{{- $s := include "port49.inventoryValues" . | fromYaml -}}
{{- if and $s.sync (not $s.startOnly) }}true{{ end }}
{{- end }}

{{/* Where port49d and the brokers take their devices from. Called with (dict "root" . "stateDir" ""). */}}
{{- define "port49.inventorySource" -}}
{{- include "port49.inventoryCheck" .root -}}
{{- if include "port49.inventoryUsed" .root -}}
{{- $url := (include "port49.inventoryValues" .root | fromYaml).url -}}
inventory:
  service:
    url: {{ $url | default (printf "https://%s-inventory.%s.svc:8445" .root.Release.Name .root.Release.Namespace) | toJson }}
    verify_key_files:
      - /etc/port49/config/inventory-signing.pub
    {{- if .stateDir }}
    state_dir: {{ .stateDir }}
    {{- end }}
{{- else -}}
inventory_file: /etc/port49/config/inventory.yaml
{{- end }}
{{- end }}

{{/*
A config with the file and a service: port49d and the broker refuse to start with it, so the upgrade stops before a pod does.
For them, null is no service, and {} is one.
Called with (dict "name" "port49d" "config" its config).
*/}}
{{- define "port49.inventoryOneSource" -}}
{{- if and (index .config "inventory_file") (ne (index (index .config "inventory" | default dict) "service" | toJson) "null") }}{{ fail (printf "config.%s.inventory.service is set while %s takes its devices from the inventory file, and it doesn't start with both. Take it out of your values. If your command has --reuse-values, which always brings it back, put --reset-then-reuse-values --set config.%s.inventory.service=null in its place (Helm 3.14 or newer). If it was for another name of port49-inventory, set inventoryService.url instead" .name .name .name) }}{{ end }}
{{- end }}

{{/* The public key as a file of a ConfigMap: public, unlike the Secret that only the service's pod mounts. */}}
{{- define "port49.inventoryKey" -}}
{{- with include "port49.inventoryValues" . | fromYaml -}}
{{- if .sync -}}
inventory-signing.pub: {{ .signingPublicKey | toJson }}
{{- end }}
{{- end }}
{{- end }}

{{/* The public key as port49d and the brokers read it at their start, for the checksum that restarts them. */}}
{{- define "port49.inventoryKeyRead" -}}
{{- if include "port49.inventoryUsed" . }}{{ include "port49.inventoryKey" . }}{{ end }}
{{- end }}

{{/*
Both components' liveness: /healthz is unbound for seconds between runs after a store loss
(internal/port49d/main.go:727-731), so Kubernetes' default 10 s x 3 would let the kubelet kill
a process mid etcd outage: 10 s x 6 is 60 s. Called with the metrics port's name.
*/}}
{{- define "port49.probes" -}}
readinessProbe:
  httpGet: {path: /readyz, port: metrics, scheme: HTTP}
  periodSeconds: 5
  failureThreshold: 3
livenessProbe:
  httpGet: {path: /healthz, port: metrics, scheme: HTTP}
  periodSeconds: 10
  failureThreshold: 6
{{- end }}

{{/*
The Secrets this release's pods mount, space-separated, from the same values the pods take them from. NOTES.txt lists them.
*/}}
{{- define "port49.secretNames" -}}
{{- $s := include "port49.inventoryValues" . | fromYaml -}}
{{ .Values.keys.existingSecret }} {{ .Values.encryption.existingSecret }} {{ .Values.etcd.caSecret }} {{ .Values.etcd.port49d.existingSecret }} {{ .Values.etcd.broker.existingSecret }} {{ .Values.broker.tls.existingSecret }}
{{- if include "port49.signInCAKeys" . }} {{ .Values.broker.signInCASecret }}{{ end }}
{{- if include "port49.issues" . }} {{ .Values.broker.issuingCA.existingSecret }}{{ end }}
{{- if $s.sync }} {{ $s.existingSecret }} {{ $s.tls.existingSecret }}{{ end }}
{{- if .Values.tlsListener.enabled }} {{ .Values.tlsListener.existingSecret }}{{ end }}
{{- if .Values.broker.directory.keytabSecret }} {{ .Values.broker.directory.keytabSecret }}{{ end }}
{{- end }}

{{/*
The files of the Secret broker.signInCASecret that the broker's config names (people-ca.pem, workload-ca.pem, idp-ca.pem), space separated, or
nothing. A config that names one with no Secret named is refused here, at render.
*/}}
{{- define "port49.signInCAKeys" -}}
{{- $text := mustMergeOverwrite (fromYaml (include "port49.brokerConfig" .)) .Values.config.broker | toJson -}}
{{- /* Each name has one meaning, so a CA can't serve another purpose: a company CA that vouched for a provider's HTTPS certificate must not decide who a person is. */ -}}
{{- $cfg := mustMergeOverwrite (fromYaml (include "port49.brokerConfig" .)) .Values.config.broker -}}
{{- $broker := index $cfg "broker" | default dict -}}
{{- $id := index $broker "identity" | default dict -}}
{{- $dir := "/etc/port49/sign-in-ca/" -}}
{{- range $dom := list "humans" "workloads" -}}
{{- $own := "people-ca.pem" -}}
{{- if eq $dom "workloads" }}{{ $own = "workload-ca.pem" }}{{ end -}}
{{- range $v := (index $id $dom | default list) -}}
{{- $anchor := printf "%v" (index $v "client_ca_file" | default "") -}}
{{- if and (hasPrefix $dir $anchor) (ne $anchor (printf "%s%s" $dir $own)) }}{{ fail (printf "broker.identity.%s trusts %s, and in %s only %s is for %s. Each file there has one meaning: people-ca.pem decides who a person is, workload-ca.pem who a workload is, idp-ca.pem is the CA of an identity provider's HTTPS certificate. Name the file for this purpose, or put this CA in a file outside it." $dom $anchor $dir $own $dom) }}{{ end -}}
{{- $ca := printf "%v" (index $v "ca_file" | default "") -}}
{{- if and (hasPrefix $dir $ca) (ne $ca (printf "%sidp-ca.pem" $dir)) }}{{ fail (printf "broker.identity.%s: the identity provider's ca_file is %s, and in %s only idp-ca.pem is for an identity provider. Name that file." $dom $ca $dir) }}{{ end -}}
{{- end -}}
{{- end -}}
{{- $keys := regexFindAll "/etc/port49/sign-in-ca/[A-Za-z0-9_.-]+" $text -1 | uniq | sortAlpha -}}
{{- if and $keys (not .Values.broker.signInCASecret) }}{{ fail "the broker config names a file in /etc/port49/sign-in-ca, but broker.signInCASecret is empty: name the Secret that holds it" }}{{ end -}}
{{- range $k := $keys }}{{ trimPrefix "/etc/port49/sign-in-ca/" $k }} {{ end -}}
{{- end }}

{{/*
Whether the brokers issue certificates, so that they read an issuing CA: "true" or empty. They do when config.broker.broker.identity
has the key `issuance`, `{}` included (the documented way to turn it on with the defaults). hasKey, not a plain `if`: an empty map
is false to a template.
*/}}
{{- define "port49.issues" -}}
{{- $own := index .Values.config.broker "broker" | default dict -}}
{{- $id := index $own "identity" | default dict -}}
{{- if and (hasKey $id "issuance") (ne (index $id "issuance" | toJson) "null") }}true{{ end }}
{{- end }}

{{/*
The broker's mounts and volumes but its data volume: the StatefulSet and the enrollments CronJob
render them from here, so a mount added for one reaches the other (the config load fences each file
the config names, so a drift would fail loudly, not silently). Called with the root context.
*/}}
{{- define "port49.brokerMounts" -}}
- {name: config, mountPath: /etc/port49/config, readOnly: true}
- {name: encryption, mountPath: /etc/port49/secrets, readOnly: true}
- {name: etcd-ca, mountPath: /etc/port49/etcd-ca, readOnly: true}
- {name: etcd-client, mountPath: /etc/port49/etcd, readOnly: true}
- {name: broker-tls, mountPath: /etc/port49/broker, readOnly: true}
{{- if include "port49.signInCAKeys" . }}
- {name: sign-in-ca, mountPath: /etc/port49/sign-in-ca, readOnly: true}
{{- end }}
{{- if .Values.broker.attestationRootsConfigMap }}
- {name: attestation-roots, mountPath: /etc/port49/attestation, readOnly: true}
{{- end }}
{{- if .Values.broker.directory.keytabSecret }}
- {name: directory, mountPath: /etc/port49/directory, readOnly: true}
{{- end }}
{{- end }}

{{- define "port49.brokerVolumes" -}}
- name: config
  configMap: {name: {{ .Release.Name }}-broker}
- name: encryption
  secret: {secretName: {{ .Values.encryption.existingSecret }}, defaultMode: 0440}
- name: etcd-ca
  secret: {secretName: {{ .Values.etcd.caSecret }}, defaultMode: 0440}
- name: etcd-client
  secret: {secretName: {{ .Values.etcd.broker.existingSecret }}, defaultMode: 0440}
- name: broker-tls
  secret: {secretName: {{ .Values.broker.tls.existingSecret }}, defaultMode: 0440}
{{- if include "port49.signInCAKeys" . }}
# Only the keys that the config names, and each of them must be there: a pod whose Secret lacks one waits, and its events name the Secret and the key.
- name: sign-in-ca
  secret:
    secretName: {{ .Values.broker.signInCASecret }}
    defaultMode: 0440
    items:
    {{- range $k := regexFindAll "[A-Za-z0-9_.-]+" (include "port49.signInCAKeys" .) -1 }}
    - {key: {{ $k }}, path: {{ $k }}}
    {{- end }}
{{- end }}
{{- if .Values.broker.attestationRootsConfigMap }}
- name: attestation-roots
  configMap: {name: {{ .Values.broker.attestationRootsConfigMap }}}
{{- end }}
{{- if .Values.broker.directory.keytabSecret }}
- name: directory
  secret: {secretName: {{ .Values.broker.directory.keytabSecret }}, defaultMode: 0440}
{{- end }}
{{- end }}

{{/*
An old key in config.port49d or config.broker stops the install here, with its new name: port49d and port49-broker refuse the key
and every pod would crash-loop after an upgrade. The keys are in files/renamed-keys.yaml, which tests/helm keeps equal to the names
port49 has renamed. A path step is a key, `*` (each key of a map) or `[]` (each item of a list); `value` makes the rule about that
value of the key, not about the key.
*/}}
{{- define "port49.renamedKeys" -}}
{{- $d := . -}}
{{- range $rule := (.root.Files.Get "files/renamed-keys.yaml" | fromYamlArray) -}}
{{- include "port49.renamedKeyWalk" (dict "node" $d.node "rule" $rule "steps" $rule.path "at" (printf "config.%s" $d.file)) -}}
{{- end -}}
{{- end }}
{{- define "port49.renamedKeyWalk" -}}
{{- $d := . -}}
{{- $step := first .steps -}}
{{- $rest := rest .steps -}}
{{- if eq $step "[]" -}}
{{- if kindIs "slice" .node -}}
{{- range $item := .node -}}
{{- include "port49.renamedKeyWalk" (dict "node" $item "rule" $d.rule "steps" $rest "at" (printf "%s[]" $d.at)) -}}
{{- end -}}
{{- end -}}
{{- else if kindIs "map" .node -}}
{{- if eq $step "*" -}}
{{- range $k, $v := .node -}}
{{- include "port49.renamedKeyWalk" (dict "node" $v "rule" $d.rule "steps" $rest "at" (printf "%s.%s" $d.at $k)) -}}
{{- end -}}
{{- else if hasKey .node $step -}}
{{- if $rest -}}
{{- include "port49.renamedKeyWalk" (dict "node" (index $d.node $step) "rule" $d.rule "steps" $rest "at" (printf "%s.%s" $d.at $step)) -}}
{{- else if or (not (index $d.rule "value")) (eq (printf "%v" (index $d.node $step)) (index $d.rule "value")) -}}
{{- fail (printf "%s.%s: %s. port49d and port49-broker refuse it, so every pod would fail at its start; change it here." $d.at $step $d.rule.say) -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- end }}
