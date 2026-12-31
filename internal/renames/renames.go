// Package renames holds the one table of names that port49 has renamed, old to new, and what a person is told when they use an
// old one. There is no alias: the old name never works, it only explains itself, in one form everywhere:
//
//	`identity` is now called `principal`
//
// A loader that refuses an unknown key, a command that refuses an unknown flag or word, and a policy that refuses an unknown right
// asks this package first. The spec's decision for each rename holds the same table, and a test keeps the two equal and keeps
// the old names out of the tree (see consistency_test.go).
package renames

import (
	"errors"
	"fmt"
	"regexp"
	"strings"

	"gopkg.in/yaml.v3"
)

// Entry is one renamed name.
//
// Scope says where the name was used, so that one word can be renamed in one place and stay in another (the broker's own
// identity: block is not a policy subject's identity:). For a YAML key it is the Go type that yaml prints in its error
// ("policy.fileSubject"); for a flag it is the command as a person types it ("port49 revoke"); for a command word it is the
// program ("port49-broker"); for anything else (a right, a reason, a JSON field, a metric) it is the name of the thing that
// holds it ("policy rights"). Old and New are as written: a flag keeps its dashes.
//
// Search and Allow are for the tree search of the consistency test. Search is a regular expression for the old name in
// files; it defaults to the old name as a whole word. Allow lists path prefixes where the old name is still right (the
// broker's identity: block).
type Entry struct {
	Scope, Old, New string
	Search          string
	Allow           []string
	// Say is the sentence a person is told, when "`Old` is now called `New`" would not read right: a name that moved to
	// another place keeps its own name.
	Say string
}

// table is every rename, in the order they were made. Each step of the renames adds its rows here and, in the same commit, the
// spec's `Renamed names:` table of its decision.
var table = []Entry{
	// decision 87: the policy's names
	{Scope: "policy.fileSubject", Old: "identity", New: "principal", Search: `(^|[\s{,-])identity: +(\[|\\?"(user|app|spiffe|system|group):|(user|app|spiffe|system|group):)|^\s*- identity:\s*$`},
	{Scope: "policy.fileTest", Old: "level", New: "privilege", Search: `\blevel: *(readonly|operator|admin)\b`},
	{Scope: "policy rights", Old: "forget_principals", New: "forget_principal"},
	{Scope: "policy rights", Old: "lift_revocations", New: "undo_revocations"},
	// decision 88: the decision log's and the metrics' names
	{Scope: "decision log events", Old: "directory_forget", New: "forget_principal"},
	{Scope: "decision log events", Old: "second_factor_reset", New: "reset_second_factor"},
	{Scope: "decision log events", Old: "sign_in_unlock", New: "unlock_sign_in"},
	{Scope: "decision log events", Old: "enrollments_import", New: "import_enrollments"},
	{Scope: "decision log device", Old: "nas", New: "address", Search: `device\.nas\b|"device": *\{"nas"|map\[string\]any\{"nas"|"device"\), "nas"`},
	{Scope: "decision log device", Old: "cert_sha256", New: "cert_fingerprint"},
	{Scope: "decision log unvalidated", Old: "cert_sha256", New: "cert_fingerprint"},
	{Scope: "decision log reasons", Old: "revocation_lifted", New: "revocation_undone"},
	{Scope: "admin operations", Old: "lift", New: "undo", Search: `"operation":"lift"|op: "lift"|adminCall\{"lift"`},
	{Scope: "metrics", Old: "port49_store_keyspace_held", New: "port49_store_upkeep_held"},
	{Scope: "alerts", Old: "port49_store_keyspace_unheld", New: "port49_store_upkeep_stopped"},
	{Scope: "metrics", Old: "port49_policy_bundle_matches_runner", New: "port49_policy_matches_upkeep_broker"},
	{Scope: "metrics", Old: "port49_ledger_pending", New: "port49_session_changes_unsaved"},
	{Scope: "metrics", Old: "port49_ledger_behind", New: "port49_session_changes_behind"},
	{Scope: "metrics", Old: "port49_broker_mint_gate_closed", New: "port49_broker_minting_paused"},
	{Scope: "alerts", Old: "port49_store_marks_feed_down", New: "port49_store_revocations_feed_down"},
	{Scope: "metrics", Old: "port49_directory_pins_unopenable", New: "port49_directory_entries_unreadable"},
	{Scope: "metrics", Old: "port49_directory_pins_sealed_previous", New: "port49_directory_entries_under_previous_key"},
	{Scope: "metrics", Old: "port49_directory_pins_reseal_last_complete_timestamp_seconds", New: "port49_directory_entries_reencrypt_last_complete_timestamp_seconds"},
	{Scope: "metrics", Old: "port49_policy_fail_closed_compositions", New: "port49_policy_role_sets_restricted"},
	{Scope: "metrics", Old: "port49_broker_tls_certificate_expiry_timestamp_seconds", New: "port49_broker_server_cert_expiry_timestamp_seconds"},
	{Scope: "metrics", Old: "port49_issuing_ca_not_after_timestamp_seconds", New: "port49_issuing_ca_cert_expiry_timestamp_seconds"},
	{Scope: "metrics", Old: "port49_inventory_generic_platform_devices", New: "port49_inventory_devices_generic_platform"},
	{Scope: "metric label feed", Old: "marks", New: "revocations", Search: `feed!?=\\?"marks`},
	{Scope: "metric label feed", Old: "pins", New: "directory_entries", Search: `feed!?=\\?"pins`},
	{Scope: "metric label outcome", Old: "lifted", New: "undone", Search: `RevocationUndone, "lifted"|"principal", "lifted"`},
	{Scope: "metric label why", Old: "session_slot_chain", New: "sign_in_slot_chain"},
	{Scope: "metric label why", Old: "session_key", New: "sign_in_key"},
	{Scope: "credential method", Old: "cert", New: "certificate", Search: `Method: *"cert"|"method": *"cert"|\bmethod: cert\b|"method"\) != "cert"`},
	// decision 89: the server's commands, flags and settings
	{Scope: "port49-broker", Old: "init-issuer", New: "init-issuing-ca"},
	{Scope: "port49-broker", Old: "rotate-issuer", New: "rotate-issuing-ca"},
	{Scope: "port49-broker", Old: "forget-issuer", New: "forget-issuing-ca"},
	{Scope: "port49d", Old: "keys-diagnose", New: "key diagnose"},
	{Scope: "port49d key", Old: "sealing", New: "encryption", Search: `key sealing\b|port49d-key-sealing`},
	{Scope: "port49d key device", Old: "--device-owner", New: "--owner"},
	{Scope: "port49d key device", Old: "--device-group", New: "--group"},
	{Scope: "port49 policy test", Old: "--config", New: "--port49d-config", Search: `port49 (policy test|policy diff|inventory diff|platform export|devices check-config)[^\n]*--config\b|--config PORT49D_YAML|"(policy", "test|policy", "diff|inventory", "diff|platform", "export|devices", "check-config)"[^\n]*"--config"`},
	{Scope: "port49 policy diff", Old: "--config", New: "--port49d-config", Search: `port49 (policy test|policy diff|inventory diff|platform export|devices check-config)[^\n]*--config\b|--config PORT49D_YAML|"(policy", "test|policy", "diff|inventory", "diff|platform", "export|devices", "check-config)"[^\n]*"--config"`},
	{Scope: "port49 inventory diff", Old: "--config", New: "--port49d-config", Search: `port49 (policy test|policy diff|inventory diff|platform export|devices check-config)[^\n]*--config\b|--config PORT49D_YAML|"(policy", "test|policy", "diff|inventory", "diff|platform", "export|devices", "check-config)"[^\n]*"--config"`},
	{Scope: "port49 platform export", Old: "--config", New: "--port49d-config", Search: `port49 (policy test|policy diff|inventory diff|platform export|devices check-config)[^\n]*--config\b|--config PORT49D_YAML|"(policy", "test|policy", "diff|inventory", "diff|platform", "export|devices", "check-config)"[^\n]*"--config"`},
	{Scope: "port49 devices check-config", Old: "--config", New: "--port49d-config", Search: `port49 (policy test|policy diff|inventory diff|platform export|devices check-config)[^\n]*--config\b|--config PORT49D_YAML|"(policy", "test|policy", "diff|inventory", "diff|platform", "export|devices", "check-config)"[^\n]*"--config"`},
	{Scope: "broker.identity type", Old: "x509", New: "certificate", Search: `\btype: *x509\b|"type": *"x509"|\{type: x509\b`},
	{Scope: "revocation kind", Old: "cert", New: "certificate", Search: `"kind": *"cert"|"by": *"cert"|\brv/cert/|RevocationCert += +"cert"|principal or cert\b[^i]`, Allow: []string{"internal/store/etcd/feed_test.go"}},
	{Scope: "config.EtcdConfig", Old: "daemon", New: "port49d", Search: `etcd\.daemon\b|\bdaemon: *\{cert_file`},
	{Scope: "port49d key encryption", Old: "--daemon-user", New: "--port49d-user"},
	{Scope: "metric label component", Old: "daemon", New: "port49d", Search: `component[=:] *\\?"daemon\\?"`},
	{Scope: "config.sessionYAML", Old: "ceiling_warning", New: "end_warning"},
	{Scope: "config.sessionYAML", Old: "ceiling_warning_platforms", New: "end_warning_platforms"},
	{Scope: "config.sessionYAML", Old: "staleness_ceiling", New: "stale_after"},
	{Scope: "decision reason", Old: "ceiling_exceeded", New: "max_privilege_exceeded"},
	{Scope: "metric", Old: "port49_ceiling_warnings_total", New: "port49_end_warnings_total"},
	{Scope: "api config", Old: "ceiling_warning_seconds", New: "end_warning_seconds"},
	{Scope: "alert", Old: "port49_directory_refresh_half_ceiling", New: "port49_directory_refresh_stale_soon"},
	{Scope: "policy finding", Old: "ceiling_indistinct", New: "max_privilege_indistinct"},
	{Scope: "policy finding", Old: "pin_absent", New: "scope_name_absent"},
	{Scope: "policy diff label", Old: "adapter", New: "platform", Search: `\bADAPTER\b|unacknowledged adapter edits|["\x60]adapter(: | \(acknowledged)`},
	{Scope: "port49 revoke", Old: "--lift", New: "--undo", Search: `--lift\b`},
	{Scope: "port49d revoke", Old: "--lift", New: "--undo", Search: `--lift\b`},
	{Scope: "port49-broker revoke", Old: "--lift", New: "--undo", Search: `--lift\b`},
	{Scope: "helm values inventoryService", Old: "backupSigningPublicKey", New: "previousSigningPublicKey", Allow: []string{"deploy/helm/port49/templates/_helpers.tpl", "deploy/helm/port49/values.schema.json", "tests/helm/inventory_test.go"}},
	// decision 90: the client's names
	{Scope: "userconfig.File", Old: "issued_key", New: "sign_in_key"},
	{Scope: "userconfig.File", Old: "issued_key_store", New: "sign_in_key_store"},
	{Scope: "client method", Old: "x509", New: "certificate", Search: `\bmethod: *x509\b`},
	{Scope: "client method", Old: "directory", New: "directory_password", Search: `\bmethod: *directory\b`},
	{Scope: "hwkey check", Old: "config_issued_key", New: "config_sign_in_key"},
	{Scope: "port49 hwkey setup", Old: "--session-slot", New: "--sign-in-slot"},
	{Scope: "port49 hwkey status", Old: "--session-slot", New: "--sign-in-slot"},
	{Scope: "port49 hwkey setup", Old: "--token", New: "--security-key", Search: `hwkey (setup|status)[^\n]*--token( [N0-9]|=)`},
	{Scope: "port49 hwkey status", Old: "--token", New: "--security-key", Search: `hwkey (setup|status)[^\n]*--token( [N0-9]|=)`},
	{Scope: "hwkey status json", Old: "token", New: "security_key", Search: `json:"token"|generic\["token"\]`},
	{Scope: "port49 login", Old: "--issuer", New: "--oidc-issuer"},
	{Scope: "port49 login", Old: "--redirect-port", New: "--oidc-redirect-port"},
	{Scope: "port49 login", Old: "--name", New: "--sign-in-name", Search: `port49 login[^\n]*--name\b|"login", "--directory", "--name"`},
	{Scope: "port49 workload token", Old: "--format", New: "--json", Search: `workload token[^\n]*--format\b|"workload", "token"[^\n]*"--format"`, Say: "`--format` is gone: write `--json` for JSON, or nothing for one line a device"},
	{Scope: "port49d store-status", Old: "--metrics", New: "--config", Search: `store-status[^\n]*--metrics\b|"store-status", "--metrics"`, Say: "`--metrics` is gone: store-status takes its address from metrics_listen in the config file; name another config file with `--config`"},
	{Scope: "port49-broker store-status", Old: "--metrics", New: "--config", Search: `store-status[^\n]*--metrics\b|"store-status", "--metrics"`, Say: "`--metrics` is gone: store-status takes its address from metrics_listen in the config file; name another config file with `--config`"},
	{Scope: "refresh answer", Old: "session_expires", New: "session_expires_at", Search: `json:"session_expires,omitempty"`},
	{Scope: "port49 directory", Old: "import", New: "import-enrollments", Search: `port49 directory import([^-\w]|$)|"directory", "import"[,}]`},
	{Scope: "config.fileConfig", Old: "policy", New: "policy_file", Search: `\bpolicy: *\{file:`,
		Say: "`policy:` is now `policy_file:`, with `policy_watch_interval:` beside it, written at the top level"},
	{Scope: "config.BrokerConfig", Old: "policy_file", New: "policy_file at the top level", Search: `\bbroker\.policy_file\b`,
		Say: "`policy_file` is no longer inside `broker:`: write it at the top level, beside `broker:`"},
	{Scope: "config.BrokerConfig", Old: "policy_watch_interval", New: "policy_watch_interval at the top level", Search: `\bbroker\.policy_watch_interval\b`,
		Say: "`policy_watch_interval` is no longer inside `broker:`: write it at the top level, beside `broker:`"},
	{Scope: "config.limitsYAML", Old: "per_nas_connections", New: "max_connections_per_device"},
	{Scope: "config.BrokerConfig", Old: "max_conns_per_principal", New: "max_connections_per_principal"},
	{Scope: "config.BrokerConfig", Old: "max_pending_conns_per_source", New: "max_pending_connections_per_source"},
	{Scope: "config.identityVerifierYAML", Old: "trust_anchor_file", New: "client_ca_file"},
	{Scope: "config.BrokerConfig", Old: "client_ca_file", New: "broker.identity.humans[].client_ca_file", Search: `\bbroker\.client_ca_file\b`, Allow: []string{"tests/helm/helm_test.go", "tests/helm/renamedkeys_test.go"}, Say: "`client_ca_file` under `broker:` is gone: write it in an entry of `broker.identity.humans`, as `- {type: certificate, client_ca_file: PATH}`"},
	{Scope: "decision log session", Old: "session_expires", New: "session_expires_at", Search: `session\.session_expires\b|\["session_expires"\]`},
	{Scope: "decision log blocks", Old: "certificate_touch", New: "issue_touch"},
	{Scope: "decision log session", Old: "privilege", New: "priv_lvl", Search: `session\.privilege\b|"privilege": ?[0-9]|\["privilege"\]`, Allow: []string{"internal/engine"}},
	{Scope: "decision log session", Old: "held_privilege", New: "held_priv_lvl"},
	{Scope: "decision log session", Old: "privilege_clamped", New: "priv_lvl_clamped"},
	{Scope: "decision log blocks", Old: "forget", New: "forget_principal", Search: `\["forget"\]|\\?"forget\\?": *\{|\bforget\.(entry_id|dn|verified_at|refused|origin)\b`},
	// decision 91: workloads
	{Scope: "config.identityYAML", Old: "machines", New: "workloads", Search: `\bidentity\.machines\b|^\s*(- |# *)?machines:\s*($|\[|\{)|[{,] *machines: *\[|\\n +machines:|identity: machines:`},
	{Scope: "policy.fileAttached", Old: "machines", New: "workloads", Search: `attached_roles(\.|-)machines\b`},
	{Scope: "policy.fileSubject", Old: "machine_group", New: "workload_group", Search: `\bmachine_groups?\b`},
	{Scope: "policy.fileMFA", Old: "applies_to_machines", New: "applies_to_workloads"},
	{Scope: "policy finding", Old: "per_login_mfa_machines", New: "per_login_mfa_workloads"},
}

// Entries is a copy of the table.
func Entries() []Entry { return append([]Entry(nil), table...) }

// Lookup finds the entry for an old name in a scope.
func Lookup(scope, old string) (Entry, bool) {
	for _, e := range table {
		if e.Scope == scope && e.Old == old {
			return e, true
		}
	}
	return Entry{}, false
}

// Message is what a person is told about an old name.
func (e Entry) Message() string {
	if e.Say != "" {
		return e.Say
	}
	return fmt.Sprintf("`%s` is now called `%s`", e.Old, e.New)
}

var yamlUnknown = regexp.MustCompile(`^(line \d+: )?field (\S+) not found in type (\S+)$`)

// YAMLHint rewrites the unknown-key errors of a strict yaml decode that are old names, so that they say the new one, with the
// line. Other errors are kept as they are. It returns err itself when nothing in it is an old name.
func YAMLHint(err error) error {
	var te *yaml.TypeError
	if !errors.As(err, &te) {
		return err
	}
	changed := false
	lines := make([]string, 0, len(te.Errors))
	for _, l := range te.Errors {
		if m := yamlUnknown.FindStringSubmatch(l); m != nil {
			if e, ok := Lookup(m[3], m[2]); ok {
				lines = append(lines, m[1]+e.Message())
				changed = true
				continue
			}
		}
		lines = append(lines, l)
	}
	if !changed {
		return err
	}
	return errors.New(strings.Join(lines, "; "))
}

// HintSays is whether the entry of an unknown key says what to do itself (a key that only moved), so that no "use the new name"
// follows it.
func HintSays(entry string) bool {
	m := yamlUnknown.FindStringSubmatch(entry)
	if m == nil {
		return false
	}
	e, ok := Lookup(m[3], m[2])
	return ok && e.Say != ""
}

// HintEntry is the message for one entry of a yaml.TypeError, such as `line 5: field identity not found in type policy.fileSubject`,
// when it names an old key. The key is looked up, never printed from the file: only a name of the table is ever shown.
func HintEntry(entry string) (string, bool) {
	m := yamlUnknown.FindStringSubmatch(entry)
	if m == nil {
		return "", false
	}
	e, ok := Lookup(m[3], m[2])
	if !ok {
		return "", false
	}
	return m[1] + e.Message(), true
}

var flagUnknown = regexp.MustCompile(`^flag provided but not defined: -{1,2}([^\s=]+)$`)

// FlagHint rewrites the error of the flag package for a flag of command that was renamed. Other errors are returned as they are.
func FlagHint(command string, err error) error {
	if err == nil {
		return nil
	}
	if m := flagUnknown.FindStringSubmatch(err.Error()); m != nil {
		if e, ok := Lookup(command, "--"+m[1]); ok {
			return errors.New(e.Message())
		}
	}
	return err
}

// CommandHint is the message for a word that program no longer has as a command, and false for any other word.
func CommandHint(program, word string) (string, bool) {
	if e, ok := Lookup(program, word); ok {
		return e.Message(), true
	}
	return "", false
}
