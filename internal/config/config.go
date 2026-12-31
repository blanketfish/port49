// Package config loads port49d.yaml. Keys are snake_case; secrets come from the
// environment by name, never inline.
//
// Everything a running daemon needs from disk is read here, once: the key
// versions, the limits, and the device inventory with its admission table
// already built. A daemon that starts has a config that parsed, an inventory
// that resolved, and every shared secret present in the environment — an
// operator learns about a typo at start, not at 3am on the first packet from
// the device it broke.
package config

import (
	"bytes"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"github.com/blanketfish/port49/internal/printsafe"
	"io"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"syscall"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/blanketfish/port49/internal/admission"
	"github.com/blanketfish/port49/internal/daemon/limits"
	"github.com/blanketfish/port49/internal/directory"
	"github.com/blanketfish/port49/internal/fence"
	"github.com/blanketfish/port49/internal/keyring"
	"github.com/blanketfish/port49/internal/keyset"
	"github.com/blanketfish/port49/internal/oidc"
	"github.com/blanketfish/port49/internal/platform"
	"github.com/blanketfish/port49/internal/secretref"
	"github.com/blanketfish/port49/internal/store/crypt"
	"github.com/blanketfish/port49/internal/yamlfault"
)

type AccountingConfig struct {
	// SpoolCapacity is the spool's reserved size. It is not a setting: the spool is an append-only durable file,
	// so it does not bound a drain pass today.
	SpoolCapacity int    `yaml:"-"`
	SpoolPath     string `yaml:"spool_path"`
}

// SeedToken names one lab operator who gets a token pair at start, and nothing
// else: port49d mints the secret and writes it to LabConfig.SeedTokenFile, so a
// credential is never written down in a configuration file or re-emitted on a
// stream. `enable: true` asks for an enable token beside the login one.
//
// The yaml tags are not decoration — without them the decoder matches
// case-insensitively on the field name and would accept `NAS:` and `Username:`,
// against the snake_case rule and against what KnownFields(true) is for.
type SeedToken struct {
	NAS      string `yaml:"nas"`
	Username string `yaml:"username"`
	Enable   bool   `yaml:"enable"`
}

// LabConfig is the lab's measurement instrument (author.Lab): seeded tokens,
// and the fixed answers the register entries vary. It is optional since the
// policy engine landed (plan 4): without it a context with no blob is denied,
// and every context the broker mints has one. With it, only the seeded
// contexts get the lab's answers.
type LabConfig struct {
	SessionAttributes []string `yaml:"session_attributes"`
	// CommandAttributes are attached to a PERMITTED per-command authorization
	// reply, as SessionAttributes are to a session one. It is a separate list
	// because register entry L18 asks the same question of each reply
	// separately; see author.Lab.
	CommandAttributes []string `yaml:"command_attributes"`
	DenyPrefixes      []string `yaml:"deny_prefixes"`
	// FaultFile is the lab's fault switch (author.LabFault): a file naming the
	// fault in force, re-read on every request. Absent is no fault, and the
	// shipped lab config leaves it absent; a derivation adds it.
	FaultFile string `yaml:"fault_file"`

	// SeedTokenFile is where port49d writes the pairs it mints for SeedTokens,
	// one JSON object per line, mode 0600. It is required when SeedTokens is
	// non-empty: the daemon mints the secret, so it is the daemon that must not
	// publish it, and a seed with nowhere to go is a daemon that either loses
	// the credential or prints it into the journal the decision log ships to.
	SeedTokenFile string      `yaml:"seed_token_file"`
	SeedTokens    []SeedToken `yaml:"seed_tokens"`

	// DenyMessageLength pads the lab's deny server_msg to this many bytes
	// with a counting pattern, so the last digit a device prints says where
	// it cut (spec §15, L2's truncation length). 0 leaves it; otherwise
	// 16 to 4096.
	DenyMessageLength int `yaml:"deny_message_length"`
	// DenySession fails every session authorization of a seeded context with
	// the (padded) deny message: L2 on Junos, which never authorizes a
	// command (plan 7b; pre-flight I12).
	DenySession bool `yaml:"deny_session"`
}

// SessionConfig is the set of clocks a context lives by (spec §5.6).
type SessionConfig struct {
	// StaleAfter denies a context whose `refreshed_at` is older than
	// this, `context_stale`. Default 4h (plan 7g; OR-1): the broker's
	// scheduled refresh stamps `refreshed_at` every `broker.refresh_interval`.
	// An explicit `0s` turns it off, which every start says. The YAML key is
	// read through sessionYAML alone (a pointer there tells 0s from absent),
	// so this field takes none.
	StaleAfter time.Duration `yaml:"-"`

	// GraceWindow is how long past `session_expires` a context is kept: the
	// authorizer denies through it and then deletes the context (plan 7b);
	// the broker's refresh resumes inside it.
	GraceWindow time.Duration `yaml:"grace_window"`

	// EndWarning is how long before session_expires a permitted reply
	// carries the warning in server_msg (spec §5.6; decision 33). Default
	// 30m, long enough to finish a change; 0s turns it off; at most 24h. It
	// is read through sessionYAML, so an explicit 0s is told from absent.
	EndWarning time.Duration `yaml:"-"`
	// EndWarningPlatforms are platforms the operator adds to the
	// warning's allow-list (platform.EndWarning), unmeasured by L34.
	// Each is a platform name's shape, unchecked against the set: an
	// operator may name a variant.
	EndWarningPlatforms []string `yaml:"end_warning_platforms"`

	// MaxSessionAgeDefault is the `max_session_age` a mint uses when policy
	// names none; `session_expires = auth_time + max_session_age`.
	MaxSessionAgeDefault time.Duration `yaml:"max_session_age_default"`
}

// TokenConfig is the minter's bounds.
type TokenConfig struct {
	// CandidateCap is how many unspent tokens may stand for one
	// (device, username) at once. Past it the mint is refused with the count,
	// so a client stuck in a loop is told so rather than filling the store.
	CandidateCap int `yaml:"candidate_cap"`
}

// BrokerConfig is the vertical slice's broker (design §19 step 3), served by
// port49d on a second listener because the store is in-process (plan 3,
// Decided 1). Absent, port49d runs no broker, as before.
//
// The policy file is watched: port49d reads it every policy_watch_interval,
// and on SIGHUP, and a file that loads is put in force and carried into every
// live login context with no logout; one that does not is refused and the
// policy in force keeps serving (plan 4b). The TLS files and the inventory are
// read once, at start: a change to either needs a restart, and the store is in
// memory, so a restart ends every live login context and every unspent token.
//
// To cut someone off, remove their grants from the policy: their live
// contexts are revoked at the next reload, with no restart, and the next
// command is denied on a platform that authorizes commands. On one that does
// not (Junos, spec §13 decision 21) the live shell keeps its access until
// logout: the refresh line counts those and the process log names each
// ctx_id, so close them on the device. To end a principal's or a
// certificate's sessions at once, use `port49 revoke` (spec §5.1.6).
//
// A relative path resolves against port49d's working directory, not the
// config file's, as inventory_file does.
type BrokerConfig struct {
	Listen      string `yaml:"listen"`
	TLSCertFile string `yaml:"tls_cert_file"`
	// TLSCABundleFile is the CAs clients are to trust for the server
	// certificate, sent on GET /v1/config: the CA in use and, through a
	// rotation, the next (spec §13 decision 43 ruling 25). Optional; read at
	// start, and a bundle that does not verify tls_cert_file is not sent.
	TLSCABundleFile string `yaml:"tls_ca_bundle_file"`
	// TLSKeyFile is loaded through internal/keyfile, which refuses a symlink,
	// a file not owned by port49's user or root, any group or other mode bit,
	// and anything over 1 MiB. Keep the key in a directory only its owner can
	// write: the check covers the file, and a symlink in a parent directory is
	// followed.
	TLSKeyFile string `yaml:"tls_key_file"`
	// ClientCAFile is the one trust anchor client certificates are verified
	// against: the x509 human verifier's client_ca_file, "" when there is none
	// (plan 7h). It must hold exactly one certificate (broker.LoadTLS).
	ClientCAFile string `yaml:"-"`
	// SpentClientCAFile is the broker-wide client_ca_file that broker.identity replaced: read only to be refused with the
	// lines to write in its place.
	SpentClientCAFile string `yaml:"client_ca_file" docgen:"skip"`
	// Identity is broker.identity resolved (plan 7h): the verifier lists.
	// Always set once checked. ClientCAFile is then its x509 anchor, "" on an
	// OIDC-only broker.
	Identity    *oidc.Config  `yaml:"-"`
	IdentitySet *identityYAML `yaml:"identity"`
	// WorkloadCAFile is the workload verifier's trust anchor file (plan 8):
	// broker.identity.workloads[].client_ca_file, "" without one.
	WorkloadCAFile string `yaml:"-"`
	// PolicyFile is policy_file at the top level of the file, set from there (the in-process broker's policy).
	PolicyFile string `yaml:"-"`
	// BatchMax caps the devices in one mint request; a larger sweep pages
	// (design §17). Default 100.
	BatchMax int `yaml:"batch_max"`
	// PolicyWatchInterval is how often port49d reads policy_file for a
	// change (plan 4b). A change is loaded once two reads in a row agree, and
	// what is loaded is the bytes they agreed on, so an edit is in force
	// within two intervals and a write in progress is not loaded part-way.
	// Default 5s; 1s to 5m. SIGHUP loads what is on disk at once. Write the
	// file atomically — a temporary file renamed over it: a writer stalled
	// part-way for two intervals, or a SIGHUP sent mid-write, loads what is
	// there. The file and its directory must be writable by port49d's user or
	// root alone, or it is refused (spec §5.1.3).
	PolicyWatchInterval time.Duration `yaml:"-"`
	// RevocationsFile is where port49d keeps the revocations `port49 revoke`
	// puts in force (plan 7a), so a restart forgets none. Required. Its
	// directory must exist and be writable by port49d's user or root alone,
	// and the file's own name may not be a link. port49d never creates it: a
	// missing file, or one that does not load, refuses every start, and so
	// does a directory others can write (spec §13 decision 32, amended
	// 2026-10-02). `port49d init-revocations` creates it once per install, as
	// port49d's user, beside a marker (<file>.created); a start writes the
	// marker beside a file that loads with none. port49d writes the file, 0600
	// and atomically, after every revocation and lift.
	RevocationsFile string `yaml:"revocations_file"`
	// MaxConnectionsPerPrincipal caps one principal's held broker connections; a
	// new one closes the oldest idle one of its certificate, else the
	// principal's oldest idle one, and is refused 503 when all are busy
	// (spec §13 decision 32). Default 4; 1 to 64.
	MaxConnectionsPerPrincipal int `yaml:"max_connections_per_principal"`
	// MaxPendingConnectionsPerSource caps the broker connections one address holds
	// that are not bound to a principal; the next is reset. Default 16; 1 to
	// 256.
	MaxPendingConnectionsPerSource int `yaml:"max_pending_connections_per_source"`
	// CertificateStatus is required (plan 7b); see CertificateStatusConfig.
	CertificateStatus *CertificateStatusConfig `yaml:"certificate_status"`
	// StateDir is where port49-broker keeps the CRLs it verified,
	// crl-<name>.der; required under the broker's role, which has no
	// revocations file (plan 7e, Ruling 12).
	StateDir string `yaml:"state_dir"`
	// IssuingCADir is a folder that something else fills with the issuing CA, such as a
	// mounted Kubernetes Secret. The broker only reads it, at its start. Optional; without it
	// the CA is in StateDir. port49-broker.yaml only.
	IssuingCADir string `yaml:"issuing_ca_dir"`
	// Directory is broker.directory resolved (plan 7g): nil is no
	// directory, and the slice's email-SAN principal and declared human
	// usernames stand.
	Directory    *directory.Config `yaml:"-"`
	DirectorySet *directoryYAML    `yaml:"directory"`
	// RefreshInterval is how often the runner re-verifies every live
	// principal and stamps refreshed_at (spec §5.1.3; plan 7g Ruling 12).
	// Default 5m; 1m to 1h.
	RefreshInterval time.Duration `yaml:"refresh_interval"`
}

// Role is which process a configuration is for (plan 7e, Ruling 2):
// port49d's, the zero value, or port49-broker's.
type Role int

const (
	RoleDaemon Role = iota
	RoleBroker
)

// PolicyConfig is the policy file a process admits from, quarantines by and
// redacts with: policy_file at the top level, which a port49d.yaml with
// keys: leaves out and a port49-broker.yaml never does (plan 7e).
type PolicyConfig struct {
	File          string
	WatchInterval time.Duration
	// Start is the policy to start with in place of File's, nil for File's: port49d's copy from its last run, where it
	// refused what File still has.
	Start []byte
}

// CertificateStatusConfig is broker.certificate_status (spec §5.1.4;
// decision 33): where the broker learns a client certificate's revocation.
// Required with a broker: Disabled is the explicit choice not to check.
//
// Each CRL is read from a file or fetched over http(s), and names the CA
// certificate that signs it (issuer_file): the trust anchor, or one the
// anchor signed, byte for byte the certificate in a client's chain. Each
// verified list is kept beside broker.revocations_file, or in
// broker.state_dir under port49-broker, as crl-<name>.der, so a restart
// keeps it. A status that cannot be established is refused (503,
// retried) under on_unavailable: refuse, the default, or admitted and said
// under allow.
type CertificateStatusConfig struct {
	Disabled        bool                   `yaml:"disabled"`
	CRLs            []CertificateStatusCRL `yaml:"crls"`
	OCSP            *CertificateStatusOCSP `yaml:"ocsp"`
	RefreshInterval time.Duration          `yaml:"refresh_interval"` // 1m to 24h; default 10m
	OnUnavailable   string                 `yaml:"on_unavailable"`   // refuse (default) or allow
}

// CertificateStatusCRL is one broker.certificate_status.crls entry: exactly
// one of File and URL.
type CertificateStatusCRL struct {
	Name       string `yaml:"name"`
	File       string `yaml:"file"`
	URL        string `yaml:"url"`
	IssuerFile string `yaml:"issuer_file"`
}

// CertificateStatusOCSP is broker.certificate_status.ocsp: a fixed
// responder, or each certificate's own (use_aia).
type CertificateStatusOCSP struct {
	Responder string        `yaml:"responder"`
	UseAIA    bool          `yaml:"use_aia"`
	Timeout   time.Duration `yaml:"timeout"` // 100ms to 10s; default 2s
	Hash      string        `yaml:"hash"`    // the CertID hash: sha256 (default) or sha1
}

// StoreConfig is one block of `stores:` (stores.directory or stores.session), resolved (plan 7d; plan 11a; spec §13, decisions 35 and 51): the
// backend and every packet's store deadline, and on etcd its client.
type StoreConfig struct {
	// Backend is memory (the default) or etcd. etcd, in port49d.yaml, requires policy: and no broker:
	// block (plan 7e).
	Backend string
	// PacketDeadline bounds every TACACS+ packet's store work: default 2s,
	// 100ms to 2s (Junos times out a reply at about 3s; spec §15, L13), and
	// at least the session store's etcd.call_timeout.
	PacketDeadline time.Duration
	// Etcd is nil on memory.
	Etcd *EtcdConfig
}

// MaxCallTimeout is etcd.call_timeout's largest value.
const MaxCallTimeout = 5 * time.Second

// storeYAML mirrors the store block; checkStore resolves it.
type storeYAML struct {
	Backend        string        `yaml:"backend"`
	PacketDeadline time.Duration `yaml:"packet_deadline"`
	Etcd           *EtcdConfig   `yaml:"etcd"`
}

const (
	BackendMemory   = "memory"
	BackendEtcd     = "etcd"
	RolesEnforced   = "enforced"
	RolesUnenforced = "unenforced"
)

// EtcdConfig is an etcd block of stores: where the keyspace is, and how port49d
// bounds every call to it (decision 35).
type EtcdConfig struct {
	// Endpoints are https only: port49d authenticates by client certificate.
	Endpoints []string `yaml:"endpoints"`
	CAFile    string   `yaml:"ca_file"`
	// Prefix is the keyspace: default /port49/, and it must start with /.
	Prefix string `yaml:"prefix"`
	// Port49d and Broker are each component's own identity, its CN etcd's
	// user. Each file names its own alone: port49d.yaml port49d's, and
	// port49-broker.yaml the broker's (plan 7e, Ruling 1).
	Port49d EtcdIdentity  `yaml:"port49d"`
	Broker  *EtcdIdentity `yaml:"broker"`
	// Roles is enforced (the default) or unenforced: whether port49d
	// refuses to start when port49d's identity can do more than its role.
	Roles string `yaml:"roles"`
	// CallTimeout bounds each token and context call: default 500ms, 10ms to 5s.
	CallTimeout time.Duration `yaml:"call_timeout"`
	// BulkTimeout bounds each bulk scan: default 30s, 1s to 5m.
	BulkTimeout time.Duration `yaml:"bulk_timeout"`
	Breaker     EtcdBreaker   `yaml:"breaker"`
	MaxInFlight EtcdInFlight  `yaml:"max_in_flight"`
	// LeaseGrace is how long past a record's own expiry its lease reclaims
	// it: default 5m, 1m to 1h.
	LeaseGrace time.Duration `yaml:"lease_grace"`
	// HoldTTL is the keyspace hold's lease: default 15s, 10s to 60s. It is
	// also how long a pool's circuit stays open before the store is gone.
	HoldTTL time.Duration `yaml:"hold_ttl"`
	// SweepInterval is how often the index sweep runs: default 10m, 1m to 24h.
	SweepInterval time.Duration `yaml:"sweep_interval"`
	// StartTimeoutSet is the start_timeout key, a pointer so an absent key
	// (30s) is told from an explicit 0 (wait forever), as limitsYAML does
	// for its windows. StartTimeout is its resolved value: 0, or 5s to 10m.
	StartTimeoutSet *zeroDuration `yaml:"start_timeout"`
	StartTimeout    time.Duration `yaml:"-"`
	// HealthSet is the health key, a pointer so port49-broker.yaml can
	// refuse it present (Ruling 7); Health is its resolved value, set on
	// every etcd store.
	HealthSet *EtcdHealth `yaml:"health"`
	Health    EtcdHealth  `yaml:"-"`
	// ContextCacheSet is the context_cache key, absent for no cache;
	// ContextCache is its resolved value, TTL 0 when off.
	ContextCacheSet *EtcdContextCache `yaml:"context_cache"`
	ContextCache    EtcdContextCache  `yaml:"-"`
}

// zeroDuration is a duration that may also be written as a bare 0, as
// the spec writes start_timeout's "wait forever" (decision 35): yaml.v3
// alone refuses an integer for a time.Duration. Any other bare number
// has no unit and is still refused.
type zeroDuration time.Duration

func (z *zeroDuration) UnmarshalYAML(n *yaml.Node) error {
	if n.Kind == yaml.ScalarNode && n.Value == "0" {
		*z = 0
		return nil
	}
	return n.Decode((*time.Duration)(z))
}

// EtcdIdentity is one component's client certificate and key. The key
// loads through internal/keyfile: owner-only, no symlink.
type EtcdIdentity struct {
	CertFile string `yaml:"cert_file"`
	KeyFile  string `yaml:"key_file"`
}

// EtcdBreaker is each pool's circuit: Failures consecutive failures
// (default 5, 1 to 100) open it for OpenFor (default 5s, 1s to 5m).
type EtcdBreaker struct {
	Failures int           `yaml:"failures"`
	OpenFor  time.Duration `yaml:"open_for"`
}

// EtcdInFlight is each pool's in-flight slots: default 64 token, 128
// context, 4 bulk, 1 to 4096 each. A call that gets none within its
// deadline is refused, never queued.
type EtcdInFlight struct {
	Token   int `yaml:"token"`
	Context int `yaml:"context"`
	Bulk    int `yaml:"bulk"`
}

// EtcdHealth is etcd.health (plan 7f; spec §13, decision 37):
// port49d checks the store every Interval (default 1s, 200ms to 10s, at
// least call_timeout, which bounds each check), closes every listener after
// CloseAfter consecutive failed checks (default 5, 2 to 60), and, in a run
// after that, listens again after OpenAfter consecutive passes (default 3,
// 1 to 60). port49d's alone.
type EtcdHealth struct {
	Interval   time.Duration `yaml:"interval"`
	CloseAfter int           `yaml:"close_after"`
	OpenAfter  int           `yaml:"open_after"`
}

// EtcdContextCache is etcd.context_cache (plan 7f; design §12):
// command and session authorization read a context from it for up to TTL
// (100ms to 60s; "seconds, not minutes"), at most MaxEntries (default
// 65536, 1 to 1048576). Absent, there is no cache: its TTL is a term in
// revocation latency, which the design makes explicit configuration, so a
// block with no ttl is refused. port49d's alone.
type EtcdContextCache struct {
	TTL        time.Duration `yaml:"ttl"`
	MaxEntries int           `yaml:"max_entries"`
}

// encKeyYAML names one encryption-at-rest key: the id that travels with every
// record it seals, and the secret_ref naming its 32 bytes. The secret is never
// inline, for the same reason no shared secret in this file is.
type encKeyYAML struct {
	ID        string `yaml:"id"`
	SecretRef string `yaml:"secret_ref"`
}

// encryptionYAML is the two-key rotation window of design §8: writes use
// `current`, reads accept `previous` as well. `previous` is optional and is
// read-only — retiring it is a config change, never code.
type encryptionYAML struct {
	Current  encKeyYAML `yaml:"current"`
	Previous encKeyYAML `yaml:"previous"`
}

// PlatformConfig is an operator's override of one built-in platform adapter
// (spec §8). Plan 1 reads one field from an adapter, so it carries one;
// plan 5 builds the rest.
type PlatformConfig struct {
	// SessionServices replaces the built-in list of authorization `service`
	// values a session on this platform may arrive with. It is a list, and it
	// is settable, because on Junos the name is a device setting: `set system
	// tacplus-options service-name junos-exec-fw` renames it, so `junos-exec`
	// is a default and not a constant. Setting it replaces the built-in — a
	// fleet part-way through a rename lists both names.
	SessionServices []string `yaml:"session_services"`
}

// limitsYAML mirrors the limits block. The two reset windows are pointers so
// an absent key (take the default) is distinguishable from an explicit zero
// (which would mean "never reset" in the limiter, and is refused).
type limitsYAML struct {
	MaxConnectionsPerDevice int            `yaml:"max_connections_per_device"`
	MaxConnections          int            `yaml:"max_connections"`
	IdleTimeout             time.Duration  `yaml:"idle_timeout"`
	MalformedBackoffBase    time.Duration  `yaml:"malformed_backoff_base"`
	MalformedBackoffMax     time.Duration  `yaml:"malformed_backoff_max"`
	MalformedWindow         *time.Duration `yaml:"malformed_window"`
	AuthFailureDelayBase    time.Duration  `yaml:"auth_failure_delay_base"`
	AuthFailureDelayMax     time.Duration  `yaml:"auth_failure_delay_max"`
	AuthFailureWindow       *time.Duration `yaml:"auth_failure_window"`
}

// sessionYAML mirrors the session block. end_warning is a pointer so an
// absent key (take the 30m default) is told from an explicit 0s (off), as
// limitsYAML does for its windows; stale_after is one for the same
// reason (absent takes the 4h default).
type sessionYAML struct {
	SessionConfig `yaml:",inline"`
	EndWarning    *time.Duration `yaml:"end_warning"`
	StaleAfter    *time.Duration `yaml:"stale_after"`
}

type fileConfig struct {
	Listen        string                `yaml:"listen"`
	TLSListener   *tlsListenerYAML      `yaml:"tls_listener"`
	MetricsListen string                `yaml:"metrics_listen"`
	InventoryFile string                `yaml:"inventory_file"`
	Keys          map[string]keyset.Set `yaml:"keys"`
	Limits        limitsYAML            `yaml:"limits"`
	// ReceiptTTL is kept only so Load can refuse the key by name: it was
	// replaced by the two bounds below, and a daemon that starts on a stale
	// config is a daemon whose receipt window is not what the operator
	// believes (spec §13, decision 15).
	ReceiptTTL          time.Duration             `yaml:"receipt_ttl"`
	ReceiptIdleTTL      time.Duration             `yaml:"receipt_idle_ttl"`
	ReceiptMaxAge       time.Duration             `yaml:"receipt_max_age"`
	ContextIdleTTL      time.Duration             `yaml:"context_idle_ttl"`
	Accounting          AccountingConfig          `yaml:"accounting"`
	DecisionLog         *decisionLogYAML          `yaml:"decision_log"`
	Platforms           map[string]PlatformConfig `yaml:"platforms"`
	Encryption          encryptionYAML            `yaml:"encryption"`
	Session             sessionYAML               `yaml:"session"`
	Token               TokenConfig               `yaml:"token"`
	Broker              *BrokerConfig             `yaml:"broker"`
	Lab                 *LabConfig                `yaml:"lab"`
	InventoryOpts       inventoryYAML             `yaml:"inventory"`
	Stores              storesYAML                `yaml:"stores"`
	PolicyFile          string                    `yaml:"policy_file"`
	PolicyWatchInterval time.Duration             `yaml:"policy_watch_interval"`
	// KeySecretRefs is where a policy's key references may point (decision 53
	// ruling 12); nil takes secretref.DefaultAllowance's values.
	KeySecretRefs *secretref.Allowance `yaml:"key_secret_refs"`
}

// inventoryYAML is how port49d bounds an inventory reload (spec §10). The
// pointers tell an absent key (the default) from an explicit 0, which refuses
// every removal, or every change of a key or transport.
type inventoryYAML struct {
	MaxRemovedPercent    *int                    `yaml:"max_removed_percent"`
	MaxConnectionChanges *int                    `yaml:"max_connection_changes"`
	ApproveChanges       *string                 `yaml:"approve_changes"`
	Service              *InventoryServiceConfig `yaml:"service"`
}

// InventoryLimits are what one inventory reload may change (spec §10), read at start and again at every SIGHUP
// (InventoryLimitsOf), so a deliberate change needs no restart.
type InventoryLimits struct {
	// MaxRemovedPercent is the largest share of the devices in force that a reload may take out of service: removed, or
	// kept and newly refused admission. Default 10; 100 turns it off; 0 refuses every removal. One device may go in a reload of
	// inventory_file or of the policy while another stays (bundle.OverLimit), so a fleet under ten can remove one; the
	// inventory service's document gets no such exception. An empty inventory is refused whatever it says.
	MaxRemovedPercent int
	// MaxConnectionChanges is how many devices a reload may give another shared key, transport or address. Default 3.
	MaxConnectionChanges int
	// ApproveChanges is the ID of the one list of such changes let through whatever its length (bundle.ChangeID), or "".
	ApproveChanges string
}

// InventoryServiceConfig is where port49d takes its inventory from when the
// inventory service publishes it (spec §10), in place of inventory_file.
// port49d asks url every poll_interval for the bundle's version, over mutual
// TLS with its own certificate, and fetches a new document when it changes.
// Every document, from the service, from state_dir or from mirror_dir, is
// verified against verify_key_files (spec §13, decision 30) and applied
// against port49d's own policy_file (decision 29).
type InventoryServiceConfig struct {
	URL         string `yaml:"url"`
	CAFile      string `yaml:"ca_file"`
	TLSCertFile string `yaml:"tls_cert_file"`
	TLSKeyFile  string `yaml:"tls_key_file"`
	// VerifyKeyFiles are the service's signing public keys: two while its key
	// rotates. SIGHUP re-reads the list.
	VerifyKeyFiles []string `yaml:"verify_key_files"`
	// PollInterval is how often port49d asks: default 30s, 5s to 10m.
	PollInterval time.Duration `yaml:"poll_interval"`
	// StateDir holds the last document port49d applied, bundle.json, which a
	// restart starts from with no service (spec §10, a MUST).
	StateDir string `yaml:"state_dir"`
	// MirrorDir is the shared copy the service writes, read at a cold start
	// when StateDir has none. Optional.
	MirrorDir string `yaml:"mirror_dir"`
}

type Config struct {
	// Role is which process the file was loaded for: Load's is RoleDaemon,
	// LoadBroker's RoleBroker.
	Role Role
	// Policy is the policy file in force: policy_file with a broker
	// block, policy: with none, and nil with neither.
	Policy *PolicyConfig
	// Paths are the files and folders the config used, with the ones it left to a default marked: what
	// `check-config` prints, and what a start refuses when a default is not there (MissingDefaults).
	Paths []PathUse

	Listen string
	// TLSListener is tls_listener:, nil without it (spec §13 decision 50).
	// Listen is "" under listen: none.
	TLSListener   *TLSListenerConfig
	MetricsListen string
	InventoryFile string
	// InventoryService is nil without an inventory.service block; with one,
	// InventoryFile is empty.
	InventoryService *InventoryServiceConfig
	Keys             map[string]keyset.Set
	Limits           limits.Config
	// ReceiptIdleTTL slides a receipt forward on every presentation it
	// answers; ReceiptMaxAge caps it from the first redemption and never
	// moves. A presentation past either is FAIL on the wire and `token_spent`
	// in the log (spec §5.7; §13, decision 15).
	ReceiptIdleTTL time.Duration
	ReceiptMaxAge  time.Duration
	ContextIdleTTL time.Duration
	Accounting     AccountingConfig
	Session        SessionConfig
	// StalenessOff is session.stale_after set to 0s explicitly, for the
	// start line that says the check is off.
	StalenessOff bool
	Token        TokenConfig
	// Broker is nil when no broker: block is configured, and Lab when no lab:
	// block is.
	Broker *BrokerConfig
	Lab    *LabConfig

	// Stores is where records live (plan 11a; spec §13 decision 51): the
	// directory store and the session store, one store when Shared.
	Stores StoresConfig

	DecisionLog DecisionLog

	InventoryLimits

	// SessionServices is the resolved authorization-`service` table: every
	// built-in platform, with any operator override already applied. It is
	// resolved here rather than at each authorization so the daemon never
	// consults two sources, and so a name the operator mistyped is a startup
	// error rather than a platform silently on its default (spec §5.2, §8).
	SessionServices map[string][]string

	// Notices are lines port49d prints at start about the file itself: a key
	// that still loads but has moved, and where it went.
	Notices []string

	// Inventory and Admission are read and built once, here, so the daemon
	// never re-reads the file and the two can never disagree. Admission is
	// nil with a policy: port49d admits from the policy in force
	// (policy.Policy.Admission).
	Inventory admission.Inventory
	Admission *admission.Trie

	// KeySecretRefs is where a policy's key references may point:
	// DefaultAllowance's values where port49d.yaml names none (decision 53
	// ruling 12). Checked at load.
	KeySecretRefs secretref.Allowance

	// encCurrent and encPrevious are the key references, not the keys: the
	// bytes live in secrets, which Load fills by reading each reference. fmt
	// cannot call a method on an unexported field, so it prints each Secret
	// there as its pointer address, never the value (an exported Secret prints
	// as <redacted>): a Config that is printed or logged carries no key
	// material.
	encCurrent, encPrevious encKeyYAML
	hasPrevious             bool

	// secrets is keyed by the reference's text: Parse accepts one spelling
	// of each reference, so nothing is canonicalised.
	secrets map[string]secretref.Secret

	// Secrets is the resolver Load built (decision 53): how port49d reads
	// its policy's key secrets at each swap, and the directory's bind
	// password at start. Nil before Load.
	Secrets *secretref.Resolver
}

const defaultWindow = 10 * time.Minute

// defaultEndWarning and maxEndWarning bound session.end_warning
// (spec §5.6; decision 33).
const (
	defaultEndWarning = 30 * time.Minute
	maxEndWarning     = platform.MaxEndWarning
)

// platformNameShape is how an inventory writes a platform, as the policy
// loader checks it (policy.platformNameShape).
var platformNameShape = regexp.MustCompile(`^[a-z][a-z0-9_]*$`)

// DefaultMaxSessionAge is session.max_session_age_default where the file
// sets none (spec §5.6: "The default is 12h").
const DefaultMaxSessionAge = 12 * time.Hour

// DefaultStaleAfter is session.stale_after where the file sets
// none (plan 7g; OR-1): the scheduled refresh keeps contexts well under it.
const DefaultStaleAfter = 4 * time.Hour

// MaxSessionAge reads session.max_session_age_default from a port49d.yaml's
// bytes, with Load's default and its refusal of a value that is not
// positive. It is what `port49 platform export --classes` renders a
// session-only platform's idle-timeout from (spec §13, decision 21). The file
// is decoded as strictly as Load decodes it, so the wrong file or a
// misspelled key is an error, never the default: a default read in place of
// the daemon's value is a timeout the device would be checked against and
// the daemon does not run with. It resolves no key and reads no secret or
// inventory, so a CI job holding no key can run it.
func MaxSessionAge(raw []byte) (time.Duration, error) {
	f, _, err := decodeDefaulted(raw, RoleDaemon)
	if err != nil {
		return 0, err
	}
	d := orD(f.Session.MaxSessionAgeDefault, DefaultMaxSessionAge)
	if d <= 0 {
		return 0, fmt.Errorf("config: session.max_session_age_default must be greater than zero; got %s", d)
	}
	return d, nil
}

// InventoryLimitsOf reads the inventory limits from a port49d.yaml's bytes, with Load's defaults and ranges: what port49d
// re-reads at SIGHUP. It resolves no secret and decodes as strictly as Load, so a typo is an error, never the default.
func InventoryLimitsOf(raw []byte) (InventoryLimits, error) {
	f, _, err := decodeDefaulted(raw, RoleDaemon)
	if err != nil {
		return InventoryLimits{}, err
	}
	return inventoryLimits(f.InventoryOpts)
}

// DefaultMaxConnectionChanges is inventory.max_connection_changes where the file sets none.
const DefaultMaxConnectionChanges = 3

var changeID = regexp.MustCompile(`^[0-9a-f]{16}$`)

func inventoryLimits(o inventoryYAML) (InventoryLimits, error) {
	l := InventoryLimits{MaxRemovedPercent: 10, MaxConnectionChanges: DefaultMaxConnectionChanges}
	if p := o.MaxRemovedPercent; p != nil {
		if *p < 0 || *p > 100 {
			return InventoryLimits{}, fmt.Errorf("config: inventory.max_removed_percent must be between 0 and 100; got %d", *p)
		}
		l.MaxRemovedPercent = *p
	}
	if n := o.MaxConnectionChanges; n != nil {
		if *n < 0 {
			return InventoryLimits{}, fmt.Errorf("config: inventory.max_connection_changes must be 0 or more; got %d", *n)
		}
		l.MaxConnectionChanges = *n
	}
	if id := o.ApproveChanges; id != nil {
		if *id != "" && !changeID.MatchString(*id) {
			return InventoryLimits{}, errors.New("config: inventory.approve_changes must be the ID that port49d or " +
				"`port49 inventory diff` printed for the change: 16 characters, 0-9 and a-f")
		}
		l.ApproveChanges = *id
	}
	return l, nil
}

// RevocationsFile reads broker.revocations_file from a port49d.yaml's bytes,
// for `port49d init-revocations` (spec §13 decision 32, amended): it resolves
// no secret, so the command runs where the daemon's environment is not, and
// decodes as strictly as Load, so a typo is an error, never "no path". It
// refuses the paths Load refuses (ownRevocationsFile), each read from the
// same bytes, so init never drops a file where the spool or
// the policy will be (pre-flight M10).
func RevocationsFile(raw []byte) (string, error) {
	f, _, err := decodeDefaulted(raw, RoleDaemon)
	if err != nil {
		return "", err
	}
	if f.Broker == nil || f.Broker.RevocationsFile == "" {
		return "", errors.New("config: no broker.revocations_file: init-revocations is for a port49d with a broker")
	}
	c := Config{InventoryFile: f.InventoryFile, InventoryService: f.InventoryOpts.Service, Accounting: f.Accounting,
		Lab: f.Lab}
	if c.Accounting.SpoolPath == "" {
		c.Accounting.SpoolPath = Layout.SpoolFile()
	}
	if err := ownRevocationsFile(c, withPolicyOf(*f.Broker, &f)); err != nil {
		return "", err
	}
	return f.Broker.RevocationsFile, nil
}

// The metrics defaults bind the loopback: a scraper on the host reaches them, nothing else does. A
// container writes metrics_listen itself, because a published port needs the container's own address.
const (
	DefaultDaemonMetricsListen = "127.0.0.1:9049"
	DefaultBrokerMetricsListen = "127.0.0.1:9050"
)

// MaxConfigSize bounds a read of port49d.yaml, a file of a few kilobytes.
const MaxConfigSize = 1 << 20

// maxInventorySize bounds Load's read of the inventory file with no broker:
// a 10,000-device inventory is a few megabytes.
const maxInventorySize = 64 << 20

// ReadRegular reads path if it is a regular file of at most max bytes. It
// opens non-blocking and checks the opened file, so a named pipe or a device
// at the path is refused rather than blocking the read until something
// writes to it, and a path pointed at something large is not read whole
// (plan 6a Task 11a, Task 12 m3). It is not the policy file's owner and mode
// fence.
func ReadRegular(path string, max int64) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", path)
	}
	raw, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(raw)) > max {
		return nil, fmt.Errorf("%s is larger than %d bytes", path, max)
	}
	return raw, nil
}

// ReadConfigFile is ReadRegular for a server's own config file, its error saying that this is the file and
// what to do.
func ReadConfigFile(path string) ([]byte, error) {
	raw, err := ReadRegular(path, MaxConfigSize)
	switch {
	case err == nil:
		return raw, nil
	case errors.Is(err, fs.ErrPermission):
		return nil, fmt.Errorf("the config file cannot be read: %w; the user the service runs as needs read access "+
			"to it and to the directories above it (this process runs as uid %d)", err, os.Geteuid())
	}
	return nil, fmt.Errorf("the config file cannot be read: %w; check the path, or name another with --config", err)
}

// Load reads port49d.yaml, under the daemon's role.
func Load(path string) (Config, error) { return LoadWith(path, RoleDaemon, secretref.New()) }

// LoadWith is Load and LoadBroker with the resolver given: a checking resolver (secretref.NewChecking)
// turns every secret read into a stat, so `check-config` makes Load's refusals without reading a
// secret. c.Secrets is res.
func LoadWith(path string, role Role, res *secretref.Resolver) (Config, error) {
	return load(path, role, res)
}

// LoadBroker reads port49-broker.yaml: port49d.yaml's schema under the
// broker's role (plan 7e, Ruling 2). It names no key (the policy's keys: block
// does), broker.state_dir in place of the revocations file, and the broker's
// etcd identity alone, and refuses what is port49d's (brokerRefusals).
func LoadBroker(path string) (Config, error) { return LoadWith(path, RoleBroker, secretref.New()) }

func load(path string, role Role, res *secretref.Resolver) (Config, error) {
	raw, err := ReadConfigFile(path)
	if err != nil {
		return Config{}, err
	}
	f, err := decodeChecked(raw, role, path)
	if err != nil {
		return Config{}, err
	}

	var uses PathUses
	applyDefaults(&f, role, &uses)
	if err := etcdDefaultFault(&uses); err != nil {
		return Config{}, err
	}
	c := Config{
		Role:           role,
		Paths:          uses.List(),
		MetricsListen:  or(f.MetricsListen, DefaultDaemonMetricsListen),
		InventoryFile:  f.InventoryFile,
		Keys:           f.Keys,
		ContextIdleTTL: orD(f.ContextIdleTTL, 12*time.Hour),
		Lab:            f.Lab,
		Session: SessionConfig{
			StaleAfter:           DefaultStaleAfter,
			GraceWindow:          orD(f.Session.GraceWindow, 10*time.Minute),
			MaxSessionAgeDefault: orD(f.Session.MaxSessionAgeDefault, DefaultMaxSessionAge),
			EndWarning:           defaultEndWarning,
			EndWarningPlatforms:  f.Session.EndWarningPlatforms,
		},
		Token:       TokenConfig{CandidateCap: orI(f.Token.CandidateCap, 8)},
		encCurrent:  f.Encryption.Current,
		encPrevious: f.Encryption.Previous,
		hasPrevious: f.Encryption.Previous.SecretRef != "",
		secrets:     map[string]secretref.Secret{},
		Secrets:     res,
	}
	switch role {
	case RoleBroker:
		// The broker speaks no TACACS+: no listener, receipt or limit, and
		// metrics beside port49d's on one host.
		c.MetricsListen = or(f.MetricsListen, DefaultBrokerMetricsListen)
	default:
		if err := daemonDefaults(&c, f); err != nil {
			return Config{}, err
		}
	}
	// inventory.service is applied against the policy in force (decision
	// 29), whichever block names it.
	hasPolicy := f.Broker != nil || f.PolicyFile != ""
	switch svc := f.InventoryOpts.Service; {
	case svc != nil && c.InventoryFile != "":
		return Config{}, fmt.Errorf("config: name inventory_file or inventory.service, not both: the two could " +
			"list different devices, so remove the one you do not use")
	case svc == nil && c.InventoryFile == "":
		return Config{}, fmt.Errorf("config: inventory_file or inventory.service is required: it is the list of " +
			"your devices; set inventory_file to a YAML file that lists them, or inventory.service to use port49-inventory")
	case svc != nil:
		if !hasPolicy {
			return Config{}, fmt.Errorf("config: inventory.service needs a policy: the inventory service sends " +
				"devices, and the policy says which key each one uses; set policy_file")
		}
		if c.InventoryService, err = checkService(*svc, f, role); err != nil {
			return Config{}, err
		}
	}
	if c.DecisionLog, err = decisionLog(f.DecisionLog, time.Now()); err != nil {
		return Config{}, err
	}
	if c.InventoryLimits, err = inventoryLimits(f.InventoryOpts); err != nil {
		return Config{}, err
	}
	for _, k := range []struct {
		key string
		set bool
	}{
		{"inventory.max_removed_percent", f.InventoryOpts.MaxRemovedPercent != nil},
		{"inventory.max_connection_changes", f.InventoryOpts.MaxConnectionChanges != nil},
		{"inventory.approve_changes", f.InventoryOpts.ApproveChanges != nil},
	} {
		if k.set && role == RoleDaemon && !hasPolicy {
			c.Notices = append(c.Notices, k.key+" does nothing in this config: it limits a reload of "+
				"the inventory, and with no `broker:` block or `policy_file` port49d reads the inventory only at start")
		}
	}
	if f.Session.EndWarning != nil {
		c.Session.EndWarning = *f.Session.EndWarning
	}
	if sc := f.Session.StaleAfter; sc != nil {
		c.Session.StaleAfter = *sc
		c.StalenessOff = *sc == 0
	}
	if err := checkSessionWarning(c.Session.EndWarning, c.Session.EndWarningPlatforms); err != nil {
		return Config{}, err
	}
	if err := checkPositive(c); err != nil {
		return Config{}, err
	}
	if role == RoleDaemon {
		if err := resolveSessionServices(&c, f.Platforms); err != nil {
			return Config{}, err
		}
	}
	// No lab: block is a production daemon: Lab stays nil, the policy engine
	// answers every context the broker minted, and a context with no blob is
	// denied — there is no instrument to answer it.
	if c.Lab != nil {
		for i, t := range c.Lab.SeedTokens {
			if t.NAS == "" || t.Username == "" {
				return Config{}, fmt.Errorf("config: lab.seed_tokens[%d]: nas and username are both required", i)
			}
		}
		if n := c.Lab.DenyMessageLength; n != 0 && (n < 16 || n > 4096) {
			return Config{}, fmt.Errorf("config: lab.deny_message_length is %d: set 0 to leave the deny message "+
				"as it is, or 16 to 4096", n)
		}
		if len(c.Lab.SeedTokens) > 0 && c.Lab.SeedTokenFile == "" {
			return Config{}, fmt.Errorf("config: lab.seed_token_file is required when lab.seed_tokens is non-empty: " +
				"port49d mints each seed's secret at start and has to put it somewhere an operator can read " +
				"and nothing else can — a 0600 file, never a stream")
		}
	}

	if role == RoleBroker && f.Broker == nil {
		return Config{}, errors.New("config: broker: is required in port49-broker.yaml: its listener, TLS files, " +
			"policy_file and state_dir")
	}
	if f.Broker != nil {
		if c.Broker, err = checkBroker(c, withPolicyOf(*f.Broker, &f), role); err != nil {
			return Config{}, err
		}
		// One process: the ceiling and the broker's clocks are one file's, so
		// they are compared here. port49-broker.yaml never carries the
		// ceiling (it is port49d's), so a split deployment is compared by
		// neither (pre-flight I-15).
		if role == RoleDaemon {
			if err := checkCeilingAgainstBroker(c.Session.StaleAfter, c.Broker); err != nil {
				return Config{}, err
			}
		}
	}
	switch {
	case f.Broker != nil:
		c.Policy = &PolicyConfig{File: c.Broker.PolicyFile, WatchInterval: c.Broker.PolicyWatchInterval}
	case f.PolicyFile != "":
		p := PolicyConfig{File: f.PolicyFile, WatchInterval: orD(f.PolicyWatchInterval, 5*time.Second)}
		if p.WatchInterval < time.Second || p.WatchInterval > 5*time.Minute {
			return Config{}, fmt.Errorf("config: policy_watch_interval must be between 1s and 5m; got %s",
				p.WatchInterval)
		}
		c.Policy = &p
	}
	if c.Stores, err = checkStores(f.Stores, func(at string, s storeYAML, session bool) (StoreConfig, error) {
		return checkStore(at, s, session, role, f.Broker != nil, f.PolicyFile != "")
	}); err != nil {
		return Config{}, fmt.Errorf("config: %w", err)
	}
	if c.Broker != nil {
		resolveEnrollmentStore(c.Broker, c.Stores.Directory)
	}
	if role == RoleDaemon && c.Stores.Session.Backend == BackendEtcd && c.Lab != nil && len(c.Lab.SeedTokens) > 0 {
		return Config{}, errors.New("config: lab.seed_tokens: lab seed tokens are minted by port49-broker on etcd; " +
			"move lab.seed_tokens and lab.seed_token_file into port49-broker.yaml")
	}

	switch {
	case f.Keys != nil && f.PolicyFile == "" && f.PolicyWatchInterval != 0:
		// `policy:` beside `keys:` was refused; the interval is the same line moved, so it is too.
		return Config{}, errors.New("config: policy_watch_interval has no policy_file to apply to: keys: is the lab's " +
			"mode and reads no policy file. Remove policy_watch_interval, or move keys: into a policy file and name it " +
			"with policy_file")
	case f.Keys != nil && c.Policy != nil: // `keys: {}` too (pre-flight M10)
		return Config{}, fmt.Errorf("config: keys: belongs in the policy file when port49d has a policy: move the "+
			"block into %s and remove it here", c.Policy.File)
	case role == RoleDaemon && c.Policy == nil:
		if err := resolveKeys(&c, raw); err != nil {
			return Config{}, err
		}
	}
	// The encryption keys go into c.secrets alongside the shared secrets,
	// because that map is the one place a secret is held and EncryptionKeys
	// reads it. Without this the map is empty for those names, key32 is handed
	// "", and — were it to zero-pad rather than refuse — every token, receipt
	// and context in the store would be sealed under an all-zero AES-256 key,
	// with no error and no panic.
	if f.Encryption.Current.SecretRef == "" {
		return Config{}, fmt.Errorf("config: encryption.current is required: port49 encrypts every token and " +
			"session it stores with this key. If port49 has run before, set the id and secret_ref it used then; on a new " +
			"installation, set an id and a secret_ref naming a file of exactly 32 bytes. Every port49d and port49-broker " +
			"on one store needs the same key")
	}
	for _, k := range []struct {
		what string
		ref  encKeyYAML
	}{
		{"encryption.current", f.Encryption.Current}, {"encryption.previous", f.Encryption.Previous},
	} {
		if k.ref.ID != "" && !KeyIDShape.MatchString(k.ref.ID) {
			// Not printed: whatever the operator wrote, a line must not carry
			// it. Checked first, so no later refusal in this loop echoes an
			// id outside the charset.
			return Config{}, fmt.Errorf("config: %s: id must be 1 to 64 of A-Z a-z 0-9 . _ -: it is written "+
				"into every record the key seals, and every line about a record that will not open names it", k.what)
		}
		if k.ref.SecretRef == "" {
			// previous is optional; current's absence was refused above. But a
			// previous key that names an id and no variable is not "absent" to
			// the operator who wrote it — it reads as a rotation in progress
			// while every record still sealed under that id fails to open.
			if k.ref.ID != "" {
				return Config{}, fmt.Errorf("config: %s: id %q is named with no secret_ref, so the key is not "+
					"loaded and every record sealed under it fails to open; give it a secret_ref or remove the block",
					k.what, k.ref.ID)
			}
			continue
		}
		if k.ref.ID == "" {
			return Config{}, fmt.Errorf("config: %s: id is required: it is written into every record the key "+
				"seals and is its authenticated data, so a record cannot be opened without it", k.what)
		}
		// Unset and wrong-length are separate errors on purpose, and each names
		// the id as well as the reference. The length check below would absorb
		// an unset one — "" is not 32 bytes — and the operator would be told
		// their key is the wrong size when what happened is that the unit never
		// exported it. That is the difference between editing a secret and
		// editing a systemd file at 3am.
		size, err := c.resolveInto(fmt.Sprintf("%s.secret_ref (id %q)", k.what, k.ref.ID), k.ref.SecretRef)
		if errors.Is(err, fs.ErrNotExist) {
			if k.what == "encryption.previous" {
				return Config{}, fmt.Errorf("%w; put that key file back, or, if that key rotation is finished, remove "+
					"encryption.previous", err)
			}
			return Config{}, fmt.Errorf("%w; put the original key file back from a backup, or copy it from another "+
				"port49 host: every port49d and port49-broker on one store needs the same key, and a new one cannot read "+
				"what is stored. Create a key only for a new installation, before port49 has run on any "+
				"host that shares the store", err)
		}
		if err != nil {
			return Config{}, err
		}
		if c.Secrets.Checking() {
			// Only the file's size is known: a 32-byte key and its newline (LF or CRLF) are 32, 33 and 34.
			// A 33- or 34-byte key with no newline passes here and is the start's to refuse. An env:
			// reference (size -1) is not looked up.
			if size >= 0 && (size < 32 || size > 34) {
				return Config{}, wrongKeySize(k.what, k.ref, size)
			}
		} else if s := c.secrets[k.ref.SecretRef].Bytes(); len(s) != 32 {
			return Config{}, wrongKeySize(k.what, k.ref, int64(len(s)))
		}
	}
	// The id is what a sealed record is labelled with, so two keys under one id
	// is not a rotation: Open matches the label on Current every time, Previous
	// is never tried, and every record written before the secret changed is
	// unopenable — from a config that looks exactly like a correct rotation.
	if c.hasPrevious && f.Encryption.Previous.ID == f.Encryption.Current.ID {
		return Config{}, fmt.Errorf("config: encryption.previous.id is %q, the same as encryption.current.id: "+
			"the id labels every record the key sealed, so a rotation has to change it or the previous key is "+
			"never tried", f.Encryption.Current.ID)
	}

	if role == RoleDaemon {
		allow := secretref.Allowance{}
		if f.KeySecretRefs != nil {
			allow = *f.KeySecretRefs
		}
		c.KeySecretRefs = allow.WithDefaults()
		if err := c.KeySecretRefs.Check(); err != nil {
			return Config{}, fmt.Errorf("config: key_secret_refs: %w", err)
		}
		if c.Policy != nil {
			if err := secretsApart(c); err != nil {
				return Config{}, err
			}
		}
	}
	if c.Policy != nil {
		// With a policy the inventory is live, and port49d reads it behind
		// the policy file's fence (fencedInventory, plan 6a C2), so it is not
		// read here at all: a plain read first would hang on a FIFO, or read
		// a link to a huge file whole, before the fence could refuse it. Key
		// groups are the policy's (spec §10), and port49d admits from the
		// policy loaded against that inventory, which refuses a device a group
		// cannot admit on its own, never the daemon (policy.Policy.Admission;
		// plan 6a Decided 5).
		return c, nil
	}
	rawInv, err := ReadRegular(c.InventoryFile, maxInventorySize)
	if err != nil {
		return Config{}, err
	}
	inv, err := admission.ParseFile(rawInv, c.InventoryFile)
	if err != nil {
		return Config{}, err
	}
	// Names and addresses are the inventory's own faults, and an inventory
	// that has one cannot be used at all: refused at start (spec §10).
	if err := admission.Validate(inv.Devices); err != nil {
		return Config{}, err
	}
	c.Inventory = inv
	// No broker: plan 1's mode, the lab's. The inventory's own key groups
	// are read once, here, and a device none admits refuses the start.
	for _, g := range inv.KeyGroups {
		if _, ok := c.Keys[g.KeyRef]; !ok {
			return Config{}, fmt.Errorf("config: a key_groups entry in %s names key_ref %q, which keys: does not "+
				"define: add that key under keys:, or correct the name", c.InventoryFile, g.KeyRef)
		}
	}
	for _, d := range inv.Devices {
		if d.EffectiveTransport() == admission.TransportTLS {
			continue // its pin is ignored, as with a broker (decision 50 rulings 3, 18)
		}
		if d.KeyRef != "" && admission.KeyRefRefusal(d.KeyRef) != "" {
			// Not printed: a pin that is not a name may be a secret.
			return Config{}, fmt.Errorf("config: device %q pins a key_ref that is not a valid key_ref name (%s) "+
				"or is the reserved name %s", d.Name, admission.KeyRefShapeRule, admission.ReservedKeyRef)
		}
		if d.KeyRef != "" {
			if _, ok := c.Keys[d.KeyRef]; !ok {
				return Config{}, fmt.Errorf("config: device %q in %s names key_ref %q, which keys: does not define: "+
					"add that key under keys:, or correct the name", d.Name, c.InventoryFile, d.KeyRef)
			}
		}
	}
	trie, err := admission.Build(inv)
	if err != nil {
		return Config{}, err
	}
	// A tcp device that matches no key group builds without error (admission.Build
	// simply omits it from the table) and then fails every packet at runtime as
	// an unresolved key. That is a configuration mistake, not a device it's fine
	// to leave unreachable, so it is refused here rather than discovered later.
	// Two tls devices equal under ASCII case folding are refused alone: the
	// start says so, and the load goes on (decision 50 ruling 6).
	nameRefused := map[string]bool{}
	clashes := admission.TLSNameClashes(inv.Devices)
	for _, d := range inv.Devices {
		if why, ok := clashes[d.Name]; ok {
			nameRefused[d.Name] = true
			c.Notices = append(c.Notices, fmt.Sprintf("inventory: device %q is refused (%s): %s", d.Name,
				admission.RefusedTLSNameClash, why))
		}
	}
	for _, d := range inv.Devices {
		if nameRefused[d.Name] {
			continue
		}
		resolved := false
		for _, a := range d.Addresses {
			// Admitted is Refused == "", never an index hit or a key_ref
			// alone (Task 3 review M3).
			if r, ok := trie.Lookup(a); ok && r.Refused == "" &&
				(r.KeyRef != "" || r.Device.EffectiveTransport() == admission.TransportTLS) {
				resolved = true
				break
			}
		}
		if !resolved {
			return Config{}, fmt.Errorf("inventory: device %q matches no key group, so port49d has no TACACS+ key for "+
				"it: add a key_groups entry in %s that covers its address, or give the device a key_ref", d.Name,
				c.InventoryFile)
		}
	}
	c.Inventory, c.Admission = inv, trie
	return c, nil
}

// wrongKeySize refuses an encryption key that is not 32 bytes, at the config key what.
func wrongKeySize(what string, ref encKeyYAML, size int64) error {
	return fmt.Errorf("config: %s (id %q): %s holds %d bytes, and the key must be exactly 32 bytes; check that it names "+
		"the right secret and that the whole key was copied. A 32-byte key written as hex or base64 text is longer: "+
		"decode it first", what, ref.ID, ref.SecretRef, size)
}

// daemonDefaults fills what port49d alone has: the TACACS+ listener, the
// receipt bounds, the limits and the accounting spool.
func daemonDefaults(c *Config, f fileConfig) error {
	malformedWindow, err := window("malformed_window", f.Limits.MalformedWindow)
	if err != nil {
		return err
	}
	authFailureWindow, err := window("auth_failure_window", f.Limits.AuthFailureWindow)
	if err != nil {
		return err
	}
	c.Listen = or(f.Listen, ":49")
	if f.Listen == ListenNone {
		c.Listen = ""
	}
	if f.TLSListener != nil {
		tl, err := checkTLSListener(f.TLSListener, c.Listen)
		if err != nil {
			return err
		}
		c.TLSListener = tl
	}
	if c.Listen == "" && c.TLSListener == nil {
		return errNoListener
	}
	c.ReceiptIdleTTL = orD(f.ReceiptIdleTTL, 15*time.Minute)
	c.ReceiptMaxAge = orD(f.ReceiptMaxAge, 2*time.Hour)
	c.Accounting = f.Accounting
	c.Limits = limits.Config{
		MaxConnectionsPerDevice: orI(f.Limits.MaxConnectionsPerDevice, 32),
		MaxConnections:          f.Limits.MaxConnections,
		IdleTimeout:             orD(f.Limits.IdleTimeout, 30*time.Second),
		MalformedBackoffBase:    orD(f.Limits.MalformedBackoffBase, 100*time.Millisecond),
		MalformedBackoffMax:     orD(f.Limits.MalformedBackoffMax, 5*time.Second),
		MalformedWindow:         malformedWindow,
		AuthFailureDelayBase:    orD(f.Limits.AuthFailureDelayBase, 500*time.Millisecond),
		// 2s, not 5s: the ceiling has to stay under the reply timeout of the
		// devices being answered, or the FAIL it delays arrives after the
		// device has given up and is read as an unreachable server — which
		// falls through to the local password, so the brake undoes the
		// denial. The shortest timeout measured is about 3s (spec §15, L13;
		// tests/lab/results/L13-*.md). An operator who raises this above
		// their own shortest device timeout converts denials into
		// fall-through.
		AuthFailureDelayMax: orD(f.Limits.AuthFailureDelayMax, 2*time.Second),
		AuthFailureWindow:   authFailureWindow,
	}
	c.Accounting.SpoolCapacity = 10000
	if c.Accounting.SpoolPath == "" {
		c.Accounting.SpoolPath = Layout.SpoolFile()
	}
	return nil
}

// resolveKeys checks keys: and reads each version's secret from the
// by secret_ref (port49d's role), and notes an accept version with no
// retire_after or one past it.
func resolveKeys(c *Config, raw []byte) error {
	var err error
	if c.Keys, err = keyset.Check(c.Keys, raw); err != nil {
		return fmt.Errorf("config: %w", err)
	}
	for _, ref := range keyset.Sorted(c.Keys) {
		for _, v := range c.Keys[ref].All() {
			if _, err := c.resolveInto(fmt.Sprintf("keys.%s version %d secret_ref", ref, v.Version), v.SecretRef); err != nil {
				return err
			}
		}
	}
	c.Notices = append(c.Notices, keyset.Notices(c.Keys, time.Now())...)
	return nil
}

// withPolicyOf is b with the policy_file and policy_watch_interval of the file it sits in, which are the broker's.
func withPolicyOf(b BrokerConfig, f *fileConfig) BrokerConfig {
	b.PolicyFile, b.PolicyWatchInterval = f.PolicyFile, f.PolicyWatchInterval
	return b
}

// checkBroker checks a broker: block and applies its defaults. Under the
// broker's role broker.state_dir takes the revocations file's place
// (Ruling 12): required, absolute, a directory that exists.
func checkBroker(c Config, b BrokerConfig, role Role) (*BrokerConfig, error) {
	if b.SpentClientCAFile != "" {
		return nil, fmt.Errorf("config: the client_ca_file line under broker: is gone: a broker needs broker.identity, which says how people sign in. "+
			"Under broker:, replace that line with these lines:\n  identity:\n    humans:\n      - {type: certificate, client_ca_file: %s}",
			printsafe.Line(b.SpentClientCAFile, 300))
	}
	id, err := checkIdentity(b.IdentitySet)
	if err != nil {
		return nil, err
	}
	b.Identity, b.ClientCAFile = id, id.X509AnchorFile
	if id.X509Workload != nil {
		b.WorkloadCAFile = id.X509Workload.AnchorFile
	}
	required := []struct{ key, v string }{
		{"broker.listen", b.Listen}, {"broker.tls_cert_file", b.TLSCertFile}, {"broker.tls_key_file", b.TLSKeyFile},
		{"policy_file", b.PolicyFile},
	}
	fix := "is required when broker: is present"
	if role == RoleBroker {
		required = append(required, struct{ key, v string }{"broker.state_dir", b.StateDir})
		fix = "is required in port49-broker.yaml"
	} else {
		required = append(required, struct{ key, v string }{"broker.revocations_file", b.RevocationsFile})
	}
	for _, req := range required {
		if req.v == "" {
			return nil, fmt.Errorf("config: %s %s", req.key, fix)
		}
	}
	if role == RoleBroker {
		if !filepath.IsAbs(b.StateDir) {
			return nil, errors.New("config: broker.state_dir must be an absolute path")
		}
		fi, err := os.Stat(b.StateDir)
		if err != nil || !fi.IsDir() {
			return nil, fmt.Errorf("config: broker.state_dir %s must be a directory that exists: port49-broker keeps "+
				"its revocations and its certificate authority key there. If the broker has run here before, mount the "+
				"volume that holds it; on a first install, create it, owned by port49-broker's user, mode 0700", b.StateDir)
		}
		// Fenced as broker.revocations_file is (ownRevocationsFile): what
		// the broker keeps there is its own, so no other user may write the
		// directory. Group read, as a 0750 volume mount has, is no write.
		if fi.Mode().Perm()&0o022 != 0 {
			return nil, fmt.Errorf("config: broker.state_dir %s is writable by its group or others (mode %04o): "+
				"port49-broker's own state is kept there; chmod 0700 it, or point broker.state_dir at a 0700 directory "+
				"of its own inside the volume", b.StateDir, fi.Mode().Perm())
		}
		// Apart from the state directory: the broker writes there and never into this one.
		// Whether it exists is not checked: revoke --offline and forget-issuing-ca load this
		// config without the CA.
		if b.IssuingCADir != "" {
			if !filepath.IsAbs(b.IssuingCADir) {
				return nil, errors.New("config: broker.issuing_ca_dir must be an absolute path")
			}
			if within(b.IssuingCADir, b.StateDir) || within(b.StateDir, b.IssuingCADir) {
				return nil, fmt.Errorf("config: broker.issuing_ca_dir may not be broker.state_dir, nor inside it, nor hold it: "+
					"the broker writes to broker.state_dir and only reads the issuing CA. Give %s a folder of its own", b.IssuingCADir)
			}
		}
		// Nor inside, nor around, a directory the inventory service and
		// port49d rewrite.
		if svc := c.InventoryService; svc != nil {
			for _, d := range []struct{ key, dir string }{{"inventory.service.state_dir", svc.StateDir},
				{"inventory.service.mirror_dir", svc.MirrorDir}} {
				if d.dir != "" && (within(d.dir, b.StateDir) || within(b.StateDir, d.dir)) {
					return nil, fmt.Errorf("config: broker.state_dir is port49-broker's own state and may not be "+
						"inside %s, nor hold it: give each its own directory", d.key)
				}
			}
		}
	}
	b.BatchMax = orI(b.BatchMax, 100)
	if b.BatchMax < 1 || b.BatchMax > 1000 {
		return nil, fmt.Errorf("config: broker.batch_max must be between 1 and 1000; got %d", b.BatchMax)
	}
	b.PolicyWatchInterval = orD(b.PolicyWatchInterval, 5*time.Second)
	if b.PolicyWatchInterval < time.Second || b.PolicyWatchInterval > 5*time.Minute {
		return nil, fmt.Errorf("config: policy_watch_interval must be between 1s and 5m; got %s",
			b.PolicyWatchInterval)
	}
	// orI maps 0 alone to the default, so a negative value reaches the
	// bound and is refused.
	b.MaxConnectionsPerPrincipal = orI(b.MaxConnectionsPerPrincipal, 4)
	if b.MaxConnectionsPerPrincipal < 1 || b.MaxConnectionsPerPrincipal > 64 {
		return nil, fmt.Errorf("config: broker.max_connections_per_principal must be between 1 and 64; got %d",
			b.MaxConnectionsPerPrincipal)
	}
	b.MaxPendingConnectionsPerSource = orI(b.MaxPendingConnectionsPerSource, 16)
	if b.MaxPendingConnectionsPerSource < 1 || b.MaxPendingConnectionsPerSource > 256 {
		return nil, fmt.Errorf("config: broker.max_pending_connections_per_source must be between 1 and 256; got %d",
			b.MaxPendingConnectionsPerSource)
	}
	if role == RoleDaemon {
		if err := ownRevocationsFile(c, b); err != nil {
			return nil, err
		}
	}
	x509 := b.ClientCAFile != "" || b.WorkloadCAFile != ""
	switch {
	case b.CertificateStatus == nil && x509:
		return nil, fmt.Errorf("config: broker.certificate_status is required when people or workloads sign " +
			"in with certificates (type certificate under broker.identity): set crls or ocsp, which " +
			"say whether a certificate was revoked. {disabled: true} checks neither, so a certificate your CA revoked " +
			"keeps working until you also run `port49 revoke --cert`; use it only for a trial")
	case b.CertificateStatus != nil && !x509:
		return nil, errors.New("config: broker.certificate_status: no certificate verifier is configured, so no client " +
			"certificate is checked; remove it")
	case b.CertificateStatus != nil:
		cs := *b.CertificateStatus
		if err := checkCertificateStatus(&cs, b); err != nil {
			return nil, err
		}
		b.CertificateStatus = &cs
		if tl := c.TLSListener; tl != nil && len(cs.CRLs) > 0 && len(tl.CertificateStatus.CRLs) > 0 {
			// Two checkers keep crl-<name>.der in their directory: it is one
			// directory for both only by an accident of the paths.
			if dir, err := brokerKeptDir(b); err == nil && filepath.Clean(TLSListenerStateDir(tl)) == dir {
				return nil, fmt.Errorf("config: tls_listener.state_dir's lists directory %s is also where "+
					"broker.certificate_status keeps its lists; two checkers would write one crl-<name>.der: move "+
					"tls_listener.state_dir or broker.state_dir", dir)
			}
		}
	}
	if b.DirectorySet != nil {
		d, err := checkDirectory(*b.DirectorySet, os.Getenv, b.ClientCAFile != "")
		if err != nil {
			return nil, err
		}
		b.Directory = d
	}
	// A directory_password verifier checks the password at the directory
	// (plan 9e; decision 47), so it needs one.
	if id.PasswordSignIn != nil && b.Directory == nil {
		return nil, errors.New("config: broker.identity.humans: directory_password checks a password at the " +
			"directory, and broker.directory is not configured: configure it, or remove the verifier")
	}
	// A workload certificate's directory (plan 8b; spec §13 decision 41 ruling
	// 1) reuses broker.directory's pool, bind and base_dn, so it needs one.
	if m := id.X509Workload; m != nil && m.Directory != nil {
		if b.Directory == nil {
			return nil, errors.New("config: broker.identity.workloads[].directory maps workload certificates through " +
				"broker.directory, which is not configured: configure it, or remove directory to keep workloads off " +
				"the directory")
		}
		w, err := checkWorkloadMapping(*m.Directory, m.TrustDomains, b.Directory.UserFilter)
		if err != nil {
			return nil, err
		}
		// The people's own attributes: a SPIFFE ID there would become a
		// device username, or refuse a person (final review M-3).
		for _, a := range []struct{ key, v string }{{"username_attribute", b.Directory.UsernameAttribute},
			{"principal_attribute", b.Directory.PrincipalAttribute}} {
			if strings.EqualFold(w.Attribute, a.v) {
				return nil, fmt.Errorf("config: broker.identity.workloads[].directory.attribute %q is "+
					"broker.directory.%s: name an attribute the people's entries do not use for it", w.Attribute, a.key)
			}
		}
		b.Directory.Workload = w
	}
	ri, err := refreshInterval(b.RefreshInterval)
	if err != nil {
		return nil, err
	}
	b.RefreshInterval = ri
	return &b, nil
}

// brokerRefusals refuses, by key, what a port49-broker.yaml must never name
// (plan 7e, Rulings 1, 2): the broker never speaks TACACS+, never holds a
// device key or the daemon's etcd identity, and on etcd keeps no
// revocations file.
func brokerRefusals(f fileConfig) error {
	for _, c := range brokerRefusalTable(f) {
		if c.set {
			return fmt.Errorf("config: %s does not belong in port49-broker.yaml, so remove it: %s", c.key, c.why)
		}
	}
	return nil
}

// brokerRefusal is one key port49-broker.yaml refuses, whether f names it, and why it is refused.
type brokerRefusal struct {
	key string
	set bool
	why string
}

// BrokerRefusal is a key port49-broker.yaml refuses and the reason it gives, for the docs generator.
type BrokerRefusal struct{ Key, Why string }

// BrokerRefusals lists every key port49-broker.yaml refuses, in the order the loader checks them: the
// docs generator writes the broker's page from it, so the page cannot drift from brokerRefusals.
func BrokerRefusals() []BrokerRefusal {
	var out []BrokerRefusal
	for _, c := range brokerRefusalTable(fileConfig{}) {
		out = append(out, BrokerRefusal{c.key, c.why})
	}
	return out
}

func brokerRefusalTable(f fileConfig) []brokerRefusal {
	lab := f.Lab
	if lab == nil {
		lab = &LabConfig{}
	}
	return []brokerRefusal{
		{"listen", f.Listen != "", "port49-broker never speaks TACACS+; that is port49d's"},
		{"tls_listener", f.TLSListener != nil, "port49-broker never speaks TACACS+; that is port49d's"},
		{"keys:", len(f.Keys) > 0, "TACACS+ keys are the policy file's keys: block"},
		{"key_secret_refs", f.KeySecretRefs != nil, "port49-broker reads key names, never a key's secret"},
		{"accounting", f.Accounting != (AccountingConfig{}), "accounting is port49d's"},
		{"decision_log", f.DecisionLog != nil, "port49-broker never logs a username as it was typed"},
		{"limits", f.Limits != (limitsYAML{}), "TACACS+ limits are port49d's"},
		{"receipt_idle_ttl", f.ReceiptIdleTTL != 0, "receipts are port49d's"},
		{"receipt_max_age", f.ReceiptMaxAge != 0, "receipts are port49d's"},
		{"platforms", len(f.Platforms) > 0, "session services are port49d's"},
		{"broker.revocations_file", f.Broker != nil && f.Broker.RevocationsFile != "",
			"on etcd the store keeps the revocations"},
		{"stores.directory.etcd.port49d", f.Stores.Directory != nil && f.Stores.Directory.Etcd != nil &&
			(f.Stores.Directory.Etcd.Port49d != EtcdIdentity{}), "port49d's etcd identity is port49d's alone"},
		{"stores.session.etcd.port49d", f.Stores.Session != nil && f.Stores.Session.Etcd != nil &&
			(f.Stores.Session.Etcd.Port49d != EtcdIdentity{}), "port49d's etcd identity is port49d's alone"},
		{"lab.fault_file", lab.FaultFile != "", "the lab's fault switch is port49d's"},
		{"lab.session_attributes", len(lab.SessionAttributes) > 0, "the lab's answers are port49d's"},
		{"lab.command_attributes", len(lab.CommandAttributes) > 0, "the lab's answers are port49d's"},
		{"lab.deny_prefixes", len(lab.DenyPrefixes) > 0, "the lab's answers are port49d's"},
		{"lab.deny_message_length", lab.DenyMessageLength != 0, "the lab's answers are port49d's"},
		{"lab.deny_session", lab.DenySession, "the lab's answers are port49d's"},
	}
}

// EncryptionKeys is the two-key window: writes use Current, reads try Current
// then Previous. Retiring Previous is a config change, never code (design §8).
func (c Config) EncryptionKeys() (crypt.Keys, error) {
	cur, err := key32(c.encCurrent.ID, string(c.secrets[c.encCurrent.SecretRef].Bytes()))
	if err != nil {
		return crypt.Keys{}, err
	}
	keys := crypt.Keys{Current: cur}
	if c.hasPrevious {
		p, err := key32(c.encPrevious.ID, string(c.secrets[c.encPrevious.SecretRef].Bytes()))
		if err != nil {
			return crypt.Keys{}, err
		}
		keys.Previous = &p
	}
	return keys, nil
}

// key32 returns an error rather than a short key silently zero-padded. Load
// already refuses anything but 32 bytes, so this is the backstop that makes the
// silent case impossible to reach by another route — and it is what the error
// return in EncryptionKeys's signature is for.
func key32(id, secret string) (crypt.Key, error) {
	if len(secret) != 32 {
		return crypt.Key{}, fmt.Errorf("config: encryption key %q: secret must be exactly 32 bytes, got %d", id, len(secret))
	}
	return crypt.NewKey(id, [32]byte([]byte(secret))), nil
}

// staleSeedKeys refuses a `secret:` or `kind:` under lab.seed_tokens and names
// the minter as what replaced it. Both are unknown fields now, so the strict
// decode would refuse them anyway — but its message says the key does not
// exist, not that port49d mints the secret itself and writes it to
// lab.seed_token_file, and an operator whose seeds silently stopped being used
// has nothing else to read. (The same discipline receipt_ttl gets, for the same
// reason.)
//
// A decode error here is ignored on purpose: the strict decode below reports a
// malformed file properly, naming the path.
func staleSeedKeys(raw []byte) error {
	var loose struct {
		Lab struct {
			SeedTokens []map[string]any `yaml:"seed_tokens"`
		} `yaml:"lab"`
	}
	if err := yaml.Unmarshal(raw, &loose); err != nil {
		return nil
	}
	for i, t := range loose.Lab.SeedTokens {
		for _, k := range []string{"secret", "kind"} {
			if _, ok := t[k]; !ok {
				continue
			}
			return fmt.Errorf("config: lab.seed_tokens[%d]: %q was removed: the pair is minted by port49d at "+
				"start and written to lab.seed_token_file, so a seed names who gets one and nothing else; "+
				"drop the key (an enable token is `enable: true`)", i, k)
		}
	}
	return nil
}

// Keyring resolves every key set to its secrets, ordered current, accept, retired.
//
// A Config loaded with a checking resolver read no secret, so it has none to give; Keyring has no
// error to return (EncryptionKeys fails closed through key32), so it panics rather than hand back
// empty keys. No path gives it one: check-config never builds a keyring.
func (c Config) Keyring() map[string]keyring.Set {
	if c.Secrets.Checking() {
		panic("config: Keyring on a Config loaded by a checking resolver, which read no secret")
	}
	return keyset.Keyring(c.Keys, func(ref string) []byte { return c.secrets[ref].Bytes() })
}

// KeySecretRefsOf reads key_secret_refs from a port49d.yaml's bytes, with
// Load's defaults and checks and no secret read, as InventoryLimitsOf reads its
// bound: what `port49 policy test --port49d-config` holds a policy's key references
// to. A typo is an error, never the default.
func KeySecretRefsOf(raw []byte) (secretref.Allowance, error) {
	f, _, err := decodeDefaulted(raw, RoleDaemon)
	if err != nil {
		return secretref.Allowance{}, err
	}
	allow := secretref.Allowance{}
	if f.KeySecretRefs != nil {
		allow = *f.KeySecretRefs
	}
	allow = allow.WithDefaults()
	if err := allow.Check(); err != nil {
		return secretref.Allowance{}, fmt.Errorf("config: key_secret_refs: %w", err)
	}
	return allow, nil
}

// SessionWarningOf reads session.end_warning and
// session.end_warning_platforms from a port49d.yaml's bytes, with Load's
// default and checks and no secret read: what `port49 policy test --port49d-config`
// adds to the size of a login reply.
func SessionWarningOf(raw []byte) (within time.Duration, platforms []string, err error) {
	f, _, err := decodeDefaulted(raw, RoleDaemon)
	if err != nil {
		return 0, nil, err
	}
	within = defaultEndWarning
	if f.Session.EndWarning != nil {
		within = *f.Session.EndWarning
	}
	if err := checkSessionWarning(within, f.Session.EndWarningPlatforms); err != nil {
		return 0, nil, err
	}
	return within, f.Session.EndWarningPlatforms, nil
}

func checkSessionWarning(within time.Duration, platforms []string) error {
	if within < 0 || within > maxEndWarning {
		return fmt.Errorf("config: session.end_warning is %s: set 0s to turn the warning off, or up to %s",
			within, maxEndWarning)
	}
	for i, p := range platforms {
		if !platformNameShape.MatchString(p) {
			return fmt.Errorf("config: session.end_warning_platforms[%d] is %q: a platform name is lowercase "+
				"letters, digits and underscores, beginning with a letter", i, p)
		}
	}
	return nil
}

// checkService is inventory.service checked as Load checks it. Every path is
// required to be absolute, and named by its key when it is not: port49d's
// working directory is not a place its trust roots should depend on. ca_file
// above all is required — without it RootCAs would be nil, which Go reads as
// the host's roots, and any public CA could vouch for the service.
func checkService(s InventoryServiceConfig, f fileConfig, role Role) (*InventoryServiceConfig, error) {
	// What the client (internal/inventory) refuses, refused at load: no
	// user information, where a credential would sit, and no path, query or
	// fragment, where a token would be pasted. None is printed.
	if u, err := url.Parse(s.URL); err != nil || u.Scheme != "https" || u.Host == "" || u.Opaque != "" ||
		u.User != nil || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return nil, fmt.Errorf("config: inventory.service.url must be https://host[:port], with no user " +
			"information, path, query or fragment")
	}
	if (s.TLSCertFile == "") != (s.TLSKeyFile == "") {
		return nil, fmt.Errorf("config: inventory.service.tls_cert_file and tls_key_file belong together: set both, or neither")
	}
	for _, d := range serviceDefaults(&s, f, role) {
		set := *d.v != ""
		if !set {
			*d.v = d.path
		}
		switch {
		case *d.v == "" && d.from != "":
			return nil, fmt.Errorf("config: inventory.service.%s is required, because %s isn't set either", d.key, d.from)
		case *d.v == "":
			return nil, fmt.Errorf("config: inventory.service.%s is required: the stores are in memory, so there is no etcd "+
				"certificate to use in its place", d.key)
		case !filepath.IsAbs(*d.v) && set:
			return nil, fmt.Errorf("config: inventory.service.%s must be an absolute path", d.key)
		case !filepath.IsAbs(*d.v):
			return nil, fmt.Errorf("config: set inventory.service.%s to an absolute path: without it port49 uses %s, which is "+
				"a relative path", d.key, d.from)
		}
	}
	if s.MirrorDir != "" && !filepath.IsAbs(s.MirrorDir) {
		return nil, fmt.Errorf("config: inventory.service.mirror_dir must be an absolute path")
	}
	// As the service refuses them (internal/inventory's config): the mirror is
	// a separate copy, and neither directory is a part of the other.
	if s.MirrorDir != "" && within(s.StateDir, s.MirrorDir) {
		return nil, fmt.Errorf("config: inventory.service.mirror_dir must be outside state_dir; the mirror is a " +
			"separate copy, not a part of the state")
	}
	if s.MirrorDir != "" && within(s.MirrorDir, s.StateDir) {
		return nil, fmt.Errorf("config: inventory.service.state_dir must be outside mirror_dir; the mirror is a " +
			"separate copy, and the state is not a part of it")
	}
	if len(s.VerifyKeyFiles) == 0 {
		return nil, fmt.Errorf("config: inventory.service.verify_key_files must name the service's signing public " +
			"key (port49d key inventory writes it)")
	}
	for i, f := range s.VerifyKeyFiles {
		if !filepath.IsAbs(f) {
			return nil, fmt.Errorf("config: inventory.service.verify_key_files[%d] must be an absolute path", i)
		}
	}
	if _, err := VerifyKeys(s.VerifyKeyFiles); err != nil {
		return nil, err
	}
	s.PollInterval = orD(s.PollInterval, 30*time.Second)
	if s.PollInterval < 5*time.Second || s.PollInterval > 10*time.Minute {
		return nil, fmt.Errorf("config: inventory.service.poll_interval must be between 5s and 10m; got %s",
			s.PollInterval)
	}
	return &s, nil
}

// serviceDefault is a key of inventory.service with the path it takes when it isn't set, and the key that path comes from.
type serviceDefault struct {
	key, path, from string
	v               *string
}

// serviceDefaults is what inventory.service takes from the rest of the file: the certificate that the process shows etcd and
// the CA of etcd, and a directory beside the process's own state.
func serviceDefaults(s *InventoryServiceConfig, f fileConfig, role Role) []serviceDefault {
	ca := serviceDefault{key: "ca_file", v: &s.CAFile}
	cert := serviceDefault{key: "tls_cert_file", v: &s.TLSCertFile}
	key := serviceDefault{key: "tls_key_file", v: &s.TLSKeyFile}
	at, store := "stores.directory", f.Stores.Directory
	if f.Stores.Session != nil {
		at, store = "stores.session", f.Stores.Session
	}
	if store != nil && store.Backend == BackendEtcd && store.Etcd != nil {
		id, who := &store.Etcd.Port49d, "port49d"
		if role == RoleBroker {
			id, who = store.Etcd.Broker, "broker"
		}
		ca.path, ca.from = store.Etcd.CAFile, at+".etcd.ca_file"
		cert.from, key.from = at+".etcd."+who+".cert_file", at+".etcd."+who+".key_file"
		if id != nil {
			cert.path, key.path = id.CertFile, id.KeyFile
		}
	}
	state := serviceDefault{key: "state_dir", v: &s.StateDir, from: "the directory of accounting.spool_path"}
	if role != RoleBroker {
		state.path = filepath.Join(filepath.Dir(or(f.Accounting.SpoolPath, Layout.SpoolFile())), "inventory")
	} else if state.from = "broker.state_dir"; f.Broker != nil && f.Broker.StateDir != "" {
		// Beside it and not in it: what the broker keeps there is its own.
		state.path = filepath.Clean(f.Broker.StateDir) + "-inventory"
	}
	return []serviceDefault{ca, cert, key, state}
}

// ownRevocationsFile refuses a broker.revocations_file that is another path
// port49d reads or writes, compared as absolute paths (pre-flight M13):
// written over the policy or a key it would destroy it, and a file shared
// with another writer is not the record of revocations. Its marker
// (<file>.created), which init-revocations creates and a start writes beside
// a file that loads, is held to the same. Nor may it sit in the inventory
// service's state or mirror directory, whose files the service and port49d
// rewrite.
func ownRevocationsFile(c Config, b BrokerConfig) error {
	revAbs, err := filepath.Abs(b.RevocationsFile)
	if err != nil {
		return fmt.Errorf("config: broker.revocations_file: %w", err)
	}
	others := []struct{ key, path string }{
		{"policy_file", b.PolicyFile}, {"broker.tls_cert_file", b.TLSCertFile},
		{"broker.tls_key_file", b.TLSKeyFile}, {"broker.identity.humans[].client_ca_file", b.ClientCAFile},
		{"broker.identity.workloads[].client_ca_file", b.WorkloadCAFile},
		{"inventory_file", c.InventoryFile}, {"accounting.spool_path", c.Accounting.SpoolPath},
	}
	for _, iss := range identityIssuers(&b) {
		others = append(others, struct{ key, path string }{"broker.identity's kept keys for " + iss,
			filepath.Join(BrokerStateDir(&b), oidc.KeyFileName(iss))})
	}
	others = append(others, struct{ key, path string }{"stores.directory's enrollment file",
		filepath.Join(BrokerStateDir(&b), "enrollments.json")})
	if b.Identity != nil {
		for _, v := range append(slices.Clone(b.Identity.OIDC), b.Identity.K8s...) {
			others = append(others, struct{ key, path string }{"broker.identity's ca_file for " + v.Issuer, v.CAFile})
		}
	}
	if c.Lab != nil {
		others = append(others, struct{ key, path string }{"lab.seed_token_file", c.Lab.SeedTokenFile},
			struct{ key, path string }{"lab.fault_file", c.Lab.FaultFile})
	}
	if s := c.InventoryService; s != nil {
		others = append(others, struct{ key, path string }{"inventory.service.ca_file", s.CAFile},
			struct{ key, path string }{"inventory.service.tls_cert_file", s.TLSCertFile},
			struct{ key, path string }{"inventory.service.tls_key_file", s.TLSKeyFile})
		for i, f := range s.VerifyKeyFiles {
			others = append(others, struct{ key, path string }{fmt.Sprintf("inventory.service.verify_key_files[%d]", i), f})
		}
	}
	for _, o := range others {
		if o.path == "" {
			continue
		}
		oAbs, err := filepath.Abs(o.path)
		if err != nil {
			continue
		}
		switch oAbs {
		case revAbs:
			return fmt.Errorf("config: broker.revocations_file is port49d's own state and may not be %s", o.key)
		case revAbs + ".created":
			return fmt.Errorf("config: broker.revocations_file's marker (%s.created) is port49d's own state and "+
				"may not be %s", filepath.Base(revAbs), o.key)
		}
	}
	if s := c.InventoryService; s != nil {
		for _, d := range []struct{ key, dir string }{{"inventory.service.state_dir", s.StateDir},
			{"inventory.service.mirror_dir", s.MirrorDir}} {
			if d.dir != "" && within(d.dir, revAbs) {
				return fmt.Errorf("config: broker.revocations_file is port49d's own state and may not be inside %s",
					d.key)
			}
		}
	}
	return nil
}

// crlName is a CRL source's name: it names the kept list's file and the
// crl_next_update metric's label.
var crlName = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)

// brokerKeptDir is where the broker's checker keeps its lists: in
// broker.state_dir under the broker's role, and beside
// broker.revocations_file under the daemon's (plan 7e, Ruling 12).
func brokerKeptDir(b BrokerConfig) (string, error) {
	if b.StateDir != "" {
		return b.StateDir, nil
	}
	revAbs, err := filepath.Abs(b.RevocationsFile)
	if err != nil {
		return "", fmt.Errorf("config: broker.revocations_file: %w", err)
	}
	return filepath.Dir(revAbs), nil
}

// checkCertificateStatus checks broker.certificate_status and applies its
// defaults in place. A refusal names the key, and never repeats a URL,
// which may carry a credential.
func checkCertificateStatus(cs *CertificateStatusConfig, b BrokerConfig) error {
	stateDir, err := brokerKeptDir(b)
	if err != nil {
		return err
	}
	marker := ""
	if b.RevocationsFile != "" {
		marker = b.RevocationsFile + ".created"
	}
	others := []namedPath{
		{"broker.revocations_file", b.RevocationsFile}, {"broker.revocations_file's marker", marker},
		{"policy_file", b.PolicyFile}, {"broker.tls_cert_file", b.TLSCertFile},
		{"broker.tls_key_file", b.TLSKeyFile}, {"broker.identity.humans[].client_ca_file", b.ClientCAFile},
		{"broker.identity.workloads[].client_ca_file", b.WorkloadCAFile},
	}
	for _, iss := range identityIssuers(&b) {
		others = append(others, namedPath{"broker.identity's kept keys for " + iss,
			filepath.Join(BrokerStateDir(&b), oidc.KeyFileName(iss))})
	}
	others = append(others, namedPath{"stores.directory's enrollment file",
		filepath.Join(BrokerStateDir(&b), "enrollments.json")})
	return checkStatusBlock(cs, "broker.certificate_status", stateDir, others)
}

// checkStatusBlock checks a certificate_status block under key and applies
// its defaults in place: the broker's, and the RFC 9887 listener's. stateDir
// is where its kept lists sit ("" keeps none), and others the files none of
// them may be.
func checkStatusBlock(cs *CertificateStatusConfig, key, stateDir string, others []namedPath) error {
	if cs.Disabled {
		// Every other key does nothing beside it, and one an operator reads
		// as meaningful (on_unavailable: allow, say) is refused, not ignored.
		var dead []string
		for _, k := range []struct {
			name string
			set  bool
		}{{"crls", cs.CRLs != nil}, {"ocsp", cs.OCSP != nil}, {"refresh_interval", cs.RefreshInterval != 0},
			{"on_unavailable", cs.OnUnavailable != ""}} {
			if k.set {
				dead = append(dead, key+"."+k.name)
			}
		}
		if len(dead) > 0 {
			return fmt.Errorf("config: %s.disabled is true beside %s, which then do nothing: remove them, or "+
				"disabled", key, strings.Join(dead, ", "))
		}
		return nil
	}
	if len(cs.CRLs) == 0 && cs.OCSP == nil {
		return fmt.Errorf("config: %s: name at least one crls entry or an ocsp block, or set disabled: true", key)
	}
	seen := map[string]bool{}
	for i, src := range cs.CRLs {
		at := fmt.Sprintf("%s.crls[%d]", key, i)
		switch {
		case !crlName.MatchString(src.Name):
			return fmt.Errorf("config: %s.name must match %s", at, crlName)
		case seen[src.Name]:
			return fmt.Errorf("config: %s.name %s names another source too; each is kept under its own name", at,
				src.Name)
		case (src.File == "") == (src.URL == ""):
			return fmt.Errorf("config: %s: set exactly one of file and url", at)
		case src.URL != "" && !httpURL(src.URL):
			return fmt.Errorf("config: %s.url must be an http or https URL with a host", at)
		case src.IssuerFile == "":
			return fmt.Errorf("config: %s.issuer_file is required: the CA certificate that signs the list", at)
		}
		seen[src.Name] = true
		// The kept list is port49d's own state, written beside the
		// revocations file: it may be no file an operator gave it.
		if stateDir == "" {
			continue
		}
		kept := filepath.Join(stateDir, "crl-"+src.Name+".der")
		for _, o := range append(slices.Clone(others), namedPath{at + ".file", src.File},
			namedPath{at + ".issuer_file", src.IssuerFile}) {
			if o.path == "" {
				continue
			}
			if oAbs, err := filepath.Abs(o.path); err == nil && oAbs == kept {
				return fmt.Errorf("config: %s.name %s: its kept list, %s, would be %s", at, src.Name, kept, o.key)
			}
		}
	}
	if cs.OCSP != nil {
		oc := *cs.OCSP
		o := &oc
		switch {
		case o.Responder == "" && !o.UseAIA:
			return fmt.Errorf("config: %s.ocsp: set responder, or use_aia: true to ask each certificate's own", key)
		case o.Responder != "" && !httpURL(o.Responder):
			return fmt.Errorf("config: %s.ocsp.responder must be an http or https URL with a host", key)
		}
		o.Timeout = orD(o.Timeout, 2*time.Second)
		if o.Timeout < 100*time.Millisecond || o.Timeout > 10*time.Second {
			return fmt.Errorf("config: %s.ocsp.timeout must be between 100ms and 10s; got %s", key, o.Timeout)
		}
		switch o.Hash {
		case "":
			o.Hash = "sha256"
		case "sha256", "sha1":
		default:
			return fmt.Errorf("config: %s.ocsp.hash must be sha256 or sha1 (the CertID hash alone); got %q", key,
				o.Hash)
		}
		cs.OCSP = o
	}
	cs.RefreshInterval = orD(cs.RefreshInterval, 10*time.Minute)
	if cs.RefreshInterval < time.Minute || cs.RefreshInterval > 24*time.Hour {
		return fmt.Errorf("config: %s.refresh_interval must be between 1m and 24h; got %s", key, cs.RefreshInterval)
	}
	switch cs.OnUnavailable {
	case "":
		cs.OnUnavailable = "refuse"
	case "refuse", "allow":
	default:
		return fmt.Errorf("config: %s.on_unavailable must be refuse or allow; got %q", key, cs.OnUnavailable)
	}
	return nil
}

// httpURL is whether s is an http or https URL with a host, the only kind a
// status source is fetched over.
func httpURL(s string) bool {
	u, err := url.Parse(s)
	return err == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Host != ""
}

// within reports whether dir is base or a directory under it.
func within(base, dir string) bool {
	rel, err := filepath.Rel(filepath.Clean(base), filepath.Clean(dir))
	return err == nil && (rel == "." || (rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))))
}

// VerifyKeys reads each verify key file behind the write fence (pre-flight
// M3): a verify key is the trust root of the bundle's signature, so whoever
// could write it would have any inventory they sign accepted — from the
// mirror, the persisted copy and the API alike. One that does not read is
// named by its position and path.
func VerifyKeys(files []string) ([]ed25519.PublicKey, error) {
	keys, err := fence.ReadVerifyKeys("inventory.service.verify_key_files", files)
	if err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	return keys, nil
}

// InventoryServiceOf is inventory.service from a port49d.yaml's bytes,
// decoded as strictly as Load and checked as Load checks it, or nil when the
// file has none: what SIGHUP re-reads verify_key_files from. It resolves no
// secret.
func InventoryServiceOf(raw []byte, role Role) (*InventoryServiceConfig, error) {
	f, _, err := decodeDefaulted(raw, role)
	if err != nil {
		return nil, err
	}
	if f.InventoryOpts.Service == nil {
		return nil, nil
	}
	return checkService(*f.InventoryOpts.Service, f, role)
}

// decodeDefaulted is decodeFile and the defaults of the files a config may leave out, for the role that reads it, with
// what was filled in. Every reader of the raw file that needs a path goes through it, as load does, so a reload or a
// command reads a path as the start did and the two cannot drift.
func decodeDefaulted(raw []byte, role Role) (fileConfig, PathUses, error) {
	var uses PathUses
	var f fileConfig
	// The strict decode and the stale keys, not the refusals that belong to a role alone: a reader takes the values the start takes,
	// and a file the start refuses is the start's to refuse.
	if err := staleSeedKeys(raw); err != nil {
		return f, uses, err
	}
	if err := decodeFile(raw, &f); err != nil {
		return f, uses, fmt.Errorf("config: %w", err)
	}
	applyDefaults(&f, role, &uses)
	return f, uses, nil
}

// decodeFile decodes raw, a port49d.yaml, into f as strictly as Load does:
// an unknown key is refused, and so is a second YAML document, which a single
// Decode would ignore (decision 53 ruling 6), and so is a key decision 53
// removed, named with its replacement. No error quotes the file.
func decodeFile(raw []byte, f *fileConfig) error {
	if err := removedAdminSocket(raw); err != nil {
		return err
	}
	if err := yamlfault.Replaced(raw, removedSecretKeys); err != nil {
		return err
	}
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)
	if err := dec.Decode(f); err != nil && err != io.EOF {
		return fmt.Errorf("%w%s", decodeFault(err), yamlfault.Suffix(err))
	}
	if err := yamlfault.OneDocument(dec); err != nil {
		return fmt.Errorf("%w; port49d.yaml is one document: remove the `---` and everything after it", err)
	}
	if err := emptyBlockOf(raw); err != nil {
		return err
	}
	f.Stores.inferBackends()
	return nil
}

// FileSchema is the zero value of the type Load strict-decodes port49d.yaml and port49-broker.yaml
// into. It exists for the docs generator (internal/docgen), which reads the schema from its fields.
func FileSchema() any { return fileConfig{} }

// DecodeStrict is Load's decode of a port49d.yaml's bytes and the refusals that need no other file: an
// unknown key, a second document, the keys decision 53 removed (admin_socket, secret_env, key_refs),
// the stale lab seed keys, an empty tls_listener, receipt_ttl and, under the daemon's role,
// broker.state_dir. It reads no secret and no inventory, so it is what the docs check runs a config
// example through.
func DecodeStrict(raw []byte) error {
	_, err := decodeChecked(raw, RoleDaemon, "")
	return err
}

// DecodeStrictBroker is DecodeStrict under the broker's role: it refuses what brokerRefusals refuses.
func DecodeStrictBroker(raw []byte) error {
	_, err := decodeChecked(raw, RoleBroker, "")
	return err
}

// decodeChecked is every refusal of load that needs only the file's bytes, in load's order: a lab seed
// key that was replaced, an unknown key or second document, an empty tls_listener, what the role may not
// name, and receipt_ttl. load and the two Decode functions call it, so they cannot drift. path names the
// file in a decode error; "" leaves it out.
func decodeChecked(raw []byte, role Role, path string) (fileConfig, error) {
	var f fileConfig
	// Before the strict decode, because KnownFields(true) refuses `secret:` and
	// `kind:` under a seed with "field secret not found in type
	// config.SeedToken" — true, and no help at all to an operator whose lab
	// logins stopped working. staleSeedKeys names the replacement instead.
	if err := staleSeedKeys(raw); err != nil {
		return f, err
	}
	// KnownFields: this file is read once, at start, and every key in it
	// changes how the daemon answers devices. Silently ignoring an unknown one
	// turns `per_nas_conections: 4` into the default 32 and `retire:` into a
	// dropped key version — both invisible until a device is affected by them.
	if err := decodeFile(raw, &f); err != nil {
		if path == "" {
			return f, fmt.Errorf("config: %w", err)
		}
		return f, fmt.Errorf("config: %s: %w", path, err)
	}
	// `tls_listener:` with nothing under it decodes to nil, the same as no
	// block: an operator who wrote the key meant a listener, so it is said.
	var tlsKey struct {
		TLSListener yaml.Node `yaml:"tls_listener"`
	}
	if err := yaml.Unmarshal(raw, &tlsKey); err == nil && tlsKey.TLSListener.Kind == yaml.ScalarNode &&
		tlsKey.TLSListener.Tag == "!!null" {
		if role == RoleBroker {
			f.TLSListener = &tlsListenerYAML{} // brokerRefusals says it is port49d's
		} else {
			return f, errors.New("config: tls_listener is empty: name cert_file, key_file, client_ca_file and " +
				"certificate_status, or remove the key")
		}
	}
	if err := emptyMFAKeys(raw); err != nil {
		return f, err
	}
	switch role {
	case RoleBroker:
		if err := brokerRefusals(f); err != nil {
			return f, err
		}
	default:
		// Each is port49-broker.yaml's, and would be ignored here.
		if f.Broker != nil && f.Broker.StateDir != "" {
			return f, errors.New("config: broker.state_dir is port49-broker.yaml's: the in-process broker " +
				"keeps its CRLs beside broker.revocations_file; remove it")
		}
		if f.Broker != nil && f.Broker.IssuingCADir != "" {
			return f, errors.New("config: broker.issuing_ca_dir is port49-broker.yaml's: the in-process broker " +
				"keeps its issuing CA in its own state; remove it")
		}
	}

	if f.ReceiptTTL != 0 {
		return f, fmt.Errorf("config: receipt_ttl was replaced by receipt_idle_ttl (default 15m) " +
			"and receipt_max_age (default 2h): remove receipt_ttl, and set those two if their defaults do not suit you")
	}
	return f, nil
}

// decodeFault is a port49d.yaml decode error as it is shown: each fault's
// line and a fixed category, and no text from the document (yamlfault).
func decodeFault(err error) error { return yamlfault.Of(err) }

// checkStoreShape resolves one block of `stores:`, at its path (plan 7d; spec §13, decision 35): the
// backend, the packet deadline, and on etcd every key's default and
// bound. It holds every check that is not a role's, and refuses what
// would run unsafely in any file:
//   - an endpoint that is not https;
//   - a file an identity names absent, or a certificate whose CN is root.
//
// Either identity may be named or absent: which a file must name is its
// role's (checkStore). A key file's mode, owner and symlink are refused
// where it is read, by internal/keyfile (Task 12).
func checkStoreShape(at string, s storeYAML, session bool) (StoreConfig, error) {
	out := StoreConfig{Backend: or(s.Backend, BackendMemory), PacketDeadline: orD(s.PacketDeadline, 2*time.Second)}
	if out.PacketDeadline < 100*time.Millisecond || out.PacketDeadline > 2*time.Second {
		return StoreConfig{}, fmt.Errorf(at+".packet_deadline %v: must be 100ms to 2s, so a device hears port49's "+
			"answer before its own TACACS+ timeout, which is about 3s on Junos", out.PacketDeadline)
	}
	switch out.Backend {
	case BackendMemory:
		if s.Etcd != nil {
			return StoreConfig{}, errors.New(at + ".etcd is set but " + at + ".backend is memory: say " + at + ".backend: etcd, " +
				"or remove " + at + ".etcd")
		}
		return out, nil
	case BackendEtcd:
	default:
		return StoreConfig{}, fmt.Errorf(at+".backend %q: must be memory or etcd", s.Backend)
	}
	if s.Etcd == nil {
		return StoreConfig{}, errors.New(at + ".backend is etcd and " + at + ".etcd is missing")
	}
	e := *s.Etcd
	if len(e.Endpoints) == 0 {
		return StoreConfig{}, errors.New(at + ".etcd.endpoints is empty")
	}
	// As checkService: no user information, where a credential would sit,
	// and no path, query or fragment, where a token would be pasted. None
	// is printed; the index names the endpoint.
	for i, ep := range e.Endpoints {
		u, err := url.Parse(ep)
		if err != nil || u.Scheme != "https" || u.Host == "" || u.Opaque != "" || u.User != nil ||
			(u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
			return StoreConfig{}, fmt.Errorf(at+".etcd.endpoints[%d] must be https://host:port, with no user "+
				"information, path, query or fragment: port49 signs in to etcd with a client certificate, "+
				"which needs TLS", i)
		}
	}
	e.Prefix = or(e.Prefix, "/port49/")
	if !strings.HasPrefix(e.Prefix, "/") {
		return StoreConfig{}, fmt.Errorf(at+".etcd.prefix %q: must start with /", e.Prefix)
	}
	if !strings.HasSuffix(e.Prefix, "/") {
		e.Prefix += "/"
	}
	if err := readableFile(at+".etcd.ca_file", e.CAFile); err != nil {
		return StoreConfig{}, err
	}
	var ids []struct {
		name string
		id   EtcdIdentity
	}
	if e.Port49d != (EtcdIdentity{}) {
		ids = append(ids, struct {
			name string
			id   EtcdIdentity
		}{at + ".etcd.port49d", e.Port49d})
	}
	if e.Broker != nil {
		ids = append(ids, struct {
			name string
			id   EtcdIdentity
		}{at + ".etcd.broker", *e.Broker})
	}
	for _, id := range ids {
		for _, f := range [][2]string{{".cert_file", id.id.CertFile}, {".key_file", id.id.KeyFile}} {
			if err := readableFile(id.name+f[0], f[1]); err != nil {
				return StoreConfig{}, err
			}
		}
		// etcd takes a client certificate's CN as its user, and root is
		// its administrator, past every role (Ruling T11-a).
		if certCN(id.id.CertFile) == "root" {
			return StoreConfig{}, fmt.Errorf("%s.cert_file: its CN is \"root\", etcd's administrator, which "+
				"bypasses every role: give the component a certificate of its own", id.name)
		}
	}
	switch e.Roles = or(e.Roles, RolesEnforced); e.Roles {
	case RolesEnforced, RolesUnenforced:
	default:
		return StoreConfig{}, fmt.Errorf(at+".etcd.roles %q: must be enforced or unenforced", e.Roles)
	}
	for _, d := range []struct {
		name     string
		v        *time.Duration
		def      time.Duration
		min, max time.Duration
	}{
		{at + ".etcd.call_timeout", &e.CallTimeout, 500 * time.Millisecond, 10 * time.Millisecond, MaxCallTimeout},
		{at + ".etcd.bulk_timeout", &e.BulkTimeout, 30 * time.Second, time.Second, 5 * time.Minute},
		{at + ".etcd.breaker.open_for", &e.Breaker.OpenFor, 5 * time.Second, time.Second, 5 * time.Minute},
		{at + ".etcd.lease_grace", &e.LeaseGrace, 5 * time.Minute, time.Minute, time.Hour},
		{at + ".etcd.hold_ttl", &e.HoldTTL, 15 * time.Second, 10 * time.Second, time.Minute},
		{at + ".etcd.sweep_interval", &e.SweepInterval, 10 * time.Minute, time.Minute, 24 * time.Hour},
	} {
		*d.v = orD(*d.v, d.def)
		if *d.v < d.min || *d.v > d.max {
			return StoreConfig{}, fmt.Errorf("%s %v: must be %v to %v", d.name, *d.v, d.min, d.max)
		}
	}
	// start_timeout: absent is 30s; 0 is wait forever (pre-flight I19).
	e.StartTimeout = 30 * time.Second
	if e.StartTimeoutSet != nil {
		e.StartTimeout = time.Duration(*e.StartTimeoutSet)
	}
	if e.StartTimeout != 0 && (e.StartTimeout < 5*time.Second || e.StartTimeout > 10*time.Minute) {
		return StoreConfig{}, fmt.Errorf(at+".etcd.start_timeout %v: must be 0 (wait for as long as it takes), "+
			"or 5s to 10m", e.StartTimeout)
	}
	// health: each value its default when absent (plan 7f, Ruling 3).
	if e.HealthSet != nil {
		e.Health = *e.HealthSet
	}
	e.Health.Interval = orD(e.Health.Interval, time.Second)
	if e.Health.Interval < 200*time.Millisecond || e.Health.Interval > 10*time.Second {
		return StoreConfig{}, fmt.Errorf(at+".etcd.health.interval %v: must be 200ms to 10s", e.Health.Interval)
	}
	// context_cache: absent is no cache; present, its ttl is required
	// (Ruling 5).
	if c := e.ContextCacheSet; c != nil {
		if c.TTL == 0 {
			return StoreConfig{}, errors.New(at + ".etcd.context_cache.ttl is not set, and the cache has no " +
				"default: set it to 100ms to 1m0s, or remove " + at + ".etcd.context_cache for no cache")
		}
		if c.TTL < 100*time.Millisecond || c.TTL > time.Minute {
			return StoreConfig{}, fmt.Errorf(at+".etcd.context_cache.ttl %v: must be 100ms to 1m0s", c.TTL)
		}
		e.ContextCache = *c
	}
	for _, n := range []struct {
		name          string
		v             *int
		def, min, max int
	}{
		{at + ".etcd.breaker.failures", &e.Breaker.Failures, 5, 1, 100},
		{at + ".etcd.max_in_flight.token", &e.MaxInFlight.Token, 64, 1, 4096},
		{at + ".etcd.max_in_flight.context", &e.MaxInFlight.Context, 128, 1, 4096},
		{at + ".etcd.max_in_flight.bulk", &e.MaxInFlight.Bulk, 4, 1, 4096},
		{at + ".etcd.health.close_after", &e.Health.CloseAfter, 5, 2, 60},
		{at + ".etcd.health.open_after", &e.Health.OpenAfter, 3, 1, 60},
		{at + ".etcd.context_cache.max_entries", &e.ContextCache.MaxEntries, 65536, 1, 1 << 20},
	} {
		*n.v = orI(*n.v, n.def)
		if *n.v < n.min || *n.v > n.max {
			return StoreConfig{}, fmt.Errorf("%s %d: must be %d to %d", n.name, *n.v, n.min, n.max)
		}
	}
	if session && out.PacketDeadline < e.CallTimeout {
		return StoreConfig{}, fmt.Errorf(at+".packet_deadline %v: must be at least "+at+".etcd.call_timeout (%v)",
			out.PacketDeadline, e.CallTimeout)
	}
	out.Etcd = &e
	return out, nil
}

// checkStore is checkStoreShape and then the role's requirements (plan 7e,
// Rulings 1, 2): no host holds both etcd identities.
//   - port49d on etcd names its own identity alone, the policy it admits
//     from by policy_file, and no broker: block;
//   - port49-broker names its own identity alone, and runs on etcd;
func checkStore(at string, s storeYAML, session bool, role Role, hasBroker, hasPolicy bool) (StoreConfig, error) {
	out, err := checkStoreShape(at, s, session)
	if err != nil {
		return StoreConfig{}, err
	}
	if out.Backend != BackendEtcd {
		if role == RoleBroker {
			return StoreConfig{}, errors.New(at + ".backend: port49-broker runs on etcd: with the memory store, run " +
				"the broker in port49d (a broker: block in port49d.yaml)")
		}
		return out, nil
	}
	e := out.Etcd
	switch role {
	case RoleBroker:
		if e.Broker == nil {
			return StoreConfig{}, errors.New(at + ".etcd.broker is missing: port49-broker signs in to etcd as a user of " +
				"its own; set cert_file and key_file there to that user's certificate and key")
		}
		if e.Port49d != (EtcdIdentity{}) {
			return StoreConfig{}, errors.New(at + ".etcd.port49d: port49d's etcd identity is port49d's alone; remove " +
				"it from port49-broker.yaml")
		}
		if s.Etcd.HealthSet != nil {
			return StoreConfig{}, errors.New(at + ".etcd.health is port49d's: port49-broker never closes a listener " +
				"on the store; remove it from port49-broker.yaml")
		}
		if s.Etcd.ContextCacheSet != nil {
			return StoreConfig{}, errors.New(at + ".etcd.context_cache is port49d's: port49-broker serves no device; " +
				"remove it from port49-broker.yaml")
		}
	default:
		if hasBroker {
			return StoreConfig{}, errors.New(at + ".backend: etcd runs the broker as its own process: " +
				"move the broker: block, with " + at + ".etcd.broker, into port49-broker.yaml and start port49-broker; " +
				"name the policy port49d admits from in policy_file")
		}
		if !hasPolicy {
			return StoreConfig{}, errors.New(at + ".backend etcd needs a policy: it says which devices port49d serves " +
				"and with which keys; set policy_file to the same policy file port49-broker uses")
		}
		if e.Broker != nil {
			return StoreConfig{}, errors.New(at + ".etcd.broker: the broker's identity is port49-broker's alone; " +
				"remove it from port49d.yaml")
		}
		if e.Port49d == (EtcdIdentity{}) {
			return StoreConfig{}, errors.New(at + ".etcd.port49d is missing: port49d signs in to etcd as a user of its " +
				"own; set cert_file and key_file there to that user's certificate and key")
		}
		// The checks are port49d's, so the bound is too: the broker cannot
		// set health and loads with any call_timeout.
		if session && e.Health.Interval < e.CallTimeout {
			return StoreConfig{}, fmt.Errorf(at+".etcd.health.interval %v: must be at least "+at+".etcd.call_timeout "+
				"(%v), which bounds each check", e.Health.Interval, e.CallTimeout)
		}
	}
	return out, nil
}

// certCN is the subject CN of the first certificate in the PEM file at
// path, or "" when there is none or it does not parse: port49d's start
// names that (Task 12).
func certCN(path string) string {
	raw, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	b, _ := pem.Decode(raw)
	if b == nil || b.Type != "CERTIFICATE" {
		return ""
	}
	c, err := x509.ParseCertificate(b.Bytes)
	if err != nil {
		return ""
	}
	return c.Subject.CommonName
}

// readableFile refuses a path that is empty, relative (port49d's working
// directory is not a place its trust roots should depend on, as
// checkService says), or not a regular file. A private key's mode and
// owner are keyfile's, at the read (Task 12).
func readableFile(name, path string) error {
	if path == "" {
		return fmt.Errorf("%s is missing", name)
	}
	if !filepath.IsAbs(path) {
		return fmt.Errorf("%s must be an absolute path", name)
	}
	fi, err := os.Stat(path)
	if err != nil {
		var pe *fs.PathError
		if errors.As(err, &pe) {
			err = pe.Err // the path is printed once, below
		}
		return fmt.Errorf("%s %s: %w", name, path, err)
	}
	if !fi.Mode().IsRegular() {
		return fmt.Errorf("%s %s: not a regular file", name, path)
	}
	return nil
}

// removedSecretKeys are the keys decision 53 ruling 1 removed, with what
// replaces each: refused by name wherever they stand, never loaded.
var removedSecretKeys = map[string]string{
	"secret_env":   "secret_ref (write secret_ref: env:NAME)",
	"password_env": "password_secret_ref (write password_secret_ref: env:NAME)",
	"key_refs":     "the policy file's keys: block",
}

// RemovedKeys is the names of removedSecretKeys, sorted: the docs lint (tests/ci) keeps every
// page from teaching a key the loader refuses.
func RemovedKeys() []string {
	keys := make([]string, 0, len(removedSecretKeys))
	for k := range removedSecretKeys {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// resolveInto reads the secret text names, at key at, into c.secrets under
// that text, and returns its length. With a checking resolver it only checks
// the reference, stores nothing and returns the file's size (-1 for env:).
func (c *Config) resolveInto(at, text string) (int64, error) {
	if c.Secrets.Checking() {
		_, n, err := c.Secrets.CheckText(at, text)
		if err != nil {
			return 0, fmt.Errorf("config: %w", err)
		}
		return n, nil
	}
	_, s, err := c.Secrets.ResolveText(at, text)
	if err != nil {
		return 0, fmt.Errorf("config: %w", err)
	}
	c.secrets[text] = s
	return int64(len(s.Bytes())), nil
}

// CheckSecret checks one secret_ref for a reader outside Load, as ResolveSecret reads it:
// directory.CheckCredentials' check. A Config built by hand gets a checking resolver.
func (c Config) CheckSecret(at, text string) error {
	res := c.Secrets
	if res == nil {
		res = secretref.NewChecking()
	}
	_, _, err := res.CheckText(at, text)
	return err
}

// ResolveSecret reads one secret_ref for a reader outside Load (the
// directory's bind password, read when the directory opens), its errors
// beginning with at, the key that holds the reference.
func (c Config) ResolveSecret(at, text string) ([]byte, error) {
	res := c.Secrets
	if res == nil {
		res = secretref.New() // a Config built by hand, as tests build one
	}
	_, s, err := res.ResolveText(at, text)
	return s.Bytes(), err
}

// KeyIDShape is an encryption key id: what crypt seals into every record's
// header and what every line about a record that will not open names
// (crypt.LineKeyID prints anything else as "?"). Plan 7e, Ruling 15.
var KeyIDShape = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)

// resolveSessionServices builds c.SessionServices from the built-in table and
// whatever `platforms:` overrides. Three things are refused rather than
// accepted, and each is a configuration that would be invisible at runtime:
//
//   - a platform name port49 ships no adapter for. `platforms: {junos: ...}`
//     is a typo for `juniper_junos`, and the operator would see Junos denied
//     beside a file that plainly permits it.
//   - an explicitly empty list. It authorizes nothing, so every session on
//     that platform is denied `service_unsupported` — a whole vendor locked
//     out by a key that looks like it is configuring something. Omitting the
//     key is how you ask for the default.
//   - an empty service name, which would match a request carrying no
//     `service` at all.
func resolveSessionServices(c *Config, overrides map[string]PlatformConfig) error {
	c.SessionServices = platform.Defaults()
	names := make([]string, 0, len(overrides))
	for name := range overrides {
		names = append(names, name)
	}
	sort.Strings(names) // one bad key in a map: report the same one every run
	for _, name := range names {
		if !platform.Known(name) {
			return fmt.Errorf("config: platforms: %q is not a platform port49 ships settings for; known platforms are %s",
				name, strings.Join(platform.Names(), ", "))
		}
		svc := overrides[name].SessionServices
		if svc == nil {
			continue // the block names the platform and sets nothing
		}
		if len(svc) == 0 {
			return fmt.Errorf("config: platforms.%s.session_services is empty, which denies every session on that platform "+
				"service_unsupported; remove the key to take the default [%s]", name, strings.Join(platform.SessionServices(name), " "))
		}
		for i, s := range svc {
			if s == "" {
				return fmt.Errorf("config: platforms.%s.session_services[%d] is the empty string; list the `service` value the device sends", name, i)
			}
		}
		c.SessionServices[name] = append([]string(nil), svc...)
	}
	return nil
}

// window applies the 10m default for an absent key and refuses an explicit zero
// or negative one: the limiter reads a zero window as "never reset", so a
// source's strike count would only ever grow.
func window(name string, v *time.Duration) (time.Duration, error) {
	if v == nil {
		return defaultWindow, nil
	}
	if *v <= 0 {
		return 0, fmt.Errorf("config: limits.%s must be greater than zero (a zero window never resets a source's count); got %s", name, *v)
	}
	return *v, nil
}

// checkPositive refuses a negative duration or connection cap that the `or`
// defaults would otherwise pass straight through to the limiter.
func checkPositive(c Config) error {
	if n := c.Limits.MaxConnections; n != 0 && (n < 64 || n > 1<<20) {
		return fmt.Errorf("config: limits.max_connections is %d: leave it out to size it from the open-file limit, "+
			"or set 64 to 1048576", n)
	}
	for _, f := range []struct {
		name string
		d    time.Duration
	}{
		{"context_idle_ttl", c.ContextIdleTTL},
		{"session.grace_window", c.Session.GraceWindow},
		{"session.max_session_age_default", c.Session.MaxSessionAgeDefault},
	} {
		if f.d <= 0 {
			return fmt.Errorf("config: %s must be greater than zero; got %s", f.name, f.d)
		}
	}
	// stale_after is the one duration here whose zero is meaningful: an
	// explicit 0s means the check is off (omitting the key takes the 4h
	// default). A positive one still has to outlast a refresh interval — under
	// a minute it denies everyone `context_stale` about as fast as the broker
	// can refresh them.
	if c.Session.StaleAfter < 0 {
		return fmt.Errorf("config: session.stale_after must not be negative; got %s (set it to 0s to disable the check)",
			c.Session.StaleAfter)
	}
	if c.Session.StaleAfter > 0 && c.Session.StaleAfter < time.Minute {
		return fmt.Errorf("config: session.stale_after is %s: set it to at least 1m, or set it to 0s to "+
			"disable the staleness check; a stale_after shorter than a refresh interval denies every live context context_stale",
			c.Session.StaleAfter)
	}
	if c.Token.CandidateCap < 1 {
		return fmt.Errorf("config: token.candidate_cap must be at least 1; got %d", c.Token.CandidateCap)
	}
	if c.Role == RoleBroker {
		return nil // the rest is port49d's, which port49-broker.yaml refuses (brokerRefusals)
	}
	for _, f := range []struct {
		name string
		d    time.Duration
	}{
		{"limits.idle_timeout", c.Limits.IdleTimeout},
		{"limits.malformed_backoff_base", c.Limits.MalformedBackoffBase},
		{"limits.malformed_backoff_max", c.Limits.MalformedBackoffMax},
		{"limits.auth_failure_delay_base", c.Limits.AuthFailureDelayBase},
		{"limits.auth_failure_delay_max", c.Limits.AuthFailureDelayMax},
		{"receipt_idle_ttl", c.ReceiptIdleTTL},
		{"receipt_max_age", c.ReceiptMaxAge},
	} {
		if f.d <= 0 {
			return fmt.Errorf("config: %s must be greater than zero; got %s", f.name, f.d)
		}
	}
	if c.ReceiptIdleTTL > c.ReceiptMaxAge {
		return fmt.Errorf("config: receipt_idle_ttl (%s) is longer than receipt_max_age (%s): "+
			"the window can never slide, so the idle bound does nothing", c.ReceiptIdleTTL, c.ReceiptMaxAge)
	}
	if c.Limits.MaxConnectionsPerDevice < 1 {
		return fmt.Errorf("config: limits.max_connections_per_device must be at least 1; got %d", c.Limits.MaxConnectionsPerDevice)
	}
	return nil
}

// checkCeilingAgainstBroker is the one-process refusals (plan 7g, Ruling 14):
// the refresh must fit the ceiling twice, or a context goes stale between two
// passes; and grace must not outlive it, or a grace mint would be stale at its
// first command. An off ceiling (0s) is compared with nothing.
func checkCeilingAgainstBroker(ceiling time.Duration, b *BrokerConfig) error {
	if ceiling <= 0 {
		return nil
	}
	if b.RefreshInterval > ceiling/2 {
		return fmt.Errorf("config: broker.refresh_interval %s: above half session.stale_after (%s); a context "+
			"would go stale between two passes", b.RefreshInterval, ceiling)
	}
	if b.Directory != nil && b.Directory.Grace > ceiling {
		return fmt.Errorf("config: broker.directory.grace %s: above session.stale_after (%s), a grace mint would "+
			"be stale at its first command", b.Directory.Grace, ceiling)
	}
	return nil
}

func or(s, d string) string {
	if s == "" {
		return d
	}
	return s
}

func orD(v, d time.Duration) time.Duration {
	if v == 0 {
		return d
	}
	return v
}

func orI(v, d int) int {
	if v == 0 {
		return d
	}
	return v
}

// removedAdminSocket refuses admin_socket, in either file, by name: the
// sockets are gone, and admin operations go over the broker API with a
// security key press (spec §5.1.6, §12). No alias and no warning: pre-beta.
func removedAdminSocket(raw []byte) error {
	var doc yaml.Node
	if yaml.Unmarshal(raw, &doc) != nil || len(doc.Content) == 0 || doc.Content[0].Kind != yaml.MappingNode {
		return nil
	}
	top := doc.Content[0]
	for i := 0; i+1 < len(top.Content); i += 2 {
		if k := top.Content[i]; k.Kind == yaml.ScalarNode && k.Value == "admin_socket" {
			return fmt.Errorf("line %d: admin_socket was removed: admin commands such as `port49 revoke` now go to "+
				"the broker and need a security key press; delete the line", k.Line)
		}
	}
	return nil
}
