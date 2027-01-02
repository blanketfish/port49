// Package metrics defines every daemon metric in one place (design §15). Labels
// are bounded by construction; device identity never appears here.
package metrics

import (
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"

	"github.com/blanketfish/port49/internal/admission"
	"github.com/blanketfish/port49/internal/daemon/connlimit"
	"github.com/blanketfish/port49/internal/devicecert"
	"github.com/blanketfish/port49/internal/store/guard"
)

// IssueTouchWhys are the fixed words a refused issue touch carries (spec §5.7's
// issue row): the closed set of port49_issue_touch_total's why on refused.
var IssueTouchWhys = []string{"malformed_proof", "no_exporter", "touch_slot_chain", "sign_in_slot_chain",
	"device_mismatch", "touch_policy", "sign_in_key", "bad_signature"}

type Metrics struct {
	Requests       *prometheus.CounterVec   // port49_requests_total{exchange, outcome}
	Latency        *prometheus.HistogramVec // port49_request_seconds{exchange}
	Decisions      *prometheus.CounterVec   // port49_decisions_total{event, verdict, reason}
	Unvalidated    *prometheus.CounterVec   // port49_unvalidated_packets_total{diagnosis}
	KeyValidations *prometheus.CounterVec   // port49_key_validations_total{key_ref, version, outcome}
	Connections    *prometheus.GaugeVec     // port49_connections{state="open"}
	// port49_connection_events_total{event}. The full set of event values:
	// "refused_cap" (the per-source connection cap), "idle_closed" (the idle
	// timeout, which also fires on a stall partway through a packet),
	// "malformed_backoff" (a strike from an admitted source), "unadmitted_source"
	// (a strike from an address not in the inventory: recorded and reset at
	// once, L31), "key_miss_closed" (a first packet no accepted key validated,
	// or one past its version's retire_after: struck and reset at once, L28),
	// "held_refused" (a source inside the backoff its last strike earned,
	// reset at Accept, L28; the strike is a key miss, garbage, or an address
	// the inventory does not name, a removed device's retries included, so
	// the event that opened it says which: "key_miss_closed",
	// "malformed_backoff" or "unadmitted_source"),
	// "unadmitted_shed" (a source the inventory does not name, reset at
	// Accept because the pool for such sources, or the table of their
	// strikes, was full; no record and no strike, so on port 49 a health check
	// that only connects stays quiet),
	// "declined_refused" (a source inside the decline window a refused or
	// quarantined device, or a reload's refusal or removal, opened: reset at
	// Accept while still declined, no strike, L31),
	// "admission_closed" (an open connection whose device a reload refused,
	// removed, renamed, re-keyed or re-platformed: reset at its next packet,
	// no strike),
	// "panic" (a connection recovered from a panic), "accept_error"
	// (Accept failed and the listener is being retried), "tls_refused" (the
	// RFC 9887 listener refused a connection: a handshake refusal struck the
	// source; an unidentifiable device, or no loaded material, is declined at
	// Accept with no handshake and no strike. status_unavailable and
	// sni_mismatch are declines, not strikes, and are not counted here:
	// port49_tls_handshakes_total and the record count them),
	// "closed_before_hello" (the peer closed an RFC 9887 connection before
	// sending any byte, as IOS XR's server probe does: no handshake, no
	// record, no strike, not in port49_tls_handshakes_total; #103),
	// "transport_mismatch" (an admitted device on the listener it does not
	// speak: declined, no strike), "obfuscated_over_tls" (a packet over
	// TLS with the unencrypted flag clear: an ERROR, then closed), and
	// "single_connect_second_connection" (a connection from a device port49
	// offered single-connect to, served while an offered one from the same
	// source is open: the device ignored the offer; 0 while it honors it;
	// one refused at Accept is not counted; a device that closes and
	// redials at once can count one before serve sees the EOF, so a single
	// count is not a fault: alert on a rate; spec §13 decision 50 rulings 16
	// and 20).
	ConnectionEvents *prometheus.CounterVec
	// port49_connections_max: the global TACACS+ connection cap
	// (limits.max_connections), across both listeners. Set at start.
	ConnectionsMax prometheus.Gauge
	// ConnectionsUnlisted is port49_connections_unlisted: connections from
	// addresses the inventory does not name, held in their own pool. They are
	// not in port49_connections, which the near-limit alert and the autoscaler
	// divide by the cap they do not use.
	ConnectionsUnlisted prometheus.Gauge
	// port49_connections_shed_total{reason}: connections reset at Accept
	// because a cap was full (reason global_cap). No device label: a shed
	// is the fleet's; the shedding lines say it, by count (design §11).
	ConnectionsShed *prometheus.CounterVec
	// port49_connections_refused_total{listener,reason}: connections
	// the limits of a metrics port and of port49-inventory's listeners closed
	// (package connlimit; the listener label says which). The broker's API is not
	// counted here. No address and no device label.
	ListenerRefusals *prometheus.CounterVec
	// port49_tls_handshakes_total{outcome}: the RFC 9887 listener's
	// handshakes by devicecert.Outcome, ok and resumed included (spec §13
	// decision 50 ruling 16). No device label.
	TLSHandshakes *prometheus.CounterVec
	// port49_tls_device_certificate_lifetime_left_ratio: the least fraction
	// of its own lifetime a device certificate verified in the last 24h has
	// left, 1 with none; port49_tls_server_certificate_lifetime_left_ratio:
	// the listener's own, below 0 once expired, 1 with no listener. A
	// fraction, so one alarm threshold fits a 24h certificate and a 1-year
	// one alike (decision 50 ruling 16).
	TLSDeviceCertLifetime prometheus.GaugeFunc
	TLSServerCertLifetime prometheus.GaugeFunc
	// port49_devices_by_transport{transport}: admitted devices, one gauge
	// each for tcp and tls.
	DevicesByTransport []prometheus.GaugeFunc
	AuthFailures       prometheus.Counter // port49_authentication_failures_total
	SpoolDepth         prometheus.Gauge   // port49_accounting_spool_depth
	// port49_accounting_spool_drops_total{stage}. The stages are not the
	// same event and must not be alerted on together: "offer_refused" means
	// the record never became durable, so its device was answered ERROR and
	// will retry — nothing is lost. "drain_unparseable" means the record was
	// durable, its device was answered SUCCESS, and it is gone.
	// "drain_set_aside" means the decision log can never encode it, so it was
	// moved to <spool>.unencodable for an operator rather than hold every
	// record behind it.
	SpoolDrops *prometheus.CounterVec
	// port49_accounting_spool_quarantines_total: .draining files set aside for
	// an operator after three consecutive read failures. Not a record count —
	// the records are still in the quarantined file.
	SpoolQuarantines prometheus.Counter
	// port49_accounting_spool_sync_seconds: the fsync of one group commit
	// (plus the directory fsync of a batch that created the file), which every
	// accounting ack in the batch waits on. No labels.
	SpoolSyncSeconds prometheus.Histogram
	StoreOps         *prometheus.CounterVec
	// StoreCalls, StoreCallSeconds and StoreCircuitOpen are the guard's
	// (internal/store/guard; plan 7d): every store call by component
	// (daemon, broker), pool (token, context, bulk) and outcome (ok,
	// not_found, conflict, error, timeout, deadline, unavailable, refused,
	// canceled, saturated, deadline_on_entry, feed_behind, circuit_open); how
	// long they took; and whether each pool's circuit is open, design §15's
	// circuit-breaker state. The gauge moves only when a call ends, so a pool
	// no one calls keeps the value of its last call, open included, and never
	// goes dark on it: harmless, since it serves no one (re-check R-M5).
	StoreCalls               *prometheus.CounterVec
	StoreCallSeconds         *prometheus.HistogramVec
	StoreCircuitOpen         *prometheus.GaugeVec
	DecisionLogWriteFailures prometheus.Counter // port49_decision_log_write_failures_total
	// DecisionLogOldestUnwritten is port49_decision_log_oldest_unwritten_seconds: how long the oldest record not yet
	// written has waited, 0 when none. WatchDecisionLog gives it its source.
	DecisionLogOldestUnwritten prometheus.GaugeFunc
	// port49_crypt_open_failures_total{record}. A record that will not open is a
	// key problem, not a missing record, and it is the one failure mode of the
	// rotation window that has no other symptom. Labels are the record kind only —
	// "token", "receipt", "context", "idempotency" — never a device or a user.
	CryptOpenFailures *prometheus.CounterVec
	// port49_store_index_records_undecodable_total: an etcd index record (x/)
	// that would not decode, each time a walk skipped it (the refresh's
	// active principals, the sweep), a lookup took its ref without reading
	// it (plan 7d Task 7), or the re-index scan, a login or an index write
	// met it, the last two writing it whole again (Task 7b). It also counts
	// a lookup or token-index entry whose key does not parse, each time a
	// lookup skipped it or the sweep deleted it (final review I-1). Only a
	// store writer makes either. No labels:
	// its key, which names a device, is in the log line beside it.
	IndexRecordsUndecodable prometheus.Counter
	StoreMemberSuspect      prometheus.Counter
	StoreFastFail           *prometheus.CounterVec
	// StoreKeyspaceHeld is 1 while this port49d holds its keyspace on etcd
	// (plan 7d): 0 while it waits for another or for the store, and alarmed
	// when port49d runs with it 0.
	StoreKeyspaceHeld *prometheus.GaugeVec
	// StoreFeedUp is 1 while a feed's watch runs (plan 7e): feed is
	// "contexts", "revocations", "directory_entries" or "logouts". 0 for longer than hold_ttl is an alarm: this
	// process's ledger or marks are not following the store.
	StoreFeedUp *prometheus.GaugeVec
	// StoreFeedLegsColocated is 1 while both legs of a feed's watch are on one
	// etcd member (no redundancy against that member going dark); feed is
	// contexts or revocations.
	StoreFeedLegsColocated *prometheus.GaugeVec
	// StoreFeedRescans counts a feed's rescans after a compacted watch.
	StoreFeedRescans *prometheus.CounterVec
	// StoreFenceTimeouts counts context reads denied because this
	// process's context feed had not delivered the record's revision by the
	// read's deadline (the feed fence): with port49_store_feed_up 1 and
	// etcd answering, a rising count is a feed lagging, not a store down.
	StoreFenceTimeouts prometheus.Counter
	// StoreHealthChecks counts port49d's store health checks by outcome
	// (pass, fail; plan 7f), and StoreHealthFailures is the failed checks
	// in a row now: at the session store's etcd.health.close_after the listeners close.
	// The count is the process's (healthState): each run's registry is set
	// from it, and it reads at least close_after while the listeners are
	// closed after a store gone.
	StoreHealthChecks   *prometheus.CounterVec
	StoreHealthFailures prometheus.Gauge
	// StoreWritable is 1 unless port49d found that etcd does not take its
	// writes while it answers reads (the write probe; spec §13, decision 35):
	// 0 from the first failed probe until the listeners open again. It starts
	// at 1, so a process that never probes (the memory store, port49-broker)
	// reads 1. The state is the process's (writeState), as the failure count is.
	StoreWritable prometheus.Gauge
	// StoreGrantsMissing is how many reads port49d's etcd role is refused that
	// do not close its listeners (ip/, is/, ic/ and b/ in the session store;
	// issue #236). It starts at 0 and is owned by writeState.
	StoreGrantsMissing prometheus.Gauge
	// ContextCacheLookups counts the context cache's reads by outcome
	// (hit, miss, stale; plan 7f): any increase of stale is a replica
	// answering from contexts the store did not confirm.
	ContextCacheLookups *prometheus.CounterVec
	ContextCacheEntries prometheus.Gauge
	// LedgerPending is how many context keys' marks the ledger record does
	// not yet hold (plan 7e, Ruling 4). Above 0 for a minute is an alarm:
	// a context put back at one would be taken after a restart.
	LedgerPending prometheus.Gauge
	// LedgerBehind is 1 while the ledger record's keeper runs with its
	// context feed down: the record does not follow other processes'
	// logins, whatever LedgerPending says (pre-flight I11).
	LedgerBehind prometheus.Gauge
	// CryptStoreKeyUnknown is 1 while the store's current key is one this
	// process's encryption window does not hold, at a start (plan 7d) or
	// changed since (#121): records sealed under it will not open.
	CryptStoreKeyUnknown prometheus.Gauge
	// StoreCertExpiry is each component's etcd client certificate's
	// NotAfter, in Unix seconds (plan 7d; pre-flight I9), as
	// port49_crl_next_update_timestamp_seconds is: an alert subtracts now.
	// Its one label is the component, daemon or broker.
	StoreCertExpiry *prometheus.GaugeVec
	// StoreMemberCertExpiry is the NotAfter, in Unix seconds, of the server
	// certificate each etcd member showed when this process last connected
	// to it. Its labels are the component, as StoreCertExpiry's, and member:
	// the member's place in etcd.endpoints, counting from 1, never its
	// address.
	StoreMemberCertExpiry *prometheus.GaugeVec
	// StoreCACertExpiry is the earliest NotAfter, in Unix seconds, among the
	// CA certificates above those members' certificates in the chain this
	// process verified. Its one label is the component.
	StoreCACertExpiry *prometheus.GaugeVec
	// BrokerTLSCertExpiry is the NotAfter, in Unix seconds, of the broker's
	// own HTTPS certificate as it was loaded at the start. No labels, and no
	// series where no broker runs.
	BrokerTLSCertExpiry *prometheus.GaugeVec
	// ChangedFileNotInUse is port49_changed_file_not_in_use{file}: 1 while a
	// password or certificate file was changed and the new one is not in use
	// (decision 82). file is a closed list.
	ChangedFileNotInUse *prometheus.GaugeVec
	// TrustedCAExpiry is port49_trusted_ca_expiry_timestamp_seconds{trusted_for}:
	// the earliest end among the CAs port49 trusts for people, scripts or
	// TLS devices. No series for a kind of sign-in that isn't configured.
	TrustedCAExpiry *prometheus.GaugeVec
	// DirectoryClientCertExpiry is the end of the client certificate of an
	// external directory bind. No labels; no series for another bind.
	DirectoryClientCertExpiry *prometheus.GaugeVec
	// StoreDirectoryReachable is 1 while this process's reads of the
	// directory store answer, 0 while they do not (plan 11a; decision 51).
	StoreDirectoryReachable *prometheus.GaugeVec
	// StoreDirectoryConfirmed is when this process last confirmed its copy
	// of the directory store, in Unix seconds: a read answered while its
	// marks feed ran. An alert subtracts it from now.
	StoreDirectoryConfirmed *prometheus.GaugeVec
	// StoreLogoutsPending is how many back-channel logouts this region
	// accepted while the directory store did not answer and has not yet
	// forwarded to it (plan 11a, R26 as amended). No label.
	StoreLogoutsPending prometheus.Gauge
	// port49_accounting_attributions_total{attribution}: every accounting
	// record the spool accepted, by the attribution it was given — "resolved",
	// "unattributed", "system", "foreign" (spec §5.8). `foreign` is the one to
	// alert on: an exec record for a session port49 did not authenticate,
	// under a name it does, which is a local fallback, a console, or a
	// device-local account sharing a port49 username. The label is the
	// attribution only; the device and the user are on the log record.
	Attributions *prometheus.CounterVec
	// port49_broker_item_errors_total{error}: mint items the broker could not
	// decide, by the API error code on the item — "device_unconfigured" (an
	// inventory device with no platform), "broker_error" (a policy that
	// compiled to a blob the daemon would refuse), "attribute_too_long" (a
	// session attribute the principal's own values push past 255 bytes), or
	// "attribute_unsafe" (one they would fill with `=`, `*`, a control
	// character or invalid UTF-8). None is a decision, so none is in port49_decisions_total.
	// The label is the code only.
	BrokerItemErrors *prometheus.CounterVec
	// port49_broker_idempotency_refusals_total{outcome}: mint requests refused
	// whole at their Idempotency-Key (design §17; plan 7a): "conflict" (another
	// body under the key), "in_progress" (the same body still minting), and
	// "store_error" (the reservation could not be read or written).
	BrokerIdempotency *prometheus.CounterVec
	// port49_broker_tls_handshake_failures_total{reason}: handshakes the
	// broker's listener did not complete (spec §13 decision 32): reason is
	// untrusted_chain, identity_refused, server_cert_refused, timeout,
	// client_closed or protocol.
	BrokerHandshakeFailures *prometheus.CounterVec
	// port49_broker_connection_events_total{event}: source_cap_refused (reset
	// at accept, its source holding max_pending_connections_per_source),
	// principal_cap_evicted (a principal's oldest idle held connection closed for
	// its newest), principal_cap_refused (answered 503 too_many_connections and
	// closed at bind: every connection the principal holds has a request in
	// flight), revoked_closed (closed by a revocation), revoked_refused
	// (answered credential_revoked and closed at bind: its certificate or
	// principal is marked, or its certificate is revoked at its CA),
	// status_unavailable_refused (answered 503 certificate_status_unavailable
	// and closed at bind: its certificate status could not be established).
	BrokerConnectionEvents *prometheus.CounterVec
	// port49_broker_connections{state}: pending (not yet bound to a
	// principal: handshaking, or certificate-less) and held.
	BrokerConnections *prometheus.GaugeVec
	// port49_blob_cache_lookups_total{outcome}: the authorizer's per-replica
	// blob cache, "hit" or "miss" (spec §5.1.1). A miss is one store read,
	// counted again in port49_store_operations_total{op="get_blob"}; a hit
	// during a blob-read failure is a command still being answered.
	BlobCache *prometheus.CounterVec
	// port49_devices_quarantined: how many inventory devices the loaded policy
	// quarantines now (spec §10). Quarantine is time-scoped — a grant's expiry
	// can bring one on or end it — so the count is taken at each scrape, from
	// the function CountQuarantined sets; 0 until it is set. Each device is
	// named in port49d's start lines and on every record its connections
	// leave; the gauge is what an alert watches, and it names no device.
	DevicesQuarantined prometheus.GaugeFunc
	quarantined        atomic.Pointer[func() int]
	// port49_devices_admission_refused: how many inventory devices the bundle
	// in force refuses admission — no key group admits them, two tie on
	// them, or their key_ref is one port49d holds no key for (spec §10). Each
	// is named at start and at every reload; the gauge names none.
	DevicesAdmissionRefused prometheus.GaugeFunc
	admissionRefused        atomic.Pointer[func() int]
	// port49_devices_generic_platform: how many admitted devices the bundle
	// in force serves with the generic adapter because their platform has
	// no adapter (spec §8, "Unknown platforms"). Each is written as a
	// generic_platform record per bundle; the gauge is what an alert
	// watches, and it names no device.
	DevicesGenericPlatform prometheus.GaugeFunc
	genericPlatform        atomic.Pointer[func() int]
	unknownUsernamesShown  atomic.Pointer[func() bool]
	tlsDeviceLife          atomic.Pointer[func() (float64, bool)]
	tlsServerLife          atomic.Pointer[func() float64]
	devicesTransport       atomic.Pointer[func() map[string]int]
	// port49_context_refreshes_total{outcome}: live login contexts a policy
	// refresh visited, by what it did to each (spec §5.1.3) — "updated" (the
	// policy in force written into it), "unchanged", "revoked" (no grant left
	// on that device), "quarantined" (the device is quarantined; the context
	// is left as it was), or "failed" (a context that failed authentication,
	// or a policy in force that could not be resolved or compiled for it —
	// both revoked, failing closed — or a context sealed under a key this
	// port49d does not hold, left unrevoked, or a context still changing after every
	// compare-and-set attempt, left for the retry, or a principal whose
	// contexts could not be looked up, counted once and left for the next
	// pass; the process log says which).
	// A context the refresh skipped — another principal's since, the lab's,
	// already revoked — is not counted. The label is the outcome only.
	ContextRefreshes *prometheus.CounterVec
	// ContextsReindexed counts live contexts found missing from the index
	// and re-indexed, or revoked when they would not open (plan 7d;
	// re-check IA2). Any increase is an index record deleted or rewritten in
	// the store.
	ContextsReindexed prometheus.Counter
	// ContextsReindexFailures counts contexts the re-index could not
	// re-index or judge, each left for its next pass, one sealed under a key
	// this port49d does not hold among them; the process log names the
	// device and username (plan 7d; re-check I3; final review I-2). No labels.
	ContextsReindexFailures prometheus.Counter
	// port49_session_refreshes_total{outcome}: session refreshes (spec §5.6;
	// decision 33). Per context a refresh visited: "extended", "revoked" (the
	// policy in force withdrew it, or the context could not be judged and was
	// revoked failing closed), "past_grace" (deleted, its grace window
	// over) or "not_judged" (the policy did not just judge and keep it: a
	// quarantined device, a write that lost every race),
	// "per_login_mfa_required" (the device's per_login_mfa asks a proof the
	// refresh did not carry) or "per_login_mfa_unavailable" (no method it
	// accepts is verified here). Per refresh:
	// "refused" (no live challenge, a bad signature, a mark), "store_error"
	// or "too_soon" (paced, refresh_too_soon). The label is the outcome only.
	SessionRefreshes *prometheus.CounterVec
	// port49_tokens_superseded_total: (device, username) keys whose unspent
	// tokens a policy change deleted, because the policy now in force would
	// not mint what they carry. Each is one operator's `port49 token` to run
	// again; none is a session ended.
	TokensSuperseded prometheus.Counter
	// port49_end_warnings_total: permitted authorization replies that
	// carried the session ceiling warning in server_msg (spec §5.6; decision
	// 33). No labels.
	EndWarnings prometheus.Counter
	// port49_revocations_total{by, outcome}: revocations by what they named,
	// principal or certificate (a standing mark), self (a principal ending its own
	// sessions) or key (one (device, username) ended), and outcome: applied,
	// partial (a later step failed) or undone (spec §5.1.4; decision 34).
	Revocations *prometheus.CounterVec
	// port49_revocations_in_force{by}: marks standing now.
	RevocationsInForce *prometheus.GaugeVec
	// port49_revocations_file_failed: 1 while the last write of
	// broker.revocations_file failed, so a restart would forget a mark.
	RevocationsFileFailed prometheus.Gauge
	// port49_cert_status_checks_total{component, source, result}: certificate
	// status checks of a chain, by component (`broker`, or `tls_listener` for
	// the RFC 9887 listener's device checker, spec §13 decision 50 ruling 8),
	// by the source that decided ("crl", "ocsp" or
	// "none") and the verdict ("good", "revoked" or "unknown") (spec §5.1.4).
	CertStatusChecks *prometheus.CounterVec
	// port49_crl_loads_total{component, crl, outcome}: loads of a configured CRL source
	// by its name: "loaded", "unchanged", "failed" (it could not be fetched)
	// or "refused" (it did not verify, is out of scope, or is older than the
	// list in force).
	CRLLoads *prometheus.CounterVec
	// port49_crl_next_update_timestamp_seconds{component, crl}: the Unix time the list
	// in force passes its next update, set after every load; alert on
	// time() - port49_crl_next_update_timestamp_seconds > 0.
	CRLNextUpdate *prometheus.GaugeVec
	// port49_cert_status_unavailable_total{component}: checks whose status
	// could not be established. Its one label is the component.
	CertStatusUnavailable *prometheus.CounterVec
	// CertStatusRecheckOldestAsked is port49_cert_status_recheck_oldest_asked_timestamp_seconds:
	// the oldest Unix time a certificate in use was asked about by the OCSP
	// re-check (a failed question is an ask), now when none is in use, and
	// the time the loop started until a pass has run. No labels: no
	// certificate, person or device.
	CertStatusRecheckOldestAsked *prometheus.GaugeVec
	// CertStatusRecheckInterval is port49_cert_status_recheck_interval_seconds:
	// the interval the runner's pass loop asks at, which the stale alert
	// measures the age of the last complete pass against. No labels.
	CertStatusRecheckInterval *prometheus.GaugeVec
	// WorkloadRenewalLate is port49_workload_certificates_renewal_late_total:
	// each workload certificate seen with under a quarter of its validity
	// left, once per 24h per certificate on each broker replica (plan 8;
	// decision 40 ruling 9). No label: a certificate is a workload's identity.
	WorkloadRenewalLate prometheus.Counter
	// port49_certificates_issued_total{outcome}: POST /v1/certificate by
	// outcome: issued, refused, unavailable (the issuing CA not usable)
	// (plan 9b; spec §13 decision 43 ruling 22). No principal.
	CertificatesIssued *prometheus.CounterVec
	// SignIns is port49_sign_ins_total{outcome}.
	SignIns *prometheus.CounterVec
	// DirectoryEnrollmentStoreOK is port49_directory_enrollment_store_ok, a
	// vector with no labels so that it is absent until the broker's check first
	// gets an answer from the store (WithLabelValues().Set(1 or 0));
	// testutil.ToFloat64 reads it then.
	DirectoryEnrollmentStoreOK *prometheus.GaugeVec
	// port49_per_login_mfa_total{method,outcome}: per-login MFA requirements
	// and proofs (plan 9c; spec §13 decision 45 ruling 19). method is
	// hardware_key_touch, idp_mfa or none (a mint item with no proof);
	// outcome is required, proved, refused, reused or unavailable. No
	// principal and no device.
	PerLoginMFA *prometheus.CounterVec
	// port49_admin_touch_total: admin-level calls by outcome (required,
	// proved, refused, unavailable; spec §5.1.6, §5.7). No principal, no
	// device.
	AdminTouch *prometheus.CounterVec
	// port49_issue_touch_total{outcome,why}: the security key's touch a
	// certificate request carries, when require_hardware_key_touch is on (spec
	// §13 decision 77). outcome is proved, required, refused, unavailable or abandoned (the body never arrived: a missed touch, a cancelled login or a dropped connection; recorded as issue_touch_required when an OIDC sign-in names the person);
	// why is "none" except on refused, where it is one of IssueTouchWhys. No
	// person, source or device.
	IssueTouch *prometheus.CounterVec
	// port49_issuing_ca_cert_expiry_timestamp_seconds: the Unix time the
	// issuing CA in use expires; 0 when none is loaded. Where issuance is
	// configured, alert once it is at or before now, and within 90 days of it.
	IssuingCANotAfter prometheus.Gauge
	// port49_issuing_ca_configured: 1 on a broker whose
	// broker.identity.issuance is set, 0 otherwise, so the alert on the CA
	// gauge's 0 needs no hand-set scrape label.
	IssuingCAConfigured prometheus.Gauge
	// port49_directory_password_configured: 1 on a broker with a
	// directory_password verifier, 0 otherwise: the enrollment store gauge is
	// absent until the store first answers, and this says whether it should exist.
	DirectoryPasswordConfigured prometheus.Gauge
	// port49_directory_queries_total{server, outcome}: directory queries by
	// server (host:port) and outcome: ok, fault (the server's), error (the
	// query's answer), refused (the dial or bind was refused, no fault).
	DirectoryQueries *prometheus.CounterVec
	// port49_directory_server_up{server}: 1 while the server's breaker is
	// closed and its last login was not refused (decision 82).
	DirectoryServerUp *prometheus.GaugeVec
	// port49_directory_selected{server}: 1 for the server queries go to.
	DirectorySelected *prometheus.GaugeVec
	// port49_directory_site_crossings_total: selections that crossed sites,
	// consistency events (design §10). No labels.
	DirectorySiteCrossings prometheus.Counter
	// port49_directory_bind_holdoff_seconds: seconds left in the pool-wide
	// hold-off after a refused bind, 0 when clear. No labels.
	DirectoryBindHoldoff prometheus.GaugeFunc
	directoryBindHoldoff atomic.Pointer[func() float64]
	// port49_directory_walks_truncated_total: nested-group walks that ended
	// at max_depth or the node bound with groups unconfirmed, and so grant
	// none of them. No labels.
	DirectoryWalksTruncated prometheus.Counter
	// port49_directory_group_names_ambiguous: group names dropped from
	// matching because two groups share them, seen in the last hour. No
	// labels.
	DirectoryGroupNamesAmbiguous prometheus.GaugeFunc
	directoryGroupNamesAmbiguous atomic.Pointer[func() float64]
	// port49_directory_lookups_total{outcome}: directory resolutions by
	// outcome: fresh (a server answered), grace (the store's membership,
	// within directory.grace), unavailable (no server and no grace),
	// unmapped, ambiguous, collision (the directory's refusals).
	DirectoryLookups *prometheus.CounterVec
	// port49_directory_prewarm_principals: people and workloads together
	// that the last pre-warm pass verified and stored.
	DirectoryPrewarmPrincipals prometheus.Gauge
	// port49_directory_prewarm_last_success_timestamp_seconds: the Unix time
	// the last pre-warm pass finished, 0 before one has.
	DirectoryPrewarmLastSuccess prometheus.Gauge
	// port49_directory_refresh_last_complete_timestamp_seconds: the Unix
	// time of the last scheduled refresh that verified every principal, 0
	// before one has. No labels: no principal or device.
	DirectoryRefreshLastComplete *prometheus.GaugeVec
	// The directory pins' re-seal (spec decision 57), each a vector with no
	// labels, absent until a pass on a directory store of its own
	// completes: port49_directory_entries_under_previous_key, the pins that pass
	// left under encryption.previous (a write that met a newer pin
	// included); port49_directory_entries_unreadable, those that opened under
	// neither key; port49_directory_entries_reencrypt_last_complete_timestamp_seconds,
	// when it ended. A replica that hands over the keyspace keeps its last
	// values: read them on the holder. No principal.
	DirectoryPinsSealedPrevious, DirectoryPinsUnopenable, DirectoryPinsResealLastComplete *prometheus.GaugeVec
	// port49_oidc_keys_last_success_timestamp_seconds{issuer}: the Unix
	// time the keys held were fetched: 0 from the key set's creation until
	// a fetch or a restore, and after a restore the kept set's fetched_at,
	// so a restart during an outage keeps the alert firing (plan 7h,
	// pre-flight I-4). Alert on time() - it > jwks_max_age / 2 or absent(it),
	// with a for: of a few minutes to pass a start's first fetch. A k8s
	// verifier's issuer is one too (plan 10).
	OIDCKeysLastSuccess *prometheus.GaugeVec
	// port49_oidc_keys_fetch_failures_total{issuer}: discovery or JWKS
	// fetches that failed (plan 10: a k8s verifier's issuer too).
	OIDCKeysFetchFailures *prometheus.CounterVec
	// port49_oidc_tokens_total{issuer, outcome}: OIDC bearer tokens by the
	// configured issuer ("unknown" for any other) and outcome: accepted,
	// invalid, expired, unavailable, unmapped, logged_out (plan 7h; plan 10:
	// a k8s verifier's issuer too).
	OIDCTokens *prometheus.CounterVec
	// port49_oidc_logouts_total{outcome}: back-channel logouts: applied,
	// nothing (a valid logout that reached no context or token), replayed,
	// invalid, unavailable (the provider's keys), store_error, partial
	// (plan 7h).
	OIDCLogouts *prometheus.CounterVec
	// port49_policy_reloads_total{outcome}: attempts to put a changed policy
	// file in force (plan 4b) — "applied", "unchanged" (a SIGHUP with nothing
	// new), or "refused" (the file does not load; the policy in force keeps
	// serving). The watch counts a refused file once per distinct content,
	// however many times it reads it; each SIGHUP is an attempt of its own.
	PolicyReloads *prometheus.CounterVec
	// port49_policy_file_refused: 1 while the file on disk is one port49d
	// refused, or one that has changed at every read for six reads running
	// and so never loads, so the policy serving is not the one in the file;
	// 0 once a file loads or the file is put back. It is the alert: an edit
	// someone believes is live, and is not.
	PolicyFileRefused prometheus.Gauge
	// port49_key_secret_files_changed: the key versions whose held file:
	// secret has been rewritten in place or can no longer be read (spec §12,
	// decision 54 ruling 11). The held secret stays in force.
	KeySecretFilesChanged prometheus.Gauge
	// port49_policy_role_sets_restricted: how many compositions of a
	// subject on a projected platform get the fail-closed reply under the
	// policy in force now (projection_refused and projection_overflow,
	// spec §12), re-read at start, after every swap and after every
	// grant-expiry pass. Nonzero is the alert: those users are denied all
	// but the allows, with only per-session projection_fail_closed records
	// to show for it. No labels: no device or subject is named in a metric.
	// SetPolicyFailClosed writes it.
	PolicyFailClosed prometheus.Gauge
	failClosed       atomic.Int64
	// port49_policy_no_admin: 1 while the policy in force gives no subject of people the revoke_others
	// right, so nobody can end another person's access (spec §12; decision 86). The daemons serve such a
	// policy; the gauge is the notice. No labels: no person is named in a metric. SetPolicyAdmins writes it.
	PolicyNoAdmin prometheus.Gauge
	admins        atomic.Int64
	// port49_policy_refresh_pending: 1 from a policy swap or a grant's
	// expiry until the settle pass 30s after it completes, and while a pass
	// the store stopped, or that left a context still changing, is owed a
	// retry. While it is 1 a live login context may still hold a policy no
	// longer in force — a withdrawn or expired grant included. It is the alert
	// beside port49_policy_file_refused: an edit that loaded, and has not yet
	// reached every live session.
	PolicyRefreshPending prometheus.Gauge
	// port49_policy_matches_upkeep_broker: 1 while this broker serves the
	// bundle the runner serves, or this port49d the bundle the runner last
	// judged (plan 7e, Ruling 8; pre-flight I3; re-check R5). 0 on a broker
	// is a replica whose policy file differs: its tokens and the contexts
	// they make carry another policy until it reloads. 0 on a port49d past
	// the runner's settle pass is a policy file that differs from the
	// brokers', for admission, quarantine and redaction. It starts at 1:
	// nothing is known to differ until a read says so.
	PolicyBundleMatchesRunner prometheus.Gauge
	// port49_broker_minting_paused: 1 while this port49-broker waits to
	// mark meta/judged in doubt for a swap, minting nothing under the
	// swapped bundle meanwhile (Task 15a re-review 1, I-2; re-review 3,
	// I-4), and from its start until it has seen a takeover done for the
	// bundle it serves (decision 36, the mint gate at a start). A swap
	// holds it for a store round trip, a first start for hold_ttl/3 and
	// the takeover; 1 for longer than a minute is a store that does not
	// answer, or refuses, the broker's mark, or no runner that judges this
	// replica's bundle. Readiness never shows it (design §12): it is an
	// alarm.
	BrokerMintGateClosed prometheus.Gauge
	// port49_broker_logouts_queue_full_total: logouts from another region
	// that found the runner's queue full; each owes a pass over the whole
	// logout set.
	BrokerLogoutsQueueFull prometheus.Counter
	// port49_redemption_restore_unjudged: 1 while this port49d refuses every
	// token redemption store_unavailable because its last read of
	// meta/witness failed (or none has answered in this run), so it cannot
	// tell whether its store was restored; 0 otherwise.
	RedemptionRestoreUnjudged prometheus.Gauge
	// port49_redemption_restored_refused_total: token redemptions refused
	// token_spent because the token's store revision is at or below this
	// port49d's restore floor.
	RedemptionRestoredRefused prometheus.Counter
	// port49_token_minted_ahead_total: token lookups that found a token whose
	// minted_at is more than a second ahead of this port49d's clock, so the
	// minting broker's clock runs ahead of this host's. Expiry on etcd is the
	// record's, read against this clock (design §12), so a skewed pair
	// shortens or lengthens every token by the skew.
	TokenMintedAhead prometheus.Counter
	// port49_store_restore_detected_timestamp_seconds: the Unix time this
	// port49d last found its session store restored, 0 if never. The process
	// holds the time; each run's registry is set again at begin.
	StoreRestoreDetected prometheus.Gauge
	// port49_inventory_reloads_total{outcome}: attempts to put a changed
	// inventory_file in force (plan 6a) — "applied", "unchanged" (the same
	// devices, respelled), or "refused" (it could not be read behind the
	// fence, did not parse, repeated a name or an address, was empty,
	// admitted no device, or took more than max_removed_percent out of
	// service; the bundle in force keeps serving). The watch counts a refused
	// file once per distinct content.
	InventoryReloads *prometheus.CounterVec
	// port49_inventory_file_refused: 1 while inventory_file on disk is one
	// port49d refused, or one that has changed at every read for six reads
	// running; 0 once a file loads or the file in force is put back.
	InventoryFileRefused prometheus.Gauge
	// port49_inventory_held_addresses_claimed: how many addresses a refused inventory gives to another device than the one in force,
	// where port49d refused it for its changed keys, transports and addresses (spec §10, decision 66).
	HeldAddressesClaimed prometheus.Gauge
	// port49_connection_changes_unconfirmed: how many devices got another shared key, transport or address at a start or by an undo, over the
	// limit and allowed by nobody yet (spec §10, decision 65).
	UnconfirmedConnectionChanges prometheus.Gauge
	// port49_start_took_refused_file: 1 where this start had to take a policy or inventory file that port49d had refused,
	// since its copy of the one before can't be used (spec §10, decision 65).
	StartTookRefusedFile prometheus.Gauge
	// port49_start_took_unchecked_inventory: 1 where this start took an inventory from the service after a run whose own can't be
	// told or used, so nothing compared the two (spec §10, decision 68).
	StartTookUncheckedInventory prometheus.Gauge
	// port49_inventory_snapshot_age_seconds: how long since the inventory
	// snapshot in force was last confirmed or loaded (spec §10) — inventory_file
	// read and found in force, or the service confirming its document; a start
	// from a copy counts from its published_at. NaN while a cold start has no
	// snapshot yet, which a comparison never matches, so the staleness alert is
	// `port49_inventory_snapshot_age_seconds > N or
	// port49_inventory_snapshot_age_seconds != port49_inventory_snapshot_age_seconds`
	// (NaN is the one value not equal to itself). Staleness is an alarm, never
	// a fail-closed: the snapshot never expires.
	InventorySnapshotAge prometheus.GaugeFunc
	// port49_inventory_changes_total{kind}: security-relevant changes a bundle
	// swap made (spec §10) — "address_added" (an address on a device already
	// in inventory, which a mint hands to an SSH client), "address_moved"
	// (an address that left one device and landed on another in one swap;
	// decision 61), "address_reused" (a new device at an address that another
	// one had in the last 30 days; decision 67), "scope_joined" and
	// "scope_left" (a scope with security_log: true, or a join of one that
	// gives access; a new or removed device's are not counted), "key_ref_changed" (a
	// device moved onto another key), "transport_changed" (a device moved
	// between tcp and tls), "platform_changed" (a device moved to another
	// platform, which can lift a platform-keyed deny; decision 56 ruling 6),
	// "admission_changed" (a device already
	// in inventory newly admitted) and "device_added" (a device added and
	// admitted). Each is an inventory_change record naming the device; the
	// label is the kind only.
	InventoryChanges *prometheus.CounterVec
	// port49_inventory_bundle_sequence: the inventory service's sequence of
	// the document in force; 0 with inventory_file.
	InventoryBundleSequence prometheus.Gauge
	// port49_inventory_persist_failed: 1 while the document in force could
	// not be written to inventory.service.state_dir, so a restart with the
	// service down would start from an older copy, or none.
	InventoryPersistFailed prometheus.Gauge
	// port49_inventory_bundle_refused: 1 while a document port49d was given
	// — a copy at cold start, or one the service sent — did not open or was
	// refused; the bundle in force keeps serving. The first document from the
	// service applied or confirmed in force clears it.
	InventoryBundleRefused prometheus.Gauge
	// port49_inventory_policy_mismatch: 1 while the inventory service built
	// the document in force against a policy other than the one in force.
	// The service's policy is never applied: its inventory is loaded against
	// port49d's own (spec §13, decision 29). A rollout holds it briefly.
	InventoryPolicyMismatch prometheus.Gauge
	// port49_inventory_mirror_unreadable: 1 when the start could not read
	// inventory.service.mirror_dir's copy — it did not answer within the
	// deadline, or the read failed — as against a copy it read and refused
	// (port49_inventory_bundle_refused). Only a start reads the mirror, so it
	// holds until the next start.
	InventoryMirrorUnreadable prometheus.Gauge
	// port49_inventory_fetches_total{outcome}: each time port49d asked the
	// inventory service — "unchanged" (the service confirmed the document in
	// force), "refused" (it confirmed a document port49d refused, which
	// port49_inventory_bundle_refused alarms), "received" (a document that
	// opened under the verify keys), "invalid" (a document that did not) and
	// "failed" (the service did not answer).
	InventoryFetches *prometheus.CounterVec
	inventoryAge     atomic.Pointer[func() float64]
	logAge           atomic.Pointer[func() float64]
	keys             atomic.Pointer[keyWatch]
	singleDevice     atomic.Pointer[map[string]bool]
	// keyMu holds a key validation's label choice and its increment together
	// (read), apart from a new set's store and its series delete (write): a
	// count that read the old set must land before the delete, or it recreates
	// the series the delete took out.
	keyMu sync.RWMutex
	// afterKeyLabels is a test hook, run between the label choice and the
	// increment.
	afterKeyLabels func()
}

// What the key series carry in place of a key_ref only one device holds, and
// in place of the version: a label that named the key would name the device
// (no device identity in metric labels). admission.ReservedKeyRef is the same
// name, so no real key collides with it.
const (
	SingleDeviceKeyRef = admission.ReservedKeyRef
	AnyVersion         = "any"
)

// SetSingleDeviceKeyRefs sets which key_refs exactly one device holds; the
// key series report those under SingleDeviceKeyRef and AnyVersion. A counter
// series already created under such a key_ref named it while two devices held
// it, so each is deleted once the set is stored (new increments use KeyLabels).
func (m *Metrics) SetSingleDeviceKeyRefs(refs map[string]bool) {
	m.keyMu.Lock()
	defer m.keyMu.Unlock()
	m.singleDevice.Store(&refs)
	for r := range refs {
		m.KeyValidations.DeletePartialMatch(prometheus.Labels{"key_ref": r})
	}
}

// CountKeyValidation counts one outcome for ref at version under KeyLabels'
// labels. The label choice and the increment are one step against a new set.
func (m *Metrics) CountKeyValidation(ref string, version int, outcome string) {
	m.keyMu.RLock()
	defer m.keyMu.RUnlock()
	k, v := m.KeyLabels(ref, version)
	if m.afterKeyLabels != nil {
		m.afterKeyLabels()
	}
	m.KeyValidations.WithLabelValues(k, v, outcome).Inc()
}

// KeyLabels is the key_ref and version labels for ref at version: the pair
// itself, or (SingleDeviceKeyRef, AnyVersion) when one device holds ref.
func (m *Metrics) KeyLabels(ref string, version int) (keyRef, ver string) {
	if s := m.singleDevice.Load(); s != nil && (*s)[ref] {
		return SingleDeviceKeyRef, AnyVersion
	}
	return ref, strconv.Itoa(version)
}

// KeySample is one key version at a scrape: how many devices' latest
// validated connection used it, and when it retires (zero: never).
type KeySample struct {
	KeyRef   string
	Version  int
	Devices  int
	RetireAt time.Time
}

type keyWatch struct {
	sample func() []KeySample
	now    func() time.Time
}

// keyCollector reports port49_key_version_devices{key_ref,version} and
// port49_key_retirement_seconds{key_ref,version} at each scrape (spec §10:
// "alarm severity escalates as retire_after approaches while devices still
// present the version"). Labels are the key_ref and the version only; the
// devices are named by `port49 keys status`.
type keyCollector struct {
	m                *Metrics
	devices, retires *prometheus.Desc
}

func (k keyCollector) Describe(ch chan<- *prometheus.Desc) { ch <- k.devices; ch <- k.retires }

func (k keyCollector) Collect(ch chan<- prometheus.Metric) {
	w := k.m.keys.Load()
	if w == nil {
		return
	}
	now := w.now()
	// The single-device versions are one series: the devices on those that
	// retire, and the soonest retirement among those a device presents.
	var single, soonest *time.Time
	var singleDevices int
	set := k.m.singleDevice.Load() // once: one scrape sees one set
	for _, s := range w.sample() {
		if set != nil && (*set)[s.KeyRef] {
			if s.RetireAt.IsZero() {
				continue
			}
			single = &s.RetireAt
			singleDevices += s.Devices
			if s.Devices > 0 && (soonest == nil || s.RetireAt.Before(*soonest)) {
				soonest = &s.RetireAt
			}
			continue
		}
		v := strconv.Itoa(s.Version)
		ch <- prometheus.MustNewConstMetric(k.devices, prometheus.GaugeValue, float64(s.Devices), s.KeyRef, v)
		if !s.RetireAt.IsZero() {
			ch <- prometheus.MustNewConstMetric(k.retires, prometheus.GaugeValue, s.RetireAt.Sub(now).Seconds(), s.KeyRef, v)
		}
	}
	if single != nil {
		ch <- prometheus.MustNewConstMetric(k.devices, prometheus.GaugeValue, float64(singleDevices), SingleDeviceKeyRef, AnyVersion)
	}
	if soonest != nil {
		ch <- prometheus.MustNewConstMetric(k.retires, prometheus.GaugeValue, soonest.Sub(now).Seconds(), SingleDeviceKeyRef, AnyVersion)
	}
}

// WatchKeys sets what the key series report at each scrape.
func (m *Metrics) WatchKeys(sample func() []KeySample, now func() time.Time) {
	m.keys.Store(&keyWatch{sample: sample, now: now})
}

// SetPolicyFailClosed sets port49_policy_role_sets_restricted to n and
// returns the count it held before.
func (m *Metrics) SetPolicyFailClosed(n int) (before int) {
	before = int(m.failClosed.Swap(int64(n)))
	m.PolicyFailClosed.Set(float64(n))
	return before
}

// SetPolicyAdmins records how many admins the policy in force has (policy.AdminState, as a number),
// sets port49_policy_no_admin to 1 for none, and returns the state it held before, so a line is said when
// the state changes and not at each reload.
func (m *Metrics) SetPolicyAdmins(state int, none bool) (before int) {
	before = int(m.admins.Swap(int64(state)))
	if none {
		m.PolicyNoAdmin.Set(1)
	} else {
		m.PolicyNoAdmin.Set(0)
	}
	return before
}

// WatchInventoryAge sets what port49_inventory_snapshot_age_seconds reports.
func (m *Metrics) WatchInventoryAge(age func() float64) { m.inventoryAge.Store(&age) }

// WatchDecisionLog gives port49_decision_log_oldest_unwritten_seconds its source: the age in seconds of the oldest
// record the decision log has not yet written.
func (m *Metrics) WatchDecisionLog(age func() float64) { m.logAge.Store(&age) }

// CountQuarantined sets what port49_devices_quarantined reports at each scrape.
func (m *Metrics) CountQuarantined(count func() int) { m.quarantined.Store(&count) }

// SetDirectoryBindHoldoff sets what port49_directory_bind_holdoff_seconds reports.
func (m *Metrics) SetDirectoryBindHoldoff(remaining func() float64) {
	m.directoryBindHoldoff.Store(&remaining)
}

// SetDirectoryGroupNamesAmbiguous sets what port49_directory_group_names_ambiguous reports.
func (m *Metrics) SetDirectoryGroupNamesAmbiguous(count func() float64) {
	m.directoryGroupNamesAmbiguous.Store(&count)
}

// CountAdmissionRefused sets what port49_devices_admission_refused reports.
func (m *Metrics) CountAdmissionRefused(count func() int) { m.admissionRefused.Store(&count) }

// CountGenericPlatform sets what port49_devices_generic_platform reports.
func (m *Metrics) CountGenericPlatform(count func() int) { m.genericPlatform.Store(&count) }

// WatchTLSLifetime sets what the two certificate lifetime gauges report.
func (m *Metrics) WatchTLSLifetime(device func() (float64, bool), server func() float64) {
	m.tlsDeviceLife.Store(&device)
	m.tlsServerLife.Store(&server)
}

// CountDevicesByTransport sets what port49_devices_by_transport reports.
func (m *Metrics) CountDevicesByTransport(count func() map[string]int) {
	m.devicesTransport.Store(&count)
}

func New(reg prometheus.Registerer) *Metrics {
	m := &Metrics{
		Requests: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "port49_requests_total",
			Help: "TACACS+ exchanges handled, by exchange type and outcome."}, []string{"exchange", "outcome"}),
		Latency: prometheus.NewHistogramVec(prometheus.HistogramOpts{Name: "port49_request_seconds",
			Help: "Seconds port49d took to handle an exchange, by exchange type.", Buckets: []float64{.0005, .001, .0025, .005, .01, .025, .05, .1, .25, .5, 1}}, []string{"exchange"}),
		Decisions: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "port49_decisions_total",
			Help: "Decision log records, by event, verdict and reason. The values are the ones the log uses."}, []string{"event", "verdict", "reason"}),
		Unvalidated: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "port49_unvalidated_packets_total",
			Help: "Packets that fit no accepted TACACS+ key, by diagnosis."}, []string{"diagnosis"}),
		KeyValidations: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "port49_key_validations_total",
			Help: "Results of checking a connection against a TACACS+ key, by key_ref, version and outcome."}, []string{"key_ref", "version", "outcome"}),
		Connections: prometheus.NewGaugeVec(prometheus.GaugeOpts{Name: "port49_connections",
			Help: "TACACS+ connections from devices in the inventory, by state: the ones that count against limits.max_connections."}, []string{"state"}),
		ConnectionsUnlisted: prometheus.NewGauge(prometheus.GaugeOpts{Name: "port49_connections_unlisted",
			Help: "TACACS+ connections open now from addresses the inventory does not name. They have a pool of their own and are not in port49_connections."}),
		ConnectionEvents: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "port49_connection_events_total",
			Help: "Connection lifecycle events by kind."}, []string{"event"}),
		ConnectionsMax: prometheus.NewGauge(prometheus.GaugeOpts{Name: "port49_connections_max",
			Help: "The most TACACS+ connections from devices in the inventory that port49d keeps open at once, across both listeners (limits.max_connections). Connections from other addresses have a pool of their own beside it."}),
		ListenerRefusals: connlimit.NewRefusals(),
		ConnectionsShed: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "port49_connections_shed_total",
			Help: "TACACS+ connections port49d closed as they arrived because it already had limits.max_connections open. The reason is global_cap."}, []string{"reason"}),
		TLSHandshakes: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "port49_tls_handshakes_total",
			Help: "TLS handshakes on the TACACS+ over TLS (RFC 9887) listener, by outcome."}, []string{"outcome"}),
		AuthFailures: prometheus.NewCounter(prometheus.CounterOpts{Name: "port49_authentication_failures_total",
			Help: "Failed authentications from devices port49d accepts."}),
		SpoolDepth: prometheus.NewGauge(prometheus.GaugeOpts{Name: "port49_accounting_spool_depth",
			Help: "Accounting records saved to disk and waiting to be written to the decision log."}),
		SpoolDrops: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "port49_accounting_spool_drops_total",
			Help: "Accounting records that did not reach the decision log, by stage. offer_refused: the device was told so " +
				"and may send the record again. drain_unparseable: the record is lost. drain_set_aside: the decision log could " +
				"not encode the record. A file beside the spool, ending in .unencodable, has a line for it, often only its " +
				"length and SHA-256."}, []string{"stage"}),
		SpoolQuarantines: prometheus.NewCounter(prometheus.CounterOpts{Name: "port49_accounting_spool_quarantines_total",
			Help: "Accounting spool files port49d could not read and renamed, so that you can look at them. The records are still in the file."}),
		SpoolSyncSeconds: prometheus.NewHistogram(prometheus.HistogramOpts{Name: "port49_accounting_spool_sync_seconds",
			Help:    "Seconds it took to flush one batch of accounting records to disk. The device's answer to every record in the batch waits for it.",
			Buckets: []float64{0.001, 0.002, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1}}),
		StoreOps: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "port49_store_operations_total",
			Help: "Store operations, by operation and outcome."}, []string{"op", "outcome"}),
		StoreCalls: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "port49_store_calls_total",
			Help: "Calls to the store, by component, kind of request (pool) and outcome. circuit_open and saturated are calls port49 did not send."}, []string{"component", "pool", "outcome"}),
		StoreCallSeconds: prometheus.NewHistogramVec(prometheus.HistogramOpts{Name: "port49_store_call_seconds",
			Help:    "Seconds a call to the store took, by component and kind of request (pool).",
			Buckets: []float64{.001, .0025, .005, .01, .025, .05, .1, .25, .5, 1, 2.5, 5, 10, 30}}, []string{"component", "pool"}),
		StoreCircuitOpen: prometheus.NewGaugeVec(prometheus.GaugeOpts{Name: "port49_store_circuit_open",
			Help: "1 while port49 has stopped sending this kind of request (pool) to the store because it kept failing. Those calls fail at once until a test call succeeds."}, []string{"component", "pool"}),
		// A decision record the sink refused is a record that does not exist:
		// the device was still answered, so without this counter the log is
		// silently short and nothing says so (design §11). It counts refused
		// writes, not lost records: the accounting spool keeps a refused
		// record and writes it again once a second, each attempt counted, so
		// a climb with spool depth steady or rising is records held, not
		// records lost (acct.sinkRetryInterval).
		DecisionLogWriteFailures: prometheus.NewCounter(prometheus.CounterOpts{Name: "port49_decision_log_write_failures_total",
			Help: "Writes to the decision log that returned an error, and records that were dropped because the queue was full. A record that is only waiting for a slow reader is not counted: see port49_decision_log_oldest_unwritten_seconds. An accounting record is written again until it succeeds, and each failed try counts."}),
		CryptOpenFailures: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "port49_crypt_open_failures_total",
			Help: "Stored records that would not decrypt, by record kind."}, []string{"record"}),
		IndexRecordsUndecodable: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "port49_store_index_records_undecodable_total",
			Help: "Times port49 met a damaged index record in etcd and skipped it, used it without its contents, wrote over it or deleted it. The process log names the record."}),
		StoreMemberSuspect: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "port49_store_member_suspect_total",
			Help: "Times port49 stopped using one etcd member for a while because a call to it timed out. It climbs while a member is paused or unreachable."}),
		StoreFastFail: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "port49_store_fast_fail_total",
			Help: "Store calls that failed within 20 ms, by reason: no_leader, leader_changed, no_connection or other. A call sent to two etcd members at once can count twice. A call port49 did not send is in port49_store_calls_total, outcome circuit_open or saturated."}, []string{"reason"}),
		StoreKeyspaceHeld: prometheus.NewGaugeVec(prometheus.GaugeOpts{Name: "port49_store_upkeep_held",
			Help: "1 on the broker that runs the store's upkeep, 0 on the other brokers. Absent with the memory store, which needs no upkeep."}, nil),
		StoreFeedUp: prometheus.NewGaugeVec(prometheus.GaugeOpts{Name: "port49_store_feed_up",
			Help: "1 while this process is receiving changes from the store, by what it watches (feed): contexts, revocations, directory_entries or logouts."}, []string{"feed"}),
		StoreFeedLegsColocated: prometheus.NewGaugeVec(prometheus.GaugeOpts{Name: "port49_store_feed_legs_colocated",
			Help: "1 while both connections that watch the store for one feed are on the same etcd member. If that member stops answering, changes stop arriving until port49 moves one of them."}, []string{"feed"}),
		StoreFeedRescans: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "port49_store_feed_rescans_total",
			Help: "Times port49 read all of a feed's records again because etcd had already discarded (compacted) the changes it missed, by feed."}, []string{"feed"}),
		StoreFenceTimeouts: prometheus.NewCounter(prometheus.CounterOpts{Name: "port49_store_fence_timeouts_total",
			Help: "Session reads and store health checks that failed because the latest changes had not arrived from the store in time. If it climbs while etcd answers, the contexts feed is lagging."}),
		StoreHealthChecks: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "port49_store_health_checks_total",
			Help: "port49d's store health checks, by outcome (pass, fail)."}, []string{"outcome"}),
		StoreHealthFailures: prometheus.NewGauge(prometheus.GaugeOpts{Name: "port49_store_health_failures",
			Help: "port49d's failed store health checks in a row. When it reaches the session store's etcd.health.close_after, port49d closes every listener, so devices use their local login."}),
		StoreWritable: prometheus.NewGauge(prometheus.GaugeOpts{Name: "port49_store_writable",
			Help: "1 while the session store takes port49d's writes and answers the reads every token login makes, as far as port49d knows. 0 when etcd answers port49d's checks and refuses or does not finish those: it is full, reports corruption, port49d's role may not write or may not read what a login needs, or writes hang. port49d then closes every listener, so devices use their local login. It stays 0 until the listeners open again."}),
		StoreGrantsMissing: prometheus.NewGauge(prometheus.GaugeOpts{Name: "port49_store_grants_missing",
			Help: "How many reads port49d's etcd role is refused that do not close its listeners: ip/, is/, ic/ and b/ in the session store, checked every 10 seconds. 0 when the role has them all. While above 0, logins work, but a login repeated with the same token gets ERROR, which fails every login after the first of a job on a certificate, and commands fail in sessions whose policy port49d has not loaded yet. port49d will not start again until it is fixed. Its stderr names the etcdctl command that fixes it."}),
		ContextCacheLookups: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "port49_context_cache_lookups_total",
			Help: "Reads of port49d's in-memory copies of login contexts, by outcome: hit, miss or stale. stale is a copy used past its time limit because the store failed."},
			[]string{"outcome"}),
		ContextCacheEntries: prometheus.NewGauge(prometheus.GaugeOpts{Name: "port49_context_cache_entries",
			Help: "Login contexts port49d holds a copy of in memory."}),
		LedgerPending: prometheus.NewGauge(prometheus.GaugeOpts{Name: "port49_session_changes_unsaved",
			Help: "Sessions missing from the ledger, the saved list of session versions port49 uses to reject an old copy of a session put back into the store. If it stays above 0 for a minute, a restarted port49 could accept an old copy."}),
		LedgerBehind: prometheus.NewGauge(prometheus.GaugeOpts{Name: "port49_session_changes_behind",
			Help: "1 while the broker that keeps the ledger (the saved list of session versions) is not receiving session changes from the store. The ledger then misses logins made elsewhere, even if port49_session_changes_unsaved is 0."}),
		CryptStoreKeyUnknown: prometheus.NewGauge(prometheus.GaugeOpts{Name: "port49_crypt_store_key_unknown",
			Help: "1 while the store's current encryption key is one this process does not hold, so it refuses sessions saved under that key. Also 1 when it could not read which key that is, and, until a restart, on a broker that replaced the store's key record with its own keys. If the store does not answer, the value stays as it was."}),
		StoreCertExpiry: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: "port49_store_client_cert_expiry_timestamp_seconds",
			Help: "When each component's etcd client certificate expires, in Unix seconds."}, []string{"component"}),
		StoreMemberCertExpiry: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: "port49_store_member_cert_expiry_timestamp_seconds",
			Help: "When the certificate each etcd member showed this process expires, in Unix seconds, as of this process's last look, which is each hour. member is the member's place in etcd.endpoints, counting from 1. Renewing it shows here within an hour."}, []string{"component", "member"}),
		StoreCACertExpiry: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: "port49_store_ca_cert_expiry_timestamp_seconds",
			Help: "When the first CA certificate to expire above etcd's members' certificates expires, in Unix seconds: the certificates this process checked them against, as of this process's last look, which is each hour. The CA that this process trusts is read at its start, so a changed CA file takes a restart."}, []string{"component"}),
		BrokerTLSCertExpiry: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: "port49_broker_server_cert_expiry_timestamp_seconds",
			Help: "When the broker's own HTTPS certificate (broker.tls_cert_file) expires, in Unix seconds: the one in use now. A renewed file shows here within two minutes. Absent where no broker runs."}, nil),
		ChangedFileNotInUse: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: "port49_changed_file_not_in_use",
			Help: "1 while a password or certificate file was changed and port49 doesn't use the new one; it goes on with the old one, and the log says why. The file label says which: broker_https, store_client, directory_store_client or directory_login."}, []string{"file"}),
		TrustedCAExpiry: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: "port49_trusted_ca_expiry_timestamp_seconds",
			Help: "When the first CA that port49 checks certificates against expires, in Unix seconds, for the people's, the scripts' or the TLS devices' certificates (trusted_for: people, scripts, tls_devices). A kind that isn't set up has no series."}, []string{"trusted_for"}),
		DirectoryClientCertExpiry: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: "port49_directory_client_cert_expiry_timestamp_seconds",
			Help: "When the client certificate that the broker binds to the directory with (external bind) expires, in Unix seconds: the one in use now. Absent for another kind of bind."}, nil),
		StoreDirectoryReachable: prometheus.NewGaugeVec(prometheus.GaugeOpts{Name: "port49_store_directory_reachable",
			Help: "1 while the directory store answers this process. Absent with the memory store."}, nil),
		StoreDirectoryConfirmed: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: "port49_store_directory_confirmed_timestamp_seconds",
			Help: "The Unix time this process last confirmed that its copy of the directory store is current. 0 before the first time. Absent with the memory store."}, nil),
		StoreLogoutsPending: prometheus.NewGauge(prometheus.GaugeOpts{Name: "port49_store_logouts_pending",
			Help: "Logouts sent by the identity provider that this region accepted while the directory store did not answer, and has not yet passed on to it."}),
		Attributions: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "port49_accounting_attributions_total",
			Help: "Accounting records accepted, by whose session each one belongs to (attribution). foreign is a session port49 never saw start, on a device where it did see other sessions of the same user start."}, []string{"attribution"}),
		BrokerItemErrors: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "port49_broker_item_errors_total",
			Help: "Token requests for one device that the broker could not decide, by API error code."}, []string{"error"}),
		BrokerIdempotency: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "port49_broker_idempotency_refusals_total",
			Help: "Token requests refused because of their Idempotency-Key header, by outcome: conflict (the key was used for another request), in_progress (the first request is still running) or store_error."}, []string{"outcome"}),
		BrokerHandshakeFailures: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "port49_broker_tls_handshake_failures_total",
			Help: "TLS handshakes the broker's listener did not complete, by reason."}, []string{"reason"}),
		BrokerConnectionEvents: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "port49_broker_connection_events_total",
			Help: "Connections the broker refused or closed, by event."}, []string{"event"}),
		BrokerConnections: prometheus.NewGaugeVec(prometheus.GaugeOpts{Name: "port49_broker_connections",
			Help: "Connections open to the broker now, by state: pending (the broker does not yet know who it is) or held (it does)."}, []string{"state"}),
		BlobCache: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "port49_blob_cache_lookups_total",
			Help: "Lookups in port49d's in-memory copies of compiled policy, by outcome. A miss costs one read of the store."}, []string{"outcome"}),
		ContextRefreshes: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "port49_context_refreshes_total",
			Help: "Open sessions (login contexts) port49 checked against a changed policy, by outcome."}, []string{"outcome"}),
		ContextsReindexed: prometheus.NewCounter(prometheus.CounterOpts{Name: "port49_contexts_reindexed_total",
			Help: "Open sessions whose entry in the store's index was missing. port49 adds the entry again, or ends the session if it cannot read it. Any increase means something deleted or changed records in the store."}),
		ContextsReindexFailures: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "port49_contexts_reindex_failures_total",
			Help: "Open sessions with a missing index entry that port49 could neither repair nor end. It tries again on the next pass, and the process log names the device and username."}),
		SessionRefreshes: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "port49_session_refreshes_total",
			Help: "Session refreshes (port49 refresh), by outcome. One count for each login context: extended, revoked, " +
				"past_grace, not_judged, per_login_mfa_required or per_login_mfa_unavailable. One count for the whole " +
				"refresh: refused, store_error or too_soon."}, []string{"outcome"}),
		TokensSuperseded: prometheus.NewCounter(prometheus.CounterOpts{Name: "port49_tokens_superseded_total",
			Help: "Unused tokens deleted because the policy, or the groups the directory gives the person, no longer allow them, counted once per device and username. The person runs port49 token again. No session ends."}),
		EndWarnings: prometheus.NewCounter(prometheus.CounterOpts{Name: "port49_end_warnings_total",
			Help: "Permitted replies that carried the warning that the session is about to end (session.end_warning)."}),
		Revocations: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "port49_revocations_total",
			Help: "Revocations, by what was revoked and outcome: principal (a person or workload), certificate, self (someone's own sessions) or key (one username on one device)."}, []string{"by", "outcome"}),
		RevocationsInForce: prometheus.NewGaugeVec(prometheus.GaugeOpts{Name: "port49_revocations_in_force",
			Help: "Revocations in force now, by what was revoked: principal, certificate, or unknown (a revocation of a kind this port49 does not know: it locks nobody out)."}, []string{"by"}),
		RevocationsFileFailed: prometheus.NewGauge(prometheus.GaugeOpts{Name: "port49_revocations_file_failed",
			Help: "1 while the broker cannot write broker.revocations_file. A restart now would forget a revocation."}),
		CertStatusChecks: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "port49_cert_status_checks_total",
			Help: "Checks of whether a certificate is revoked, by component, the source that answered (crl, ocsp or none) and result."}, []string{"component", "source", "result"}),
		CRLLoads: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "port49_crl_loads_total",
			Help: "Loads of a certificate revocation list (CRL), by component, list and outcome: loaded, unchanged, failed (could not be fetched) or refused."}, []string{"component", "crl", "outcome"}),
		CRLNextUpdate: prometheus.NewGaugeVec(prometheus.GaugeOpts{Name: "port49_crl_next_update_timestamp_seconds",
			Help: "The next-update time, in Unix seconds, of the certificate revocation list (CRL) in use. Past it, the list is out of date."}, []string{"component", "crl"}),
		CertStatusUnavailable: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "port49_cert_status_unavailable_total",
			Help: "Checks that could not tell whether a certificate is revoked, by component."}, []string{"component"}),
		CertStatusRecheckOldestAsked: prometheus.NewGaugeVec(prometheus.GaugeOpts{Name: "port49_cert_status_recheck_oldest_asked_timestamp_seconds",
			Help: "The oldest Unix time any certificate in use was asked about at the CA's OCSP responder, whether or not the responder answered. " +
				"It ages only when the re-check stops asking. Absent where no OCSP responder is configured or this broker does not run the store's upkeep."}, nil),
		CertStatusRecheckInterval: prometheus.NewGaugeVec(prometheus.GaugeOpts{Name: "port49_cert_status_recheck_interval_seconds",
			Help: "How often the runner asks the CA's OCSP responder again about each certificate in use, in seconds: broker.certificate_status.refresh_interval. " +
				"Absent where no OCSP responder is configured or this broker does not run the store's upkeep."}, nil),
		WorkloadRenewalLate: prometheus.NewCounter(prometheus.CounterOpts{Name: "port49_workload_certificates_renewal_late_total",
			Help: "Workload certificates used with less than a quarter of their life left, so their renewal is late. " +
				"This broker counts each certificate once in 24h. Alert on any increase."}),
		CertificatesIssued: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "port49_certificates_issued_total",
			Help: "Sign-ins exchanged for a port49-issued certificate, by outcome: issued, refused, unavailable."},
			[]string{"outcome"}),
		SignIns: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "port49_sign_ins_total",
			Help: "Directory-password sign-ins by outcome: issued, refused, throttled, enrollment_started, " +
				"enrolled, enrollment_closed, enrollment_store_lost, directory_unavailable or store_unavailable. " +
				"Alert on a rise of throttled, on any enrollment_store_lost, and on enrolled when you are not enrolling people."},
			[]string{"outcome"}),
		DirectoryEnrollmentStoreOK: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: "port49_directory_enrollment_store_ok",
			Help: "1 while the store that holds second-factor enrollments is in use. 0 when it is lost or not yet " +
				"set up, and password sign-in is refused. Absent without a directory_password verifier, and until " +
				"the store first answers this broker. Alert on 0 and on absent()."}, nil),
		PerLoginMFA: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "port49_per_login_mfa_total",
			Help: "Second-factor checks for devices that ask for one at every login (per_login_mfa), by method " +
				"(hardware_key_touch, idp_mfa, none) and outcome (required, proved, refused, reused, unavailable). " +
				"Alert on a run of refused."},
			[]string{"method", "outcome"}),
		AdminTouch: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "port49_admin_touch_total",
			Help: "Admin calls that need a hardware key touch, by outcome (required, proved, refused, unavailable). " +
				"Alert on a run of refused: someone who can sign in is trying an admin call without the key."},
			[]string{"outcome"}),
		IssueTouch: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "port49_issue_touch_total",
			Help: "Security key touches that certificate requests carry, when require_hardware_key_touch is on, by " +
				"outcome (proved, required, refused, unavailable, abandoned) and why (none, except on refused: malformed_proof, " +
				"no_exporter, touch_slot_chain, sign_in_slot_chain, device_mismatch, touch_policy, sign_in_key, " +
				"bad_signature). Alert on a run of refused with touch_slot_chain or sign_in_slot_chain."},
			[]string{"outcome", "why"}),
		IssuingCANotAfter: prometheus.NewGauge(prometheus.GaugeOpts{Name: "port49_issuing_ca_cert_expiry_timestamp_seconds",
			Help: "The Unix time the CA that issues port49's certificates expires. 0 when none is loaded."}),
		DirectoryPasswordConfigured: prometheus.NewGauge(prometheus.GaugeOpts{Name: "port49_directory_password_configured",
			Help: "1 when this broker offers password sign-in (a directory_password verifier). Alert on port49_directory_enrollment_store_ok being 0 or absent where this is 1."}),
		IssuingCAConfigured: prometheus.NewGauge(prometheus.GaugeOpts{Name: "port49_issuing_ca_configured",
			Help: "1 when this broker is configured to issue certificates. Alert on port49_issuing_ca_cert_expiry_timestamp_seconds <= time() where this is 1."}),
		DirectoryQueries: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "port49_directory_queries_total",
			Help: "Directory queries by server (host:port) and outcome: ok, fault (the server failed), error (the server answered the query with an error) or refused (the server refused the connection or the broker's login)."},
			[]string{"server", "outcome"}),
		DirectoryServerUp: prometheus.NewGaugeVec(prometheus.GaugeOpts{Name: "port49_directory_server_up",
			Help: "1 while the broker uses this directory server. 0 after repeated failures, until a test query succeeds, and while the server refuses the broker's login, until a login is accepted."}, []string{"server"}),
		DirectorySelected: prometheus.NewGaugeVec(prometheus.GaugeOpts{Name: "port49_directory_selected",
			Help: "1 for the directory server the broker sends queries to now."}, []string{"server"}),
		DirectorySiteCrossings: prometheus.NewCounter(prometheus.CounterOpts{Name: "port49_directory_site_crossings_total",
			Help: "Times the broker switched to a directory server at another site. Group membership read there may be out of date until the directory replicates."}),
		DirectoryWalksTruncated: prometheus.NewCounter(prometheus.CounterOpts{Name: "port49_directory_walks_truncated_total",
			Help: "Nested-group lookups of a person that stopped at a limit (max_depth, or 2000 groups) before checking every group. The groups not checked give no access, and a deny or limit they carry is missing."}),
		DirectoryLookups: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "port49_directory_lookups_total",
			Help: "Lookups of a person or workload in the directory, by outcome: fresh (a server answered), grace (saved " +
				"membership was used, within broker.directory.grace), unavailable, unmapped, ambiguous or collision."},
			[]string{"outcome"}),
		DirectoryPrewarmPrincipals: prometheus.NewGauge(prometheus.GaugeOpts{Name: "port49_directory_prewarm_principals",
			Help: "People and workloads that the last pre-warm pass (broker.directory.prewarm) looked up and saved."}),
		DirectoryPrewarmLastSuccess: prometheus.NewGauge(prometheus.GaugeOpts{Name: "port49_directory_prewarm_last_success_timestamp_seconds",
			Help: "The Unix time the last pre-warm pass finished; 0 before one has."}),
		DirectoryRefreshLastComplete: prometheus.NewGaugeVec(prometheus.GaugeOpts{Name: "port49_directory_refresh_last_complete_timestamp_seconds",
			Help: "The Unix time of the last scheduled refresh (broker.refresh_interval) that checked everyone against the directory. 0 before the first one, absent where no scheduled refresh runs."}, nil),
		DirectoryPinsSealedPrevious: prometheus.NewGaugeVec(prometheus.GaugeOpts{Name: "port49_directory_entries_under_previous_key",
			Help: "Pins (records that tie a principal to its directory entry) still encrypted with encryption.previous " +
				"after the last complete re-encryption pass. Remove encryption.previous only when this is 0. Read it " +
				"on the broker that runs the store's upkeep, from a pass that ended after the last restart of step 2 " +
				"of the rotation. Absent until a pass completes, and where the store holds no pins."}, nil),
		DirectoryPinsUnopenable: prometheus.NewGaugeVec(prometheus.GaugeOpts{Name: "port49_directory_entries_unreadable",
			Help: "Pins (records that tie a principal to its directory entry) that neither encryption key could open in the " +
				"last complete re-encryption pass. Those people and workloads can't sign in, get a token or refresh. " +
				"Alert above 0 where port49_store_upkeep_held is 1."}, nil),
		DirectoryPinsResealLastComplete: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: "port49_directory_entries_reencrypt_last_complete_timestamp_seconds",
			Help: "The Unix time the last complete pass that re-encrypts the directory pins ended. Absent before the first one."}, nil),
		OIDCKeysLastSuccess: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: "port49_oidc_keys_last_success_timestamp_seconds",
			Help: "The Unix time the broker fetched the signing keys it now holds for an OIDC or Kubernetes issuer. Keys restored at a start keep the time they were first fetched. 0 before any."}, []string{"issuer"}),
		OIDCKeysFetchFailures: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "port49_oidc_keys_fetch_failures_total",
			Help: "Failed fetches of an OIDC or Kubernetes issuer's settings or signing keys, by configured issuer."}, []string{"issuer"}),
		OIDCTokens: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "port49_oidc_tokens_total",
			Help: "Identity tokens from an OIDC or Kubernetes issuer, by configured issuer and outcome: accepted, invalid, expired, unavailable, unmapped or logged_out."},
			[]string{"issuer", "outcome"}),
		OIDCLogouts: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "port49_oidc_logouts_total",
			Help: "Logouts sent by the identity provider (back-channel logout), by outcome: applied, nothing (it matched no session or token), replayed, invalid, unavailable, store_error or partial."},
			[]string{"outcome"}),
		PolicyReloads: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "port49_policy_reloads_total",
			Help: "Times port49 tried to load a changed policy file, by outcome: applied, unchanged or refused."}, []string{"outcome"}),
		PolicyFileRefused: prometheus.NewGauge(prometheus.GaugeOpts{Name: "port49_policy_file_refused",
			Help: "1 while port49 is using an older policy, because it refused the policy file on disk or the file keeps changing."}),
		KeySecretFilesChanged: prometheus.NewGauge(prometheus.GaugeOpts{Name: "port49_key_secret_files_changed",
			Help: "TACACS+ keys whose file: secret has changed on disk or can no longer be read since port49d loaded it, counted by version. port49d keeps using the secret it loaded."}),
		PolicyFailClosed: prometheus.NewGauge(prometheus.GaugeOpts{Name: "port49_policy_role_sets_restricted",
			Help: "Combinations of roles whose rules port49 can't send in full to a device that takes them at login (Junos). Those users can run only the commands port49 is sure their roles allow. `port49 policy test` names them."}),
		PolicyNoAdmin: prometheus.NewGauge(prometheus.GaugeOpts{Name: "port49_policy_no_admin",
			Help: "1 while no person can end another person's access, because the policy gives no group or named person the revoke_others right. Logins work as before."}),
		PolicyRefreshPending: prometheus.NewGauge(prometheus.GaugeOpts{Name: "port49_policy_refresh_pending",
			Help: "1 from a policy change or a grant's expiry until every open session has it."}),
		PolicyBundleMatchesRunner: prometheus.NewGauge(prometheus.GaugeOpts{Name: "port49_policy_matches_upkeep_broker",
			Help: "1 while this process has the same policy as the broker that runs the store's upkeep. 0 on a broker: its " +
				"policy file differs, so the tokens it issues and their sessions carry another policy until it " +
				"reloads. If it stays 0 on a port49d after a policy change, that port49d's policy file differs from the " +
				"brokers'. This affects the devices it accepts or quarantines and what it hides in the log."}),
		BrokerMintGateClosed: prometheus.NewGauge(prometheus.GaugeOpts{Name: "port49_broker_minting_paused",
			Help: "1 while this broker issues no tokens. That is normal for a moment after a start or a policy change, " +
				"until the store's upkeep has caught up with this broker's policy, and while old tokens are cleared " +
				"after a store restore. Longer than a minute means the store does not answer or refuses the broker's " +
				"write, or no broker is doing the upkeep with this policy."}),
		RedemptionRestoreUnjudged: prometheus.NewGauge(prometheus.GaugeOpts{Name: "port49_redemption_restore_unjudged",
			Help: "1 while this port49d refuses every token with store_unavailable, because it could not read the " +
				"record (meta/witness) that tells it whether the store was restored from a backup. 0 otherwise."}),
		BrokerLogoutsQueueFull: prometheus.NewCounter(prometheus.CounterOpts{Name: "port49_broker_logouts_queue_full_total",
			Help: "Logouts from another region that arrived while this broker's queue for them was full. None is lost: " +
				"the broker then goes through all the logouts on record."}),
		RedemptionRestoredRefused: prometheus.NewCounter(prometheus.CounterOpts{Name: "port49_redemption_restored_refused_total",
			Help: "Tokens refused with token_spent because restoring the store from a backup brought them back. They " +
				"may have been used already."}),
		TokenMintedAhead: prometheus.NewCounter(prometheus.CounterOpts{Name: "port49_token_minted_ahead_total",
			Help: "Tokens issued more than a second in the future by this host's clock. The broker's clock is ahead of " +
				"this port49d's, so that broker's tokens last longer here than they should."}),
		StoreRestoreDetected: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "port49_store_restore_detected_timestamp_seconds",
			Help: "The Unix time this port49d last found that its session store had been restored from a snapshot. 0 if " +
				"never. It can tell because the store's revision, or the record port49 keeps in meta/witness, went backwards."}),
		InventoryReloads: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "port49_inventory_reloads_total",
			Help: "Times port49d tried to load a changed inventory file, by outcome: applied, unchanged or refused."}, []string{"outcome"}),
		InventoryFileRefused: prometheus.NewGauge(prometheus.GaugeOpts{Name: "port49_inventory_file_refused",
			Help: "1 while port49d is using an older inventory, because it refused the inventory file on disk or the file keeps changing."}),
		HeldAddressesClaimed: prometheus.NewGauge(prometheus.GaugeOpts{Name: "port49_inventory_held_addresses_claimed",
			Help: "Old addresses of held devices that the source of truth gives to another device now. port49 still treats whoever connects from one as the held device."}),
		UnconfirmedConnectionChanges: prometheus.NewGauge(prometheus.GaugeOpts{Name: "port49_connection_changes_unconfirmed",
			Help: "Devices that got another TACACS+ key or address, or moved between TCP and TLS, at a start of port49d or because a change was undone, and that nobody has confirmed. 0 if they are no more than inventory.max_connection_changes."}),
		StartTookRefusedFile: prometheus.NewGauge(prometheus.GaugeOpts{Name: "port49_start_took_refused_file",
			Help: "1 if port49d started with a policy or inventory file that it had refused before, because its saved copy of the previous one can't be used. 0 once it takes another file."}),
		StartTookUncheckedInventory: prometheus.NewGauge(prometheus.GaugeOpts{Name: "port49_start_took_unchecked_inventory",
			Help: "1 if port49 started with an inventory from port49-inventory and could not compare it with the inventory from its last run. 0 at the next start."}),
		InventoryChanges: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "port49_inventory_changes_total",
			Help: "Inventory changes that can affect who gets access to a device, by kind. Each one is also an inventory_change record in the decision log. The scopes of a new or a removed device are records only."}, []string{"kind"}),
		InventoryBundleSequence: prometheus.NewGauge(prometheus.GaugeOpts{Name: "port49_inventory_bundle_sequence",
			Help: "The sequence number of the inventory port49d is using from the inventory service. 0 with inventory_file."}),
		InventoryPersistFailed: prometheus.NewGauge(prometheus.GaugeOpts{Name: "port49_inventory_persist_failed",
			Help: "1 while port49d can't save the inventory it is using to inventory.service.state_dir. A restart while the inventory service is down would start from an older copy, or none."}),
		InventoryBundleRefused: prometheus.NewGauge(prometheus.GaugeOpts{Name: "port49_inventory_bundle_refused",
			Help: "1 while port49d is refusing an inventory it was given: it could not be verified, or its contents were refused. port49d keeps using the one it has."}),
		InventoryPolicyMismatch: prometheus.NewGauge(prometheus.GaugeOpts{Name: "port49_inventory_policy_mismatch",
			Help: "1 while the inventory service built the current inventory with a different policy than port49d's. Normal for a short time while you roll out a policy."}),
		InventoryMirrorUnreadable: prometheus.NewGauge(prometheus.GaugeOpts{Name: "port49_inventory_mirror_unreadable",
			Help: "1 when port49d could not read the inventory copy in inventory.service.mirror_dir at its start. It " +
				"stays 1 until the next start."}),
		InventoryFetches: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "port49_inventory_fetches_total",
			Help: "Times port49d asked the inventory service for the inventory, by outcome: unchanged, received, " +
				"refused (the service still offers one port49d refused), invalid (it could not be verified) or " +
				"failed (no answer)."},
			[]string{"outcome"}),
	}
	m.DecisionLogOldestUnwritten = prometheus.NewGaugeFunc(prometheus.GaugeOpts{Name: "port49_decision_log_oldest_unwritten_seconds",
		Help: "Seconds the oldest record of the decision log has waited to be written. 0 when none waits. It climbs while " +
			"whatever reads the log is stuck or slower than port49 writes."}, func() float64 {
		if age := m.logAge.Load(); age != nil {
			return (*age)()
		}
		return 0
	})
	m.InventorySnapshotAge = prometheus.NewGaugeFunc(prometheus.GaugeOpts{Name: "port49_inventory_snapshot_age_seconds",
		Help: "Seconds since port49d last loaded its inventory or confirmed it is current. NaN while it has none, " +
			"so alert on port49_inventory_snapshot_age_seconds > N or " +
			"port49_inventory_snapshot_age_seconds != port49_inventory_snapshot_age_seconds."}, func() float64 {
		if age := m.inventoryAge.Load(); age != nil {
			return (*age)()
		}
		return 0
	})
	m.DevicesQuarantined = prometheus.NewGaugeFunc(prometheus.GaugeOpts{Name: "port49_devices_quarantined",
		Help: "Devices the policy quarantines now. port49d does not answer them."}, func() float64 {
		if count := m.quarantined.Load(); count != nil {
			return float64((*count)())
		}
		return 0
	})
	m.DevicesAdmissionRefused = prometheus.NewGaugeFunc(prometheus.GaugeOpts{Name: "port49_devices_admission_refused",
		Help: "Devices in the inventory that port49d does not serve, for example because no key group matches them, two match equally, or port49d has no key for their key_ref."}, func() float64 {
		if count := m.admissionRefused.Load(); count != nil {
			return float64((*count)())
		}
		return 0
	})
	m.DevicesGenericPlatform = prometheus.NewGaugeFunc(prometheus.GaugeOpts{Name: "port49_devices_generic_platform",
		Help: "Devices served with port49's generic platform settings, because port49 does not know their platform."}, func() float64 {
		if count := m.genericPlatform.Load(); count != nil {
			return float64((*count)())
		}
		return 0
	})
	m.DirectoryBindHoldoff = prometheus.NewGaugeFunc(prometheus.GaugeOpts{Name: "port49_directory_bind_holdoff_seconds",
		Help: "Seconds until the broker tries to log in to a directory server again, after one refused its login (bind). It waits so that it does not lock its own account. 0 when it is not waiting."}, func() float64 {
		if remaining := m.directoryBindHoldoff.Load(); remaining != nil {
			return (*remaining)()
		}
		return 0
	})
	m.DirectoryGroupNamesAmbiguous = prometheus.NewGaugeFunc(prometheus.GaugeOpts{Name: "port49_directory_group_names_ambiguous",
		Help: "Group names that give no access because two groups under groups_base_dn share them, seen in the last hour. A subject that only denies or limits still applies through them."}, func() float64 {
		if count := m.directoryGroupNamesAmbiguous.Load(); count != nil {
			return (*count)()
		}
		return 0
	})
	m.TLSDeviceCertLifetime = prometheus.NewGaugeFunc(prometheus.GaugeOpts{Name: "port49_tls_device_certificate_lifetime_left_ratio",
		Help: "Of the device certificates checked in the last 24h, how much of its life the one closest to expiry has left, as a fraction: 0.25 is a quarter. 1 when there were none."},
		func() float64 {
			if f := m.tlsDeviceLife.Load(); f != nil && *f != nil {
				if v, ok := (*f)(); ok {
					return v
				}
			}
			return 1
		})
	m.TLSServerCertLifetime = prometheus.NewGaugeFunc(prometheus.GaugeOpts{Name: "port49_tls_server_certificate_lifetime_left_ratio",
		Help: "How much of its life the TACACS+ over TLS (RFC 9887) listener's certificate has left, as a fraction: 0.25 is a quarter. Below 0 once it has expired. 1 with no such listener."},
		func() float64 {
			if f := m.tlsServerLife.Load(); f != nil && *f != nil {
				return (*f)()
			}
			return 1
		})
	for _, tr := range []string{"tcp", "tls"} {
		m.DevicesByTransport = append(m.DevicesByTransport, prometheus.NewGaugeFunc(prometheus.GaugeOpts{
			Name: "port49_devices_by_transport", Help: "Devices port49d serves, by transport (tcp or tls).",
			ConstLabels: prometheus.Labels{"transport": tr}}, func() float64 {
			if f := m.devicesTransport.Load(); f != nil && *f != nil {
				return float64((*f)()[tr])
			}
			return 0
		}))
	}
	for _, g := range m.DevicesByTransport {
		reg.MustRegister(g)
	}
	// Every outcome has a series from the start, so a rate alarm has a zero
	// to measure from.
	for _, o := range append([]devicecert.Outcome{devicecert.OK, devicecert.Resumed}, devicecert.Outcomes...) {
		m.TLSHandshakes.WithLabelValues(string(o))
	}
	// increase() over a series that first appears at 1 reads 0, so an alarm on
	// a counter's first event needs the series at 0 before it: every security
	// kind of inventory_change (bundle.Report.Security) and the
	// unadmitted_source diagnosis.
	for _, k := range []string{"device_added", "admission_changed", "address_added", "address_moved", "address_reused", "key_ref_changed",
		"transport_changed", "platform_changed", "scope_joined", "scope_left"} {
		m.InventoryChanges.WithLabelValues(k)
	}
	m.Unvalidated.WithLabelValues("unadmitted_source")
	m.ConnectionsShed.WithLabelValues("global_cap") // the alarm's series exists before the first shed
	m.registerUnknownUsernames(reg)
	reg.MustRegister(m.ConnectionsMax, m.ConnectionsUnlisted, m.ConnectionsShed, m.ListenerRefusals)
	reg.MustRegister(m.Requests, m.Latency, m.Decisions, m.Unvalidated, m.KeyValidations,
		m.Connections, m.ConnectionEvents, m.TLSHandshakes, m.TLSDeviceCertLifetime, m.TLSServerCertLifetime, m.AuthFailures, m.SpoolDepth, m.SpoolDrops, m.SpoolQuarantines, m.SpoolSyncSeconds,
		m.StoreOps, m.StoreCalls, m.StoreCallSeconds, m.StoreCircuitOpen, m.DecisionLogWriteFailures, m.CryptOpenFailures, m.IndexRecordsUndecodable, m.StoreMemberSuspect, m.StoreFastFail, m.StoreKeyspaceHeld, m.StoreFeedUp, m.StoreFeedLegsColocated, m.StoreFeedRescans, m.StoreFenceTimeouts, m.StoreHealthChecks, m.StoreHealthFailures, m.StoreWritable, m.StoreGrantsMissing, m.ContextCacheLookups, m.ContextCacheEntries, m.LedgerPending, m.LedgerBehind, m.CryptStoreKeyUnknown, m.StoreCertExpiry, m.StoreMemberCertExpiry, m.StoreCACertExpiry, m.BrokerTLSCertExpiry, m.ChangedFileNotInUse, m.TrustedCAExpiry, m.DirectoryClientCertExpiry, m.StoreDirectoryReachable, m.StoreDirectoryConfirmed, m.StoreLogoutsPending, m.Attributions, m.BrokerItemErrors, m.BrokerIdempotency,
		m.BrokerHandshakeFailures, m.BrokerConnectionEvents, m.BrokerConnections, m.BlobCache,
		m.DevicesQuarantined, m.DevicesAdmissionRefused, m.DevicesGenericPlatform, m.ContextRefreshes, m.ContextsReindexed,
		m.ContextsReindexFailures, m.SessionRefreshes, m.TokensSuperseded, m.EndWarnings,
		m.Revocations, m.RevocationsInForce, m.RevocationsFileFailed, m.CertStatusChecks, m.CRLLoads, m.CRLNextUpdate,
		m.CertStatusUnavailable, m.CertStatusRecheckOldestAsked, m.CertStatusRecheckInterval, m.DirectoryQueries, m.DirectoryServerUp, m.DirectorySelected, m.DirectorySiteCrossings, m.DirectoryBindHoldoff, m.DirectoryWalksTruncated, m.DirectoryGroupNamesAmbiguous, m.DirectoryLookups, m.DirectoryPrewarmPrincipals, m.DirectoryPrewarmLastSuccess, m.DirectoryRefreshLastComplete, m.DirectoryPinsSealedPrevious, m.DirectoryPinsUnopenable, m.DirectoryPinsResealLastComplete, m.OIDCKeysLastSuccess, m.OIDCKeysFetchFailures, m.OIDCTokens, m.OIDCLogouts, m.PolicyReloads, m.PolicyFileRefused, m.KeySecretFilesChanged, m.PolicyFailClosed, m.PolicyNoAdmin,
		m.PolicyRefreshPending, m.PolicyBundleMatchesRunner, m.BrokerMintGateClosed, m.BrokerLogoutsQueueFull, m.RedemptionRestoreUnjudged, m.RedemptionRestoredRefused, m.TokenMintedAhead, m.StoreRestoreDetected,
		m.InventoryReloads,
		m.InventoryFileRefused,
		m.UnconfirmedConnectionChanges,
		m.HeldAddressesClaimed,
		m.StartTookRefusedFile,
		m.StartTookUncheckedInventory,
		m.InventorySnapshotAge,
		m.DecisionLogOldestUnwritten,
		m.InventoryChanges, m.InventoryBundleSequence, m.InventoryPersistFailed, m.InventoryBundleRefused,
		m.InventoryPolicyMismatch, m.InventoryMirrorUnreadable, m.InventoryFetches, m.WorkloadRenewalLate,
		m.CertificatesIssued, m.SignIns, m.DirectoryEnrollmentStoreOK, m.PerLoginMFA, m.AdminTouch, m.IssueTouch, m.IssuingCANotAfter, m.IssuingCAConfigured, m.DirectoryPasswordConfigured)
	// Nothing is known to differ until a read says so: a process with no
	// runner to compare with (memory) reads 1.
	m.PolicyBundleMatchesRunner.Set(1)
	// The record kinds an alert reads: increase() sees no increase in a series
	// that appears at 1, so the first failure would raise nothing.
	for _, r := range []string{"context", "token"} {
		m.CryptOpenFailures.WithLabelValues(r)
	}
	// Every issuance outcome exists at 0 from the first scrape.
	for _, o := range []string{"issued", "refused", "unavailable"} {
		m.CertificatesIssued.WithLabelValues(o)
	}
	// Every sign-in outcome exists at 0 from the first scrape.
	for _, o := range []string{"issued", "refused", "throttled", "enrollment_started", "enrolled",
		"enrollment_closed", "enrollment_store_lost", "directory_unavailable", "store_unavailable"} {
		m.SignIns.WithLabelValues(o)
	}
	// Every per-login outcome exists at 0 from the first scrape.
	for _, method := range []string{"hardware_key_touch", "idp_mfa", "none"} {
		for _, o := range []string{"required", "proved", "refused", "reused", "unavailable"} {
			m.PerLoginMFA.WithLabelValues(method, o)
		}
	}
	// Every admin-touch outcome exists at 0 from the first scrape.
	for _, o := range []string{"required", "proved", "refused", "unavailable"} {
		m.AdminTouch.WithLabelValues(o)
	}
	// Every issue-touch outcome and word exists at 0 from the first scrape.
	for _, o := range []string{"proved", "required", "unavailable", "abandoned"} {
		m.IssueTouch.WithLabelValues(o, "none")
	}
	for _, why := range IssueTouchWhys {
		m.IssueTouch.WithLabelValues("refused", why)
	}
	// Both outcomes exist at 0 from the first scrape.
	m.StoreHealthChecks.WithLabelValues("pass")
	m.StoreHealthChecks.WithLabelValues("fail")
	for _, o := range []string{"hit", "miss", "stale"} {
		m.ContextCacheLookups.WithLabelValues(o)
	}
	for _, c := range []string{"broker", "tls_listener"} {
		m.CertStatusUnavailable.WithLabelValues(c) // an alarm on it has a zero to start from
	}
	m.StoreWritable.Set(1) // 0 only once a write probe has failed (writeState)
	m.StoreGrantsMissing.Set(0)
	// process_start_time_seconds among them: the directory refresh alerts
	// (port49_directory_refresh_stale and _stale_soon) gate a refresh
	// timestamp on uptime, so a fresh start does not fire them. No labels.
	reg.MustRegister(collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}))
	reg.MustRegister(keyCollector{m: m,
		devices: prometheus.NewDesc("port49_key_version_devices",
			"Devices whose latest validated connection since start used this key version.", []string{"key_ref", "version"}, nil),
		retires: prometheus.NewDesc("port49_key_retirement_seconds",
			"Seconds until a key version's retire_after passes; negative once it has.", []string{"key_ref", "version"}, nil)})
	return m
}

// StoreGuard is the guard's Metrics over these series.
func (m *Metrics) StoreGuard() guard.Metrics {
	return guard.Metrics{Calls: m.StoreCalls, Seconds: m.StoreCallSeconds, Open: m.StoreCircuitOpen}
}
