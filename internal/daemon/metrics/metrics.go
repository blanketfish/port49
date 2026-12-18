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
	"github.com/blanketfish/port49/internal/devicecert"
	"github.com/blanketfish/port49/internal/store/guard"
)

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
	// port49_connections_shed_total{reason}: connections reset at Accept
	// because a cap was full (reason global_cap). No device label: a shed
	// is the fleet's; the shedding lines say it, by count (design §11).
	ConnectionsShed *prometheus.CounterVec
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
	// "contexts" or "marks". 0 for longer than hold_ttl is an alarm: this
	// process's ledger or marks are not following the store.
	StoreFeedUp *prometheus.GaugeVec
	// StoreFeedLegsColocated is 1 while both legs of a feed's watch are on one
	// etcd member (no redundancy against that member going dark); feed is
	// contexts or marks.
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
	// at accept, its source holding max_pending_conns_per_source),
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
	// port49_ceiling_warnings_total: permitted authorization replies that
	// carried the session ceiling warning in server_msg (spec §5.6; decision
	// 33). No labels.
	CeilingWarnings prometheus.Counter
	// port49_revocations_total{by, outcome}: revocations by what they named,
	// principal or cert (a standing mark), self (a principal ending its own
	// sessions) or key (one (device, username) ended), and outcome: applied,
	// partial (a later step failed) or lifted (spec §5.1.4; decision 34).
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
	// port49_issuing_ca_not_after_timestamp_seconds: the Unix time the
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
	// closed.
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
	// completes: port49_directory_pins_sealed_previous, the pins that pass
	// left under encryption.previous (a write that met a newer pin
	// included); port49_directory_pins_unopenable, those that opened under
	// neither key; port49_directory_pins_reseal_last_complete_timestamp_seconds,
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
	// port49_policy_fail_closed_compositions: how many compositions of a
	// subject on a projected platform get the fail-closed reply under the
	// policy in force now (projection_refused and projection_overflow,
	// spec §12), re-read at start, after every swap and after every
	// grant-expiry pass. Nonzero is the alert: those users are denied all
	// but the allows, with only per-session projection_fail_closed records
	// to show for it. No labels: no device or subject is named in a metric.
	// SetPolicyFailClosed writes it.
	PolicyFailClosed prometheus.Gauge
	failClosed       atomic.Int64
	// port49_policy_refresh_pending: 1 from a policy swap or a grant's
	// expiry until the settle pass 30s after it completes, and while a pass
	// the store stopped, or that left a context still changing, is owed a
	// retry. While it is 1 a live login context may still hold a policy no
	// longer in force — a withdrawn or expired grant included. It is the alert
	// beside port49_policy_file_refused: an edit that loaded, and has not yet
	// reached every live session.
	PolicyRefreshPending prometheus.Gauge
	// port49_policy_bundle_matches_runner: 1 while this broker serves the
	// bundle the runner serves, or this port49d the bundle the runner last
	// judged (plan 7e, Ruling 8; pre-flight I3; re-check R5). 0 on a broker
	// is a replica whose policy file differs: its tokens and the contexts
	// they make carry another policy until it reloads. 0 on a port49d past
	// the runner's settle pass is a policy file that differs from the
	// brokers', for admission, quarantine and redaction. It starts at 1:
	// nothing is known to differ until a read says so.
	PolicyBundleMatchesRunner prometheus.Gauge
	// port49_broker_mint_gate_closed: 1 while this port49-broker waits to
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
	// decision 61), "scope_joined" and
	// "scope_left" (a scope with security_log: true), "key_ref_changed" (a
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

// SetPolicyFailClosed sets port49_policy_fail_closed_compositions to n and
// returns the count it held before.
func (m *Metrics) SetPolicyFailClosed(n int) (before int) {
	before = int(m.failClosed.Swap(int64(n)))
	m.PolicyFailClosed.Set(float64(n))
	return before
}

// WatchInventoryAge sets what port49_inventory_snapshot_age_seconds reports.
func (m *Metrics) WatchInventoryAge(age func() float64) { m.inventoryAge.Store(&age) }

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
			Help: "Exchange handling latency.", Buckets: []float64{.0005, .001, .0025, .005, .01, .025, .05, .1, .25, .5, 1}}, []string{"exchange"}),
		Decisions: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "port49_decisions_total",
			Help: "Decision records by event, verdict, and reason (same vocabulary as the log)."}, []string{"event", "verdict", "reason"}),
		Unvalidated: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "port49_unvalidated_packets_total",
			Help: "Packets no accepted key validated, by diagnosis."}, []string{"diagnosis"}),
		KeyValidations: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "port49_key_validations_total",
			Help: "Key trial outcomes by key_ref and version."}, []string{"key_ref", "version", "outcome"}),
		Connections: prometheus.NewGaugeVec(prometheus.GaugeOpts{Name: "port49_connections",
			Help: "Connections by state."}, []string{"state"}),
		ConnectionEvents: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "port49_connection_events_total",
			Help: "Connection lifecycle events by kind."}, []string{"event"}),
		ConnectionsMax: prometheus.NewGauge(prometheus.GaugeOpts{Name: "port49_connections_max",
			Help: "The global TACACS+ connection cap (limits.max_connections), across both listeners."}),
		ConnectionsShed: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "port49_connections_shed_total",
			Help: "TACACS+ connections reset at Accept because a cap was full, by reason (global_cap)."}, []string{"reason"}),
		TLSHandshakes: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "port49_tls_handshakes_total",
			Help: "RFC 9887 listener handshakes by outcome."}, []string{"outcome"}),
		AuthFailures: prometheus.NewCounter(prometheus.CounterOpts{Name: "port49_authentication_failures_total",
			Help: "Authentication failures from admitted devices."}),
		SpoolDepth: prometheus.NewGauge(prometheus.GaugeOpts{Name: "port49_accounting_spool_depth",
			Help: "Accounting records waiting for the sink."}),
		SpoolDrops: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "port49_accounting_spool_drops_total",
			Help: "Accounting records discarded by the spool, by the stage that discarded them."}, []string{"stage"}),
		SpoolQuarantines: prometheus.NewCounter(prometheus.CounterOpts{Name: "port49_accounting_spool_quarantines_total",
			Help: "Unreadable spool files renamed aside for an operator."}),
		SpoolSyncSeconds: prometheus.NewHistogram(prometheus.HistogramOpts{Name: "port49_accounting_spool_sync_seconds",
			Help:    "Seconds one accounting spool group commit spent in fsync and close (plus the directory fsync of a new file); every record in the batch waits on it.",
			Buckets: []float64{0.001, 0.002, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1}}),
		StoreOps: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "port49_store_operations_total",
			Help: "Store operations by op and outcome."}, []string{"op", "outcome"}),
		StoreCalls: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "port49_store_calls_total",
			Help: "Store calls through the guard, by component, pool and outcome."}, []string{"component", "pool", "outcome"}),
		StoreCallSeconds: prometheus.NewHistogramVec(prometheus.HistogramOpts{Name: "port49_store_call_seconds",
			Help:    "Store call latency through the guard, by component and pool.",
			Buckets: []float64{.001, .0025, .005, .01, .025, .05, .1, .25, .5, 1, 2.5, 5, 10, 30}}, []string{"component", "pool"}),
		StoreCircuitOpen: prometheus.NewGaugeVec(prometheus.GaugeOpts{Name: "port49_store_circuit_open",
			Help: "1 while a pool's circuit is open: its calls fail at once until a probe succeeds."}, []string{"component", "pool"}),
		// A decision record the sink refused is a record that does not exist:
		// the device was still answered, so without this counter the log is
		// silently short and nothing says so (design §11). It counts refused
		// writes, not lost records: the accounting spool keeps a refused
		// record and writes it again once a second, each attempt counted, so
		// a climb with spool depth steady or rising is records held, not
		// records lost (acct.sinkRetryInterval).
		DecisionLogWriteFailures: prometheus.NewCounter(prometheus.CounterOpts{Name: "port49_decision_log_write_failures_total",
			Help: "Writes the decision log sink refused. A record the accounting spool retries counts once per attempt."}),
		CryptOpenFailures: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "port49_crypt_open_failures_total",
			Help: "Stored records that would not decrypt, by record kind."}, []string{"record"}),
		IndexRecordsUndecodable: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "port49_store_index_records_undecodable_total",
			Help: "etcd index records that would not decode, or index entries whose key would not parse, each time one was skipped, taken unread, written over, or deleted."}),
		StoreMemberSuspect: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "port49_store_member_suspect_total",
			Help: "Times the etcd client stopped choosing a member for a while because a call on it timed out; a climb with a member paused or cut off, flat otherwise."}),
		StoreFastFail: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "port49_store_fast_fail_total",
			Help: "Store calls the etcd client refused within 20 ms while the caller still waited, by reason (no_leader, leader_changed, no_connection, other); counted once per hedged copy; a call the guard refuses is port49_store_calls_total outcome circuit_open or saturated."}, []string{"reason"}),
		StoreKeyspaceHeld: prometheus.NewGaugeVec(prometheus.GaugeOpts{Name: "port49_store_keyspace_held",
			Help: "1 while this port49d holds its keyspace on etcd; absent where no runner starts (the memory backend)."}, nil),
		StoreFeedUp: prometheus.NewGaugeVec(prometheus.GaugeOpts{Name: "port49_store_feed_up",
			Help: "1 while a feed's watch on the store runs, by feed (contexts or marks)."}, []string{"feed"}),
		StoreFeedLegsColocated: prometheus.NewGaugeVec(prometheus.GaugeOpts{Name: "port49_store_feed_legs_colocated",
			Help: "1 while both legs of a feed's watch are on one etcd member, so that member going dark would stall the feed until a leg is moved; by feed (contexts or marks)."}, []string{"feed"}),
		StoreFeedRescans: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "port49_store_feed_rescans_total",
			Help: "Rescans of the store after a feed's watch was compacted, by feed."}, []string{"feed"}),
		StoreFenceTimeouts: prometheus.NewCounter(prometheus.CounterOpts{Name: "port49_store_fence_timeouts_total",
			Help: "Context reads and store health checks denied because this process's context feed had not delivered the record's revision by the deadline."}),
		StoreHealthChecks: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "port49_store_health_checks_total",
			Help: "port49d's store health checks, by outcome (pass, fail)."}, []string{"outcome"}),
		StoreHealthFailures: prometheus.NewGauge(prometheus.GaugeOpts{Name: "port49_store_health_failures",
			Help: "port49d's failed store health checks in a row; at the session store's etcd.health.close_after every listener closes."}),
		ContextCacheLookups: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "port49_context_cache_lookups_total",
			Help: "The context cache's reads by outcome: hit, miss, stale (served past its ttl because the store failed)."},
			[]string{"outcome"}),
		ContextCacheEntries: prometheus.NewGauge(prometheus.GaugeOpts{Name: "port49_context_cache_entries",
			Help: "Login contexts the context cache holds."}),
		LedgerPending: prometheus.NewGauge(prometheus.GaugeOpts{Name: "port49_ledger_pending",
			Help: "Context keys whose mark the ledger record does not yet hold; above 0 for a minute, a context put back at one would be taken after a restart."}),
		LedgerBehind: prometheus.NewGauge(prometheus.GaugeOpts{Name: "port49_ledger_behind",
			Help: "1 while the ledger record's keeper runs with its context feed down: the record does not follow other processes' logins, whatever port49_ledger_pending says."}),
		CryptStoreKeyUnknown: prometheus.NewGauge(prometheus.GaugeOpts{Name: "port49_crypt_store_key_unknown",
			Help: "1 while the store's current encryption key is one this process does not hold, so it refuses sessions saved under that key; also 1 when a start could not read which key that is. A store that does not answer leaves it as it was."}),
		StoreCertExpiry: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: "port49_store_client_cert_expiry_timestamp_seconds",
			Help: "When each component's etcd client certificate expires, in Unix seconds."}, []string{"component"}),
		StoreDirectoryReachable: prometheus.NewGaugeVec(prometheus.GaugeOpts{Name: "port49_store_directory_reachable",
			Help: "1 while this process's reads of the directory store answer; absent on the memory backend, which has no store to reach."}, nil),
		StoreDirectoryConfirmed: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: "port49_store_directory_confirmed_timestamp_seconds",
			Help: "When this process last confirmed its copy of the directory store (a read answered while its marks feed ran), in Unix seconds; 0 before one has, absent on the memory backend."}, nil),
		StoreLogoutsPending: prometheus.NewGauge(prometheus.GaugeOpts{Name: "port49_store_logouts_pending",
			Help: "Back-channel logouts accepted while the directory store did not answer and not yet forwarded to it."}),
		Attributions: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "port49_accounting_attributions_total",
			Help: "Accounting records accepted, by attribution."}, []string{"attribution"}),
		BrokerItemErrors: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "port49_broker_item_errors_total",
			Help: "Mint items the broker could not decide, by API error code."}, []string{"error"}),
		BrokerIdempotency: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "port49_broker_idempotency_refusals_total",
			Help: "Mint requests refused whole at their Idempotency-Key, by outcome."}, []string{"outcome"}),
		BrokerHandshakeFailures: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "port49_broker_tls_handshake_failures_total",
			Help: "TLS handshakes the broker's listener did not complete, by reason."}, []string{"reason"}),
		BrokerConnectionEvents: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "port49_broker_connection_events_total",
			Help: "Broker connections refused at accept or closed by the broker, by event."}, []string{"event"}),
		BrokerConnections: prometheus.NewGaugeVec(prometheus.GaugeOpts{Name: "port49_broker_connections",
			Help: "Broker connections open now: pending (not yet bound to a principal) and held."}, []string{"state"}),
		BlobCache: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "port49_blob_cache_lookups_total",
			Help: "Compiled-blob cache lookups by the authorizer, by outcome."}, []string{"outcome"}),
		ContextRefreshes: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "port49_context_refreshes_total",
			Help: "Live login contexts a policy refresh visited, by outcome."}, []string{"outcome"}),
		ContextsReindexed: prometheus.NewCounter(prometheus.CounterOpts{Name: "port49_contexts_reindexed_total",
			Help: "Live login contexts found missing from the index and re-indexed, or revoked when they would not open."}),
		ContextsReindexFailures: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "port49_contexts_reindex_failures_total",
			Help: "Live login contexts the re-index could not re-index or judge, each left for its next pass."}),
		SessionRefreshes: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "port49_session_refreshes_total",
			Help: "Session refreshes: per context extended, revoked, past_grace, not_judged, per_login_mfa_required " +
				"or per_login_mfa_unavailable; per refresh refused, store_error or too_soon."}, []string{"outcome"}),
		TokensSuperseded: prometheus.NewCounter(prometheus.CounterOpts{Name: "port49_tokens_superseded_total",
			Help: "(device, username) keys whose unspent tokens a policy change deleted."}),
		CeilingWarnings: prometheus.NewCounter(prometheus.CounterOpts{Name: "port49_ceiling_warnings_total",
			Help: "Permitted authorization replies that carried the session ceiling warning."}),
		Revocations: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "port49_revocations_total",
			Help: "Revocations by what they named (principal, cert, self, key) and outcome."}, []string{"by", "outcome"}),
		RevocationsInForce: prometheus.NewGaugeVec(prometheus.GaugeOpts{Name: "port49_revocations_in_force",
			Help: "Revocation marks in force now."}, []string{"by"}),
		RevocationsFileFailed: prometheus.NewGauge(prometheus.GaugeOpts{Name: "port49_revocations_file_failed",
			Help: "1 while broker.revocations_file could not be written; a restart would forget a revocation."}),
		CertStatusChecks: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "port49_cert_status_checks_total",
			Help: "Certificate status checks, by component, the source that decided and the result."}, []string{"component", "source", "result"}),
		CRLLoads: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "port49_crl_loads_total",
			Help: "Loads of a CRL source, by component and outcome: loaded, unchanged, failed or refused."}, []string{"component", "crl", "outcome"}),
		CRLNextUpdate: prometheus.NewGaugeVec(prometheus.GaugeOpts{Name: "port49_crl_next_update_timestamp_seconds",
			Help: "The Unix time the CRL in force passes its next update."}, []string{"component", "crl"}),
		CertStatusUnavailable: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "port49_cert_status_unavailable_total",
			Help: "Certificate status checks whose status could not be established."}, []string{"component"}),
		WorkloadRenewalLate: prometheus.NewCounter(prometheus.CounterOpts{Name: "port49_workload_certificates_renewal_late_total",
			Help: "Workload certificates presented with under a quarter of their validity left, once per certificate " +
				"per 24h on this replica; alert on its increase."}),
		CertificatesIssued: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "port49_certificates_issued_total",
			Help: "Sign-ins exchanged for a port49-issued certificate, by outcome: issued, refused, unavailable."},
			[]string{"outcome"}),
		SignIns: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "port49_sign_ins_total",
			Help: "Directory-password sign-ins by outcome: issued, refused, throttled, enrollment_started, " +
				"enrolled, enrollment_closed, enrollment_store_lost, directory_unavailable, store_unavailable; " +
				"alert on a rise of throttled, on any enrollment_store_lost, and on enrolled outside a rollout."},
			[]string{"outcome"}),
		DirectoryEnrollmentStoreOK: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: "port49_directory_enrollment_store_ok",
			Help: "1 when the broker's enrollment store opened with its creation mark, 0 when it is lost " +
				"or not yet initialised and password sign-in is refused (decision 47 D7); absent without a " +
				"directory_password verifier, and also until the enrollment store first answers (a broker that " +
				"has never reached it): alert on 0 and on absent()."}, nil),
		PerLoginMFA: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "port49_per_login_mfa_total",
			Help: "Per-login MFA requirements and proofs by method (hardware_key_touch, idp_mfa, none) and outcome " +
				"(required, proved, refused, reused, unavailable); alert on a run of refused."},
			[]string{"method", "outcome"}),
		AdminTouch: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "port49_admin_touch_total",
			Help: "Admin-level calls by proof outcome (required, proved, refused, unavailable); alert on a run " +
				"of refused: someone with a certificate or bearer is trying an admin call without the token."},
			[]string{"outcome"}),
		IssuingCANotAfter: prometheus.NewGauge(prometheus.GaugeOpts{Name: "port49_issuing_ca_not_after_timestamp_seconds",
			Help: "The Unix time the issuing CA in use expires; 0 when none is loaded."}),
		DirectoryPasswordConfigured: prometheus.NewGauge(prometheus.GaugeOpts{Name: "port49_directory_password_configured",
			Help: "1 when this broker has a directory_password verifier; alert on port49_directory_enrollment_store_ok being 0 or absent where this is 1."}),
		IssuingCAConfigured: prometheus.NewGauge(prometheus.GaugeOpts{Name: "port49_issuing_ca_configured",
			Help: "1 when this broker is configured to issue certificates; alert on port49_issuing_ca_not_after_timestamp_seconds <= time() where this is 1."}),
		DirectoryQueries: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "port49_directory_queries_total",
			Help: "Directory queries by server (host:port) and outcome: ok, fault (the server's), error (the query's answer), refused (the server refused the dial or bind without a fault)."},
			[]string{"server", "outcome"}),
		DirectoryServerUp: prometheus.NewGaugeVec(prometheus.GaugeOpts{Name: "port49_directory_server_up",
			Help: "1 while the directory server's breaker is closed."}, []string{"server"}),
		DirectorySelected: prometheus.NewGaugeVec(prometheus.GaugeOpts{Name: "port49_directory_selected",
			Help: "1 for the directory server queries are sent to (sticky selection)."}, []string{"server"}),
		DirectorySiteCrossings: prometheus.NewCounter(prometheus.CounterOpts{Name: "port49_directory_site_crossings_total",
			Help: "Selections that crossed sites: consistency events, membership read at the other site may lag directory replication."}),
		DirectoryWalksTruncated: prometheus.NewCounter(prometheus.CounterOpts{Name: "port49_directory_walks_truncated_total",
			Help: "Nested-group walks that ended at max_depth or the node bound with groups unconfirmed; those groups are not granted."}),
		DirectoryLookups: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "port49_directory_lookups_total",
			Help: "Directory resolutions by outcome: fresh, grace, unavailable, unmapped, ambiguous, collision."},
			[]string{"outcome"}),
		DirectoryPrewarmPrincipals: prometheus.NewGauge(prometheus.GaugeOpts{Name: "port49_directory_prewarm_principals",
			Help: "People and workloads together that the last pre-warm pass verified and stored."}),
		DirectoryPrewarmLastSuccess: prometheus.NewGauge(prometheus.GaugeOpts{Name: "port49_directory_prewarm_last_success_timestamp_seconds",
			Help: "The Unix time the last pre-warm pass finished; 0 before one has."}),
		DirectoryRefreshLastComplete: prometheus.NewGaugeVec(prometheus.GaugeOpts{Name: "port49_directory_refresh_last_complete_timestamp_seconds",
			Help: "The Unix time of the last scheduled refresh that verified every principal; 0 before one has, absent where no scheduled refresh runs."}, nil),
		DirectoryPinsSealedPrevious: prometheus.NewGaugeVec(prometheus.GaugeOpts{Name: "port49_directory_pins_sealed_previous",
			Help: "Directory pins the last complete re-seal pass left sealed under encryption.previous; remove " +
				"encryption.previous only at 0, read on the keyspace holder from a pass that ended after the last " +
				"restart of the rotation's step 2. Absent until a pass completes, and where the store holds no pins."}, nil),
		DirectoryPinsUnopenable: prometheus.NewGaugeVec(prometheus.GaugeOpts{Name: "port49_directory_pins_unopenable",
			Help: "Directory pins the last complete re-seal pass could not open under either encryption key; " +
				"their principals cannot bind, mint or refresh. Alert above 0 where port49_store_keyspace_held is 1."}, nil),
		DirectoryPinsResealLastComplete: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: "port49_directory_pins_reseal_last_complete_timestamp_seconds",
			Help: "The Unix time the last complete re-seal pass of the directory pins ended; absent before one."}, nil),
		OIDCKeysLastSuccess: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: "port49_oidc_keys_last_success_timestamp_seconds",
			Help: "Unix time the OIDC or cluster issuer's held keys were fetched (restored included), 0 before any."}, []string{"issuer"}),
		OIDCKeysFetchFailures: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "port49_oidc_keys_fetch_failures_total",
			Help: "OIDC or cluster discovery or JWKS fetches that failed, by configured issuer."}, []string{"issuer"}),
		OIDCTokens: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "port49_oidc_tokens_total",
			Help: "OIDC or cluster bearer tokens by configured issuer and outcome: accepted, invalid, expired, unavailable, unmapped, logged_out."},
			[]string{"issuer", "outcome"}),
		OIDCLogouts: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "port49_oidc_logouts_total",
			Help: "OIDC back-channel logouts by outcome: applied, nothing, replayed, invalid, unavailable, store_error, partial."},
			[]string{"outcome"}),
		PolicyReloads: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "port49_policy_reloads_total",
			Help: "Attempts to put a changed policy file in force, by outcome."}, []string{"outcome"}),
		PolicyFileRefused: prometheus.NewGauge(prometheus.GaugeOpts{Name: "port49_policy_file_refused",
			Help: "1 while the policy file on disk is one port49d refused, or has not stopped changing, and an older policy is serving."}),
		KeySecretFilesChanged: prometheus.NewGauge(prometheus.GaugeOpts{Name: "port49_key_secret_files_changed",
			Help: "Key versions whose held file: secret has changed or can no longer be read (spec §12); the held secret stays in force."}),
		PolicyFailClosed: prometheus.NewGauge(prometheus.GaugeOpts{Name: "port49_policy_fail_closed_compositions",
			Help: "Compositions answered fail-closed under the policy in force now: those users are denied all but the allows. `port49 policy test` names them."}),
		PolicyRefreshPending: prometheus.NewGauge(prometheus.GaugeOpts{Name: "port49_policy_refresh_pending",
			Help: "1 from a policy swap or grant expiry until its settle pass has carried it into every live login context."}),
		PolicyBundleMatchesRunner: prometheus.NewGauge(prometheus.GaugeOpts{Name: "port49_policy_bundle_matches_runner",
			Help: "1 while this broker serves the bundle the runner serves, or this port49d the bundle the runner " +
				"last judged; 0 on a broker is a replica whose policy file differs: its tokens and the contexts they " +
				"make carry another policy until it reloads; 0 on a port49d past the runner's settle pass is a " +
				"policy file that differs from the brokers', for admission, quarantine and redaction."}),
		BrokerMintGateClosed: prometheus.NewGauge(prometheus.GaugeOpts{Name: "port49_broker_mint_gate_closed",
			Help: "1 while this broker waits to mark the bundle last judged in doubt for a swap, minting nothing " +
				"under the swapped bundle, and from its start until it has seen a takeover done for the bundle it " +
				"serves; 1 for longer than a minute is a store that does not answer, or refuses, the mark, or no " +
				"runner that judges this broker's bundle."}),
		RedemptionRestoreUnjudged: prometheus.NewGauge(prometheus.GaugeOpts{Name: "port49_redemption_restore_unjudged",
			Help: "1 while this port49d refuses every token redemption store_unavailable because its last read of " +
				"meta/witness failed, so it cannot tell whether its store was restored; 0 otherwise."}),
		BrokerLogoutsQueueFull: prometheus.NewCounter(prometheus.CounterOpts{Name: "port49_broker_logouts_queue_full_total",
			Help: "Logouts from another region that found this runner's queue full; each one owes a pass over the " +
				"whole logout set, which follows."}),
		RedemptionRestoredRefused: prometheus.NewCounter(prometheus.CounterOpts{Name: "port49_redemption_restored_refused_total",
			Help: "Token redemptions refused token_spent because the token's store revision is at or below this " +
				"port49d's restore floor: an etcd restore brought it back."}),
		TokenMintedAhead: prometheus.NewCounter(prometheus.CounterOpts{Name: "port49_token_minted_ahead_total",
			Help: "Token lookups that found a token whose minted_at is more than a second ahead of this port49d's " +
				"clock: the minting broker's clock runs ahead of this host's, and every token's life shifts by the skew."}),
		StoreRestoreDetected: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "port49_store_restore_detected_timestamp_seconds",
			Help: "The Unix time this port49d last found its session store restored from a snapshot, 0 if never: " +
				"meta/witness or the store's revision fell below what it had read."}),
		InventoryReloads: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "port49_inventory_reloads_total",
			Help: "Attempts to put a changed inventory file in force, by outcome."}, []string{"outcome"}),
		InventoryFileRefused: prometheus.NewGauge(prometheus.GaugeOpts{Name: "port49_inventory_file_refused",
			Help: "1 while the inventory file on disk is one port49d refused, or has not stopped changing."}),
		InventoryChanges: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "port49_inventory_changes_total",
			Help: "Security-relevant changes a bundle swap made, by kind."}, []string{"kind"}),
		InventoryBundleSequence: prometheus.NewGauge(prometheus.GaugeOpts{Name: "port49_inventory_bundle_sequence",
			Help: "The inventory service's sequence of the document in force; 0 with inventory_file."}),
		InventoryPersistFailed: prometheus.NewGauge(prometheus.GaugeOpts{Name: "port49_inventory_persist_failed",
			Help: "1 while the document in force could not be written to inventory.service.state_dir."}),
		InventoryBundleRefused: prometheus.NewGauge(prometheus.GaugeOpts{Name: "port49_inventory_bundle_refused",
			Help: "1 while a document port49d was given did not open or was refused; the bundle in force keeps serving."}),
		InventoryPolicyMismatch: prometheus.NewGauge(prometheus.GaugeOpts{Name: "port49_inventory_policy_mismatch",
			Help: "1 while the inventory service built the document in force against a policy other than the one in force."}),
		InventoryMirrorUnreadable: prometheus.NewGauge(prometheus.GaugeOpts{Name: "port49_inventory_mirror_unreadable",
			Help: "1 when the start could not read mirror_dir's copy: it hung past the deadline, or the read failed; " +
				"it holds until the next start."}),
		InventoryFetches: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "port49_inventory_fetches_total",
			Help: "Asks of the inventory service, by outcome: unchanged, refused (the service confirmed a document " +
				"port49d refused), received, invalid or failed."},
			[]string{"outcome"}),
	}
	m.InventorySnapshotAge = prometheus.NewGaugeFunc(prometheus.GaugeOpts{Name: "port49_inventory_snapshot_age_seconds",
		Help: "Seconds since the inventory snapshot in force was last confirmed or loaded; NaN while there is none, " +
			"so alert on port49_inventory_snapshot_age_seconds > N or " +
			"port49_inventory_snapshot_age_seconds != port49_inventory_snapshot_age_seconds."}, func() float64 {
		if age := m.inventoryAge.Load(); age != nil {
			return (*age)()
		}
		return 0
	})
	m.DevicesQuarantined = prometheus.NewGaugeFunc(prometheus.GaugeOpts{Name: "port49_devices_quarantined",
		Help: "Inventory devices the loaded policy quarantines now."}, func() float64 {
		if count := m.quarantined.Load(); count != nil {
			return float64((*count)())
		}
		return 0
	})
	m.DevicesAdmissionRefused = prometheus.NewGaugeFunc(prometheus.GaugeOpts{Name: "port49_devices_admission_refused",
		Help: "Inventory devices the bundle in force refuses admission."}, func() float64 {
		if count := m.admissionRefused.Load(); count != nil {
			return float64((*count)())
		}
		return 0
	})
	m.DevicesGenericPlatform = prometheus.NewGaugeFunc(prometheus.GaugeOpts{Name: "port49_devices_generic_platform",
		Help: "Admitted devices the bundle in force serves with the generic adapter: their platform has no adapter."}, func() float64 {
		if count := m.genericPlatform.Load(); count != nil {
			return float64((*count)())
		}
		return 0
	})
	m.DirectoryBindHoldoff = prometheus.NewGaugeFunc(prometheus.GaugeOpts{Name: "port49_directory_bind_holdoff_seconds",
		Help: "Seconds left in the hold-off after a directory server refused the broker's bind, during which no unbound server is dialled; 0 when clear."}, func() float64 {
		if remaining := m.directoryBindHoldoff.Load(); remaining != nil {
			return (*remaining)()
		}
		return 0
	})
	m.DirectoryGroupNamesAmbiguous = prometheus.NewGaugeFunc(prometheus.GaugeOpts{Name: "port49_directory_group_names_ambiguous",
		Help: "Group names that match no one because two groups under groups_base_dn share them, seen in the last hour."}, func() float64 {
		if count := m.directoryGroupNamesAmbiguous.Load(); count != nil {
			return (*count)()
		}
		return 0
	})
	m.TLSDeviceCertLifetime = prometheus.NewGaugeFunc(prometheus.GaugeOpts{Name: "port49_tls_device_certificate_lifetime_left_ratio",
		Help: "The least fraction of its own lifetime a device certificate verified in the last 24h has left; 1 with none."},
		func() float64 {
			if f := m.tlsDeviceLife.Load(); f != nil && *f != nil {
				if v, ok := (*f)(); ok {
					return v
				}
			}
			return 1
		})
	m.TLSServerCertLifetime = prometheus.NewGaugeFunc(prometheus.GaugeOpts{Name: "port49_tls_server_certificate_lifetime_left_ratio",
		Help: "The fraction of its own lifetime the RFC 9887 listener's certificate has left, below 0 once expired; 1 with no listener."},
		func() float64 {
			if f := m.tlsServerLife.Load(); f != nil && *f != nil {
				return (*f)()
			}
			return 1
		})
	for _, tr := range []string{"tcp", "tls"} {
		m.DevicesByTransport = append(m.DevicesByTransport, prometheus.NewGaugeFunc(prometheus.GaugeOpts{
			Name: "port49_devices_by_transport", Help: "Admitted devices by transport.",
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
	for _, k := range []string{"device_added", "admission_changed", "address_added", "address_moved", "key_ref_changed",
		"transport_changed", "platform_changed", "scope_joined", "scope_left"} {
		m.InventoryChanges.WithLabelValues(k)
	}
	m.Unvalidated.WithLabelValues("unadmitted_source")
	m.ConnectionsShed.WithLabelValues("global_cap") // the alarm's series exists before the first shed
	reg.MustRegister(m.ConnectionsMax, m.ConnectionsShed)
	reg.MustRegister(m.Requests, m.Latency, m.Decisions, m.Unvalidated, m.KeyValidations,
		m.Connections, m.ConnectionEvents, m.TLSHandshakes, m.TLSDeviceCertLifetime, m.TLSServerCertLifetime, m.AuthFailures, m.SpoolDepth, m.SpoolDrops, m.SpoolQuarantines, m.SpoolSyncSeconds,
		m.StoreOps, m.StoreCalls, m.StoreCallSeconds, m.StoreCircuitOpen, m.DecisionLogWriteFailures, m.CryptOpenFailures, m.IndexRecordsUndecodable, m.StoreMemberSuspect, m.StoreFastFail, m.StoreKeyspaceHeld, m.StoreFeedUp, m.StoreFeedLegsColocated, m.StoreFeedRescans, m.StoreFenceTimeouts, m.StoreHealthChecks, m.StoreHealthFailures, m.ContextCacheLookups, m.ContextCacheEntries, m.LedgerPending, m.LedgerBehind, m.CryptStoreKeyUnknown, m.StoreCertExpiry, m.StoreDirectoryReachable, m.StoreDirectoryConfirmed, m.StoreLogoutsPending, m.Attributions, m.BrokerItemErrors, m.BrokerIdempotency,
		m.BrokerHandshakeFailures, m.BrokerConnectionEvents, m.BrokerConnections, m.BlobCache,
		m.DevicesQuarantined, m.DevicesAdmissionRefused, m.DevicesGenericPlatform, m.ContextRefreshes, m.ContextsReindexed,
		m.ContextsReindexFailures, m.SessionRefreshes, m.TokensSuperseded, m.CeilingWarnings,
		m.Revocations, m.RevocationsInForce, m.RevocationsFileFailed, m.CertStatusChecks, m.CRLLoads, m.CRLNextUpdate,
		m.CertStatusUnavailable, m.DirectoryQueries, m.DirectoryServerUp, m.DirectorySelected, m.DirectorySiteCrossings, m.DirectoryBindHoldoff, m.DirectoryWalksTruncated, m.DirectoryGroupNamesAmbiguous, m.DirectoryLookups, m.DirectoryPrewarmPrincipals, m.DirectoryPrewarmLastSuccess, m.DirectoryRefreshLastComplete, m.DirectoryPinsSealedPrevious, m.DirectoryPinsUnopenable, m.DirectoryPinsResealLastComplete, m.OIDCKeysLastSuccess, m.OIDCKeysFetchFailures, m.OIDCTokens, m.OIDCLogouts, m.PolicyReloads, m.PolicyFileRefused, m.KeySecretFilesChanged, m.PolicyFailClosed,
		m.PolicyRefreshPending, m.PolicyBundleMatchesRunner, m.BrokerMintGateClosed, m.BrokerLogoutsQueueFull, m.RedemptionRestoreUnjudged, m.RedemptionRestoredRefused, m.TokenMintedAhead, m.StoreRestoreDetected,
		m.InventoryReloads,
		m.InventoryFileRefused,
		m.InventorySnapshotAge,
		m.InventoryChanges, m.InventoryBundleSequence, m.InventoryPersistFailed, m.InventoryBundleRefused,
		m.InventoryPolicyMismatch, m.InventoryMirrorUnreadable, m.InventoryFetches, m.WorkloadRenewalLate,
		m.CertificatesIssued, m.SignIns, m.DirectoryEnrollmentStoreOK, m.PerLoginMFA, m.AdminTouch, m.IssuingCANotAfter, m.IssuingCAConfigured, m.DirectoryPasswordConfigured)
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
	// Both outcomes exist at 0 from the first scrape.
	m.StoreHealthChecks.WithLabelValues("pass")
	m.StoreHealthChecks.WithLabelValues("fail")
	for _, o := range []string{"hit", "miss", "stale"} {
		m.ContextCacheLookups.WithLabelValues(o)
	}
	for _, c := range []string{"broker", "tls_listener"} {
		m.CertStatusUnavailable.WithLabelValues(c) // an alarm on it has a zero to start from
	}
	// process_start_time_seconds among them: the directory refresh alerts
	// (port49_directory_refresh_stale and _half_ceiling) gate a refresh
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
