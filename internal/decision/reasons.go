package decision

import "slices"

// Reason is the closed vocabulary of spec §5.7. Handlers use these constants
// and nothing else; the log and the metrics share them.
type Reason string

const (
	// mint (broker; plan 7) — listed so the vocabulary is complete in one place.
	GrantsMatched         Reason = "grants_matched"
	NoGrantsMatched       Reason = "no_grants_matched"
	UsernameCollision     Reason = "username_collision"
	TrustDomainUnresolved Reason = "trust_domain_unresolved"
	// CandidateCapReached: token.candidate_cap unspent tokens already stand
	// for this (device, username). The mint is refused, never a redemption
	// (design §8).
	CandidateCapReached Reason = "candidate_cap_reached"
	// IdentityUnmapped: the client certificate maps to no usable
	// directory entry (spec §5.7; decision 38). IdentityAmbiguous: to two
	// or more, never the first (design §7). DirectoryUnavailable: no
	// directory server answered and no membership verified within
	// directory.grace is held. CompositionRefused: the principal's
	// subjects compose on the device to a reply a joint check refuses.
	IdentityUnmapped     Reason = "identity_unmapped"
	IdentityAmbiguous    Reason = "identity_ambiguous"
	DirectoryUnavailable Reason = "directory_unavailable"
	CompositionRefused   Reason = "composition_refused"

	// redeem
	TokenRedeemed Reason = "token_redeemed"
	TokenNotFound Reason = "token_not_found"
	// TokenSpent: the credential matched a receipt whose sliding window
	// (receipt_idle_ttl) or absolute cap (receipt_max_age) had passed. FAIL on
	// the wire, exactly as a wrong password is; the log is the only place the
	// two differ (spec §5.7; §13, decision 15).
	TokenSpent         Reason = "token_spent"
	DeviceMismatch     Reason = "device_mismatch"
	CredentialMismatch Reason = "credential_mismatch"
	ReceiptReplayed    Reason = "receipt_replayed"
	TokenKindMismatch  Reason = "token_kind_mismatch"
	StoreUnavailable   Reason = "store_unavailable"

	// authorize_session / authorize_command / escalate
	ContextMatched        Reason = "context_matched"
	EscalationGranted     Reason = "escalation_granted"
	PermitDominates       Reason = "permit_dominates"
	PipeStageDenied       Reason = "pipe_stage_denied"
	ServiceUnsupported    Reason = "service_unsupported"
	EnableRefused         Reason = "enable_refused"
	MaxPrivilegeExceeded  Reason = "max_privilege_exceeded"
	NoRuleMatched         Reason = "no_rule_matched"
	NoPermitDominatesDeny Reason = "no_permit_dominates_deny"
	ContextMissing        Reason = "context_missing"
	UsernameMismatch      Reason = "username_mismatch"
	RemAddrMismatch       Reason = "rem_addr_mismatch"
	PrivilegeExceeded     Reason = "privilege_exceeded"
	SessionExpired        Reason = "session_expired"
	ContextStale          Reason = "context_stale"
	CredentialRevoked     Reason = "credential_revoked"
	// RevocationUndone: a revoke record for an operator lifting a revocation
	// (spec §5.1.4, §5.7). A permit.
	RevocationUndone Reason = "revocation_undone"
	// APIRightMissing: an API call asked to act on another principal's
	// tokens, sessions or decisions, and the caller's subject declares no
	// api: right that unlocks it (spec §2, §5.7; design §17). A denial; the
	// API answers 403 and does nothing.
	APIRightMissing Reason = "api_right_missing"
	DeviceUnknown   Reason = "device_unknown"
	PlatformUnknown Reason = "platform_unknown"
	BlobUnavailable Reason = "blob_unavailable"
	// BlobPlatformMismatch: the context's blob was compiled for a platform
	// other than the one the daemon's inventory gives this device. Its
	// attributes and dialect are another platform's, so it is never answered
	// from; operational, like blob_unavailable (spec §5.7).
	BlobPlatformMismatch Reason = "blob_platform_mismatch"
	DeviceQuarantined    Reason = "device_quarantined"
	// ProjectionFailClosed: a session on a projected platform answered with
	// its composition's fail-closed reply, deny every command but what the
	// projection proved, because the composition cannot be told to the
	// device faithfully (spec §8; §13 decision 26). A permit: the session
	// opens, told less than port49 would permit. `policy test` fails on it.
	ProjectionFailClosed Reason = "projection_fail_closed"

	// CertificateIssued: the broker issued a short-lived client certificate
	// for the key a person's sign-in names (spec §5.7; §13 decision 43
	// ruling 8). A permit on the issue event.
	CertificateIssued Reason = "certificate_issued"

	// The per-login proof (spec §5.1.5; §5.7; §13 decision 45).
	// PerLoginMFARequired: a mint or refresh under a requirement no proof
	// covers. PerLoginMFAProved and PerLoginMFARefused: a proof posted to
	// POST /v1/mfa verified, or did not. PerLoginMFAUnavailable: the
	// requirement accepts no method this broker can verify now.
	PerLoginMFARequired    Reason = "per_login_mfa_required"
	PerLoginMFAProved      Reason = "per_login_mfa_proved"
	PerLoginMFARefused     Reason = "per_login_mfa_refused"
	PerLoginMFAUnavailable Reason = "per_login_mfa_unavailable"

	// The admin-level call's proof (spec §5.1.6; §5.7; §13 decision 54
	// ruling 15). AdminTouchRequired: a call carried no proof and was
	// answered with a challenge. AdminTouchProved and AdminTouchRefused: a
	// proof verified, or did not (or the caller cannot prove).
	// AdminTouchUnavailable: no attestation roots are loaded.
	AdminTouchRequired    Reason = "admin_touch_required"
	AdminTouchProved      Reason = "admin_touch_proved"
	AdminTouchRefused     Reason = "admin_touch_refused"
	AdminTouchUnavailable Reason = "admin_touch_unavailable"

	// The touch at a certificate's creation (spec §5.7; §13 decision 77).
	// IssueTouchRequired: the broker requires a security key's touch for a
	// certificate and the request carried no proof. IssueTouchRefused: it
	// carried one that does not verify. Both are on the issue event, and
	// both are judged before anything is spent or counted.
	IssueTouchRequired Reason = "issue_touch_required"
	IssueTouchRefused  Reason = "issue_touch_refused"

	// The directory-password sign-in (spec §5.7; §13 decision 47).
	// SignInRefused: the name, password or code was not accepted, one reason
	// to the caller for the three. SignInThrottled: the principal's or the
	// source's failed attempts reached the limit, nothing checked.
	// EnrollmentClosed: no second factor and no window open. A permit on the
	// enroll event, SecondFactorEnrolled.
	SignInRefused    Reason = "sign_in_refused"
	SignInThrottled  Reason = "sign_in_throttled"
	EnrollmentClosed Reason = "enrollment_closed"
	// EnrollmentStoreLost: the enrollment store has no creation mark or
	// will not unseal (decision 47 D7); password sign-in alone is refused.
	EnrollmentStoreLost  Reason = "enrollment_store_lost"
	SecondFactorEnrolled Reason = "second_factor_enrolled"
)

// Events.
const (
	EventMint             = "mint"
	EventRedeem           = "redeem"
	EventAuthorizeSession = "authorize_session"
	EventAuthorizeCommand = "authorize_command"
	EventEscalate         = "escalate"
	EventBlob             = "blob"
	EventAccount          = "account"
	EventUnvalidated      = "unvalidated" // not a decision; header-only diagnosis record (spec §10)
	// EventAccountGap is not a decision: accounting records port49 received
	// and could not write, by stage, so a reader of the log knows the stream
	// has a hole there (spec §5.7, §9).
	EventAccountGap = "account_gap"
	// EventInventoryChange is not a decision: a security-relevant change a
	// bundle swap made, written by the component that swapped (spec §5.7,
	// §10).
	EventInventoryChange = "inventory_change"
	// EventForgetPrincipal is not a decision: an operator removed a
	// principal's directory membership, and with it the entry the principal
	// was pinned to (spec §5.7; plan 7g, Ruling 3's escape).
	EventForgetPrincipal = "forget_principal"
	// EventResetSecondFactor is not a decision: an operator reset a person's
	// second factor, or init-enrollments created the store (spec §5.7; §13
	// decision 47).
	EventResetSecondFactor = "reset_second_factor"
	// EventUnlockSignIn is not a decision: an operator cleared a principal's
	// failed sign-in count (spec §5.7; §13 decision 47).
	EventUnlockSignIn = "unlock_sign_in"
	// EventInventorySync is a decision: whether a person may start a sync, or approve what waits, through the broker
	// (spec §5.7; §13 decision 85). a record with no verdict for a start, deny api_right_missing for a caller without the right.
	EventInventorySync = "sync_inventory"
	// EventImportEnrollments is not a decision: an operator replaced or
	// filled the enrollment store from an export (spec §5.7; §13 decision 47
	// D13).
	EventImportEnrollments = "import_enrollments"
	// EventGenericPlatform is not a decision: port49d serves an admitted
	// device whose platform has no adapter with the generic adapter; one
	// record per device per bundle (spec §5.7, §8).
	EventGenericPlatform = "generic_platform"
)

// EventEnroll is POST /v1/sign-in/confirm: whether a person's first second-factor code
// confirms their TOTP enrollment (spec §5.7; §13 decision 47): permit
// second_factor_enrolled, or a deny with the refusal's reason.
const EventEnroll = "enroll"

// EventRefresh is the broker carrying the policy in force into a live login
// context (spec §5.1.3): the policy written into it, or the context revoked.
// It is a decision, so it has a verdict and a reason from the table above.
const EventRefresh = "refresh"

// EventRevoke is a revocation by principal or by certificate, or one lifted
// (spec §5.1.4, §5.7): deny credential_revoked, or permit revocation_undone.
const EventRevoke = "revoke"

// EventIdentity is GET /v1/identity: what the broker resolved the caller to
// (design §17; spec §5.7): permit grants_matched, or deny
// no_grants_matched.
const EventIdentity = "identity"

// EventReadKeyStatus is not a decision: a request for GET /v1/keys/status that
// was refused for want of the right read_key_status. It is written for a
// refusal only (decision 83).
const EventReadKeyStatus = "read_key_status"

// EventExplain is POST /v1/explain: a hypothetical decision the broker
// answered, about the caller or, under explain_others, another principal.
// It authorizes nothing; its verdict and reason are the answer given, or
// deny api_right_missing. It never carries the command asked (spec §5.7).
const EventExplain = "explain"

// EventIssue is POST /v1/certificate and POST /v1/sign-in: whether a person's
// OIDC or directory-password sign-in is exchanged for a certificate the broker
// issues (spec §5.7; §13 decisions 43 and 47): permit certificate_issued, or a deny with the refusal's reason.
const EventIssue = "issue"

// EventPerLoginMFA is POST /v1/mfa: whether a per-login proof is accepted
// (spec §5.7; §13 decision 45): permit per_login_mfa_proved, or deny
// per_login_mfa_refused (store_unavailable when the broker could not judge).
const EventPerLoginMFA = "per_login_mfa"

// EventAdminTouch is an admin-level call's proof outcome (spec §5.1.6; §5.7;
// §13 decision 54 ruling 15): deny admin_touch_required (a challenge was
// issued, nothing done), permit admin_touch_proved, or deny
// admin_touch_refused or admin_touch_unavailable.
const EventAdminTouch = "admin_touch"

const (
	VerdictPermit = "permit"
	VerdictDeny   = "deny"
)

// reasons is every Reason above; reasons_test.go keeps it complete.
var reasons = []Reason{
	GrantsMatched, NoGrantsMatched, UsernameCollision, TrustDomainUnresolved, CandidateCapReached,
	IdentityUnmapped, IdentityAmbiguous, DirectoryUnavailable, CompositionRefused,
	TokenRedeemed, TokenNotFound, TokenSpent, DeviceMismatch, CredentialMismatch, ReceiptReplayed,
	TokenKindMismatch, StoreUnavailable,
	ContextMatched, EscalationGranted, PermitDominates, PipeStageDenied, ServiceUnsupported, EnableRefused,
	MaxPrivilegeExceeded, NoRuleMatched, NoPermitDominatesDeny, ContextMissing, UsernameMismatch, RemAddrMismatch,
	PrivilegeExceeded, SessionExpired, ContextStale, CredentialRevoked, DeviceUnknown, PlatformUnknown,
	BlobUnavailable, BlobPlatformMismatch, DeviceQuarantined, ProjectionFailClosed, RevocationUndone,
	APIRightMissing, CertificateIssued,
	PerLoginMFARequired, PerLoginMFAProved, PerLoginMFARefused, PerLoginMFAUnavailable,
	AdminTouchRequired, AdminTouchProved, AdminTouchRefused, AdminTouchUnavailable,
	IssueTouchRequired, IssueTouchRefused,
	SignInRefused, SignInThrottled, EnrollmentClosed, EnrollmentStoreLost, SecondFactorEnrolled,
}

// Known reports whether r is in spec §5.7's vocabulary. A policy test's
// expected reason is checked against it, so a typo fails at load rather than
// as a test that can never pass.
func Known(r Reason) bool { return slices.Contains(reasons, r) }

// Reasons is the vocabulary in its declared order, as a copy. The generated reference page is written
// from it.
func Reasons() []Reason { return slices.Clone(reasons) }
