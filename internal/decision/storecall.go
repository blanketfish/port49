package decision

// The store calls a refusal can name in a record's store_call: what the broker was doing when a call to the store
// failed and the request or device was refused store_unavailable. The set is closed: the docs name every one.
const (
	StoreCallReserveIdempotencyKey = "reserve_idempotency_key"
	StoreCallRecordOIDCOwner       = "record_oidc_owner"
	StoreCallReadRevocations       = "read_revocations"
	StoreCallReadLogouts           = "read_logouts"
	StoreCallReadSupersedeMark     = "read_supersede_mark"
	StoreCallWritePolicyBlob       = "write_policy_blob"
	StoreCallCheckSecondFactor     = "check_second_factor"
	StoreCallHoldIdempotencyKey    = "hold_idempotency_key"
	StoreCallCountUnusedTokens     = "count_unused_tokens"
	StoreCallWriteToken            = "write_token"
	StoreCallConfirmNoRevocation   = "confirm_no_revocation"
	StoreCallRecordCertificate     = "record_certificate"
)

// StoreCalls is every value of store_call, in the order above.
var StoreCalls = []string{StoreCallReserveIdempotencyKey, StoreCallRecordOIDCOwner, StoreCallReadRevocations,
	StoreCallReadLogouts, StoreCallReadSupersedeMark, StoreCallWritePolicyBlob, StoreCallCheckSecondFactor,
	StoreCallHoldIdempotencyKey, StoreCallCountUnusedTokens, StoreCallWriteToken, StoreCallConfirmNoRevocation,
	StoreCallRecordCertificate}
