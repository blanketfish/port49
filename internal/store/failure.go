package store

import "errors"

// The ways a call to the store can fail, as the outcome label of port49_store_calls_total says them. The guard
// (internal/store/guard) is the one place that sets them, and the decision log's store_outcome is one of them. ok,
// not_found and conflict are answers, not failures, and are not here.
const (
	OutcomeError           = "error"
	OutcomeTimeout         = "timeout"
	OutcomeDeadline        = "deadline"
	OutcomeDeadlineOnEntry = "deadline_on_entry"
	OutcomeUnavailable     = "unavailable"
	OutcomeRefused         = "refused"
	OutcomeCanceled        = "canceled"
	OutcomeSaturated       = "saturated"
	OutcomeCircuitOpen     = "circuit_open"
	OutcomeFeedBehind      = "feed_behind"
)

// FailedOutcomes is every outcome of a failed call, in the order above.
var FailedOutcomes = []string{OutcomeError, OutcomeTimeout, OutcomeDeadline, OutcomeDeadlineOnEntry, OutcomeUnavailable,
	OutcomeRefused, OutcomeCanceled, OutcomeSaturated, OutcomeCircuitOpen, OutcomeFeedBehind}

// CallFailure is the error of a call the guard counted as failed, with the outcome it counted. Its text is Err's, and
// errors.Is and errors.As reach through it, so nothing that matched the error before matches it differently.
type CallFailure struct {
	Outcome string
	Err     error
}

func (e *CallFailure) Error() string { return e.Err.Error() }
func (e *CallFailure) Unwrap() error { return e.Err }

// OutcomeOf is the outcome of the failed call err came from, or "" when err did not come through the guard. Only a
// word in FailedOutcomes is returned: anything else is "", so a caller can write the result into a log as it is.
func OutcomeOf(err error) string {
	var f *CallFailure
	if !errors.As(err, &f) {
		return ""
	}
	for _, o := range FailedOutcomes {
		if f.Outcome == o {
			return o
		}
	}
	return ""
}
