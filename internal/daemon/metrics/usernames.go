package metrics

import "github.com/prometheus/client_golang/prometheus"

// WatchUnknownUsernames sets what port49_decision_log_unknown_usernames_shown asks.
func (m *Metrics) WatchUnknownUsernames(shown func() bool) { m.unknownUsernamesShown.Store(&shown) }

func (m *Metrics) registerUnknownUsernames(reg prometheus.Registerer) {
	reg.MustRegister(prometheus.NewGaugeFunc(prometheus.GaugeOpts{Name: "port49_decision_log_unknown_usernames_shown",
		Help: "1 while port49d writes usernames it does not know to the decision log, because decision_log.show_unknown_usernames_until is set. A password typed as a username is then readable there."}, func() float64 {
		if shown := m.unknownUsernamesShown.Load(); shown != nil && (*shown)() {
			return 1
		}
		return 0
	}))
}
