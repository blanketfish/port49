package port49d

import (
	"net/http"
	"time"

	"github.com/blanketfish/port49/internal/broker"
	"github.com/blanketfish/port49/internal/config"
	"github.com/blanketfish/port49/internal/daemon/metrics"
	"github.com/blanketfish/port49/internal/decision"
	"github.com/blanketfish/port49/internal/store"
	"github.com/blanketfish/port49/internal/token"
)

// buildBroker is what the broker tests build from: loadPolicy and the broker's files, said and read as
// preflight does, then buildBrokerFrom. It returns nils when no broker: block is configured.
func buildBroker(cfg config.Config, inventoryFrom string, st store.Store, minter *token.Minter, log decision.Emitter,
	m *metrics.Metrics) (*http.Server, *broker.Broker, error) {
	srv, b, _, err := buildBrokerAnchor(cfg, inventoryFrom, st, minter, log, m)
	return srv, b, err
}

// buildBrokerAnchor is buildBroker with the trust anchors the broker read.
func buildBrokerAnchor(cfg config.Config, inventoryFrom string, st store.Store, minter *token.Minter,
	log decision.Emitter, m *metrics.Metrics) (*http.Server, *broker.Broker, []namedAnchor, error) {
	if cfg.Broker == nil {
		return nil, nil, nil, nil
	}
	pol, err := loadPolicy(cfg, inventoryFrom)
	if err != nil {
		return nil, nil, nil, err
	}
	now := time.Now()
	sayPolicy(procOf(cfg), pol, now)
	sayFailClosed(procOf(cfg), pol, now, m)
	files, errs := readBrokerFiles(cfg, false)
	if len(errs) > 0 {
		return nil, nil, nil, errs[0]
	}
	return buildBrokerFrom(cfg, startInputs{pol: pol, broker: files}, st, minter, log, m, nil, nil)
}
