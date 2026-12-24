package port49d

import (
	"strings"
	"testing"

	"github.com/blanketfish/port49/internal/bundle"
)

// The refusal of an empty inventory tells port49d's operator to stop port49d; port49-broker serves no device, so its
// operator is told to stop every port49d instead.
func TestBrokerWordingRewritesTheWayOutOfAnEmptyInventory(t *testing.T) {
	line := brokerWording("the new inventory names no device; an empty inventory admits nothing, so it is never loaded; " +
		bundle.StopLast)
	if !strings.Contains(line, "stop every port49d (port49-broker serves no device); each device then uses its local account") ||
		strings.Contains(line, "off port49, stop port49d;") {
		t.Fatal(line)
	}
}
