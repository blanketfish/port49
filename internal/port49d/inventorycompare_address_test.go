package port49d

// `port49d inventory compare` before the switch from an inventory file to the inventory service: a device that keeps an address is no stop.

import (
	"fmt"
	"strings"
	"testing"
)

// The file has one address for each device. The service gives five devices one more address, which sorts first, and each keeps the
// address it had. No login stops by that. What does the command say?
func TestCompareCallsAnAddedAddressAStop(t *testing.T) {
	var cur, next []string
	for i := 1; i <= 20; i++ {
		name := fmt.Sprintf("leaf-%02d", i)
		cur = append(cur, cmpDev(name, "arista_eos", fmt.Sprintf("10.1.0.%d", i)))
		if i <= 5 {
			next = append(next, cmpDev(name, "arista_eos", fmt.Sprintf("10.0.0.%d, 10.1.0.%d", i, i)))
		} else {
			next = append(next, cmpDev(name, "arista_eos", fmt.Sprintf("10.1.0.%d", i)))
		}
	}
	f := newCmpFixture(t, cmpDevices(cur...), cmpDevices(next...), true)
	code, out, _ := f.compare()
	t.Logf("exit %d\n%s", code, out)
	// On main (6271b2c33) the same lists give "Check these changes first: 5 devices would work differently", "Would get another address"
	// and "If each is meant, go on with step 5".
	if strings.Contains(out, "port49d would refuse this list") || strings.Contains(out, "logins fail until they match") {
		t.Errorf("five devices keep their address and get one more: the command says port49d would refuse the list, and that their logins fail until the devices are changed")
	}
}
