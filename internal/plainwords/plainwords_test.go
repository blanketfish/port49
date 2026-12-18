package plainwords

import "testing"

func TestFind(t *testing.T) {
	for text, want := range map[string]int{
		"The circuit is open and the Runner lost the keyspace.":         3,
		"Its mint gate is closed, and the listener fails closed.":       2,
		"A pin does not open (decision 57, L93).":                       3,
		"Sessions past `session.staleness_ceiling` are refused.":        0,
		"port49d is turning devices away. Fix it, or add a replica.":    0,
		"The `pins` feed has stopped; drain_unparseable is a stage.":    0,
		"Runners, circuits, breakers, fences and keyspaces.":            5,
		"Takeovers, ceilings, ledgers, pins and projections.":           5,
		"Cut regions, witness records, mint gates and lab cells.":       4,
		"Generic adapters, decisions 57 and rulings 14.":                3,
		"Commands past the ceiling are refused — see the store's marks": 3,
		"It needs an x509 verifier (spec §10; design §8; plan 7e).":     4,
		"One trust anchor; names are token namespaces.":                 2,
		"Set policy.file to the policy your broker uses.":               0,
	} {
		if got := Find(text); len(got) != want {
			t.Errorf("%q: found %q, want %d", text, got, want)
		}
	}
}
