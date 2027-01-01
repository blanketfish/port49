package inventory

import (
	"testing"
	"time"
)

// A list shown under an ID is not replaced by another list with the same ID: what was shown to a person is what an approval compares.
func TestAShownListIsNotReplacedByOneWithOtherContent(t *testing.T) {
	now := time.Date(2026, 12, 31, 3, 0, 0, 0, time.UTC)
	a := []HeldChange{{Device: "leaf-01", From: "key a", To: "key b"}}
	b := []HeldChange{{Device: "leaf-09", From: "key a", To: "tls"}}
	st := changeState{}.showing("x", a, nil, now)
	st = st.showing("x", b, nil, now.Add(time.Minute))
	if len(st.Shown) != 1 || st.Shown[0].Changes[0].Device != "leaf-01" || !st.Shown[0].At.Equal(now) {
		t.Fatalf("%+v", st.Shown)
	}
	r := HeldRemoval{Device: "leaf-01", Source: "a", Reasons: []string{"removed"}, Was: "h1", Why: []string{"gone"}}
	st = changeState{}.showing("y", nil, []HeldRemoval{r}, now)
	other := r
	other.Was = "h2"
	st = st.showing("y", nil, []HeldRemoval{other}, now.Add(time.Minute))
	if st.Shown[0].Removals[0].Was != "h1" {
		t.Fatalf("%+v", st.Shown)
	}
}

// The same list again, with other numbers in its words, is shown anew.
func TestAShownListWithTheSameContentIsRefreshed(t *testing.T) {
	now := time.Date(2026, 12, 31, 3, 0, 0, 0, time.UTC)
	r := HeldRemoval{Device: "leaf-01", Source: "a", Reasons: []string{"removed"}, Was: "h1", Why: []string{"3 of 10"}}
	st := changeState{}.showing("y", nil, []HeldRemoval{r}, now)
	r.Why = []string{"4 of 10"}
	st = st.showing("y", nil, []HeldRemoval{r}, now.Add(time.Minute))
	if len(st.Shown) != 1 || st.Shown[0].Removals[0].Why[0] != "4 of 10" || !st.Shown[0].At.Equal(now.Add(time.Minute)) {
		t.Fatalf("%+v", st.Shown)
	}
}
