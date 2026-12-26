//go:build lab

package lab

import (
	"testing"

	"github.com/blanketfish/port49/internal/oidc"
	"github.com/blanketfish/port49/internal/store"
)

// L67 (d) and L75 (c, d) were measured against the fixed per-principal
// windows port49 had until the growing waits (spec section 13 decision 47
// D5). This pins what each cell still means, so a rerun is read right. The
// results notes are not changed: they say what was measured then.

// L67 (d)'s "six wrong sign-ins" and L75's "refused at try 6" still hold: the
// default's first five tries are judged and the sixth is refused.
func TestL67AndL75StillSeeTheSixthTryRefused(t *testing.T) {
	free := oidc.DefaultFailuresPerPrincipal
	if store.SignInWait(free-1, free) != 0 || store.SignInWait(free, free) <= 0 {
		t.Fatalf("the %dth try must start the first wait, and none before it", free)
	}
}

// L67 (d)'s nine wrong passwords across a window boundary no longer happen
// back to back: the waits between the 5th and the 9th try alone exceed
// l67Window many times over. Cell d of L67 now expects five judged and four
// refused by port49, so a rerun judges the new behaviour; the old straddle is
// unmeasured for the new schedule.
func TestL67TheStraddleCellMeasuredTheOldFixedWindow(t *testing.T) {
	free := oidc.DefaultFailuresPerPrincipal
	var waits int64
	for n := free; n < l67Before+l67After; n++ {
		waits += int64(store.SignInWait(n, free))
	}
	if waits <= int64(l67Window) {
		t.Fatalf("the waits to the %dth try (%v) are inside l67Window (%v): the straddle cell would still run as measured",
			l67Before+l67After, waits, l67Window)
	}
}
