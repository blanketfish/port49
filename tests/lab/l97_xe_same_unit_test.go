//go:build lab

package lab

import (
	"crypto/sha256"
	"fmt"
	"math/rand"
	"strings"
	"testing"
)

// l97XEWords is every sentence the IOS XE note prints that comes from the grading, for 150 made-up runs, one string.
func l97XEWords() string {
	var b strings.Builder
	b.WriteString(l97OpeningFact(true) + "\n" + l97NotMeasuredFact(true) + "\n")
	ids := l97MadeUpIDs()
	for seed := int64(1); seed <= 150; seed++ {
		rng := rand.New(rand.NewSource(seed))
		var obs []l96Obs
		for _, id := range ids {
			obs = append(obs, l97MadeUpCell(rng, id))
		}
		g := gradeL97(l97Run{Platform: "iosxe", Cells: obs})
		for _, c := range g.Cells {
			fmt.Fprintf(&b, "%s|%s|%s|%s\n", c.ID, c.Outcome, c.Why, c.How)
		}
		fmt.Fprintf(&b, "%s|%s|%s|%s|%s|%s|%s|%s\n%s\n", g.Verdict, g.Why, g.Summary, g.Fresh, g.EnableLast, g.NoSecret, g.OldOrder, g.Closers, l97VerdictText(g, obs))
	}
	return b.String()
}

// The IOS XE note's words come out of the same code as the EOS note's. The 17.13 and 17.18 runs were made at 6fe7a15c, so
// their notes stay valid only if a change for EOS leaves these words as they were: this is the hash of them at that commit.
func TestL97IOSXEWordsAreUnchangedFrom6fe7a15c(t *testing.T) {
	got := fmt.Sprintf("%x", sha256.Sum256([]byte(l97XEWords())))
	const want = "ad588bd45251943c57f1e538c7a75eb2ce308b61c7afc32883d5095b96cd10f3"
	if got != want {
		t.Errorf("the IOS XE words changed: %s", got)
	}
}
