package bundle

import (
	"strings"
	"testing"
	"time"
)

// roomToCore is bySite with room's devices on core's key, and entry under acknowledge:.
func roomToCore(entry string) string {
	s := moveGroup(bySite, "core")
	if entry != "" {
		s += "acknowledge: [" + entry + "]\n"
	}
	return s
}

func TestAnEntryLetsAMoveThroughOnlyInTheEditThatBringsIt(t *testing.T) {
	const entry = `{key_from: room, key_to: core, devices: 2, reason: "new keys"}`
	again := strings.Replace(entry, "new keys", "again", 1)
	two, three := []string{"sw1=room", "sw2=room"}, []string{"sw1=room", "sw2=room", "sw3=room"}
	with := func(p, e string) string { return p + "acknowledge: [" + e + "]\n" }
	for name, c := range map[string]struct {
		old, new string
		at       []string
		covers   bool
		remedy   string
	}{
		"no entry":                 {bySite, roomToCore(""), two, false, `add {key_from: room, key_to: core, devices: 2, reason: "..."} under acknowledge:`},
		"a new entry":              {bySite, roomToCore(entry), two, true, ""},
		"more devices than it has": {bySite, roomToCore(entry), three, false, "covers 2 devices, and this moves 3"},
		"an entry left behind":     {with(bySite, entry), roomToCore(entry), two, false, "already in the policy before this edit, so it doesn't count"},
		"its reason was changed":   {with(bySite, entry), roomToCore(again), two, true, ""},
		"an entry the other way":   {bySite, roomToCore(`{key_from: core, key_to: room, devices: 2, reason: r}`), two, false, "add {key_from: room"},
	} {
		old, new := sites(t, c.old, c.at...), sites(t, c.new, c.at...)
		moves := KeyMoves(ConnectionChanges(old, new, time.Now()), new, old.Acknowledgments())
		if len(moves) != 1 || len(moves[0].Changes) != len(c.at) {
			t.Errorf("%s: %+v", name, moves)
			continue
		}
		left := len(Uncovered(moves))
		if moves[0].Covers() != c.covers || (left == 0) != c.covers {
			t.Errorf("%s: covered is %t, want %t; %d left", name, moves[0].Covers(), c.covers, left)
		}
		if !c.covers && !strings.Contains(moves[0].Remedy(), c.remedy) {
			t.Errorf("%s: %s", name, moves[0].Remedy())
		}
	}
}

func TestAKeySetThatDropsItsVersionAtOnceIsShown(t *testing.T) {
	const v1 = "core: {current: {version: 1, secret_ref: env:CORE}}"
	at := []string{"sw1=core", "sw2=core", "sw3=room", "sw4=tls"}
	old := sites(t, bySite, at...)
	dropped := func(to string) []DroppedVersion {
		return DroppedVersions(old, sites(t, strings.Replace(bySite, v1, to, 1), at...), time.Now())
	}
	if got := dropped("core: {current: {version: 2, secret_ref: env:CORE2}}"); len(got) != 1 || got[0] != (DroppedVersion{"core", 1, 2}) {
		t.Errorf("%+v", got)
	}
	if got := dropped("core: {current: {version: 2, secret_ref: env:CORE2}, accept: [{version: 1, secret_ref: env:CORE}]}"); len(got) != 0 {
		t.Errorf("the old version is still accepted: %+v", got)
	}
	if got := DroppedVersions(old, old, time.Now()); len(got) != 0 {
		t.Errorf("no edit: %+v", got)
	}
}

// moveGroup is policyText with room's devices on key's key set.
func moveGroup(policyText, key string) string {
	return strings.Replace(policyText, "{site: room}}, key_ref: room}", "{site: room}}, key_ref: "+key+"}", 1)
}
