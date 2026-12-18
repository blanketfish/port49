package sot

import (
	"context"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/blanketfish/port49/internal/admission"
	"github.com/blanketfish/port49/internal/sot/sottest"
)

// hides hides name on the devices is.
func hides(name string, is ...int) map[string]func(int) bool {
	return map[string]func(int) bool{name: func(i int) bool { return slices.Contains(is, i) }}
}

// leftOut is the names of the devices left out, and fails the test on an error.
func leftOut(t *testing.T, what string, src *Source, devices int) []admission.Withheld {
	t.Helper()
	inv, err := src.Fetch(context.Background())
	if err != nil || len(inv.Devices) != devices {
		t.Fatalf("%s: %d devices, want %d: %v", what, len(inv.Devices), devices, err)
	}
	return inv.Withheld
}

func namesIn(out []admission.Withheld) string {
	var names []string
	for _, w := range out {
		names = append(names, w.Device.Name+":"+strings.Join(w.Fields, "+"))
	}
	slices.Sort(names)
	return strings.Join(names, " ")
}

// The token may see one platform only, and someone adds a few switches with another one: they wait, and the rest goes on. A fourth
// one, or a published device among them, fails the sync.
func TestAFewNewDevicesWithAHiddenFieldAreLeftOut(t *testing.T) {
	for _, c := range []struct{ stack, api string }{{"netbox-3.7", "graphql"}, {"netbox-4", "graphql"}, {"nautobot-2", "graphql"},
		{"nautobot-3", "graphql"}, {"nautobot-3", "rest"}} {
		what := c.stack + " " + c.api
		src, s, _ := source(t, c.stack, 8, c.api, activeOnly)
		src.PublishedAnywhere(published(4), true)
		src.LastPublished(published(4))
		s.View.Hidden = hides("platform", 6, 7, 8)
		out := leftOut(t, what, src, 5)
		if got := namesIn(out); got != "leaf-006:platform leaf-007:platform leaf-008:platform" || out[0].Cause != "" ||
			!slices.Equal(out[0].Permissions, []string{"dcim.platform"}) || len(out[0].Device.Addresses) != 1 {
			t.Errorf("%s: %+v", what, out)
		}
		// A second sync reads the list no more often than one with nothing hidden, since the devices are asked for alone.
		if c.api == "graphql" {
			from := len(s.Requests())
			leftOut(t, what, src, 5)
			list := map[string]string{"netbox": "device_list", "nautobot": "devices("}[strings.SplitN(c.stack, "-", 2)[0]]
			if n := asked(s, from, list); n != 1 {
				t.Errorf("%s: read the list %d times", what, n)
			}
		}
		s.View.Hidden = hides("platform", 5, 6, 7, 8)
		_, err := fetch(src)
		want(t, what+": four", err, "the platform of 4 devices", "port49 leaves out at most 3 new devices for this, and there are 4")
		s.View.Hidden = hides("platform", 2, 7)
		_, err = fetch(src)
		want(t, what+": one is served", err, "the platform of 2 devices (leaf-002")
		s.View.Hidden = nil
		if out := leftOut(t, what, src, 8); len(out) != 0 {
			t.Errorf("%s: the token sees everything: %+v", what, out)
		}
	}
}

// Beside many patch panels without a platform, the two with a hidden one are in different requests.
func TestAllHiddenDevicesAreFoundBesideManyEmptyOnes(t *testing.T) {
	for _, stack := range []string{"netbox-4", "nautobot-2"} {
		src, s, _ := source(t, stack, 120, "graphql", activeOnly)
		src.PublishedAnywhere(published(4), true)
		s.View.None = map[int][]string{}
		for i := 5; i <= 120; i++ {
			if i != 10 && i != 120 {
				s.View.None[i] = []string{"platform"}
			}
		}
		s.View.Hidden = hides("platform", 10, 120)
		if out := leftOut(t, stack, src, 118); namesIn(out) != "leaf-010:platform leaf-120:platform" {
			t.Errorf("%s: %s", stack, namesIn(out))
		}
	}
}

// What decides is whether port49 serves the device now, also under another name or from another source.
func TestADeviceThatIsServedIsNeverLeftOut(t *testing.T) {
	replaced := published(3)
	replaced[2].Name = "sw-07"
	for name, c := range map[string]struct {
		fleet  []admission.Device
		hidden string
		says   []string
	}{
		"from another source":                   {published(3), "platform", []string{"leaf-003"}},
		"renamed, at the same address":          {replaced, "platform", []string{"leaf-003 has 10.5.0.3, which port49 serves as sw-07 now", "so don't take them out with this source's filter"}},
		"renamed, and the address is hidden":    {replaced, "primary_ip4", []string{"leaf-003 has 10.5.0.3, which port49 serves as sw-07 now"}},
		"nothing else in the source is visible": {[]admission.Device{{Name: "other"}}, "platform", []string{"of 3 devices", "would give no device at all"}},
	} {
		replaced[2].Addresses = []netip.Addr{netip.MustParsePrefix(sottest.Addr(3, 5)).Addr()}
		src, s, _ := source(t, "netbox-4", 3, "graphql", activeOnly)
		src.PublishedAnywhere(c.fleet, true)
		if s.View.Hidden = hides(c.hidden, 3); strings.HasPrefix(name, "nothing") {
			s.View.Hidden = hides(c.hidden, 1, 2, 3)
		}
		_, err := fetch(src)
		for i, p := range c.says {
			c.says[i] = strings.Replace(p, "10.5.0.3", replaced[2].Addresses[0].String(), 1)
		}
		want(t, name, err, append(c.says, "the token can't see")...)
	}
	// Without a published inventory port49 can't tell.
	src, s, _ := source(t, "netbox-4", 3, "graphql", activeOnly)
	src.PublishedAnywhere(nil, false)
	s.View.Hidden = hides("platform", 3)
	_, err := fetch(src)
	want(t, "nothing published", err, "the token can't see the platform of 1 device (leaf-003)")
}

// A field that the filter reads, or a tag, can't be judged for one device, and NetBox refuses the whole list over a role.
func TestAFieldThatDecidesForAllStillFails(t *testing.T) {
	withIP := activeOnly
	withIP.Filter.HasPrimaryIP = true
	for hidden, m := range map[string]Mapping{"role": activeOnly, "primary_ip4": withIP} {
		src, s, _ := source(t, "netbox-4", 5, "graphql", m)
		src.PublishedAnywhere(published(3), true)
		s.View.Hidden = hides(hidden, 5)
		_, err := fetch(src)
		want(t, hidden, err, "the token can't see the")
	}
}

// The field is filled in between the two answers: the whole list is read again, and the device comes in.
func TestANewDeviceThatGetsItsFieldMeanwhileComesIn(t *testing.T) {
	src, s, _ := source(t, "netbox-4", 5, "graphql", activeOnly)
	src.PublishedAnywhere(published(3), true)
	s.View.Hidden = hides("platform", 5)
	s.View.Before = func(r sottest.Request) {
		if strings.Contains(r.Query, "device(id:") {
			s.View.Hidden = nil
		}
	}
	if out := leftOut(t, "filled in", src, 5); len(out) != 0 {
		t.Errorf("%+v", out)
	}
}

// Left out because its platform is hidden, then port49 restarts and the check fails: it must not come in without the platform, where a
// deny that matches on it would miss it.
func TestAFailedCheckLetsNoNewDeviceIn(t *testing.T) {
	m := activeOnly
	m.Map = map[string]string{"platform": "role.slug", "tenant": "platform.slug"}
	for _, restarted := range []bool{false, true} {
		src, s, _ := source(t, "netbox-4", 5, "graphql", m)
		src.PublishedAnywhere(published(4), true)
		s.View.Hidden = hides("platform", 5)
		if out := leftOut(t, "hidden", src, 4); len(out) != 1 || out[0].Cause != "" {
			t.Fatalf("%+v", out)
		}
		if restarted {
			again, err := New(src.cfg)
			if err != nil {
				t.Fatal(err)
			}
			src = again
			src.PublishedAnywhere(published(4), true)
		}
		s.View.Answer = func(w http.ResponseWriter, r *http.Request) bool {
			return (r.URL.Query().Has("platform_id") || r.URL.Query().Has("id")) && noAnswer(w, r)
		}
		if out := leftOut(t, "the check fails", src, 4); len(out) != 1 || out[0].Device.Name != "leaf-005" || out[0].Cause == "" {
			t.Errorf("restarted %t: %+v", restarted, out)
		}
		// A device that was renamed would lose its logins.
		renamed := published(5)
		renamed[4].Name = "sw-07"
		src.PublishedAnywhere(renamed, true)
		_, err := fetch(src)
		want(t, "renamed", err, "It can't be left out, because it has", "which port49 serves as sw-07 now")
	}
}

// No device has IPv6, and the check for that fails: a new device comes in all the same.
func TestAFailedCheckOfAnAddressKeepsNobodyOut(t *testing.T) {
	src, s, _ := source(t, "netbox-4", 5, "graphql", activeOnly)
	src.PublishedAnywhere(published(3), true)
	s.View.Answer = func(w http.ResponseWriter, r *http.Request) bool {
		return (r.URL.Query().Has("primary_ip6_id") || r.URL.Query().Has("id")) && noAnswer(w, r)
	}
	if out := leftOut(t, "IPv4 only", src, 5); len(out) != 0 {
		t.Errorf("%+v", out)
	}
}

// A virtual machine is left out as a device is.
func TestANewVirtualMachineWithAHiddenFieldIsLeftOut(t *testing.T) {
	for _, stack := range []string{"netbox-4", "nautobot-2"} {
		f := readFields(t, stack)
		f.only = tagged49()
		for _, vm := range f.vms {
			vm["platform"] = nil
		}
		src, _ := f.source(t, "graphql", 50, vmMap(stack))
		src.PublishedAnywhere([]admission.Device{{Name: "leaf-01"}}, true)
		if out := leftOut(t, stack, src, len(f.graphql)); namesIn(out) != "fw-01:platform" {
			t.Errorf("%s: %+v", stack, out)
		}
		// A location gives only a count.
		f = readFields(t, stack)
		if f.only = tagged49(); stack != "nautobot-2" {
			continue
		}
		for _, vm := range f.vms {
			if c, ok := vm["cluster"].(map[string]any); ok {
				vm["cluster"] = map[string]any{"name": c["name"], "location": nil}
			}
		}
		src, _ = f.source(t, "graphql", 50, vmMap(stack))
		src.PublishedAnywhere([]admission.Device{{Name: "leaf-01"}}, true)
		_, err := fetch(src)
		want(t, stack+" location", err, "the location of 1 virtual machine, and port49 could not find out which")
	}
}

// Devices and virtual machines share the limit, and a name is one device also while one of the two is left out.
func TestTheLimitIsForBothLists(t *testing.T) {
	w := func(name string) admission.Withheld { return admission.Withheld{Device: admission.Device{Name: name}} }
	l := listing{inv: admission.Inventory{Devices: published(1), Withheld: []admission.Withheld{w("a"), w("b"), w("vm-1"), w("vm-2")}},
		fail: []func() error{func() error { return &hiddenError{"the token can't see the platform of 2 devices (a, b)"} }}}
	want(t, "four in two lists", l.judgeWithheld(), "of 2 devices (a, b)", "at most 3 new devices for this, and there are 4")
	l.inv.Withheld = l.inv.Withheld[1:]
	if err := l.judgeWithheld(); err != nil {
		t.Error(err)
	}
	if err := sameKept(l, listing{inv: admission.Inventory{Withheld: []admission.Withheld{w("vm-1")}}}); err == nil {
		t.Error("the same name twice, and no error")
	}
}

// The answers that can stay the same for good: a proxy or a token that doesn't allow the request, a release that doesn't know it, a login
// page. The first sync leaves out what is empty and says why, so that port49 starts.
func TestACheckThatNeverWorksDoesNotKeepPort49FromStarting(t *testing.T) {
	answers := map[string]struct {
		status     int
		body, says string
	}{
		"token":    {403, `{"detail": "` + notAllowed + `"}`, "the token works, but its user lacks view permission on dcim.device"},
		"proxy":    {403, "blocked", "HTTP 403"},
		"release":  {400, "{}", "HTTP 400"},
		"moved":    {302, "", "set url to where it points"},
		"login":    {200, "<html>", "not the JSON asked for"},
		"no count": {200, "{}", "gives no count"},
	}
	for name, c := range answers {
		src, s, _ := source(t, "netbox-4", 4, "graphql", activeOnly)
		src.PublishedAnywhere(nil, false)
		s.View.None = map[int][]string{2: {"platform"}}
		s.View.Answer = func(w http.ResponseWriter, r *http.Request) bool {
			if !r.URL.Query().Has("platform_id") && !r.URL.Query().Has("id") {
				return false
			}
			w.WriteHeader(c.status)
			w.Write([]byte(c.body))
			return true
		}
		if out := leftOut(t, name, src, 3); namesIn(out) != "leaf-002:platform" || !strings.Contains(out[0].Cause, c.says) {
			t.Errorf("%s: %+v", name, out)
		}
	}
	// With no device left there is nothing to start with.
	l := listing{inv: admission.Inventory{Withheld: []admission.Withheld{{Fields: []string{"tenant"}, Cause: "HTTP 500"}}}}
	want(t, "none left", l.judgeWithheld(), "no device is left", "may see the tenant of any: HTTP 500")
}

// The counts differ, the time runs out before the device is found, and the second count fails: it must not come in unchecked.
func TestASecondCountThatFailsLetsNoNewDeviceIn(t *testing.T) {
	old := checkTime
	checkTime = 3 * time.Second // the count must fit, also on a slow machine with the race detector
	defer func() { checkTime = old }()
	src, s, _ := source(t, "netbox-4", 5, "graphql", activeOnly)
	src.PublishedAnywhere(published(3), true)
	s.View.None, s.View.Hidden = map[int][]string{4: {"platform"}}, hides("platform", 5)
	counted := false
	s.View.Answer = func(w http.ResponseWriter, r *http.Request) bool {
		q := r.URL.Query()
		if q.Has("platform_id") && counted {
			return noAnswer(w, r)
		}
		counted = counted || q.Has("platform_id")
		return q.Has("id") && hangs(r)
	}
	if out := leftOut(t, "recount", src, 3); namesIn(out) != "leaf-004:platform leaf-005:platform" || out[0].Cause == "" {
		t.Errorf("%+v", out)
	}
}

// Someone moves a device from the file to NetBox, and its tenant can't be checked or seen there: a deny on the tenant must not lose it.
func TestADeviceThatMovesToThisSourceKeepsWhatItHad(t *testing.T) {
	m := activeOnly
	m.Map = map[string]string{"platform": "role.slug", "tenant": "platform.slug"}
	fleet := published(5)
	fleet[4].Attributes = map[string]string{"tenant": "blue"}
	src, s, _ := source(t, "netbox-4", 5, "graphql", m)
	src.LastPublished(published(4))
	src.PublishedAnywhere(fleet, true)
	s.View.Hidden = hides("platform", 5)
	_, err := fetch(src)
	want(t, "hidden", err, "leaf-005", "port49 serves 1 of them now, so don't take them out with this source's filter")
	s.View.Answer = func(w http.ResponseWriter, r *http.Request) bool {
		return (r.URL.Query().Has("platform_id") || r.URL.Query().Has("id")) && noAnswer(w, r)
	}
	_, err = fetch(src)
	want(t, "not checked", err, "of 1 device (leaf-005) is gone, and port49 could not check")
}

// Both lists in one read, with one limit for both, and a line that names all.
func TestDevicesAndVirtualMachinesAreLeftOutTogether(t *testing.T) {
	for _, stack := range []string{"netbox-4", "nautobot-2"} {
		for _, devices := range []int{1, 2} {
			f := readFields(t, stack)
			f.only = &Filter{Status: []string{"active"}}
			for _, vm := range slices.Concat(f.vms, f.restVMs, f.vmsDepth1) {
				if vm["name"] == "leaf-01" {
					vm["name"] = "vm-01" // a device has this name too
				}
			}
			var names []string
			hide := func(l []map[string]any, n int) {
				for _, o := range l {
					if n > 0 && o["platform"] != nil {
						o["platform"], n = nil, n-1
						names = append(names, str(o["name"]))
					}
				}
			}
			hide(f.graphql, devices)
			hide(f.vms, 2)
			src, _ := f.source(t, "graphql", 50, vmMap(stack))
			src.PublishedAnywhere([]admission.Device{{Name: "other"}}, true)
			inv, err := src.Fetch(t.Context())
			if len(names) != devices+2 {
				t.Fatalf("%s: hid %q", stack, names)
			}
			if devices == 1 {
				if err != nil || len(inv.Withheld) != 3 {
					t.Errorf("%s: %+v, %v", stack, inv.Withheld, err)
				}
				continue
			}
			want(t, stack+": four", err, append(names, "at most 3 new devices for this, and there are 4, virtual machines included")...)
		}
	}
}

// A device that is left out needs no location: one that the token can't see doesn't fail the sync for it.
func TestADeviceLeftOutNeedsNoLocation(t *testing.T) {
	for _, hidden := range []bool{false, true} {
		f := readFields(t, "nautobot-2")
		f.locations = drop(f.locations, "Building A")
		n := 0
		for _, d := range f.graphql {
			if hidden && d["name"] == "room-a" {
				d["platform"] = nil
				n++
			}
		}
		src, _ := f.source(t, "graphql", 50, siteMap("Site"))
		src.PublishedAnywhere([]admission.Device{{Name: "other"}}, true)
		inv, err := src.Fetch(t.Context())
		if hidden != (err == nil) || len(inv.Withheld) != n {
			t.Errorf("hidden %t: %+v, %v", hidden, inv.Withheld, err)
		}
	}
}

// A device is added between the two whole reads, with a field that nobody checked: it stays out for now. Published without the field, it
// would fail every later sync.
func TestADeviceAddedBetweenTheReadsStaysOut(t *testing.T) {
	src, s, _ := source(t, "netbox-4", 5, "graphql", activeOnly)
	src.PublishedAnywhere(published(3), true)
	src.LastPublished(published(3))
	s.View.Hidden = hides("platform", 2) // a published one, so the list is read again
	s.Status = map[int]string{5: "planned"}
	s.View.Before = atSecondList(func() { s.View.Hidden, s.Status = hides("platform", 5), nil })
	out := leftOut(t, "added", src, 4)
	if namesIn(out) != "leaf-005:platform" || !strings.Contains(out[0].Cause, "added or changed while port49 was reading") {
		t.Errorf("%+v", out)
	}
	// The next sync checks it.
	if out = leftOut(t, "next", src, 4); namesIn(out) != "leaf-005:platform" || out[0].Cause != "" {
		t.Errorf("%+v", out)
	}
}

// atSecondList calls then just before the whole list is read for the second time.
func atSecondList(then func()) func(sottest.Request) {
	lists := 0
	return func(r sottest.Request) {
		if strings.Contains(r.Query, "device_list") {
			if lists++; lists == 2 {
				then()
			}
		}
	}
}

// leaf-005 is hidden in both reads, and the filter keeps it in the second alone, so nobody checked it: it stays out, or a deny on its
// tenant would miss it.
func TestADeviceThatBecomesActiveBetweenTheReadsStaysOut(t *testing.T) {
	m := activeOnly
	m.Map = map[string]string{"platform": "role.slug", "tenant": "platform.slug"}
	src, s, _ := source(t, "netbox-4", 5, "graphql", m)
	fleet := published(4)
	fleet[1].Attributes = map[string]string{"tenant": "blue"}
	src.PublishedAnywhere(fleet, true)
	s.View.Hidden, s.Status = hides("platform", 2, 5), map[int]string{5: "planned"} // the 2nd is published, so the list is read again
	s.View.Before = atSecondList(func() { s.View.Hidden, s.Status = hides("platform", 5), nil })
	out := leftOut(t, "active by now", src, 4)
	if namesIn(out) != "leaf-005:platform" || !strings.Contains(out[0].Cause, "added or changed while port49 was reading") {
		t.Errorf("%+v", out)
	}
}

// The token loses sight of a served device's tenant between the reads: the sync fails, and doesn't publish the device without it.
func TestAServedDeviceThatLosesItsTenantBetweenTheReadsFailsTheSync(t *testing.T) {
	m := activeOnly
	m.Map = map[string]string{"platform": "role.slug", "tenant": "platform.slug"}
	src, s, _ := source(t, "netbox-4", 5, "graphql", m)
	fleet := published(5)
	for i := range fleet {
		fleet[i].Attributes = map[string]string{"tenant": "blue"}
	}
	src.LastPublished(fleet)
	src.PublishedAnywhere(fleet, true)
	s.View.Hidden = hides("platform", 2)
	s.View.Before = atSecondList(func() { s.View.Hidden = hides("platform", 3) })
	_, err := fetch(src)
	want(t, "lost between the reads", err, "the platform of leaf-003 is gone, and port49 could not check", "added or changed while port49 was reading",
		"This sync changed nothing")
}
