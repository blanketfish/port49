package sot

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/blanketfish/port49/internal/admission"
	"github.com/blanketfish/port49/internal/sot/sottest"
)

var (
	activeOnly = Mapping{Filter: Filter{Status: []string{"active"}}, Addresses: Addresses{Primary: true}}
	noAnswer   = func(w http.ResponseWriter, _ *http.Request) bool {
		w.WriteHeader(http.StatusInternalServerError)
		return true
	}
)

func fetch(src *Source) (int, error) {
	inv, err := src.Fetch(context.Background())
	return len(inv.Devices), err
}

// asked is how many requests since from had a query part, a path part, or a GraphQL query with it.
func asked(s *sottest.Server, from int, part string) int {
	n := 0
	for _, r := range s.Requests()[from:] {
		q, _ := url.QueryUnescape(r.RawQuery)
		if strings.Contains(r.Path+"?"+q+" "+r.Query, part) {
			n++
		}
	}
	return n
}

// want fails unless err is there and has each part.
func want(t *testing.T, name string, err error, parts ...string) {
	t.Helper()
	if err == nil {
		t.Errorf("%s: no error, want %q", name, parts)
		return
	}
	for _, p := range parts {
		if !strings.Contains(err.Error(), p) {
			t.Errorf("%s: want %q in:\n%v", name, p, err)
		}
	}
}

// Every permission the built-in map and a filter need, missing on every device: nothing is published, and the line
// names the field and the permission. Which answer each product gives is L99's.
func TestAMissingPermissionFailsTheSync(t *testing.T) {
	tagged := activeOnly
	tagged.Filter.Tags = []string{"port49"}
	withIP := Mapping{Filter: Filter{HasPrimaryIP: true}, Addresses: Addresses{Primary: true}}
	for _, c := range []struct {
		stacks                  string
		hidden, what, permitted string
		m                       Mapping
	}{
		{"netbox nautobot", "platform", "the platform of 3 devices (leaf-002, leaf-003, leaf-01)", "dcim.platform", activeOnly},
		{"netbox", "primary_ip4", "the primary IPv4 address of 3 devices", "ipam.ipaddress", activeOnly},
		{"netbox", "primary_ip4", "the primary IPv4 address of 3 devices", "ipam.ipaddress", withIP},
		{"nautobot", "primary_ip4", "the primary address of 3 devices", "ipam.ipaddress", activeOnly},
		{"nautobot", "primary_ip4", "the primary address of 3 devices", "ipam.ipaddress", withIP},
		{"netbox nautobot", "tags", `the tag "port49" of 3 devices`, "extras.tag", tagged},
		{"netbox", "role", "the role of leaf-01 and maybe others", "dcim.devicerole", activeOnly},
		{"netbox", "site", "the site of leaf-01 and maybe others", "dcim.site", activeOnly},
		{"nautobot", "role", "the role of 3 devices", "extras.role", activeOnly},
		{"nautobot", "location", "the location of 3 devices", "dcim.location", activeOnly},
		{"nautobot", "status", "the status of 3 devices", "extras.status", activeOnly},
	} {
		for _, stack := range []string{"netbox-3.7", "netbox-4", "nautobot-2", "nautobot-3"} {
			product := strings.SplitN(stack, "-", 2)[0]
			if !strings.Contains(c.stacks, product) {
				continue
			}
			src, s, _ := source(t, stack, 3, "graphql", c.m)
			s.View.Hidden = map[string]func(int) bool{c.hidden: sottest.Everywhere}
			n, err := fetch(src)
			want(t, stack+" "+c.hidden, err, "the token can't see "+c.what, "so this sync changed nothing",
				"view permission on "+c.permitted, "also stays in port49 until this is fixed")
			if n != 0 {
				t.Errorf("%s %s: %d devices", stack, c.hidden, n)
			}
			// primary_ip6 is in the fields session's queries, and not in L30's, which the replay knows.
			if bad := s.Unrecorded(); len(bad) > 0 && !slices.Equal(bad, []string{"primary_ip6"}) {
				t.Errorf("%s: asked for %v, which no run recorded", stack, bad)
			}
		}
	}
}

// Nautobot 1.6 hides nothing (L99), so it is asked nothing more.
func TestNautobot16IsNotChecked(t *testing.T) {
	src, s, _ := source(t, "nautobot-1.6", 3, "graphql", activeOnly)
	s.View.None = map[int][]string{2: {"platform"}}
	if n, err := fetch(src); err != nil || n != 3 || len(s.Requests()) != 4 {
		t.Errorf("%d devices, %v, %d requests", n, err, len(s.Requests()))
	}
}

// The whole line, for a platform hidden on one device of many, beside two that really have none.
func TestTheLineForOneHiddenPlatform(t *testing.T) {
	src, s, _ := source(t, "netbox-4", 120, "graphql", activeOnly)
	s.View.None = map[int][]string{5: {"platform"}, 6: {"platform"}}
	s.View.Hidden = map[string]func(int) bool{"platform": func(i int) bool { return i == 7 }}
	_, err := fetch(src)
	const line = "the token can't see the platform of 1 device (leaf-007). If port49 went on, it could not serve these " +
		"devices, so this sync changed nothing. A device removed from NetBox also stays in port49 until this is fixed. In " +
		"NetBox, give the token's user view permission on dcim.platform. If you can't do that now, keep these devices out " +
		"with this source's filter, for example by status"
	if err == nil || err.Error() != line {
		t.Errorf("got  %v\nwant %s", err, line)
	}

	// On a device that is served now, the filter is no way out: it would take the device out of service.
	src, s, _ = source(t, "netbox-4", 3, "graphql", activeOnly)
	s.View.Hidden = map[string]func(int) bool{"platform": func(i int) bool { return i == 2 }}
	src.LastPublished([]admission.Device{{Name: "leaf-002", Platform: "arista_eos"}})
	_, err = fetch(src)
	want(t, "served", err, "port49 serves 1 of them now, so don't take them out with this source's filter")
}

// What is missing together is said together, on NetBox too, which names one of role and site at a time.
func TestTwoMissingPermissionsAreOneLine(t *testing.T) {
	src, s, _ := source(t, "netbox-4", 3, "graphql", activeOnly)
	s.View.Hidden = map[string]func(int) bool{"role": sottest.Everywhere, "site": sottest.Everywhere, "platform": sottest.Everywhere}
	_, err := fetch(src)
	want(t, "netbox", err, "the role of leaf-01", "the site of leaf-01", "the platform of 3 devices",
		"scopes that match on role or site", "dcim.devicerole, dcim.site, dcim.platform")
	src, s, _ = source(t, "nautobot-3", 3, "graphql", activeOnly)
	s.View.Hidden = map[string]func(int) bool{"role": sottest.Everywhere, "location": sottest.Everywhere}
	_, err = fetch(src)
	want(t, "nautobot", err, "the role of 3 devices", "the location of 3 devices", "extras.role, dcim.location")
}

// A device that really has no platform, tenant or address publishes, for one small request a field, whatever the size.
func TestAReallyEmptyFieldPublishes(t *testing.T) {
	for _, stack := range []string{"netbox-3.7", "netbox-4", "nautobot-2", "nautobot-3"} {
		none := map[int][]string{}
		for i := 2; i <= 200; i++ {
			none[i] = []string{"platform", "primary_ip4"}
		}
		src, s, _ := source(t, stack, 400, "graphql", activeOnly)
		plain, ps, _ := source(t, stack, 400, "graphql", activeOnly)
		for i := 1; i <= 400; i++ {
			s.IPv6, ps.IPv6 = with(s.IPv6, i), with(ps.IPv6, i)
		}
		s.View.None = none
		if n, err := fetch(plain); n != 400 || err != nil {
			t.Fatalf("%s: %d, %v", stack, n, err)
		}
		n, err := fetch(src)
		if n != 400 || err != nil {
			t.Fatalf("%s: %d, %v", stack, n, err)
		}
		// Nothing is null without the empty ones, so nothing is asked then.
		wantMore := 2
		if strings.HasPrefix(stack, "nautobot") {
			wantMore = 1 // every device has an IPv6 address, and Nautobot counts those with neither
		}
		if more := len(s.Requests()) - len(ps.Requests()); more != wantMore {
			t.Errorf("%s: %d more requests, want %d", stack, more, wantMore)
		}
	}
}

func with(m map[int]string, i int) map[int]string {
	if m == nil {
		m = map[int]string{}
	}
	m[i] = fmt.Sprintf("2001:db8::%x/128", i)
	return m
}

// An object whose value is empty can be seen, so no permission is missing.
func TestAnEmptyValueIsNotAHiddenObject(t *testing.T) {
	p := profiles[Nautobot2]
	for _, w := range activeOnly.inUse(p) {
		if w.key == "platform" && (w.none(p, map[string]any{"platform": map[string]any{"network_driver": ""}}) ||
			!w.none(p, map[string]any{"platform": nil})) {
			t.Error("a platform with no network_driver counts as none, or null doesn't")
		}
	}
}

// A hidden IPv6 address beside a visible IPv4 one, and a device that has only one family.
func TestEachAddressFamilyIsItsOwnField(t *testing.T) {
	src, s, _ := source(t, "netbox-4", 3, "graphql", activeOnly)
	s.IPv6 = with(nil, 2)
	if n, err := fetch(src); n != 3 || err != nil {
		t.Fatalf("one device has IPv6, and the token sees it: %d, %v", n, err)
	}
	s.View.Hidden = map[string]func(int) bool{"primary_ip6": sottest.Everywhere}
	_, err := fetch(src)
	want(t, "IPv6", err, "the primary IPv6 address of 1 device (leaf-002)", "ipam.ipaddress")
}

// Nautobot counts the devices with neither address, and has no filter for one family (limits/nautobot-2). So there one
// hidden family is noticed on a device that had it, and a fleet without IPv6 costs one request and no more.
func TestOneAddressFamilyOnNautobot(t *testing.T) {
	src, s, _ := source(t, "nautobot-2", 60, "graphql", activeOnly)
	s.View.None = map[int][]string{60: {"primary_ip4"}}
	if n, err := fetch(src); n != 60 || err != nil || asked(s, 0, "has_primary_ip=false") != 1 || asked(s, 0, "id=0") != 0 {
		t.Fatalf("no IPv6 anywhere: %d, %v", n, err)
	}
	s.IPv6 = with(nil, 2)
	s.View.Hidden = map[string]func(int) bool{"primary_ip6": sottest.Everywhere}
	src.LastPublished([]admission.Device{{Name: "leaf-002", Addresses: []netip.Addr{netip.MustParseAddr("10.5.0.3"),
		netip.MustParseAddr("2001:db8::2")}}})
	from := len(s.Requests())
	_, err := fetch(src)
	want(t, "hidden", err, "the primary IPv6 address of 1 device (leaf-002)", "ipam.ipaddress")
	if n := asked(s, from, "id=0"); n != 1 {
		t.Errorf("%d requests by id", n)
	}
	s.IPv6, s.View.Hidden = nil, nil
	if n, err := fetch(src); n != 60 || err != nil {
		t.Errorf("really removed: %d, %v", n, err)
	}
}

// The counts are of the devices the filter keeps, so a hidden platform on another never matters: not at any sync.
func TestADeviceTheFilterLeavesOutDoesNotMatter(t *testing.T) {
	for _, stack := range []string{"netbox-4", "nautobot-2"} {
		src, s, _ := source(t, stack, 60, "graphql", activeOnly)
		s.Status = map[int]string{60: "planned"}
		s.View.None = map[int][]string{}
		for i := 2; i < 60; i++ {
			s.View.None[i] = []string{"platform"}
		}
		s.View.Hidden = map[string]func(int) bool{"platform": func(i int) bool { return i == 60 }}
		for range 3 {
			from := len(s.Requests())
			if n, err := fetch(src); n != 59 || err != nil || asked(s, from, "?id=")+asked(s, from, "&id=") != 0 {
				t.Errorf("%s: %d, %v, %d requests by id", stack, n, err, asked(s, from, "id=0"))
			}
		}
	}
}

// With the permission missing on a large fleet, one request finds a device, and the number comes from the counts.
func TestALargeFleetIsAskedOnce(t *testing.T) {
	src, s, _ := source(t, "netbox-4", 2000, "graphql", activeOnly)
	s.View.Hidden = map[string]func(int) bool{"platform": sottest.Everywhere}
	_, err := fetch(src)
	want(t, "2,000 devices", err, "the platform of 2000 devices", "and 1997 more")
	if n := asked(s, 0, "id=1&") + asked(s, 0, "id=1 "); n > 1 {
		t.Errorf("%d requests by id", n)
	}
}

// What changes between the reads isn't a missing permission.
func TestAChangeBetweenTheReadsIsNotHidden(t *testing.T) {
	// listed runs then once the first list read is over.
	listed := func(s *sottest.Server, then func()) func(sottest.Request) {
		seen, done := false, false
		return func(r sottest.Request) {
			seen = seen || r.Query != ""
			if seen && !done && strings.Contains(r.RawQuery, "platform_id=null") {
				done = true
				then()
			}
		}
	}
	// Someone fills the platform in: REST has it, and the second read too.
	src, s, _ := source(t, "netbox-4", 3, "graphql", activeOnly)
	s.View.None = map[int][]string{2: {"platform"}}
	s.View.Before = listed(s, func() { s.View.None = nil })
	inv, err := src.Fetch(context.Background())
	if err != nil || len(inv.Devices) != 3 || inv.Devices[1].Platform != "arista_eos" {
		t.Errorf("filled in: %+v, %v", inv.Devices, err)
	}
	// The device is removed: REST doesn't give it, which says nothing about the token.
	src, s, _ = source(t, "netbox-4", 3, "graphql", activeOnly)
	s.View.None = map[int][]string{3: {"platform"}}
	s.View.Before = listed(s, func() { s.SetDevices(2) })
	if n, err := fetch(src); err != nil || n == 0 {
		t.Errorf("removed: %d, %v", n, err)
	}
}

// hangs gives no answer until port49 gives up. It then says the request is dealt with, so that a late answer never reads
// the view while the test changes it.
func hangs(r *http.Request) bool {
	<-r.Context().Done()
	return true
}

// REST fails after GraphQL worked: what was empty and what is new publish, with one line. A device that is served and
// would lose its platform fails the sync, and so does a fleet nobody could log in to.
func TestAFailedCheckFailsOnlyWhatItWouldTakeAway(t *testing.T) {
	old := checkTime
	defer func() { checkTime = old }()
	counts := func(r *http.Request) bool {
		q := r.URL.Query()
		return q.Has("platform_id") || q.Has("id") || q.Has("primary_ip4_id") || q.Has("primary_ip6_id")
	}
	for name, answer := range map[string]func(http.ResponseWriter, *http.Request) bool{
		"HTTP 500": func(w http.ResponseWriter, r *http.Request) bool { return counts(r) && noAnswer(w, r) },
		"REST took too long": func(w http.ResponseWriter, r *http.Request) bool {
			return counts(r) && hangs(r)
		},
	} {
		checkTime = old
		if name == "REST took too long" {
			checkTime = 100 * time.Millisecond // nothing the check asks is answered, so no machine is too slow for it
		}
		src, s, out := source(t, "netbox-4", 3, "graphql", activeOnly)
		s.View.None = map[int][]string{2: {"platform"}}
		s.View.Answer = answer
		// At the first sync too, or a check that never works would keep port49 from starting.
		if inv, err := src.Fetch(context.Background()); err != nil || len(inv.Devices) != 2 || len(inv.Withheld) != 1 {
			t.Errorf("%s: nothing is published yet: %+v, %v", name, inv.Withheld, err)
		}
		src.PublishedAnywhere(published(1), true)
		for range 2 { // leaf-002 is new, so it is left out
			if inv, err := src.Fetch(context.Background()); len(inv.Devices) != 2 || err != nil || len(inv.Withheld) != 1 ||
				inv.Withheld[0].Device.Name != "leaf-002" || !strings.Contains(inv.Withheld[0].Cause, name) {
				t.Errorf("%s: a PDU: %+v, %v", name, inv.Withheld, err)
			}
		}
		src.PublishedAnywhere(published(3), true)
		if n := strings.Count(out.String(), "port49 could not check whether the token may see the platform of every device"); n != 1 ||
			!strings.Contains(out.String(), name) {
			t.Errorf("%s: said %d times: %s", name, n, out)
		}
		src.LastPublished([]admission.Device{{Name: "leaf-002", Platform: "arista_eos"}})
		_, err := fetch(src)
		want(t, name+": a device that was served", err, "the platform of 1 device (leaf-002) is gone, and port49 could not check", name)
		src.LastPublished([]admission.Device{{Name: "leaf-002"}})
		if n, err := fetch(src); n != 3 || err != nil {
			t.Errorf("%s: it had none before: %d, %v", name, n, err)
		}

		bare := published(3) // served, and nothing to lose
		for i := range bare {
			bare[i] = admission.Device{Name: bare[i].Name}
		}
		src.PublishedAnywhere(bare, true)
		s.View.None = map[int][]string{1: {"platform"}, 2: {"platform"}, 3: {"platform"}}
		_, err = fetch(src)
		want(t, name+": no platform", err, "no device has a platform, and port49 could not check")
		s.View.None = map[int][]string{1: {"primary_ip4"}, 2: {"primary_ip4"}, 3: {"primary_ip4"}}
		_, err = fetch(src)
		want(t, name+": no address", err, "no device has an address, and port49 could not check")
	}

	// The filter drops a served device because its tag is gone: that is taken away too.
	checkTime = old
	m := activeOnly
	m.Filter.HasPrimaryIP = true
	src, s, _ := source(t, "netbox-4", 3, "graphql", m)
	s.View.None = map[int][]string{2: {"primary_ip4"}}
	s.View.Answer = func(w http.ResponseWriter, r *http.Request) bool { return counts(r) && noAnswer(w, r) }
	src.LastPublished([]admission.Device{{Name: "leaf-002", Addresses: []netip.Addr{netip.MustParseAddr("10.5.0.3")}}})
	_, err := fetch(src)
	want(t, "dropped by the filter", err, "the primary IPv4 address of 1 device (leaf-002) is gone")
}

// The time runs out before the hidden device is found: the counts still differ, so the sync fails and names the
// permission, without a device.
func TestACheckThatRunsOutOfTimeStillFails(t *testing.T) {
	old := checkTime
	checkTime = 3 * time.Second // the count must fit, also on a slow machine with the race detector
	defer func() { checkTime = old }()
	src, s, _ := source(t, "netbox-4", 300, "graphql", activeOnly)
	s.View.None = map[int][]string{}
	for i := 1; i < 300; i++ {
		s.View.None[i] = []string{"platform"}
	}
	s.View.Hidden = map[string]func(int) bool{"platform": func(i int) bool { return i == 300 }}
	s.View.Answer = func(_ http.ResponseWriter, r *http.Request) bool {
		return r.URL.Query().Has("id") && hangs(r)
	}
	_, err := fetch(src)
	want(t, "out of time", err, "the platform of 1 device, and port49 could not find out which", "dcim.platform")
}

// While a field is hidden, the next syncs ask about one device and stop there. Once the filter leaves that device out,
// as the line advised, the sync goes on.
func TestTheWayOutThroughTheFilterWorks(t *testing.T) {
	for _, stack := range []string{"netbox-4", "nautobot-2"} {
		src, s, _ := source(t, stack, 120, "graphql", activeOnly)
		s.View.Hidden = map[string]func(int) bool{"platform": func(i int) bool { return i == 7 }}
		_, first := fetch(src)
		for range 2 {
			from := len(s.Requests())
			_, again := fetch(src)
			if again == nil || again.Error() != first.Error() || len(s.Requests())-from > 3 {
				t.Errorf("%s: %d requests, %v", stack, len(s.Requests())-from, again)
			}
		}
		s.Status = map[int]string{7: "planned"}
		if n, err := fetch(src); n != 119 || err != nil {
			t.Errorf("%s: the device is kept out: %d, %v", stack, n, err)
		}
		s.Status = nil
		fetch(src)
		s.View.Hidden = nil
		if n, err := fetch(src); n != 120 || err != nil {
			t.Errorf("%s: the permission is there: %d, %v", stack, n, err)
		}
	}
}

// A release that ignores a filter counts every device. The devices themselves then show that nothing is hidden.
func TestAnIgnoredCountFilterFallsBackToTheDevices(t *testing.T) {
	src, s, _ := source(t, "netbox-4", 60, "graphql", activeOnly)
	s.View.None = map[int][]string{2: {"platform"}, 3: {"platform"}}
	s.View.IgnoreFilters = true
	if n, err := fetch(src); n != 60 || err != nil || asked(s, 0, "id=2") == 0 {
		t.Errorf("%d, %v", n, err)
	}
	s.View.Hidden = map[string]func(int) bool{"platform": func(i int) bool { return i == 60 }}
	_, err := fetch(src)
	want(t, "hidden", err, "the platform of leaf-060 and maybe others")
}

// A tag the source doesn't have is a mistake in the filter, and no permission.
func TestATagThatDoesNotExistIsSaid(t *testing.T) {
	m := activeOnly
	m.Filter.Tags = []string{"prot49"}
	src, _, _ := source(t, "netbox-4", 3, "graphql", m)
	_, err := fetch(src)
	want(t, "tag", err, `filter.tags has "prot49", and NetBox has no such tag, or doesn't allow it for devices, so nothing could be kept: `+
		"correct the tag in port49-inventory.yaml and restart port49-inventory, or create or allow it in NetBox")
}

// No device has an interface: hidden, or none there yet, which the line tells apart where it can.
func TestInterfacesThatAreAllMissing(t *testing.T) {
	m := Mapping{Filter: Filter{Status: []string{"active"}}, Addresses: Addresses{AllInterfaces: true}}
	for _, stack := range []string{"netbox-4", "nautobot-2"} {
		src, s, _ := source(t, stack, 3, "graphql", m)
		s.View.Hidden = map[string]func(int) bool{"interfaces": sottest.Everywhere}
		_, err := fetch(src)
		want(t, stack, err, "the token can't see the interfaces", "dcim.interface")

		src, s, out := source(t, stack, 3, "graphql", m)
		s.View.None = map[int][]string{1: {"interfaces"}, 2: {"interfaces"}, 3: {"interfaces"}}
		if stack == "netbox-4" { // whose REST device counts its interfaces
			s.View.Answer = func(w http.ResponseWriter, r *http.Request) bool {
				if r.URL.Query().Has("id") {
					w.Write([]byte(`{"count": 1, "results": [{"id": 1, "name": "leaf-01", "interface_count": 0}]}`))
					return true
				}
				return false
			}
		}
		for range 2 {
			if n, err := fetch(src); n != 3 || err != nil {
				t.Errorf("%s: none yet: %d, %v", stack, n, err)
			}
		}
		if n := strings.Count(out.String(), "port49 can't tell whether there are none yet"); n != 1 {
			t.Errorf("%s: said %d times: %s", stack, n, out)
		}
	}
}

// Over REST a hidden object keeps its display and loses its name (L99).
func TestAHiddenObjectOverREST(t *testing.T) {
	tagged := activeOnly
	tagged.Filter.Tags = []string{"port49"}
	for hidden, what := range map[string]string{"platform": "the platform of 3 devices", "location": "the location of 3 devices",
		"status": "the status of 3 devices", "primary_ip4": "the primary IPv4 address of 3 devices", "tags": `the tag "port49" of 3 devices`} {
		src, s, _ := source(t, "nautobot-3", 3, "rest", tagged)
		if n, err := fetch(src); n != 3 || err != nil {
			t.Fatalf("with every permission: %d, %v", n, err)
		}
		s.View.Hidden = map[string]func(int) bool{hidden: sottest.Everywhere}
		_, err := fetch(src)
		want(t, hidden, err, "the token can't see "+what)
	}
}

// The texts NetBox answers with a 403 (limits/netbox-4) tell a wrong token from a missing permission, and an unknown
// one names both.
func TestARefusalSaysWhichOfTheTwoItIs(t *testing.T) {
	u := &url.URL{Scheme: "https", Host: "netbox", Path: "/api/dcim/devices/"}
	for body, c := range map[string]struct{ has, not string }{
		`{"detail": "Invalid v1 token"}`:                                   {"the token is wrong or has expired", "lacks"},
		`{"detail": "Invalid token"}`:                                      {"the token is wrong or has expired", "lacks"},
		`"Invalid v2 token"`:                                               {"the token is wrong or has expired", "lacks"},
		`{"detail": "You do not have permission to perform this action."}`: {"its user lacks view permission on dcim.device", "expired"},
		`<html>Forbidden</html>`:                                           {"Or its user lacks view permission on dcim.device", "html"},
	} {
		err := refusal(http.MethodGet, u, answer{403, []byte(body)})
		if !strings.Contains(err.Error(), c.has) || strings.Contains(err.Error(), c.not) {
			t.Errorf("%s: %v", body, err)
		}
	}
	var e *statusErr
	if !errors.As(refusal(http.MethodGet, u, answer{500, nil}), &e) || e.Error() != "GET /api/dcim/devices/ answered HTTP 500" {
		t.Errorf("%v", e)
	}
}

func published(n int) []admission.Device {
	var out []admission.Device
	for i := 1; i <= n; i++ {
		out = append(out, admission.Device{Name: sottest.Name(i), Platform: "arista_eos", Addresses: []netip.Addr{
			netip.MustParsePrefix(sottest.Addr(i, 5)).Addr()}})
	}
	return out
}

// A check that fails takes nothing from a device that loses nothing: a fleet without IPv6 under has_primary_ip, and a
// device whose IPv4 address comes from an interface.
func TestAFailedCheckLeavesAHealthyFleetAlone(t *testing.T) {
	fails := func(w http.ResponseWriter, r *http.Request) bool {
		q := r.URL.Query()
		return (q.Has("id") || q.Has("primary_ip4_id") || q.Has("primary_ip6_id")) && noAnswer(w, r)
	}
	for _, stack := range []string{"netbox-4", "nautobot-2"} {
		m := activeOnly
		m.Filter.HasPrimaryIP = true
		src, s, _ := source(t, stack, 5, "graphql", m)
		s.View.Answer = fails
		src.LastPublished(published(5))
		if n, err := fetch(src); n != 5 || err != nil {
			t.Errorf("%s: no IPv6: %d, %v", stack, n, err)
		}

		m = Mapping{Addresses: Addresses{Primary: true, AllInterfaces: true}}
		src, s, _ = source(t, stack, 5, "graphql", m)
		s.View.None = map[int][]string{}
		for i := 1; i <= 5; i++ {
			s.IPv6, s.View.None[i] = with(s.IPv6, i), []string{"primary_ip4"}
		}
		inv, err := src.Fetch(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		src.LastPublished(inv.Devices)
		s.View.Answer = fails
		if n, err := fetch(src); n != 5 || err != nil {
			t.Errorf("%s: IPv4 from an interface: %d, %v", stack, n, err)
		}
	}
}

// Addresses that came from interfaces and are all gone at once aren't published away, before a restart or after it.
func TestInterfaceAddressesThatAllGoFailTheSync(t *testing.T) {
	m := Mapping{Addresses: Addresses{AllInterfaces: true}}
	for _, restarted := range []bool{false, true} {
		src, s, _ := source(t, "nautobot-2", 3, "graphql", m)
		if restarted {
			src.LastPublished(published(3))
		} else if _, err := fetch(src); err != nil {
			t.Fatal(err)
		}
		s.View.None = map[int][]string{1: {"interfaces"}, 2: {"interfaces"}, 3: {"interfaces"}}
		_, err := fetch(src)
		want(t, "all gone", err, "no device has any interfaces now, and some had before", "dcim.interface",
			"A device removed from Nautobot also stays in port49 until this is fixed")
	}
}

// Interfaces that were really removed, beside primary addresses: the line's way out, a restart, works.
func TestARestartAcceptsRemovedInterfaces(t *testing.T) {
	m := Mapping{Addresses: Addresses{Primary: true, AllInterfaces: true}}
	src, s, _ := source(t, "nautobot-2", 3, "graphql", m)
	inv, err := src.Fetch(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	s.View.None = map[int][]string{1: {"interfaces"}, 2: {"interfaces"}, 3: {"interfaces"}}
	src.LastPublished(inv.Devices)
	_, err = fetch(src)
	want(t, "removed", err, "If they were removed on purpose, restart port49-inventory")
	again, err := New(src.cfg)
	if err != nil {
		t.Fatal(err)
	}
	again.LastPublished(inv.Devices)
	if n, err := fetch(again); n != 3 || err != nil {
		t.Errorf("after a restart: %d, %v", n, err)
	}
}

// A check that breaks again after it worked is said again.
func TestACheckThatBreaksAgainIsSaidAgain(t *testing.T) {
	src, s, out := source(t, "netbox-4", 3, "graphql", activeOnly)
	src.PublishedAnywhere([]admission.Device{{Name: "leaf-002"}}, true)
	s.View.None = map[int][]string{2: {"platform"}}
	for _, broken := range []bool{true, true, false, true} {
		s.View.Answer = func(w http.ResponseWriter, r *http.Request) bool {
			return broken && (r.URL.Query().Has("platform_id") || r.URL.Query().Has("id")) && noAnswer(w, r)
		}
		if n, err := fetch(src); n != 3 || err != nil {
			t.Fatalf("%d, %v", n, err)
		}
	}
	if n := strings.Count(out.String(), "may see the platform of every device"); n != 2 {
		t.Errorf("said %d times, want 2:\n%s", n, out)
	}
}

// A proxy that blocks the interface list says nothing about the token.
func TestAProxysRefusalIsNoMissingPermission(t *testing.T) {
	src, s, _ := source(t, "nautobot-2", 3, "graphql", Mapping{Addresses: Addresses{Primary: true, AllInterfaces: true}})
	s.View.None = map[int][]string{1: {"interfaces"}, 2: {"interfaces"}, 3: {"interfaces"}}
	s.View.Answer = func(w http.ResponseWriter, r *http.Request) bool {
		if !strings.Contains(r.URL.Path, "interfaces") {
			return false
		}
		w.WriteHeader(http.StatusForbidden)
		w.Write([]byte("<html>blocked</html>"))
		return true
	}
	if n, err := fetch(src); n != 3 || err != nil {
		t.Errorf("%d, %v", n, err)
	}
}

// NetBox fails the whole list over a hidden role, also on a device the filter leaves out, so the filter is no way out.
func TestTheFilterIsNoWayOutOfAHiddenRole(t *testing.T) {
	src, s, _ := source(t, "netbox-4", 3, "graphql", activeOnly)
	s.Status = map[int]string{2: "planned"}
	s.View.Hidden = map[string]func(int) bool{"role": func(i int) bool { return i == 2 }}
	src.LastPublished(published(1))
	_, err := fetch(src)
	want(t, "role", err, "the role of leaf-002")
	if err != nil && strings.Contains(err.Error(), "filter") {
		t.Errorf("%v", err)
	}
}

// A short sync_timeout leaves the sync the time to go on after a slow check.
func TestASlowCheckLeavesTimeForTheSync(t *testing.T) {
	src, s, _ := source(t, "netbox-4", 3, "graphql", activeOnly)
	src.PublishedAnywhere([]admission.Device{{Name: "leaf-002"}}, true) // served without a platform, so nothing is lost
	s.View.None = map[int][]string{2: {"platform"}}
	s.View.Answer = func(_ http.ResponseWriter, r *http.Request) bool {
		return (r.URL.Query().Has("id") || r.URL.Query().Has("platform_id")) && hangs(r)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	if inv, err := src.Fetch(ctx); len(inv.Devices) != 3 || err != nil {
		t.Errorf("%d, %v", len(inv.Devices), err)
	}
}

// A dry run reads through a copy: it knows what the source knows, and leaves nothing in it.
func TestACopyKnowsWhatTheSourceKnowsAndLeavesItAlone(t *testing.T) {
	m := Mapping{Addresses: Addresses{AllInterfaces: true}}
	src, s, _ := source(t, "nautobot-2", 3, "graphql", m)
	if _, err := fetch(src); err != nil {
		t.Fatal(err)
	}
	src.LastPublished(published(3))
	src.machines = &Source{cfg: src.cfg, c: src.c, said: map[string]bool{"x": true}, saidDevice: map[string]bool{}}
	src.PublishedAnywhere(published(3), true)
	before, beforeVMs := src.Copy(src.cfg.Log), src.machines.Copy(src.cfg.Log)
	s.View.None = map[int][]string{1: {"interfaces"}, 2: {"interfaces"}, 3: {"interfaces"}}
	var log bytes.Buffer
	dry := src.Copy(&log)
	dry.machines = nil
	if _, err := fetch(dry); err == nil || !strings.Contains(err.Error(), "some had before") {
		t.Errorf("the copy forgot what the source read: %v", err)
	}
	dry.note("only the copy says this")
	dry.ConfirmAgainst([]string{"leaf-009"})
	dry.WasOnTLS(map[string]bool{"leaf-009": true})
	dry.LastPublished(nil)
	dry.PublishedAnywhere(nil, false)
	if after := src.Copy(src.cfg.Log); !reflect.DeepEqual(after, before) || !reflect.DeepEqual(src.machines.Copy(src.cfg.Log), beforeVMs) {
		t.Errorf("a dry run changed the source:\n%+v\n%+v", after, before)
	}
	if !strings.Contains(log.String(), "only the copy says this") {
		t.Errorf("%q", log.String())
	}
	// Every field a Source has is copied: one added later must be too.
	v := reflect.ValueOf(src.Copy(src.cfg.Log)).Elem()
	for i := range v.NumField() {
		name := v.Type().Field(i).Name
		if f := reflect.ValueOf(src).Elem().Field(i); name != "mu" && !f.IsZero() && v.Field(i).IsZero() {
			t.Errorf("Copy leaves out %s", name)
		}
	}
	if n := v.NumField(); n != 14 {
		t.Errorf("Source has %d fields: does Copy copy the new one?", n)
	}
}
