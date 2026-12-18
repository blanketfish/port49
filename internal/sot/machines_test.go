package sot

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/blanketfish/port49/internal/admission"
)

// The recordings' virtual machines (tests/lab/sot/fields, L99): fw-01 with a tag and every field, fw-02 with none, on
// NetBox fw-03 with a site and no cluster, leaf-01 of a device's name and without the tag, and plain ones to fill pages.

var allStacks = []string{"netbox-3.7", "netbox-4", "nautobot-1.6", "nautobot-2", "nautobot-3"}

func tagged49() *Filter { return &Filter{Status: []string{"active"}, Tags: []string{"port49"}} }

// vmMap is the built-in map of stack and its tenant, by slug: no recorded platform has a driver on every release.
func vmMap(stack string) Mapping {
	m := Mapping{Map: map[string]string{"platform": "platform.slug", "site": "site.slug", "role": "role.slug", "tenant": "tenant.slug",
		"os_version": "custom_fields.os_version"}, Filter: Filter{Status: []string{"active"}}, Addresses: Addresses{Primary: true}}
	if stack == "nautobot-2" || stack == "nautobot-3" {
		m.Map = map[string]string{"platform": "platform.name", "site": "location.name", "role": "role.name", "tenant": "tenant.name",
			"os_version": "custom_fields.os_version"}
	}
	return m
}

func named2(inv admission.Inventory, name string) []admission.Device {
	var out []admission.Device
	for _, d := range inv.Devices {
		if d.Name == name {
			out = append(out, d)
		}
	}
	return out
}

func askedFor(f *recordedFields, part string) bool {
	return slices.ContainsFunc(f.asked, func(p string) bool { return strings.Contains(p, part) })
}

// Nobody who doesn't ask for virtual machines needs their permission, and no request for them is sent.
func TestVirtualMachinesAreOffByDefault(t *testing.T) {
	for _, stack := range allStacks {
		f := readFields(t, stack)
		f.refused = []string{"/api/virtualization/virtual-machines/"}
		src, _ := f.source(t, "graphql", 50, vmMap(stack))
		inv, err := src.Fetch(t.Context())
		if err != nil || len(inv.Devices) != len(f.graphql) || askedFor(f, "virtualization") {
			t.Errorf("%s: %d, %v", stack, len(inv.Devices), err)
		}
	}
}

// With a tag: fw-01 alone, with the same facts as a device has. leaf-01 doesn't carry the tag, so the device of that name
// is no conflict.
func TestATaggedVirtualMachineIsRead(t *testing.T) {
	for _, stack := range allStacks {
		for _, api := range []string{"graphql", "rest"} {
			m := vmMap(stack)
			if api == "rest" && strings.HasSuffix(m.Map["site"], "location.name") {
				m.Map["site"] = "location_type.Site" // location.name isn't given over REST: TestWhatRESTDoesNotGive
			}
			f := readFields(t, stack)
			f.only = tagged49()
			src, out := f.source(t, api, 50, m)
			inv, err := src.Fetch(t.Context())
			got := named2(inv, "fw-01")
			if err != nil || len(got) != 1 || len(inv.Devices) != len(f.graphql)+1 || len(named2(inv, "leaf-01")) != 1 {
				t.Errorf("%s %s: %d, %v", stack, api, len(inv.Devices), err)
				continue
			}
			if d := got[0]; d.Platform != "arista_eos" || d.Attributes["site"] != "dc1" || d.Attributes["role"] != "leaf" ||
				d.Attributes["tenant"] != "blue" || d.Attributes["os_version"] != "10.2" || addrs(d.Addresses) != "10.0.2.5" {
				t.Errorf("%s %s: %+v", stack, api, d)
			}
			if strings.Contains(out.String(), "could not check") || strings.Contains(out.String(), "custom field") {
				t.Errorf("%s %s: said %s", stack, api, out)
			}
		}
	}
}

// Every machine, without a tag, and one named as a device is: that stops the sync, with both in the line.
func TestAMachineAndADeviceOfOneNameStopTheSync(t *testing.T) {
	for _, stack := range allStacks {
		f := readFields(t, stack)
		f.only = &Filter{Status: []string{"active"}}
		src, _ := f.source(t, "graphql", 50, vmMap(stack))
		_, err := fetch(src)
		want(t, stack, err, "leaf-01 is the name of a device and of a virtual machine", "this sync changed nothing",
			"virtual_machines.filter.tags")

		f = readFields(t, stack)
		f.vms, f.restVMs = drop(f.vms, "leaf-01"), drop(f.restVMs, "leaf-01")
		f.only = &Filter{Status: []string{"active"}}
		src, _ = f.source(t, "graphql", 20, vmMap(stack)) // three pages
		if stack == "netbox-3.7" {
			src, _ = f.source(t, "graphql", 50, vmMap(stack))
		}
		inv, err := src.Fetch(t.Context())
		if err != nil || len(inv.Devices) != len(f.graphql)+len(f.vms) || len(named2(inv, "fw-02")) != 1 || named2(inv, "fw-02")[0].Attributes["site"] != "" {
			t.Errorf("%s: %d of %d and %d, %v", stack, len(inv.Devices), len(f.graphql), len(f.vms), err)
			continue
		}
		if strings.HasPrefix(stack, "netbox") && named2(inv, "fw-03")[0].Attributes["site"] != "dc1" {
			t.Errorf("%s: a machine with a site and no cluster: %+v", stack, named2(inv, "fw-03"))
		}
	}
}

// A machine's place is its cluster's, and the search for a type of location starts there.
func TestTheSiteAboveAMachinesCluster(t *testing.T) {
	for _, stack := range []string{"nautobot-2", "nautobot-3"} {
		for _, api := range []string{"graphql", "rest"} {
			f := readFields(t, stack)
			f.only = tagged49()
			src, _ := f.source(t, api, 50, Mapping{Map: map[string]string{"platform": "platform.name", "site": "location_type.Site",
				"region": "location_type.Region"}, Addresses: Addresses{Primary: true}})
			inv, err := src.Fetch(t.Context())
			if err != nil || len(named2(inv, "fw-01")) != 1 {
				t.Fatalf("%s %s: %v", stack, api, err)
			}
			if a := named2(inv, "fw-01")[0].Attributes; a["site"] != "dc1" || a["region"] != "emea" {
				t.Errorf("%s %s: %v", stack, api, a)
			}
		}
	}
}

// REST gives only the id of a cluster's location, so a name is refused before anything is read, with the way out.
func TestWhatRESTDoesNotGive(t *testing.T) {
	f := readFields(t, "nautobot-2")
	f.only = tagged49()
	src, _ := f.source(t, "rest", 50, vmMap("nautobot-2"))
	_, err := fetch(src)
	want(t, "location.name", err, "map.site: location.name is not read over REST for virtual machines", "location_type.<type>")
}

// Each permission a machine's fields need, missing: the line names the field, the machine and the permission.
func TestAHiddenFieldOfAVirtualMachine(t *testing.T) {
	for _, stack := range []string{"netbox-3.7", "netbox-4", "nautobot-2", "nautobot-3"} {
		netbox := strings.HasPrefix(stack, "netbox")
		for field, c := range map[string]struct{ what, permission string }{
			"platform":    {"the platform of 1 virtual machine (fw-01)", "dcim.platform"},
			"tenant":      {"the tenant of 1 virtual machine (fw-01)", "tenancy.tenant"},
			"role":        {"the role of 1 virtual machine (fw-01)", map[bool]string{true: "dcim.devicerole", false: "extras.role"}[netbox]},
			"site":        {"the site of 1 virtual machine (fw-01)", "dcim.site"},
			"cluster":     {"the cluster of 1 virtual machine (fw-01)", "virtualization.cluster"},
			"location":    {"the location of 1 virtual machine, and port49 could not find out which", "dcim.location"},
			"status":      {"the status of ", "extras.status"},
			"primary_ip4": {"address of 1 virtual machine (fw-01)", "ipam.ipaddress"},
			"tags":        {`the tag "port49" of 1 virtual machine (fw-01)`, "extras.tag"},
		} {
			if netbox && slices.Contains([]string{"cluster", "location", "status", "tags"}, field) && (field != "tags" || stack == "netbox-3.7") ||
				!netbox && field == "site" {
				continue
			}
			f := readFields(t, stack)
			f.only = tagged49()
			for _, vm := range f.vms {
				switch field {
				case "location":
					if c, ok := vm["cluster"].(map[string]any); ok {
						c = map[string]any{"name": c["name"], "location": nil}
						vm["cluster"] = c
					}
				case "tags":
					vm["tags"] = []any{}
				default:
					vm[field] = nil
				}
			}
			src, _ := f.source(t, "graphql", 50, vmMap(stack))
			n, err := fetch(src)
			want(t, stack+" "+field, err, "the token can't see ", c.what, c.permission, "changed nothing")
			if n != 0 {
				t.Errorf("%s %s: %d published", stack, field, n)
			}
			if field == "cluster" && err != nil && strings.Contains(err.Error(), "location") {
				t.Errorf("%s: a hidden cluster is all that is missing: %v", stack, err)
			}
		}
	}
}

// A tag that doesn't exist is named with the key it is under, and a machine whose name can't be printed is told from a
// device with the same ID.
func TestWhatAMachineIsCalled(t *testing.T) {
	f := readFields(t, "nautobot-2")
	f.only, f.noTag = tagged49(), true
	f.vms, f.restVMs, f.vmsDepth1 = drop(f.vms, "fw-01"), drop(f.restVMs, "fw-01"), drop(f.vmsDepth1, "fw-01")
	src, _ := f.source(t, "graphql", 50, vmMap("nautobot-2"))
	_, err := fetch(src)
	want(t, "tag", err, `virtual_machines.filter.tags has "port49", and Nautobot has no such tag, so nothing could be kept: `+
		"correct the tag in port49-inventory.yaml and restart port49-inventory, or create it in Nautobot")
	p := profiles[NetBox4]
	raw := map[string]any{"id": "7", "name": "pdu rack 4", "status": "active"}
	d, _, _ := (Mapping{}).device(p, "graphql", raw)
	vm, _, _ := (Mapping{}).device(p.virtualMachines(), "graphql", raw)
	if d.SourceID != "7" || vm.SourceID != "7 (virtual machine)" {
		t.Errorf("%q and %q", d.SourceID, vm.SourceID)
	}
}

// A tag made for devices alone gives no machine and no error (limits/nautobot-2), so port49 says that it found none. It's no
// failure, and it is said again only after there was one.
func TestAFilterThatKeepsNoMachineIsSaid(t *testing.T) {
	for _, stack := range allStacks {
		for _, api := range []string{"graphql", "rest"} {
			m := vmMap(stack)
			if api == "rest" && strings.HasSuffix(m.Map["site"], "location.name") {
				m.Map["site"] = "location_type.Site"
			}
			f := readFields(t, stack)
			f.only = tagged49()
			vms, rest, depth1 := f.vms, f.restVMs, f.vmsDepth1
			none := func() { f.vms, f.restVMs, f.vmsDepth1 = drop(vms, "fw-01"), drop(rest, "fw-01"), drop(depth1, "fw-01") }
			src, out := f.source(t, api, 50, m)
			said := func() int {
				return strings.Count(out.String(), `virtual_machines.filter keeps no virtual machine (tags "port49")`)
			}
			for i, step := range []struct {
				tagged bool
				want   int
			}{{true, 0}, {false, 1}, {false, 1}, {true, 1}, {false, 2}} {
				if f.vms, f.restVMs, f.vmsDepth1 = vms, rest, depth1; !step.tagged {
					none()
				}
				src.ConfirmAgainst(nil)
				if n, err := fetch(src); err != nil || n < len(f.graphql) || said() != step.want {
					t.Fatalf("%s %s, read %d: %d, %v, said %d times: %s", stack, api, i, n, err, said(), out)
				}
			}
			if types := strings.Contains(out.String(), "content types"); types != strings.HasPrefix(stack, "nautobot") {
				t.Errorf("%s: %s", stack, out)
			}
		}
	}
}

// With tags: [] there is no tag to look at.
func TestNoMachineAtAllIsSaidWithoutATag(t *testing.T) {
	f := readFields(t, "nautobot-2")
	f.only, f.vms, f.restVMs, f.vmsDepth1 = &Filter{Tags: []string{}}, nil, nil, nil
	src, out := f.source(t, "graphql", 50, vmMap("nautobot-2"))
	if _, err := fetch(src); err != nil || !strings.Contains(out.String(), "keeps no virtual machine. ") || strings.Contains(out.String(), "tag") {
		t.Errorf("%v: %s", err, out)
	}
}

// Half a read never looks like a removal: without the list, or when it fails, the source fails.
func TestAFailedListOfMachinesFailsTheSource(t *testing.T) {
	for _, stack := range allStacks {
		f := readFields(t, stack)
		f.only, f.refused = tagged49(), []string{"/api/virtualization/virtual-machines/"}
		src, _ := f.source(t, "graphql", 50, vmMap(stack))
		n, err := fetch(src)
		if want(t, stack, err, "its user lacks view permission on virtualization.virtualmachine"); n != 0 {
			t.Errorf("%s: %d", stack, n)
		}
		f = readFields(t, stack)
		f.only, f.failing = tagged49(), []string{"/api/virtualization/virtual-machines/"}
		src, _ = f.source(t, "graphql", 50, vmMap(stack))
		if n, err := fetch(src); n != 0 || err == nil {
			t.Errorf("%s: %d, %v", stack, n, err)
		}
	}
}

// Interface addresses of machines need a permission of their own.
func TestAMachinesInterfaces(t *testing.T) {
	for _, stack := range allStacks {
		f := readFields(t, stack)
		f.only = tagged49()
		m := vmMap(stack)
		m.Addresses = Addresses{Interfaces: []string{"loopback", "Loopback0"}}
		src, _ := f.source(t, "graphql", 50, m)
		inv, err := src.Fetch(t.Context())
		if err != nil || len(named2(inv, "fw-01")) != 1 || addrs(named2(inv, "fw-01")[0].Addresses) != "10.0.2.6" {
			t.Errorf("%s: %+v, %v", stack, named2(inv, "fw-01"), err)
		}
		if stack == "nautobot-1.6" {
			continue
		}
		f = readFields(t, stack)
		f.only, f.refused = tagged49(), []string{"/api/virtualization/interfaces/"}
		for _, vm := range f.vms {
			vm["interfaces"] = []any{}
		}
		src, _ = f.source(t, "graphql", 50, m)
		_, err = fetch(src)
		want(t, stack, err, "the token can't see the interfaces", "virtualization.vminterface")
	}
}

// A name that is gone is asked for in each list that lacks it. The bundle doesn't say which list a name came from, and a
// device the filter leaves out may have it too.
func TestAMachineThatIsGoneIsConfirmed(t *testing.T) {
	for _, stack := range allStacks {
		f := readFields(t, stack)
		f.only = &Filter{Status: []string{"active"}}
		m := vmMap(stack)
		m.Filter.Status = []string{"planned"} // leaves out every device, leaf-01 among them
		// A rename moves leaf-01 out of the page GraphQL gives, and REST still has it.
		for _, vm := range f.vms {
			if vm["name"] == "leaf-01" {
				vm["name"] = "z-leaf-01"
			}
		}
		src, _ := f.source(t, "graphql", 50, m)
		src.ConfirmAgainst([]string{"leaf-01"})
		_, err := fetch(src)
		want(t, stack+", still there", err, "still there and in scope when asked for by name")

		f.restVMs, f.vmsDepth1 = drop(f.restVMs, "leaf-01"), drop(f.vmsDepth1, "leaf-01")
		f.vms = drop(f.vms, "z-leaf-01")
		src, _ = f.source(t, "graphql", 50, m)
		src.ConfirmAgainst([]string{"leaf-01"})
		if n, err := fetch(src); err != nil || n != len(f.vms) || !askedFor(f, "name=leaf-01") {
			t.Errorf("%s, really gone: %d, %v", stack, n, err)
		}
	}
}

// A device and a machine may have one id: NetBox numbers both from 1. Both are read.
func TestIDsAreComparedWithinOneList(t *testing.T) {
	f := readFields(t, "netbox-4")
	if fmt.Sprint(f.graphql[0]["id"]) != "1" || fmt.Sprint(f.vms[0]["id"]) != "1" {
		t.Fatal("the recording numbers them otherwise")
	}
	f.only = tagged49()
	src, _ := f.source(t, "graphql", 50, vmMap("netbox-4"))
	if n, err := fetch(src); n != len(f.graphql)+1 || err != nil {
		t.Errorf("%d, %v", n, err)
	}
}

// A served device and a machine without the tag have one name. A check of the machines that fails takes nothing from the
// device.
func TestAFailedCheckOfMachinesLeavesADeviceAlone(t *testing.T) {
	for _, stack := range []string{"netbox-4", "nautobot-2"} {
		f := readFields(t, stack)
		f.only, f.failQuery = tagged49(), true
		f.vms, f.restVMs, f.vmsDepth1 = drop(f.vms, "fw-01"), drop(f.restVMs, "fw-01"), drop(f.vmsDepth1, "fw-01")
		src, _ := f.source(t, "graphql", 50, vmMap(stack))
		src.LastPublished([]admission.Device{{Name: "leaf-01", Platform: "arista_eos"}})
		if n, err := fetch(src); n != len(f.graphql) || err != nil {
			t.Errorf("%s: %d, %v", stack, n, err)
		}
	}
}

// The way out names the filter of the machines: the source's own is for devices, and an edit there would take devices out.
func TestTheWayOutForAMachineIsItsOwnFilter(t *testing.T) {
	f := readFields(t, "netbox-4")
	f.only = tagged49()
	for _, vm := range f.vms {
		vm["platform"] = nil
	}
	src, _ := f.source(t, "graphql", 50, vmMap("netbox-4"))
	_, err := fetch(src)
	want(t, "new", err, "keep these virtual machines out with this source's virtual_machines.filter, for example by status")
	src.LastPublished([]admission.Device{{Name: "fw-01", Platform: "arista_eos"}})
	_, err = fetch(src)
	want(t, "served", err, "port49 serves 1 of them now, so don't take them out with this source's virtual_machines.filter")
}
