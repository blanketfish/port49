package sot

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/blanketfish/port49/internal/admission"
	"github.com/blanketfish/port49/internal/sot/sottest"
)

// These tests run the connector against what the products themselves answered to a token with one permission missing or
// limited (tests/lab/sot/limits, L99), so that sottest's replay, which is a model, can't drift from them.

// recordedStacks is the stacks that have a recording.
var recordedStacks = []string{"netbox-3.7", "netbox-4", "nautobot-1.6", "nautobot-2", "nautobot-3"}

// recordedAnswer is one answer in limits.json or wrong-token.json. An answer that was the same as with every permission
// holds no body.
type recordedAnswer struct {
	Read   string          `json:"read"`
	Step   string          `json:"step"`
	Path   string          `json:"path"`
	Status int             `json:"status"`
	Same   bool            `json:"same_as_every_permission"`
	Body   json.RawMessage `json:"body"`
}

type recordedCase struct {
	Case    string           `json:"case"`
	Answers []recordedAnswer `json:"answers"`
}

func readRecording(t *testing.T, stack, file string, v any) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "tests", "lab", "sot", "limits", stack, file))
	if err == nil {
		err = json.Unmarshal(raw, v)
	}
	if err != nil {
		t.Fatal(err)
	}
}

// recordedCases is every case of stack, the bodies that were the same filled in from the first.
func recordedCases(t *testing.T, stack string) []recordedCase {
	t.Helper()
	var r struct {
		Cases []recordedCase `json:"cases"`
	}
	readRecording(t, stack, "limits.json", &r)
	if len(r.Cases) == 0 || r.Cases[0].Case != "every permission" {
		t.Fatalf("%s: no case with every permission", stack)
	}
	every := map[string]recordedAnswer{}
	for _, a := range r.Cases[0].Answers {
		every[a.Read] = a
	}
	for _, c := range r.Cases[1:] {
		for i, a := range c.Answers {
			if a.Same {
				c.Answers[i].Body = every[a.Read].Body
			}
		}
	}
	return r.Cases
}

// filterKey is a REST request without its limit, its filters in order: the recorder and the connector may ask for other
// numbers of devices, and the count is the same.
func filterKey(path string) string {
	u, _ := url.Parse(path)
	q := u.Query()
	q.Del("limit")
	return u.Path + "?" + q.Encode()
}

// recordedServer answers as c recorded it. A request that no run recorded fails the test. Two answers are put together
// from recorded ones: devices asked for by id are picked from the whole REST list, and a GraphQL list asked again
// without the field NetBox named in its error is the one with every permission, less what hidden says.
func recordedServer(t *testing.T, stack string, every, c recordedCase, hidden []string) (string, string) {
	t.Helper()
	by := map[string]recordedAnswer{}
	for _, a := range c.Answers {
		by[a.Read] = a
		if a.Path != "" && !strings.HasSuffix(a.Path, "/graphql/") {
			by[filterKey(a.Path)] = a
		}
	}
	var status struct {
		Body json.RawMessage `json:"body"`
	}
	readRecording(t, stack, "status.json", &status)
	list := map[string]string{"netbox": "device_list", "nautobot": "devices"}[strings.SplitN(stack, "-", 2)[0]]
	devices := func(body json.RawMessage) []map[string]any {
		var b struct {
			Data map[string][]map[string]any `json:"data"`
		}
		json.Unmarshal(body, &b)
		return b.Data[list]
	}
	srv, ca := sottest.TLS(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		answer := func(status int, body any) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(status)
			json.NewEncoder(w).Encode(body)
		}
		if r.Method == http.MethodPost {
			raw, _ := io.ReadAll(r.Body)
			var q struct {
				Query string `json:"query"`
			}
			json.Unmarshal(raw, &q)
			if strings.Contains(q.Query, "device(id: ") {
				if quoted := strings.Contains(q.Query, `device(id: "`); quoted != (list == "devices") {
					t.Errorf("%s: no run recorded the id in the form of %s", stack, q.Query)
				}
				answer(by["device_by_id"].Status, by["device_by_id"].Body)
				return
			}
			a := by["devices"]
			devs := devices(a.Body)
			if devs == nil {
				var e struct {
					Errors []struct {
						Path []any `json:"path"`
					} `json:"errors"`
				}
				json.Unmarshal(a.Body, &e)
				if len(e.Errors) == 0 || strings.Contains(q.Query, fmt.Sprint(e.Errors[0].Path[2])+" {") {
					answer(a.Status, a.Body)
					return
				}
				devs = devices(every.Answers[0].Body)
				for _, d := range devs {
					for _, k := range hidden {
						d[k] = nil
					}
				}
				for _, k := range []string{"role", "site"} {
					if slices.Contains(hidden, k) && strings.Contains(q.Query, k+" {") {
						answer(http.StatusOK, map[string]any{"data": nil, "errors": []any{map[string]any{
							"message": "Cannot return null for non-nullable field DeviceType." + k + ".", "path": []any{list, 0, k}}}})
						return
					}
				}
			}
			answer(a.Status, map[string]any{"data": map[string]any{list: devs}})
			return
		}
		if r.URL.Path == "/api/status/" {
			answer(http.StatusOK, status.Body)
			return
		}
		if ids := r.URL.Query()["id"]; len(ids) > 0 {
			all := by["rest_devices"]
			var page struct {
				Results []map[string]any `json:"results"`
			}
			json.Unmarshal(all.Body, &page)
			picked := slices.DeleteFunc(page.Results, func(d map[string]any) bool { return !slices.Contains(ids, fmt.Sprint(d["id"])) })
			answer(all.Status, map[string]any{"count": len(picked), "next": nil, "previous": nil, "results": picked})
			return
		}
		a, ok := by[filterKey(r.URL.RequestURI())]
		if !ok {
			t.Errorf("%s, %s: no run recorded GET %s", stack, c.Case, r.URL.RequestURI())
			answer(http.StatusInternalServerError, nil)
			return
		}
		answer(a.Status, a.Body)
	}))
	return srv.URL, ca
}

// What a sync does for each permission that was missing or limited, against the answers of the products.
func TestTheRecordedPermissions(t *testing.T) {
	primary := Mapping{Addresses: Addresses{Primary: true}}
	// No run counted the devices with a tag and without an address, so these addresses come from the interfaces.
	tagged := Mapping{Filter: Filter{Tags: []string{"port49"}}, Addresses: Addresses{AllInterfaces: true}}
	interfaces := Mapping{Addresses: Addresses{AllInterfaces: true}}
	served := []admission.Device{{Name: "leaf-01", Addresses: []netip.Addr{netip.MustParseAddr("10.0.1.5"), netip.MustParseAddr("2001:db8::5")}}}
	nothingHidden := ""
	for _, c := range []struct {
		stacks, name string
		m            Mapping
		hidden       []string // what the case hides, where the recorded list is an error
		published    []admission.Device
		devices      int
		err          string // in the error, or nothingHidden
		said         string
	}{
		{stacks: "netbox-3.7 netbox-4", name: "every permission", m: primary, devices: 3},
		{stacks: "netbox-3.7 netbox-4", name: "every permission", m: tagged, devices: 2},
		{stacks: "netbox-3.7 netbox-4", name: "every permission", m: Mapping{Map: map[string]string{"platform": "platform.slug",
			"tenant": "tenant.slug"}, Addresses: Addresses{AllInterfaces: true}}, devices: 3},
		{stacks: "nautobot-2 nautobot-3", name: "every permission", m: Mapping{Map: map[string]string{"platform": "platform.name",
			"tenant": "tenant.name"}, Addresses: Addresses{AllInterfaces: true}}, devices: 7},
		{stacks: "netbox-3.7 netbox-4", name: "every permission", m: interfaces, devices: 3},
		{stacks: "netbox-3.7 netbox-4", name: "every permission, again", m: primary, devices: 3},
		{stacks: "netbox-3.7 netbox-4", name: "without dcim.interface", m: primary, devices: 3},
		{stacks: "netbox-3.7 netbox-4", name: "without dcim.interface", m: interfaces, err: "the interfaces of leaf-01 and maybe others"},
		{stacks: "netbox-3.7 netbox-4", name: "dcim.interface limited to nothing", m: interfaces, err: "the interfaces of leaf-01 and maybe others"},
		{stacks: "netbox-3.7 netbox-4", name: "dcim.interface limited to Management1", m: interfaces, devices: 3},
		{stacks: "netbox-3.7 netbox-4", name: "without ipam.ipaddress", m: primary, err: "the primary IPv4 address of 1 device (leaf-01); the primary IPv6 address of 1 device (leaf-01)"},
		{stacks: "netbox-3.7 netbox-4", name: "without ipam.ipaddress", m: interfaces, err: "the token can't see the interface addresses"},
		{stacks: "netbox-3.7 netbox-4", name: "ipam.ipaddress limited to nothing", m: primary, err: "the primary IPv4 address of 1 device (leaf-01)"},
		{stacks: "netbox-3.7 netbox-4", name: "ipam.ipaddress limited to nothing", m: interfaces, devices: 3, said: "no device has any interface addresses"},
		{stacks: "netbox-3.7 netbox-4", name: "ipam.ipaddress limited to IPv4", m: primary, err: "can't see the primary IPv6 address of 1 device (leaf-01)"},
		{stacks: "netbox-3.7 netbox-4", name: "dcim.platform limited to eos", m: primary, err: "the platform of 1 device (leaf-02)"},
		{stacks: "netbox-4", name: "extras.tag limited to edge", m: tagged, err: `the tag "port49" of 2 devices (leaf-01 and 1 more)`},
		{stacks: "netbox-3.7", name: "extras.tag limited to edge", m: tagged, devices: 2}, // 3.7 doesn't hide a tag
		{stacks: "netbox-3.7 netbox-4", name: "dcim.device limited to leaf-01", m: primary, devices: 1},
		{stacks: "netbox-3.7 netbox-4", name: "without dcim.devicerole and dcim.site", m: primary, hidden: []string{"role", "site"},
			err: "the role of leaf-01 and maybe others; the site of leaf-01 and maybe others"},
		{stacks: "netbox-3.7 netbox-4", name: "without dcim.devicerole and dcim.platform", m: primary, hidden: []string{"role", "platform"},
			err: "the role of leaf-01 and maybe others; the platform of 2 devices (leaf-01, leaf-02)"},
		{stacks: "netbox-3.7 netbox-4", name: "dcim.device alone", m: primary, hidden: []string{"role", "site", "platform", "primary_ip4", "primary_ip6"},
			err: "; the platform of 2 devices (leaf-01, leaf-02); the primary IPv4 address of 1 device (leaf-01)"},
		{stacks: "netbox-3.7 netbox-4", name: "no permission", m: primary, err: "its user lacks view permission on dcim.device"},

		// 1.6 hides nothing, so nothing is checked and nothing fails.
		{stacks: "nautobot-1.6", name: "every permission", m: primary, devices: 4},
		{stacks: "nautobot-1.6", name: "without ipam.ipaddress", m: interfaces, devices: 4},
		{stacks: "nautobot-1.6", name: "dcim.device alone", m: primary, devices: 4},
		{stacks: "nautobot-1.6", name: "no permission", m: primary, err: "its user lacks view permission on dcim.device"},

		{stacks: "nautobot-2 nautobot-3", name: "every permission", m: primary, devices: 7},
		{stacks: "nautobot-2 nautobot-3", name: "every permission", m: tagged, devices: 2},
		{stacks: "nautobot-2 nautobot-3", name: "every permission", m: interfaces, devices: 7},
		{stacks: "nautobot-2 nautobot-3", name: "without dcim.interface", m: interfaces, err: "the token can't see the interfaces"},
		{stacks: "nautobot-2 nautobot-3", name: "dcim.interface limited to nothing", m: interfaces, devices: 7, said: "no device has any interfaces"},
		{stacks: "nautobot-2 nautobot-3", name: "dcim.interface limited to Management1", m: interfaces, devices: 7},
		{stacks: "nautobot-2 nautobot-3", name: "without ipam.ipaddress", m: primary, err: "the primary address of 1 device (leaf-01)"},
		{stacks: "nautobot-2 nautobot-3", name: "without ipam.ipaddress", m: interfaces, err: "the token can't see the interface addresses"},
		{stacks: "nautobot-2 nautobot-3", name: "ipam.ipaddress limited to nothing", m: primary, err: "the primary address of 1 device (leaf-01)"},
		// The gap the page names: a new device that shows its other address.
		{stacks: "nautobot-2 nautobot-3", name: "ipam.ipaddress limited to IPv4", m: primary, devices: 7},
		{stacks: "nautobot-2 nautobot-3", name: "ipam.ipaddress limited to IPv4", m: primary, published: served,
			err: "can't see the primary IPv6 address of 1 device (leaf-01)"},
		{stacks: "nautobot-2 nautobot-3", name: "dcim.platform limited to eos", m: primary, err: "the platform of 2 devices (leaf-02, leaf-03)"},
		{stacks: "nautobot-2 nautobot-3", name: "extras.tag limited to edge", m: tagged, err: `the tag "port49" of 2 devices`},
		{stacks: "nautobot-2 nautobot-3", name: "without dcim.location", m: primary, err: "the location of 7 devices"},
		{stacks: "nautobot-2 nautobot-3", name: "dcim.location limited to dc2", m: primary, err: "the location of 7 devices"},
		{stacks: "nautobot-2 nautobot-3", name: "without extras.status", m: primary, devices: 7}, // nothing uses the status here
		{stacks: "nautobot-2 nautobot-3", name: "dcim.device limited to leaf-01", m: primary, devices: 1},
		{stacks: "nautobot-2 nautobot-3", name: "dcim.device alone", m: primary, err: "the platform of 6 devices"},
		{stacks: "nautobot-2 nautobot-3", name: "no permission", m: primary, err: "its user lacks view permission on dcim.device"},
	} {
		for stack := range strings.FieldsSeq(c.stacks) {
			cases := recordedCases(t, stack)
			i := slices.IndexFunc(cases, func(r recordedCase) bool { return r.Case == c.name })
			if i < 0 {
				t.Errorf("%s has no case %q", stack, c.name)
				continue
			}
			base, ca := recordedServer(t, stack, cases[0], cases[i], c.hidden)
			out := &bytes.Buffer{}
			src, err := New(Config{Name: "sot", Product: strings.SplitN(stack, "-", 2)[0], URL: base, CAFile: ca,
				Token: NewSecret(token), API: "graphql", PageSize: 50, Mapping: c.m, Log: out})
			if err != nil {
				t.Fatal(err)
			}
			src.LastPublished(c.published)
			n, err := fetch(src)
			if c.err != nothingHidden {
				want(t, stack+", "+c.name, err, c.err)
			} else if n != c.devices || err != nil || !strings.Contains(out.String(), c.said) {
				t.Errorf("%s, %s: %d devices, %v\n%s", stack, c.name, n, err, out)
			}
		}
	}
}

// One device by its id, as every release answers it: whole, with a hidden address as null, and refused.
func TestTheRecordedDeviceByID(t *testing.T) {
	for _, stack := range recordedStacks {
		cases := recordedCases(t, stack)
		for name, hidden := range map[string]bool{"every permission": false, "without ipam.ipaddress": stack != "nautobot-1.6"} {
			i := slices.IndexFunc(cases, func(r recordedCase) bool { return r.Case == name })
			base, ca := recordedServer(t, stack, cases[0], cases[i], nil)
			product := strings.SplitN(stack, "-", 2)[0]
			c, err := newClient(base, ca, NewSecret(token), product)
			if err != nil {
				t.Fatal(err)
			}
			p := profiles[map[string]string{"netbox-3.7": NetBox37, "netbox-4": NetBox4, "nautobot-1.6": Nautobot16,
				"nautobot-2": Nautobot2, "nautobot-3": Nautobot2}[stack]]
			raw, err := c.graphqlDevice(t.Context(), p, basic(p), "1")
			if a, _ := primary(raw); err != nil || raw["name"] != "leaf-01" || (a == "") != hidden {
				t.Errorf("%s, %s: %v, %v", stack, name, raw["name"], err)
			}
		}
	}
}

// A wrong token, with the text each product gave.
func TestTheRecordedWrongTokens(t *testing.T) {
	for _, stack := range recordedStacks {
		var answers []recordedAnswer
		readRecording(t, stack, "wrong-token.json", &answers)
		n := 0
		for _, a := range answers {
			if a.Status != http.StatusForbidden && a.Status != http.StatusUnauthorized {
				continue
			}
			n++
			u, _ := url.Parse(a.Path)
			err := refusal(http.MethodGet, u, answer{a.Status, a.Body})
			if !strings.HasSuffix(err.Error(), "the token is wrong or has expired: check the one token_secret_ref names") {
				t.Errorf("%s: %s: %v", stack, a.Path, err)
			}
		}
		if n == 0 {
			t.Errorf("%s: no refusal recorded", stack)
		}
	}
}

// The replay gives each count the products gave, for a fleet with the same devices. The filters it leaves out are ones
// the connector never sends.
func TestTheReplayCountsAsRecorded(t *testing.T) {
	never := []string{"tenant", "edge", "interfaces", "__n=", "platform=null", "primary_ip4=null", "primary_ip6=null"}
	for _, stack := range recordedStacks {
		if stack == "nautobot-1.6" {
			continue // the connector counts nothing there
		}
		every := recordedCases(t, stack)[0]
		n, none := 3, map[int][]string{2: {"primary_ip4"}, 3: {"primary_ip4", "platform", "tags"}}
		if strings.HasPrefix(stack, "nautobot") {
			n, none = 7, map[int][]string{2: {"primary_ip4"}, 3: {"primary_ip4", "tags"}, 4: {"primary_ip4", "platform", "tags"},
				5: {"primary_ip4", "tags"}, 6: {"primary_ip4", "tags"}, 7: {"primary_ip4", "tags"}}
		}
		s := sottest.New(t, stack, n)
		s.View.None, s.IPv6 = none, with(nil, 1)
		c, err := newClient(s.URL, s.CAFile, NewSecret(token), strings.SplitN(stack, "-", 2)[0])
		if err != nil {
			t.Fatal(err)
		}
		compared := 0
		for _, a := range every.Answers {
			if !strings.HasPrefix(a.Read, "count ") || slices.ContainsFunc(never, func(s string) bool { return strings.Contains(a.Read, s) }) {
				continue
			}
			compared++
			var recorded struct {
				Count int `json:"count"`
			}
			json.Unmarshal(a.Body, &recorded)
			u, _ := url.Parse(a.Path)
			got, _, err := c.restListAt(t.Context(), u.Path, u.Query())
			status := http.StatusOK
			if bad, ok := err.(*statusErr); ok {
				status = bad.status
			}
			if status != a.Status || got != recorded.Count {
				t.Errorf("%s: %s: the replay gives HTTP %d and %d, and the product HTTP %d and %d", stack, a.Read, status, got, a.Status, recorded.Count)
			}
		}
		if compared < 8 {
			t.Errorf("%s: only %d counts compared", stack, compared)
		}
	}
}
