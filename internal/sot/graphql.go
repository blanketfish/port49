package sot

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
)

// errNoGraphQL is a GraphQL endpoint that answered 404: GraphQL is turned
// off, or the release has none. Source.Fetch falls back to REST on it when
// the source's api is auto.
var errNoGraphQL = errors.New("GraphQL answered HTTP 404")

// selection is a GraphQL selection set, built from field paths.
type selection map[string]selection

func (s selection) add(path []string) {
	for _, k := range path {
		next, ok := s[k]
		if !ok {
			next = selection{}
			s[k] = next
		}
		s = next
	}
}

// String is the set with its keys sorted, so a query is the same text for
// the same fields: "a b { c d }".
func (s selection) String() string {
	keys := make([]string, 0, len(s))
	for k := range s {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, len(keys))
	for i, k := range keys {
		parts[i] = k
		if len(s[k]) > 0 {
			parts[i] = k + " { " + s[k].String() + " }"
		}
	}
	return strings.Join(parts, " ")
}

// listQuery is the device list query on p, in the argument spelling and
// order L30 recorded: NetBox 4.7.1 `pagination: {offset, limit}`, Nautobot
// `limit`, `offset`, NetBox 3.7.8 none.
func (p Profile) listQuery(sel selection, offset, limit int) string {
	args := ""
	switch p.paging {
	case pageNested:
		args = fmt.Sprintf("(pagination: {offset: %d, limit: %d})", offset, limit)
	case pageArgs:
		args = fmt.Sprintf("(limit: %d, offset: %d)", limit, offset)
	}
	return fmt.Sprintf("{ %s%s { %s } }", p.list, args, sel)
}

// graphqlDevices is every device over GraphQL, page by page where p pages,
// to a short page. A page longer than pageSize (a release that ignored the
// paging arguments, pre-flight M4), a page that begins as the one before it
// did (a release that ignored the offset), a list past maxFetch bytes (M3),
// and a list giving one id twice (a page boundary shifted under a
// concurrent insert or a rename, I1) fail it, at the page that shows it. The caller
// checks the count (Source.graphql).
func (c *client) graphqlDevices(ctx context.Context, p Profile, sel selection, pageSize int) ([]map[string]any, error) {
	if pageSize < 1 {
		return nil, errors.New("page_size must be at least 1")
	}
	u := c.at(p.graphqlPath, nil)
	b := newBudget()
	seen := keys{}
	first := ""
	var out []map[string]any
	for page := 0; ; page++ {
		if page >= maxPages {
			return nil, fmt.Errorf("GraphQL gave more than %d pages", maxPages)
		}
		body, err := json.Marshal(map[string]string{"query": p.listQuery(sel, len(out), pageSize)})
		if err != nil {
			return nil, err
		}
		a, err := c.do(ctx, http.MethodPost, u, body, true)
		if err != nil {
			return nil, err
		}
		if err := b.spend(len(a.body)); err != nil {
			return nil, err
		}
		devs, err := p.graphqlPage(a, u)
		if null := (*nullField)(nil); errors.As(err, &null) {
			null.at += len(out)
		}
		if err != nil {
			return nil, err
		}
		if p.paging != pageNone && len(devs) > pageSize {
			return nil, fmt.Errorf("GraphQL page %d gave %d %s for a page of %d: the release ignored the page "+
				"size, so its paging cannot be trusted", page, len(devs), p.kind().many, pageSize)
		}
		if len(devs) > 0 {
			k := keyOf(devs[0], "name")
			if k != "" && k == first {
				return nil, fmt.Errorf("GraphQL page %d began with the %s page %d began with (name %s): the "+
					"release ignored the offset, so its paging cannot be trusted", page, p.kind().one, page-1, printable(k))
			}
			first = k
		}
		if err := seen.add(devs, "id", "GraphQL", p.kind().one); err != nil {
			return nil, err
		}
		out = append(out, devs...)
		if len(out) > maxDevices {
			return nil, fmt.Errorf("GraphQL gave more than %d %s", maxDevices, p.kind().many)
		}
		if p.paging == pageNone || len(devs) < pageSize {
			return out, nil
		}
	}
}

// keys is the devices a list has given so far, by id, over REST and over
// GraphQL (L32: every measured release lets the GraphQL list select id, and
// gives it as a string). Offset paging across a concurrent change repeats or
// skips the device at a page boundary (pre-flight I1); a repeat fails at the
// page that holds it, naming the cause, rather than at admission's "two
// devices are both named". A rename between pages lists one device under
// two names, which only its id shows. An empty key is skipped.
type keys map[string]bool

func (s keys) add(devs []map[string]any, key, api, one string) error {
	for _, d := range devs {
		k := keyOf(d, key)
		if k == "" {
			continue
		}
		if s[k] {
			return fmt.Errorf("%s gave one %s twice (%s %s): the list changed between pages; the next sync "+
				"reads it again", api, one, key, printable(k))
		}
		s[k] = true
	}
	return nil
}

// keyOf is d's key as text: a string, or a number as the source wrote it;
// "" for anything else.
func keyOf(d map[string]any, key string) string {
	switch v := d[key].(type) {
	case string:
		return v
	case json.Number:
		return v.String()
	}
	return ""
}

// nullField is NetBox's refusal of a list that holds a device whose role or site the token may not view (L99): the
// field, and the place of the first such device.
type nullField struct {
	key string
	at  int
}

func (e *nullField) Error() string {
	return fmt.Sprintf("GraphQL gives no %s for a device that must have one", printable(e.key))
}

// graphqlPage reads one answer: its errors before its data, whatever the
// HTTP status, since NetBox 4.7.1 refuses an argument with HTTP 200 and an
// errors list (L30). An error message is the source's text: printed safely,
// and only the first. u is the URL asked.
func (p Profile) graphqlPage(a answer, u *url.URL) ([]map[string]any, error) {
	var r struct {
		Data   map[string]json.RawMessage `json:"data"`
		Errors []struct {
			Message string `json:"message"`
			Path    []any  `json:"path"`
		} `json:"errors"`
	}
	dec := json.NewDecoder(bytes.NewReader(a.body))
	dec.UseNumber()
	derr := dec.Decode(&r)
	if derr == nil && len(r.Errors) > 0 {
		if e := r.Errors[0]; len(e.Path) == 3 && strings.HasPrefix(e.Message, "Cannot return null for non-nullable field") {
			at, _ := e.Path[1].(json.Number)
			i, err := strconv.Atoi(at.String())
			if key, ok := e.Path[2].(string); ok && err == nil && i >= 0 {
				return nil, &nullField{key: key, at: i}
			}
		}
		return nil, fmt.Errorf("GraphQL answered HTTP %d with %d error(s); the first: %s", a.status, len(r.Errors),
			printable(r.Errors[0].Message))
	}
	switch {
	// A 404 that carries GraphQL errors is a GraphQL server refusing, not
	// GraphQL off: it returned above, and fails the sync with nothing falling
	// back. GraphQL off answers an HTML or DRF {"detail": ...} 404.
	case a.status == http.StatusNotFound:
		return nil, errNoGraphQL
	case a.status != http.StatusOK:
		return nil, refusal(http.MethodPost, u, a)
	case derr != nil:
		return nil, errors.New("GraphQL answered something that is not JSON")
	}
	raw, ok := r.Data[p.list]
	if !ok {
		return nil, fmt.Errorf("GraphQL's data has no %s", p.list)
	}
	var devs []map[string]any
	dec = json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&devs); err != nil {
		return nil, fmt.Errorf("GraphQL's %s is not a list of devices", p.list)
	}
	return devs, nil
}

// restCount is the device count REST gives: GET /api/dcim/devices/?limit=1,
// its count (L27, L30: count/next/previous/results on every release).
func (c *client) restCount(ctx context.Context, p Profile) (int, error) {
	var page struct {
		Count *int `json:"count"`
	}
	if err := c.getJSON(ctx, c.at(p.kind().path, url.Values{"limit": {"1"}}), &page); err != nil {
		return 0, err
	}
	if page.Count == nil || *page.Count < 0 {
		return 0, fmt.Errorf("GET %s gives no count", p.kind().path)
	}
	return *page.Count, nil
}
