package sot

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/blanketfish/port49/internal/sot/sottest"
)

func TestRetryAfterIsReadInBothForms(t *testing.T) {
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	for value, want := range map[string]time.Duration{
		"120": 2 * time.Minute, " 5 ": 5 * time.Second, "0": 0, "": 0, "-5": 0, "soon": 0, "1.5": 0,
		"99999999999": 365 * 24 * time.Hour,
		// The source's clock is an hour ahead of this host's, and its own Date says so.
		"Fri, 18 Dec 2026 13:10:00 GMT": 10 * time.Minute,
		"Fri, 18 Dec 2026 12:59:00 GMT": 0,
	} {
		h := http.Header{"Retry-After": {value}, "Date": {"Fri, 18 Dec 2026 13:00:00 GMT"}}
		if got := retryAfter(h, now); got != want {
			t.Errorf("%q: %s, want %s", value, got, want)
		}
	}
	if got := retryAfter(http.Header{"Retry-After": {"Fri, 18 Dec 2026 12:10:00 GMT"}}, now); got != 10*time.Minute {
		t.Errorf("without a Date: %s", got)
	}
}

// A proxy or the product limits requests. The time reaches the caller whatever the body says, GraphQL's errors included.
func TestALimitedSourceSaysHowLongToWait(t *testing.T) {
	for _, c := range []struct {
		status      int
		header      string
		wait        time.Duration
		says, never string
	}{
		{429, "600", 10 * time.Minute, "answered HTTP 429: too many requests", ""},
		{429, "", 0, "answered HTTP 429: too many requests", ""},
		{503, "600", 10 * time.Minute, "answered HTTP 503", "too many"},
		{503, "", 0, "HTTP 503", "too many"},
		{500, "600", 0, "HTTP 500", "too many"},
	} {
		srv, ca := sottest.TLS(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			if c.header != "" {
				w.Header().Set("Retry-After", c.header)
			}
			w.WriteHeader(c.status)
			fmt.Fprint(w, `{"errors": [{"message": "slow down"}]}`)
		}))
		cl, err := newClient(srv.URL, ca, NewSecret(token), "netbox")
		if err != nil {
			t.Fatal(err)
		}
		var v map[string]any
		err = cl.getJSON(context.Background(), cl.at("/api/status/", nil), &v)
		if err == nil || RetryAfter(fmt.Errorf("wrapped: %w", err)) != c.wait || !strings.Contains(err.Error(), c.says) ||
			c.never != "" && strings.Contains(err.Error(), c.never) {
			t.Errorf("%d %q: %v, wait %s", c.status, c.header, err, RetryAfter(err))
		}
		if a, err := cl.do(context.Background(), http.MethodPost, cl.at("/graphql/", nil), []byte("{}"), true); c.wait > 0 && RetryAfter(err) != c.wait {
			t.Errorf("GraphQL %d: %+v %v", c.status, a, err)
		}
	}
}
