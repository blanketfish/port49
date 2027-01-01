package agent

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/blanketfish/port49/internal/broker/api"
)

const hostileText = "x\x1b]0;t\x07\x1b[2J\nforged"

// fill sets every string in v (through pointers, slices and structs) to
// hostileText, except the named fields.
func fill(v reflect.Value, keep map[string]bool) {
	switch v.Kind() {
	case reflect.Pointer:
		if v.IsNil() {
			v.Set(reflect.New(v.Type().Elem()))
		}
		fill(v.Elem(), keep)
	case reflect.Struct:
		for i := 0; i < v.NumField(); i++ {
			if f := v.Type().Field(i); f.IsExported() && !keep[f.Name] {
				fill(v.Field(i), keep)
			}
		}
	case reflect.Slice:
		v.Set(reflect.MakeSlice(v.Type(), 1, 1))
		fill(v.Index(0), keep)
	case reflect.String:
		v.SetString(hostileText)
	}
}

// unclean is the path of the first string in v that holds a control character.
func unclean(v reflect.Value, path string, keep map[string]bool) string {
	switch v.Kind() {
	case reflect.Pointer:
		if !v.IsNil() {
			return unclean(v.Elem(), path, keep)
		}
	case reflect.Struct:
		for i := 0; i < v.NumField(); i++ {
			if f := v.Type().Field(i); f.IsExported() && !keep[f.Name] {
				if p := unclean(v.Field(i), path+"."+f.Name, keep); p != "" {
					return p
				}
			}
		}
	case reflect.Slice:
		for i := 0; i < v.Len(); i++ {
			if p := unclean(v.Index(i), path+"[]", keep); p != "" {
				return p
			}
		}
	case reflect.String:
		if strings.ContainsAny(v.String(), "\x1b\x07") || strings.Contains(v.String(), "\n") {
			return path
		}
	}
	return ""
}

// Every word of an answer the broker wrote is made safe: a field added to an
// answer later is caught here.
func TestEveryWordOfAnAnswerIsMadeSafe(t *testing.T) {
	for name, c := range map[string]struct {
		v     any
		keep  map[string]bool
		clean func(any)
	}{
		"mint item": {&api.MintItem{}, map[string]bool{"Login": true, "Enable": true, "Address": true, "Username": true, "PerLoginMFA": true},
			func(v any) { cleanItem(v.(*api.MintItem)) }},
		"refresh": {&api.RefreshResponse{}, map[string]bool{"PerLoginMFA": true},
			func(v any) { cleanRefresh(v.(*api.RefreshResponse)) }},
		"identity":  {&api.Identity{}, nil, func(v any) { *v.(*api.Identity) = SafeIdentity(*v.(*api.Identity)) }},
		"explain":   {&api.ExplainResponse{}, map[string]bool{"Text": true}, func(v any) { cleanExplain(v.(*api.ExplainResponse)) }},
		"refusal":   {&refusalBody{}, nil, func(v any) { v.(*refusalBody).clean() }},
		"api error": {&api.Error{}, map[string]bool{"Admin": true}, func(v any) { cleanAPIError(v.(*api.Error)) }},
	} {
		t.Run(name, func(t *testing.T) {
			rv := reflect.ValueOf(c.v)
			fill(rv, c.keep)
			c.clean(c.v)
			if p := unclean(rv, name, c.keep); p != "" {
				t.Errorf("%s still holds a control character or a line break", p)
			}
		})
	}
	// Text keeps its lines.
	r := api.ExplainResponse{Text: "a\n" + hostileText}
	cleanExplain(&r)
	if r.Text != "a\nx?]0;t??[2J\nforged" {
		t.Errorf("explain text = %q", r.Text)
	}
}

// Through the client: whatever status the agent answers with, the broker's
// words come back made safe.
func TestTheClientMakesTheBrokersWordsSafe(t *testing.T) {
	var status int
	var body any
	d := shortDir(t)
	p := filepath.Join(d, "agent.sock")
	ln, err := net.Listen("unix", p)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(body)
	})}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	c := NewClient(p)
	ctx := context.Background()
	refusal := api.Error{Error: "bad" + hostileText, Detail: hostileText}
	var item api.MintItem
	var ref api.RefreshResponse
	var st Status
	var ex api.ExplainResponse
	var id api.Identity
	fill(reflect.ValueOf(&item), map[string]bool{"Login": true, "Enable": true, "Address": true, "Username": true, "PerLoginMFA": true})
	fill(reflect.ValueOf(&ref), map[string]bool{"PerLoginMFA": true})
	fill(reflect.ValueOf(&st), map[string]bool{"BrokerCAPEM": true})
	fill(reflect.ValueOf(&ex), map[string]bool{"Text": true})
	fill(reflect.ValueOf(&id), nil)
	bad := func(what string, err error) {
		t.Helper()
		if err != nil && strings.ContainsAny(err.Error(), "\x1b\x07\n") {
			t.Errorf("%s: the error holds a control character: %q", what, err)
		}
	}
	for _, code := range []int{400, 410, 502, 503} {
		status, body = code, refusal
		_, err := c.Token(ctx, TokenRequest{Device: "leaf1"})
		bad("token", err)
		_, err = c.Refresh(ctx, "")
		bad("refresh", err)
		_, err = c.Identity(ctx)
		bad("identity", err)
		_, err = c.Explain(ctx, api.ExplainRequest{})
		bad("explain", err)
	}
	status, body = 200, item
	got, err := c.Token(ctx, TokenRequest{Device: "leaf1"})
	if p := unclean(reflect.ValueOf(&got), "token", map[string]bool{"Login": true, "Enable": true, "Address": true, "Username": true, "PerLoginMFA": true}); p != "" {
		t.Errorf("%s (%v)", p, err)
	}
	bad("token item", err)
	status, body = 200, ref
	gotRef, _ := c.Refresh(ctx, "")
	if p := unclean(reflect.ValueOf(&gotRef), "refresh", map[string]bool{"PerLoginMFA": true}); p != "" {
		t.Error(p)
	}
	status, body = 200, st
	gotSt, _ := c.Status(ctx)
	if !reflect.DeepEqual(gotSt, st) {
		t.Errorf("the status did not come as it was sent: %+v", gotSt)
	}
	status, body = 200, ex
	gotEx, _ := c.Explain(ctx, api.ExplainRequest{})
	if p := unclean(reflect.ValueOf(&gotEx), "explain", map[string]bool{"Text": true}); p != "" || strings.ContainsAny(gotEx.Text, "\x1b\x07") {
		t.Errorf("explain %q %q", p, gotEx.Text)
	}
	status, body = 200, id
	gotID, _ := c.Identity(ctx)
	if !reflect.DeepEqual(gotID, id) {
		t.Errorf("the identity did not come as it was sent: %+v", gotID)
	}
}
