package main

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// OPNsense answers [] for an alias that does not exist. fwdash must then
// say the alias is missing, not fail on the JSON.
func TestBlocklistMissingAlias(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`[]`))
	}))
	defer srv.Close()
	a, _ := newTestApp(t)
	a.opn = NewOPN(srv.URL, "k", "s", false)
	_, err := a.blocklist(context.Background())
	if !errors.Is(err, errNoBlocklist) {
		t.Fatalf("got %v, want errNoBlocklist", err)
	}
}

func TestBlocklistReadsAlias(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/firewall/alias/get_alias_u_u_i_d/fwdash_blocklist":
			w.Write([]byte(`{"uuid":"u1"}`))
		case "/api/firewall/alias/get_item/u1":
			w.Write([]byte(`{"alias":{"content":{"203.0.113.9":{"selected":1},"198.51.100.4":{"selected":0}}}}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	a, _ := newTestApp(t)
	a.opn = NewOPN(srv.URL, "k", "s", false)
	got, err := a.blocklist(context.Background())
	if err != nil || len(got) != 1 || got[0] != "203.0.113.9" {
		t.Fatalf("got %v %v", got, err)
	}
}

// With no alias yet, blocking asks first; after "setup" it creates the
// alias (holding the address) and a WAN block rule that uses it.
func TestBlockSetsUpAliasAndRule(t *testing.T) {
	var calls []string
	bodies := map[string]string{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls = append(calls, r.Method+" "+r.URL.Path)
		b, _ := io.ReadAll(r.Body)
		bodies[r.URL.Path] = string(b)
		switch r.URL.Path {
		case "/api/firewall/alias/get_alias_u_u_i_d/fwdash_blocklist":
			w.Write([]byte(`[]`))
		case "/api/firewall/alias/add_item", "/api/firewall/filter/add_rule":
			w.Write([]byte(`{"result":"saved","uuid":"x"}`))
		default:
			w.Write([]byte(`{"status":"ok"}`))
		}
	}))
	defer srv.Close()
	a, _ := newTestApp(t)
	a.opn = NewOPN(srv.URL, "k", "s", false)

	rec := httptest.NewRecorder()
	a.handleBlock(rec, httptest.NewRequest("POST", "/api/block", strings.NewReader(`{"ip":"203.0.113.9"}`)))
	if rec.Code != 409 || !strings.Contains(rec.Body.String(), "setup") {
		t.Fatalf("without setup: %d %s", rec.Code, rec.Body)
	}
	for _, c := range calls {
		if strings.HasPrefix(c, "POST") {
			t.Fatalf("changed OPNsense without being asked: %v", calls)
		}
	}

	rec = httptest.NewRecorder()
	a.handleBlock(rec, httptest.NewRequest("POST", "/api/block", strings.NewReader(`{"ip":"203.0.113.9","setup":true}`)))
	if rec.Code != 200 {
		t.Fatalf("setup: %d %s", rec.Code, rec.Body)
	}
	al, rule := bodies["/api/firewall/alias/add_item"], bodies["/api/firewall/filter/add_rule"]
	if !strings.Contains(al, `"name":"fwdash_blocklist"`) || !strings.Contains(al, "203.0.113.9") {
		t.Errorf("alias body %s", al)
	}
	for _, want := range []string{`"interface":"wan"`, `"source_net":"fwdash_blocklist"`, `"action":"block"`, `"direction":"in"`} {
		if !strings.Contains(rule, want) {
			t.Errorf("rule body lacks %s: %s", want, rule)
		}
	}
	if !strings.Contains(strings.Join(calls, ","), "POST /api/firewall/filter/apply") {
		t.Errorf("rule not applied: %v", calls)
	}
}
