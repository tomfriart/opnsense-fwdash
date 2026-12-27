package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
)

// probeServer answers like an OPNsense without CrowdSec, whose API user may not
// read WireGuard. It records every request.
func probeServer(t *testing.T, key string) (*httptest.Server, *[]string) {
	t.Helper()
	var seen []string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = append(seen, r.Method+" "+r.URL.Path)
		if u, _, _ := r.BasicAuth(); u != key {
			w.WriteHeader(401)
			io.WriteString(w, `{"status":401,"message":"Authentication Failed"}`)
			return
		}
		switch {
		case strings.HasPrefix(r.URL.Path, "/api/crowdsec/"):
			w.WriteHeader(404)
			io.WriteString(w, `{"errorMessage":"Endpoint not found"}`)
		case strings.HasPrefix(r.URL.Path, "/api/wireguard/"):
			w.WriteHeader(403)
			io.WriteString(w, `{"status":403,"message":"Forbidden"}`)
		default:
			io.WriteString(w, `{"rows":[{"name":"private-name","ip":"192.0.2.77"},{"name":"other-name"}],"total":2}`)
		}
	}))
	t.Cleanup(srv.Close)
	return srv, &seen
}

func TestProbeReadsOnlyAndShowsNoValues(t *testing.T) {
	srv, seen := probeServer(t, "k")
	var out bytes.Buffer
	code := runProbe(context.Background(), &out, NewOPN(srv.URL, "k", "s", true))
	s := out.String()

	changes := regexp.MustCompile(`/(add|set|del|toggle|apply|reconfigure|kill|start|stop|restart|download|revert|update|upgrade)(_|/|$)|firmware/(check|audit)`)
	mayPost := map[string]bool{
		"/api/diagnostics/firewall/query_states": true, "/api/ids/service/query_alerts": true,
		"/api/diagnostics/log/core/audit": true, "/api/unbound/overview/search_queries": true,
		"/api/firewall/alias_util/find_references": true, // which lists hold an address
	}
	if len(*seen) < 20 {
		t.Fatalf("only %d requests", len(*seen))
	}
	for _, r := range *seen {
		method, path, _ := strings.Cut(r, " ")
		if changes.MatchString(path) || (method != "GET" && !mayPost[path]) {
			t.Errorf("probe must only read, but sent %s", r)
		}
	}
	for _, private := range []string{"private-name", "192.0.2.77", "other-name"} {
		if strings.Contains(s, private) {
			t.Errorf("the output holds the value %q:\n%s", private, s)
		}
	}
	line := func(label string) string {
		for _, l := range strings.Split(s, "\n") {
			if strings.HasPrefix(strings.TrimSpace(l), label) {
				return l
			}
		}
		t.Fatalf("no line %q in\n%s", label, s)
		return ""
	}
	if l := line("Gateways"); !strings.Contains(l, "ok") {
		t.Error(l)
	}
	if l := line("CrowdSec"); !strings.Contains(l, "not installed") {
		t.Error(l)
	}
	if l := line("WireGuard"); !strings.Contains(l, "no access") || !strings.Contains(l, "VPN: WireGuard") {
		t.Error(l)
	}
	if code != 1 {
		t.Errorf("exit code %d with a refused part, want 1", code)
	}
	sum := sha256.Sum256(srv.Certificate().Raw)
	if fp := hex.EncodeToString(sum[:]); !strings.Contains(s, "OPNSENSE_TLS_FINGERPRINT="+fp) {
		t.Errorf("fingerprint %s not in\n%s", fp, s)
	}
}

// OPNsense can lock an address out after several refused logins, so a wrong key
// is tried once.
func TestProbeStopsAtAWrongKey(t *testing.T) {
	srv, seen := probeServer(t, "k")
	var out bytes.Buffer
	code := runProbe(context.Background(), &out, NewOPN(srv.URL, "wrong", "s", true))
	if len(*seen) != 1 || code != 1 || !strings.Contains(out.String(), "key or secret") {
		t.Errorf("%d requests, code %d:\n%s", len(*seen), code, out.String())
	}
}

// The certificate is looked at before the key is sent, and a certificate that is
// not accepted never gets to see the key.
func TestProbeKeepsTheKeyFromAnUnknownCertificate(t *testing.T) {
	srv, seen := probeServer(t, "k")
	var out bytes.Buffer
	code := runProbe(context.Background(), &out, NewOPN(srv.URL, "k", "s", false))
	if len(*seen) != 0 || code != 1 || !strings.Contains(out.String(), "OPNSENSE_TLS_FINGERPRINT=") {
		t.Errorf("%d requests, code %d:\n%s", len(*seen), code, out.String())
	}
}
