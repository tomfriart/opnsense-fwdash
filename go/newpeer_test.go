package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestService(t *testing.T) {
	for in, want := range map[[2]string]string{
		{"tcp", "443"}: "TCP 443 (HTTPS)", {"udp", "51820"}: "UDP 51820 (WireGuard)",
		{"tcp", "8123"}: "TCP 8123", {"icmp", ""}: "ICMP",
	} {
		if got := service(in[0], in[1]); got != want {
			t.Errorf("%v: got %q, want %q", in, got, want)
		}
	}
}

func TestNewCountryText(t *testing.T) {
	// the country list comes from the page files; the Docker build has only the Go code
	dir := t.TempDir()
	os.MkdirAll(filepath.Join(dir, "geo"), 0o755)
	os.WriteFile(filepath.Join(dir, "geo", "iso.json"), []byte(`{"276":["DE","Germany"]}`), 0o644)
	t.Setenv("STATIC_DIR", dir)
	// a fake OPNsense that answers the connection-table query
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/diagnostics/firewall/query_states" {
			http.NotFound(w, r)
			return
		}
		w.Write([]byte(`{"rows":[
		 {"proto":"tcp","src_addr":"192.168.30.20","src_port":"50123","dst_addr":"203.0.113.9","dst_port":"443"},
		 {"proto":"udp","src_addr":"192.168.30.20","src_port":"50124","dst_addr":"203.0.113.9","dst_port":"3478"},
		 {"proto":"tcp","src_addr":"192.168.30.20","src_port":"50125","dst_addr":"203.0.113.9","dst_port":"443"},
		 {"proto":"tcp","src_addr":"192.168.30.99","src_port":"40000","dst_addr":"203.0.113.9","dst_port":"22"}]}`))
	}))
	defer srv.Close()
	a, _ := newTestApp(t)
	a.opn = NewOPN(srv.URL, "k", "s", false)
	tk := Talker{IP: "192.168.30.20", Iface: "IOT"}
	text := a.describeNewPeer(tk, "camera", Peer{Addr: "203.0.113.9", CC: "DE", Domain: "cloud.example.com"}, 0)
	for _, want := range []string{
		"camera (192.168.30.20, IOT) talked to a server in Germany (DE) for the first time.",
		"Server: 203.0.113.9 · cloud.example.com",
		"Service: TCP 443 (HTTPS), UDP 3478 (STUN)", // another device's SSH is not listed
	} {
		if !strings.Contains(text, want) {
			t.Errorf("missing %q in:\n%s", want, text)
		}
	}
	t.Logf("notification text:\n%s", text)
}
