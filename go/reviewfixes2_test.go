package main

// Fixes from the second full review: secrets in older configuration copies and
// in multi-line diff values, more secret names, and who may name the real
// sender of an alert.

import (
	"bytes"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const pairXML = `<opnsense><OPNsense><IDS><fileTags>
  <tag uuid="1"><property>abuse_ch.token</property><value>s3cr3tTok3n</value></tag>
  <tag uuid="2"><property>mirror.url</property><value>https://rules.example.com</value></tag>
</fileTags></IDS></OPNsense><system><user><password>$2y$10$abcdefghij</password></user></system></opnsense>`

func TestRedactPairsTwiceKeepsFingerprints(t *testing.T) {
	once := redactConfig([]byte(pairXML), "salt")
	if !bytes.Equal(redactPairs(once, "salt"), once) {
		t.Fatalf("hiding again changed the fingerprints:\n%s\n%s", once, redactPairs(once, "salt"))
	}
}

func TestMoreSecretNames(t *testing.T) {
	for _, name := range []string{"remote.pw", "tls_crypt", "shared.secret_x", "client.cert", "prv_part"} {
		x := "<x><property>" + name + "</property><value>hunter2</value></x>"
		if out := string(redactPairs([]byte(x), "salt")); strings.Contains(out, "hunter2") {
			t.Errorf("%s kept: %s", name, out)
		}
	}
}

func TestRedactDiffMultiLineValue(t *testing.T) {
	lines := redactDiff([]string{
		"+      <property>vpn.privkey</property>",
		"+      <value><![CDATA[-----BEGIN PRIVATE KEY-----",
		"+MIIEvQIBADANBgkqhkiG9w0BAQEFAASC",
		"+-----END PRIVATE KEY-----]]></value>",
		"       <property>mirror.url</property>",
		"       <value>https://rules.example.com</value>",
	})
	all := strings.Join(lines, "\n")
	if strings.Contains(all, "MIIE") || strings.Contains(all, "BEGIN") || !strings.Contains(all, "https://rules.example.com") {
		t.Fatalf("diff:\n%s", all)
	}
	if !strings.Contains(lines[3], "</value>") {
		t.Fatalf("the closing tag was lost: %q", lines[3])
	}
}

func TestOlderCopiesAreHiddenAgain(t *testing.T) {
	a, st := newTestApp(t)
	a.dataDir = t.TempDir()
	os.MkdirAll(a.snapDir(), 0o755)
	// a copy saved before fwdash hid property/value secrets
	old := []byte(strings.Replace(pairXML, "$2y$10$abcdefghij", "•••••• #a1b2c3", 1))
	ts := time.Now().Add(-time.Hour).UnixMilli()
	if err := writeSnapFile(a.snapPath(ts), old); err != nil {
		t.Fatal(err)
	}
	st.db.Exec(`INSERT INTO config_snaps VALUES(?,?,?,?)`, ts, "", "", len(old))
	b, err := a.loadSnap(ts)
	if err != nil || bytes.Contains(b, []byte("s3cr3tTok3n")) || !bytes.Contains(b, []byte("#a1b2c3")) {
		t.Fatalf("read back: %v\n%s", err, b)
	}
	// it hides it as a new copy would, so comparing old and new shows no change
	salt, _ := a.snapSalt()
	if !bytes.Contains(redactConfig([]byte(pairXML), salt), bytes.Split(bytes.Split(b, []byte("<property>abuse_ch.token</property><value>"))[1], []byte("<"))[0]) {
		t.Fatal("a different fingerprint than a new copy gets")
	}
	// and the file itself is cleaned, once
	a.resealSnaps()
	disk, _ := readSnap(a.snapPath(ts))
	if bytes.Contains(disk, []byte("s3cr3tTok3n")) || st.Setting("snapsResealed") != "1" {
		t.Fatalf("on disk:\n%s", disk)
	}
	if files, _ := filepath.Glob(filepath.Join(a.snapDir(), "*.part")); len(files) != 0 {
		t.Fatalf("left over: %v", files)
	}
}

func TestOnlyOurProxiesNameTheSender(t *testing.T) {
	a, st := tunnelApp(t) // VPSTunnel 10.99.0.0/30 on wg3, LAN 192.168.1.0/24
	if !a.trustedProxy("10.99.0.2") || a.trustedProxy("192.168.1.20") || a.trustedProxy("203.0.113.9") {
		t.Fatal("by default only tunnel addresses may name the sender")
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/ids/service/query_alerts" {
			http.NotFound(w, r)
			return
		}
		w.Write([]byte(`{"rows":[
		 {"timestamp":"` + time.Now().Format("2006-01-02T15:04:05.000000-0700") + `","flow_id":1,"in_iface":"wg3","src_ip":"10.99.0.2","src_port":40000,"dest_ip":"192.168.1.53","dest_port":8123,"proto":"TCP","alert":"ET X","alert_sid":1,"alert_action":"allowed","direction":"to_server","http":{"xff":"203.0.113.9"}},
		 {"timestamp":"` + time.Now().Format("2006-01-02T15:04:05.000000-0700") + `","flow_id":2,"in_iface":"em0","src_ip":"192.168.1.20","src_port":40001,"dest_ip":"192.168.1.53","dest_port":80,"proto":"TCP","alert":"ET Y","alert_sid":2,"alert_action":"allowed","direction":"to_server","http":{"xff":"198.51.100.7"}}]}`))
	}))
	defer srv.Close()
	a.opn = NewOPN(srv.URL, "k", "s", false)
	if err := a.pollAlerts(t.Context()); err != nil {
		t.Fatal(err)
	}
	real := map[string]string{}
	rows, _ := st.db.Query(`SELECT src, real_src FROM alerts`)
	for rows.Next() {
		var s, r string
		rows.Scan(&s, &r)
		real[s] = r
	}
	rows.Close()
	if real["10.99.0.2"] != "203.0.113.9" || real["192.168.1.20"] != "" {
		t.Fatalf("real senders: %v", real)
	}
	// TRUSTED_PROXIES replaces the default
	a.proxies, _ = parseNets("192.168.1.248")
	if !a.trustedProxy("192.168.1.248") || a.trustedProxy("10.99.0.2") {
		t.Fatal("TRUSTED_PROXIES")
	}
}

func TestParseNets(t *testing.T) {
	n, err := parseNets("10.0.0.1, 192.168.1.0/24 2001:db8::1")
	if err != nil || len(n) != 3 || !n[0].Contains(net.ParseIP("10.0.0.1")) || n[0].Contains(net.ParseIP("10.0.0.2")) || !n[1].Contains(net.ParseIP("192.168.1.77")) {
		t.Fatalf("%v %v", n, err)
	}
	if _, err := parseNets("10.0.0.1, proxy.lan"); err == nil {
		t.Fatal("a host name was accepted")
	}
	if n, err := parseNets(""); err != nil || len(n) != 0 {
		t.Fatal("empty")
	}
}
