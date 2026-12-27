package main

import (
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// trimmed /api/zenarmor/status from Zenarmor 2.7 on OPNsense 26.7
const zenSample = `{"platform":"OPNsense 26.7 (amd64)","deployment_mode":"routedG","cloud_threat_intel":true,
"cti":[{"server":"Global CTI","isHealthy":true,"rtt":23}],
"eastpect":{"status":true,"onboot":true,"bypass":{"enabled":0,"disabled":0}},
"engine":{"version":"2.7.4"},
"database":{"status":true,"info":{"service":"elasticsearch","name":"Elasticsearch"}},
"threat_detected":145,"threat_detected_blocked":36,"active_device":48,
"top_detect_threats":{"datasets":[{"data":[107,36,2]}],"labels":["Parked Domains","Malware/Virus","Newly Registered Sites"]},
"top_local_hosts":{"datasets":[{"data":[2000,1000]}],"labels":["192.168.1.10","192.168.1.20"],"sumByte":true},
"top_apps_categories":{"datasets":[{"data":[500]}],"labels":["Web Browsing"],"sumByte":true},
"interfaces_list":[{"interface":"em0","tags":["lan"]}]}`

func TestParseZenarmor(t *testing.T) {
	z, err := ParseZenarmor([]byte(zenSample))
	if err != nil {
		t.Fatal(err)
	}
	if !z.Installed || !z.Engine || !z.Database || !z.CTI || z.Mode != "routed" || z.Version != "2.7.4" {
		t.Fatalf("status: %+v", z)
	}
	if z.Threats != 145 || z.Blocked != 36 || z.Devices != 48 {
		t.Fatalf("counters: %+v", z)
	}
	if len(z.ThreatCats) != 3 || z.ThreatCats[0].Label != "Parked Domains" || z.Hosts[0].N != 2000 || z.Ifaces[0] != "em0 (lan)" {
		t.Fatalf("lists: %+v", z)
	}
}

func TestZenarmorNotifiesOnlyDangerousIncreases(t *testing.T) {
	st, err := OpenStore(filepath.Join(t.TempDir(), "t.db"), 7*24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { closeStore(t, st) })
	a := NewApp(&OPN{}, NewGeo(t.TempDir()), st, NewHub())
	a.notif = NewNotifier(st, NewHub())
	cfg := a.notif.Settings()
	cfg.QuietOff = true
	a.notif.Save(cfg)

	old, _ := ParseZenarmor([]byte(zenSample))
	old.Updated = 1
	// more parked domains only: not worth a notification
	z1, _ := ParseZenarmor([]byte(strings.Replace(zenSample, "[107,36,2]", "[150,36,2]", 1)))
	z1.Updated = 2
	a.checkZen(old, z1)
	if c := st.CountNotifications(); c != 0 {
		t.Fatalf("parked domains notified: %d", c)
	}
	// two more malware detections, one blocked
	z2, _ := ParseZenarmor([]byte(strings.NewReplacer("[107,36,2]", "[150,38,2]", `"threat_detected_blocked":36`, `"threat_detected_blocked":37`).Replace(zenSample)))
	z2.Updated = 3
	a.checkZen(z1, z2)
	if c := st.CountNotifications(); c != 1 {
		t.Fatalf("malware increase: %d notifications, want 1", c)
	}
	// counters going down (rolling period) are not news
	a.checkZen(z2, old)
	// engine stops
	z3 := old
	z3.Engine = false
	a.checkZen(old, z3)
	if c := st.CountNotifications(); c != 2 {
		t.Fatalf("after engine stop: %d notifications, want 2", c)
	}
}
