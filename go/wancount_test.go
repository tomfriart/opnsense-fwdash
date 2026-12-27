package main

import (
	"encoding/json"
	"net/http/httptest"
	"testing"
	"time"
)

// A physical port counts the frames of the VLANs on it. With WAN as the
// untagged port of igb0 and a guest VLAN on igb0 too, the guest VLAN's
// upload must not show as internet upload.
func TestIfaceRatesSubtractVLANsFromTheirPort(t *testing.T) {
	in := map[string]rawIf{
		"wan":  {In: 1000, Out: 5000, Name: "Internet"}, // igb0: its own 1000/2000 plus the VLAN's 0/3000
		"opt3": {In: 0, Out: 3000, Name: "Guests"},      // vlan0.30 on igb0
		"lan":  {In: 700, Out: 400, Name: "LAN"},
	}
	got := ifaceRates(in, map[string][]string{"wan": {"opt3"}})
	if got["WAN"] != [2]int64{1000, 2000} {
		t.Errorf("WAN = %v, want [1000 2000]", got["WAN"])
	}
	if got["Guests"] != [2]int64{0, 3000} || got["LAN"] != [2]int64{700, 400} {
		t.Errorf("others = %v", got)
	}
	if _, ok := got["Internet"]; ok {
		t.Error("the wan interface is always the WAN series, whatever its description")
	}
}

func TestIfaceRatesNeverNegativeAndKeepAnotherWANNamedApart(t *testing.T) {
	in := map[string]rawIf{
		"lan":  {In: 10, Out: 10, Name: "LAN"},
		"opt1": {In: 50, Out: 50, Name: "IOT"}, // counters are read at slightly different moments
		"opt5": {In: 5, Out: 6, Name: "WAN"},   // a VLAN someone described as "WAN"
	}
	got := ifaceRates(in, map[string][]string{"lan": {"opt1"}})
	if got["LAN"] != [2]int64{0, 0} {
		t.Errorf("LAN = %v, want [0 0]", got["LAN"])
	}
	if got["WAN (opt5)"] != [2]int64{5, 6} {
		t.Errorf("got %v", got)
	}
}

func TestVLANKidsFromInterfaceConfig(t *testing.T) {
	devs := map[string]string{"wan": "igb0", "opt3": "vlan0.30", "lan": "igb1", "opt4": "vlan0.40", "opt5": "pppoe0"}
	parent := map[string]string{"vlan0.30": "igb0", "vlan0.40": "igb1", "vlan0.99": "igb0"} // vlan0.99 is not assigned
	got := vlanKids(devs, parent)
	if len(got) != 2 || len(got["wan"]) != 1 || got["wan"][0] != "opt3" || got["lan"][0] != "opt4" {
		t.Errorf("got %v", got)
	}
}

func TestParseTopSkipsMulticastAndSplitsInternet(t *testing.T) {
	raw := []byte(`{"lan":{"records":[
	 {"address":"224.0.0.251","rate_bits_in":1000,"rate_bits_out":0,"details":[]},
	 {"address":"192.168.1.20","rate_bits_in":4000,"rate_bits_out":4000,"details":[{"address":"203.0.113.9","rate_bits":2000},{"address":"192.168.66.11","rate_bits":6000}]},
	 {"address":"192.168.1.30","rate_bits_in":800,"rate_bits_out":200,"details":[]}]}}`)
	got, err := ParseTop(raw, map[string]string{"lan": "LAN"}, nil)
	if err != nil || len(got) != 2 {
		t.Fatalf("%v %v", got, err)
	}
	for _, x := range got {
		switch x.IP {
		case "192.168.1.20":
			if s := internetShare(x); s != 0.25 {
				t.Errorf("share %v, want 0.25", s)
			}
		case "192.168.1.30":
			if s := internetShare(x); s != 1 {
				t.Errorf("no peers known: share %v, want 1", s)
			}
		default:
			t.Errorf("unexpected talker %s", x.IP)
		}
	}
}

func TestOnWANByKey(t *testing.T) {
	for in, want := range map[string]bool{"wan": true, "lan,wan": true, "opt2": false, "wanvlan": false, "": false} {
		if onWAN(in) != want {
			t.Errorf("onWAN(%q) = %v", in, !want)
		}
	}
}

// The client chart on WAN stacks internet traffic only: each minute keeps
// it next to the total, and older rows without it fall back to the total.
func TestClientInternetShareStoredAndRead(t *testing.T) {
	a, _ := seedReportData(t)
	now := time.Now().Truncate(time.Minute).UnixMilli()
	a.st.AddMinute(now, nil, map[string][2]int64{"192.168.1.20": {6000, 600}}, map[string][2]int64{"192.168.1.20": {1500, 300}}, nil)
	var d, nd int64
	a.st.db.QueryRow(`SELECT down, ndown FROM clients WHERE ip='192.168.1.20'`).Scan(&d, &nd)
	if d != 6000 || nd != 1500 {
		t.Fatalf("stored down %d, internet %d", d, nd)
	}
	rec := httptest.NewRecorder()
	a.handleHistory(rec, httptest.NewRequest("GET", "/api/history?range=1h", nil))
	var h struct {
		ClientSer []ClientSample `json:"clientSer"`
	}
	json.Unmarshal(rec.Body.Bytes(), &h)
	var found, old bool
	for _, s := range h.ClientSer {
		if v, ok := s.NetDown["192.168.1.20"]; ok && v == 1500*8/60 {
			found = true
		}
		if s.NetDown["192.168.1.10"] > 0 && s.NetDown["192.168.1.10"] == s.Down["192.168.1.10"] {
			old = true // seeded rows have no internet figure: the total is used
		}
	}
	if !found || !old {
		t.Fatalf("internet series missing (found %v, fallback %v)", found, old)
	}
}

// the log in a history view shows the newest 500: say how many there are and how long they are kept
func TestHistoryTellsLogLimits(t *testing.T) {
	a, st := newTestApp(t)
	now := time.Now()
	for i := 0; i < 620; i++ {
		st.db.Exec(`INSERT INTO fw VALUES(?,?,?,?,?,?,?,?,?,?,?)`, now.Add(-time.Duration(i)*time.Second).UnixMilli(), "block", "WAN", "in", "tcp", "203.0.113.5", 4000, "192.0.2.9", 22, "r", "NL")
	}
	st.rollup(now)
	rec := httptest.NewRecorder()
	a.handleHistory(rec, httptest.NewRequest("GET", "/api/history?range=24h", nil))
	var out struct {
		Fw       []FwEvent `json:"fw"`
		FwTotal  int64     `json:"fwTotal"`
		KeepDays int       `json:"keepDays"`
	}
	json.Unmarshal(rec.Body.Bytes(), &out)
	if len(out.Fw) != 500 || out.FwTotal != 620 || out.KeepDays != 7 {
		t.Fatalf("rows %d total %d keep %d", len(out.Fw), out.FwTotal, out.KeepDays)
	}
}
