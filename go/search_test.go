package main

import (
	"net/http"
	"strings"
	"testing"
	"time"
)

// The search of the full log and the full threat list finds what the table
// shows: a device's name and a port's service too, not only the numbers.
func TestSearchFindsNamesAndServices(t *testing.T) {
	a, st := newTestApp(t)
	h := a.Routes(http.NotFoundHandler())
	a.mu.Lock()
	a.custom["10.0.0.7"] = "Till 100%"
	a.names["10.0.0.8"] = "Office laptop"
	a.mu.Unlock()
	now := time.Now().Add(-10 * time.Minute).UnixMilli()
	for i, e := range []struct {
		src  string
		port int
	}{{"10.0.0.7", 443}, {"10.0.0.8", 443}, {"10.0.0.9", 23}, {"10.0.0.9", 9999}} {
		if _, err := st.db.Exec(`INSERT INTO fw(ts,action,iface,dir,proto,src,sport,dst,dport,rule,cc) VALUES(?,'block','WAN','in','TCP',?,1,'192.0.2.1',?,'p','')`, now+int64(i), e.src, e.port); err != nil {
			t.Fatal(err)
		}
		st.AddAlert(Alert{TS: now + int64(i), Key: e.src + itoa(e.port), SID: 1, Sig: "s", Sev: "High", Src: e.src, Dst: "192.0.2.1", Dport: e.port})
	}
	for q, want := range map[string]int{"till": 1, "Office%20LAP": 1, "telnet": 1, "https": 2, "9999": 1, "100%25": 1, "nothing": 0, "e": 2} {
		for id, table := range map[string]string{"fwlog": "log", "threats": "alerts"} {
			if n := tableOf(panelJSON(t, h, "/api/panel?id="+id+"&range=1h&q="+q), table).Total; n != want {
				t.Errorf("%s, search %q: %d entries, want %d", id, q, n, want)
			}
		}
	}
}

// Searching a busy day reads every entry, so it only looks where the text can
// be: a word is never part of an address or a port.
func TestSearchLooksOnlyWhereTheTextCanBe(t *testing.T) {
	a, _ := newTestApp(t)
	sql := func(text string) string {
		s, args := a.searchSQL(text, []string{"src", "dst", "rule"}, []string{"dport"})
		if strings.Count(s, "?") != len(args) {
			t.Errorf("%q: %d places for %d values", text, strings.Count(s, "?"), len(args))
		}
		return s
	}
	for text, want := range map[string][3]bool{ // address, port, policy
		"webshop": {false, false, true},
		"10.0.0":  {true, false, true},
		"fe80::1": {true, false, true},
		"8443x":   {false, false, true},
		"9999":    {true, true, true},
	} {
		s := sql(text)
		if got := [3]bool{strings.Contains(s, "src LIKE"), strings.Contains(s, "dport=?"), strings.Contains(s, "rule LIKE")}; got != want {
			t.Errorf("%q looks in %v, want %v: %s", text, got, want, s)
		}
	}
}
