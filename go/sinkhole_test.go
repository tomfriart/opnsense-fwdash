package main

import (
	"reflect"
	"testing"
)

func TestParseSinkDest(t *testing.T) {
	for in, want := range map[string]string{
		"Example.COM.":    "example.com",
		" 203.0.113.9 ":   "203.0.113.9",
		"203.0.113.0/24":  "203.0.113.0/24",
		"203.0.113.7/24":  "203.0.113.0/24",
		"api.example.com": "api.example.com",
	} {
		if got, err := parseSinkDest(in); err != nil || got != want {
			t.Errorf("%q: got %q %v, want %q", in, got, err, want)
		}
	}
	for _, bad := range []string{"", "localhost", "2001:db8::1", "2001:db8::/32", "bad name.com", "-x.com", "a..b", "1.2.3.4/40"} {
		if _, err := parseSinkDest(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	if _, err := parseSinkDest("2001:db8::1"); err == nil || err.Error() != "IPv6 is not supported: the sink is IPv4" {
		t.Errorf("IPv6 message: %v", err)
	}
}

func TestSinkAliasName(t *testing.T) {
	if got := sinkAliasName("192.0.2.50"); got != "fwdash_sink_192_0_2_50" {
		t.Fatal(got)
	}
}

func TestSinkAliasParts(t *testing.T) {
	nets, doms := sinkAliasParts([]SinkDest{
		{Dest: "example.com", Learned: []string{"203.0.113.9", "198.51.100.1"}},
		{Dest: "198.51.100.1"},
		{Dest: "203.0.113.0/24"},
	})
	if want := []string{"198.51.100.1", "203.0.113.0/24", "203.0.113.9"}; !reflect.DeepEqual(nets, want) {
		t.Fatalf("nets %v", nets)
	}
	if !reflect.DeepEqual(doms, []string{"example.com"}) {
		t.Fatalf("domains %v", doms)
	}
}

func TestSinkMatches(t *testing.T) {
	for _, c := range []struct {
		name, dest string
		ok         bool
	}{
		{"example.com", "example.com", true},
		{"api.example.com", "example.com", true},
		{"API.Example.com.", "example.com", true},
		{"badexample.com", "example.com", false},
		{"example.com", "api.example.com", false},
		{"203.0.113.9", "203.0.113.9", false}, // an address is not a domain
	} {
		if got := sinkMatches(c.name, c.dest); got != c.ok {
			t.Errorf("%s vs %s: %v", c.name, c.dest, got)
		}
	}
}

func TestSinkholeLoadsFromSetting(t *testing.T) {
	a, st := newTestApp(t)
	if a.more.Sinkhole == nil {
		t.Fatal("nil map without a setting")
	}
	st.SetSetting("sinkhole", `{"192.0.2.50":[{"dest":"example.com","learned":["203.0.113.9"],"added":1}]}`)
	a.loadMore()
	if d := a.more.Sinkhole["192.0.2.50"]; len(d) != 1 || d[0].Dest != "example.com" || d[0].Learned[0] != "203.0.113.9" {
		t.Fatalf("got %+v", a.more.Sinkhole)
	}
}

func TestSinkLearnAddsAnswerIPs(t *testing.T) {
	a, _ := newTestApp(t)
	a.more.Sinkhole["192.168.10.50"] = []SinkDest{{Dest: "example.com"}, {Dest: "203.0.113.0/24"}}
	b := []byte(`{"data":[
	{"client":"192.168.10.50","question":{"name":"api.example.com","type":"A"},"answer":[{"type":"A","value":"198.51.100.9"},{"type":"A","value":"10.0.0.5"},{"type":"CNAME","value":"x.example.net"}]},
	{"client":"192.168.10.50","question":{"name":"example.com","type":"AAAA"},"answer":[{"type":"AAAA","value":"2001:db8::9"}]},
	{"client":"192.168.10.50","question":{"name":"other.org","type":"A"},"answer":[{"type":"A","value":"198.51.100.20"}]},
	{"client":"192.168.10.51","question":{"name":"example.com","type":"A"},"answer":[{"type":"A","value":"198.51.100.30"}]}]}`)
	list, err := ParseAdGuardLog(b)
	if err != nil {
		t.Fatal(err)
	}
	changed := a.sinkLearn(list)
	if !reflect.DeepEqual(changed["192.168.10.50"], []string{"198.51.100.9"}) || len(changed) != 1 {
		t.Fatalf("changed %v", changed)
	}
	if got := a.more.Sinkhole["192.168.10.50"][0].Learned; !reflect.DeepEqual(got, []string{"198.51.100.9"}) {
		t.Fatalf("learned %v", got)
	}
	if again := a.sinkLearn(list); len(again) != 0 {
		t.Fatalf("second time changed %v", again)
	}
}
