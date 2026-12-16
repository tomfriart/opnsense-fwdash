package main

import (
	"reflect"
	"testing"
)

const geoAliases = `{"rows":[
 {"name":"allowA","type":"geoip","content":"BE\nNL","enabled":"1","in_block_p":"10"},
 {"name":"allowD","type":"geoip","content":"BE,FR","enabled":"1","in_block_p":"5"},
 {"name":"denyB","type":"geoip","content":"RU\nCN","enabled":"1","in_block_p":"7"},
 {"name":"sshC","type":"geoip","content":"BE","enabled":"1"},
 {"name":"off","type":"geoip","content":"US","enabled":"1"}]}`

// every GeoIP rule counts: two allow-lists leave only what both allow, a
// deny-list takes countries away, and port-limited, pass and outbound rules
// are listed without changing the map's full block.
func TestParseBlockedCombinesAllRules(t *testing.T) {
	rules := `{"rows":[
	 {"enabled":"1","action":"block","description":"only allowA","source_net":"allowA","source_not":"1","interface":"wan","%interface":"WAN","direction":"in"},
	 {"enabled":"1","action":"reject","description":"only allowD","source_net":"allowD","source_not":"1","interface":"wan","%interface":"WAN","direction":"in"},
	 {"enabled":"1","action":"block","description":"no RU CN","source_net":"denyB","interface":"","%interface":"","direction":"in"},
	 {"enabled":"1","action":"block","description":"ssh only from sshC","source_net":"sshC","source_not":"1","destination_port":"22","interface":"wan","%interface":"WAN","direction":"in"},
	 {"enabled":"1","action":"pass","description":"web from BE","source_net":"sshC","destination_port":"443","interface":"wan","%interface":"WAN","direction":"in"},
	 {"enabled":"1","action":"block","description":"no LAN to RU","source_net":"lan","destination_net":"denyB","interface":"lan","%interface":"LAN","direction":"in"},
	 {"enabled":"0","action":"block","description":"disabled","source_net":"off","interface":"wan","direction":"in"}]}`
	b, err := ParseBlocked([]byte(geoAliases), []byte(rules))
	if err != nil {
		t.Fatal(err)
	}
	if b.Mode != "allow" || !reflect.DeepEqual(b.Countries, []string{"BE"}) {
		t.Fatalf("mode %q countries %v", b.Mode, b.Countries)
	}
	for cc, want := range map[string]bool{"BE": false, "NL": true, "FR": true, "RU": true, "US": true} {
		if b.IsBlocked(cc) != want {
			t.Errorf("%s blocked = %v", cc, !want)
		}
	}
	if !reflect.DeepEqual(b.Aliases, []string{"allowA", "allowD", "denyB"}) || b.Hits != 22 {
		t.Errorf("aliases %v hits %d", b.Aliases, b.Hits)
	}
	if len(b.GeoRules) != 6 {
		t.Fatalf("%d geo rules: %+v", len(b.GeoRules), b.GeoRules)
	}
	byDesc := map[string]GeoRule{}
	for _, g := range b.GeoRules {
		byDesc[g.Desc] = g
	}
	if g := byDesc["only allowA"]; !g.Full || !g.Inverted || g.Action != "block" || g.Iface != "WAN" || g.Side != "source" {
		t.Errorf("allowA %+v", g)
	}
	if g := byDesc["no RU CN"]; !g.Full || g.Iface != "all (floating)" || !reflect.DeepEqual(g.Countries, []string{"CN", "RU"}) {
		t.Errorf("denyB %+v", g)
	}
	if g := byDesc["ssh only from sshC"]; g.Full || g.Ports != "22" {
		t.Errorf("ssh %+v", g)
	}
	if g := byDesc["web from BE"]; g.Full || g.Action != "pass" || g.Ports != "443" {
		t.Errorf("pass %+v", g)
	}
	if g := byDesc["no LAN to RU"]; g.Full || g.Side != "destination" {
		t.Errorf("outbound %+v", g)
	}
}

// a deny-list alone: as before
func TestParseBlockedDenyOnly(t *testing.T) {
	rules := `{"rows":[{"enabled":"1","action":"block","description":"no RU CN","source_net":"denyB","interface":"wan","direction":"in"}]}`
	b, _ := ParseBlocked([]byte(geoAliases), []byte(rules))
	if b.Mode != "deny" || !reflect.DeepEqual(b.Countries, []string{"CN", "RU"}) || !b.IsBlocked("RU") || b.IsBlocked("BE") {
		t.Fatalf("%+v", b)
	}
}

// pass rules above the GeoIP block that name specific addresses let those in
// from any country: those are the exceptions
func TestParseBlockedFindsExceptions(t *testing.T) {
	aliases := `{"rows":[
	 {"name":"geoBE","type":"geoip","content":"BE","enabled":"1"},
	 {"name":"_white","type":"host","content":"203.0.113.7\n198.51.100.0/24\nfriends","enabled":"1"},
	 {"name":"friends","type":"host","content":"192.0.2.44","enabled":"1"}]}`
	rules := `{"rows":[
	 {"sort_order":"1","enabled":"1","action":"pass","description":"VPS","source_net":"192.0.2.10","destination_net":"wanip","interface":"wan","%interface":"WAN","direction":"in"},
	 {"sort_order":"2","enabled":"1","action":"pass","description":"whites","source_net":"_white","destination_net":"wanip","destination_port":"51823","interface":"wan","%interface":"WAN","direction":"in"},
	 {"sort_order":"3","enabled":"0","action":"pass","description":"off","source_net":"192.0.2.11","interface":"wan","direction":"in"},
	 {"sort_order":"4","enabled":"1","action":"pass","description":"anyone","source_net":"any","destination_port":"443","interface":"wan","direction":"in"},
	 {"sort_order":"5","enabled":"1","action":"pass","description":"lan","source_net":"192.0.2.12","interface":"lan","%interface":"LAN","direction":"in"},
	 {"sort_order":"6","enabled":"1","action":"block","description":"countries","source_net":"geoBE","source_not":"1","interface":"wan","%interface":"WAN","direction":"in"},
	 {"sort_order":"7","enabled":"1","action":"pass","description":"after","source_net":"192.0.2.13","interface":"wan","direction":"in"}]}`
	b, err := ParseBlocked([]byte(aliases), []byte(rules))
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]GeoException{}
	for _, e := range b.Exceptions {
		got[e.IP] = e
	}
	if len(got) != 4 {
		t.Fatalf("exceptions %+v", b.Exceptions)
	}
	if e := got["192.0.2.10"]; e.Rule != "VPS" || e.Iface != "WAN" || e.Dest != "wanip" || e.Ports != "" {
		t.Errorf("VPS %+v", e)
	}
	for _, ip := range []string{"203.0.113.7", "198.51.100.0/24", "192.0.2.44"} {
		if e := got[ip]; e.Rule != "whites" || e.Ports != "51823" || e.Alias != "_white" {
			t.Errorf("%s %+v", ip, e)
		}
	}
}

// only addresses in a blocked country are exceptions; the country is looked up
func TestExceptionsInBlockedCountries(t *testing.T) {
	b := Blocked{Mode: "allow", Countries: []string{"BE"}, Exceptions: []GeoException{
		{IP: "192.0.2.10", Rule: "VPS"}, {IP: "203.0.113.7", Rule: "whites"}, {IP: "198.51.100.0/24", Rule: "whites"}}}
	cc := map[string]string{"192.0.2.10": "SG", "203.0.113.7": "BE", "198.51.100.0": "DE"}
	out := exceptionsIn(b, func(ip string) string { return cc[ip] })
	if len(out) != 2 || out[0].IP != "192.0.2.10" || out[0].CC != "SG" || out[1].IP != "198.51.100.0/24" || out[1].CC != "DE" {
		t.Fatalf("%+v", out)
	}
}
