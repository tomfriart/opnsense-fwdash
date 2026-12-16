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
