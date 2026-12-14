package main

import (
	"net"
	"testing"
)

// The DNS servers DHCP hands out per subnet are the devices' own DNS, even
// when they are public resolvers.
func TestParseSubnetDNS(t *testing.T) {
	s := ParseSubnetDNS([]byte(`{"rows":[
		{"subnet":"192.168.1.0/24","option_data.domain_name_servers":"192.168.1.1"},
		{"subnet":"192.168.70.0/24","option_data.domain_name_servers":"86.54.11.100, 86.54.11.200"},
		{"subnet":"bad","option_data.domain_name_servers":"1.1.1.1"}]}`))
	if len(s) != 2 || !s[1].dns["86.54.11.200"] || !s[1].net.Contains(net.ParseIP("192.168.70.12")) {
		t.Fatalf("%+v", s)
	}
}

func TestDNSExpected(t *testing.T) {
	a := &App{dnsServers: map[string]bool{"192.168.1.250": true},
		subnetDNS: ParseSubnetDNS([]byte(`{"rows":[{"subnet":"192.168.70.0/24","option_data.domain_name_servers":"86.54.11.100"}]}`))}
	for _, c := range []struct {
		src, res string
		want     bool
	}{
		{"192.168.1.250", "94.140.14.140", true}, // an AdGuard server asking its upstream
		{"192.168.70.13", "86.54.11.100", true},  // the resolver DHCP gives its subnet
		{"192.168.70.12", "8.8.8.8", false},      // a resolver of its own choosing
		{"192.168.1.112", "86.54.11.100", false}, // the IoT resolver, from another subnet
	} {
		if got := a.dnsExpected(c.src, c.res); got != c.want {
			t.Errorf("dnsExpected(%s, %s) = %v", c.src, c.res, got)
		}
	}
}

func TestAdGuardHosts(t *testing.T) {
	ags := adguardServers(func(k string) string {
		return map[string]string{"ADGUARD_URL": "http://192.168.1.1:3000", "ADGUARD2_URL": "http://192.168.1.250"}[k]
	}, false)
	got := adguardIPs(ags, map[string]bool{"192.168.1.1": true})
	if len(got) != 1 || !got["192.168.1.250"] {
		t.Fatalf("%v (the firewall's own AdGuard is left out: its lookups come from the firewall)", got)
	}
}
