package main

import "testing"

func TestFirewallURL(t *testing.T) {
	for in, want := range map[string]string{
		"192.168.1.1":           "https://192.168.1.1",
		"192.168.1.1:442":       "https://192.168.1.1:442",
		" https://fw.lan:442/ ": "https://fw.lan:442",
		"http://10.0.0.1":       "http://10.0.0.1",
		"":                      "",
	} {
		if got := firewallURL(in); got != want {
			t.Errorf("firewallURL(%q) = %q, want %q", in, got, want)
		}
	}
}
