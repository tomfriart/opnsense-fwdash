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

func TestCSVSafe(t *testing.T) {
	for in, want := range map[string]string{
		"=HYPERLINK(\"x\")": "'=HYPERLINK(\"x\")",
		"@SUM(A1)":          "'@SUM(A1)",
		"+cmd":              "'+cmd",
		"\t=1+1":            "'\t=1+1",
		"-12.5":             "-12.5",
		"living":            "living",
		"2001:db8::1":       "2001:db8::1",
		"":                  "",
	} {
		if got := csvSafe(in); got != want {
			t.Errorf("csvSafe(%q) = %q, want %q", in, got, want)
		}
	}
}
