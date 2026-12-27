package main

import "testing"

// The names of CrowdSec's scenarios are for programs; people read what the
// sender did. The tile on the page (panels-security.js) uses the same words.
func TestPrettyScenario(t *testing.T) {
	for in, want := range map[string]string{
		"firewallservices/pf-scan-multi_ports":   "Port scan",
		"crowdsecurity/ssh-bf":                   "Guesses passwords, SSH",
		"crowdsecurity/ssh-slow-bf":              "Guesses passwords, SSH",
		"crowdsecurity/ssh-bf_user-enum":         "Guesses passwords, SSH",
		"crowdsecurity/http-generic-bf":          "Guesses passwords, HTTP GENERIC",
		"crowdsecurity/http-cve-2021-41773":      "Tries CVE-2021-41773",
		"crowdsecurity/http-probing":             "Looks for weak pages",
		"crowdsecurity/iptables-scan-multi_port": "Iptables scan multi port",
		"":                                       "Unknown",
	} {
		if got := prettyScenario(in); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}
