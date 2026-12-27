package main

// "fwdash probe" checks the OPNsense API without starting the dashboard: the
// certificate's fingerprint, and which parts the API user may read. It only
// reads, and prints counts, no addresses, names or other values, so the output
// can be shared when something does not work.

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/url"
	"strings"
	"time"
)

type probeCall struct {
	label, method, path string
	needs               string // where the privilege is, under System > Access > Privileges
	optional            bool   // a plugin, or a part that not every OPNsense uses
}

// Searches that OPNsense only takes as POST are in here too; they change nothing.
var probeCalls = []probeCall{
	{"Version", "GET", "/api/diagnostics/system/system_information", "Diagnostics: System Activity / Health", false},
	{"Interfaces", "GET", "/api/diagnostics/interface/get_interface_names", "Diagnostics: Interface statistics", false},
	{"Interface addresses", "GET", "/api/diagnostics/interface/get_interface_config", "Diagnostics: Interface statistics", false},
	{"Interface errors", "GET", "/api/diagnostics/interface/get_interface_statistics", "Diagnostics: Interface statistics", false},
	{"Traffic", "GET", "/api/diagnostics/traffic/interface", "Diagnostics: Traffic", false},
	{"ARP table", "GET", "/api/diagnostics/interface/search_arp", "Diagnostics: ARP Table", false},
	{"Gateways", "GET", "/api/routes/gateway/status", "Status: Gateways", false},
	{"Memory", "GET", "/api/diagnostics/system/system_resources", "Diagnostics: System Activity / Health", false},
	{"Uptime and load", "GET", "/api/diagnostics/system/system_time", "Diagnostics: System Activity / Health", false},
	{"Temperature", "GET", "/api/diagnostics/system/system_temperature", "Diagnostics: System Activity / Health", true},
	{"Number of states", "GET", "/api/diagnostics/firewall/pf_statistics/info", "Diagnostics: Firewall statistics", false},
	{"Connections", "POST", "/api/diagnostics/firewall/query_states", "Diagnostics: Firewall states", false},
	{"Firewall rules", "GET", "/api/firewall/filter/search_rule", "Firewall: Rules: Edit", false},
	{"Rule usage", "GET", "/api/firewall/filter_util/rule_stats", "Firewall: Rules: Edit", false},
	{"Aliases", "GET", "/api/firewall/alias/search_item", "Firewall: Alias: Edit", false},
	{"Lists of an address", "POST", "/api/firewall/alias_util/find_references", "Diagnostics: PF Table IP addresses", false},
	{"Interface groups", "GET", "/api/firewall/group/search_item", "Firewall: Groups", false},
	{"Networks behind them", "GET", "/api/interfaces/overview/interfaces_info", "Status: Interfaces", false},
	{"Port forwards", "GET", "/api/firewall/d_nat/search_rule", "Firewall: NAT: Port Forward", false},
	{"DHCP leases (Kea)", "GET", "/api/kea/leases4/search", "Services: Kea DHCP", true},
	{"DHCP pools (Kea)", "GET", "/api/kea/dhcpv4/search_subnet", "Services: Kea DHCP", true},
	{"Threats (Suricata)", "POST", "/api/ids/service/query_alerts", "Services: Intrusion Detection", true},
	{"DNS queries (Unbound)", "POST", "/api/unbound/overview/search_queries", "Services: Unbound", true},
	{"Services", "GET", "/api/core/service/search", "Status: Services", false},
	{"Updates", "GET", "/api/core/firmware/status", "System: Firmware", false},
	{"Update and audit log", "GET", "/api/core/firmware/upgradestatus", "System: Firmware", false},
	{"Certificates", "GET", "/api/trust/cert/search", "System: Certificates", false},
	{"Configuration history", "GET", "/api/core/backup/backups/this", "Diagnostics: Configuration History", false},
	{"Logins", "POST", "/api/diagnostics/log/core/audit", "Diagnostics: System log files (audit)", false},
	{"WireGuard", "GET", "/api/wireguard/service/show", "VPN: WireGuard", true},
	{"ACME certificates", "GET", "/api/acmeclient/certificates/search", "Services: ACME client", true},
	{"CrowdSec", "GET", "/api/crowdsec/service/status", "Services: CrowdSec", true},
	{"CrowdSec bans", "GET", "/api/crowdsec/decisions/search", "Services: CrowdSec", true},
	{"Zenarmor", "GET", "/api/zenarmor/status", "Zenarmor", true},
}

// runProbe returns the exit code: 0 when every part that OPNsense has can be read.
func runProbe(ctx context.Context, w io.Writer, o *OPN) int {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	fmt.Fprintf(w, "fwdash probe: the OPNsense API at %s. It only reads.\n\n", o.base)
	probeCert(w, o.base)

	refused, failed := 0, 0
	for i, c := range probeCalls {
		var body any
		if c.method == "POST" {
			body = map[string]any{"current": 1, "rowCount": 5, "searchPhrase": ""}
		}
		resp, err := o.do(ctx, o.hc, c.method, c.path, body)
		said := ""
		switch {
		case err == nil:
			var raw json.RawMessage
			err = json.NewDecoder(io.LimitReader(resp.Body, 32<<20)).Decode(&raw)
			resp.Body.Close()
			if err != nil {
				failed++
				said = "not a JSON answer"
			} else {
				said = "ok" + probeCount(raw)
			}
		case strings.Contains(err.Error(), ": HTTP 401"):
			// OPNsense can lock an address out after a few refused logins
			fmt.Fprintf(w, "  %-22s refused\n\nOPNsense does not accept this key or secret. fwdash stops here: more tries can lock this machine out.\n", c.label)
			return 1
		case strings.Contains(err.Error(), ": HTTP 403"):
			refused++
			said = "no access, the user needs: " + c.needs
		case strings.Contains(err.Error(), ": HTTP 404") && c.optional:
			said = "not installed"
		default:
			failed++
			said = "failed: " + err.Error()
			if i == 0 {
				fmt.Fprintf(w, "  %-22s %s\n\nThis is the first call; fix it before the rest.\n", c.label, said)
				return 1
			}
		}
		fmt.Fprintf(w, "  %-22s %s\n", c.label, said)
	}
	fmt.Fprintln(w)
	if refused+failed == 0 {
		fmt.Fprintln(w, "fwdash can read everything it shows.")
		return 0
	}
	if refused > 0 {
		fmt.Fprintf(w, "%d without access: add the privilege to the API user (System > Access > Users), or leave that part out.\n", refused)
	}
	if failed > 0 {
		fmt.Fprintf(w, "%d failed.\n", failed)
	}
	return 1
}

// probeCount says how many entries an answer has, without showing them.
func probeCount(raw json.RawMessage) string {
	var o struct {
		Rows  []json.RawMessage `json:"rows"`
		Total json.Number       `json:"total"`
	}
	if json.Unmarshal(raw, &o) != nil || o.Rows == nil {
		return ""
	}
	if n, err := o.Total.Int64(); err == nil && n > int64(len(o.Rows)) {
		return fmt.Sprintf(", %d entries", n)
	}
	if len(o.Rows) == 1 {
		return ", 1 entry"
	}
	return fmt.Sprintf(", %d entries", len(o.Rows))
}

// probeCert shows the SHA-256 fingerprint of OPNsense's certificate, the value
// for OPNSENSE_TLS_FINGERPRINT. The connection carries no request, so the key
// is not sent to a server whose certificate nobody has checked yet.
func probeCert(w io.Writer, base string) {
	u, err := url.Parse(base)
	if err != nil || u.Scheme != "https" {
		return
	}
	host := u.Host
	if u.Port() == "" {
		host = net.JoinHostPort(u.Hostname(), "443")
	}
	c, err := tls.DialWithDialer(&net.Dialer{Timeout: 10 * time.Second}, "tcp", host, &tls.Config{InsecureSkipVerify: true})
	if err != nil {
		fmt.Fprintf(w, "Certificate: no connection: %v\n\n", err)
		return
	}
	defer c.Close()
	certs := c.ConnectionState().PeerCertificates
	if len(certs) == 0 {
		return
	}
	sum := sha256.Sum256(certs[0].Raw)
	fmt.Fprintf(w, "Certificate, valid until %s:\n  OPNSENSE_TLS_FINGERPRINT=%s\nCompare it with System > Trust > Certificates before you use it.\n\n",
		certs[0].NotAfter.Format("2 January 2006"), hex.EncodeToString(sum[:]))
}
