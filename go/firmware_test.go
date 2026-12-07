package main

import (
	"os"
	"strings"
	"testing"
)

func TestFirmwarePackages(t *testing.T) {
	// real response from an earlier check: one new package
	b, _ := os.ReadFile("testdata/firmware.json")
	fw, err := ParseFirmware(b)
	if err != nil {
		t.Fatal(err)
	}
	if len(fw.Packages) != 1 || fw.Packages[0] != (FwPkg{Name: "graphite2", Kind: "new", To: "1.3.15_1"}) {
		t.Fatalf("packages: %+v", fw.Packages)
	}
	// a typical minor update with upgrades and a removal
	fw, err = ParseFirmware([]byte(`{"status":"update","status_msg":"There are 3 updates available, total download size is 61.2MiB. This update requires a reboot.",
	 "upgrade_needs_reboot":"1","upgrade_major_version":"","product":{"product_version":"26.7.10p2"},
	 "upgrade_packages":[{"name":"opnsense","repository":"OPNsense","current_version":"26.7.10_2","new_version":"26.7.11"},
	                     {"name":"openssl","repository":"OPNsense","current_version":"3.5.10","new_version":"3.5.11"}],
	 "new_packages":[],"reinstall_packages":[],"downgrade_packages":[],
	 "remove_packages":[{"name":"py311-old","repository":"OPNsense","version":"1.0"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	text := fw.UpdateText()
	for _, want := range []string{"• opnsense 26.7.10_2 → 26.7.11", "• openssl 3.5.10 → 3.5.11", "• py311-old 1.0 (removed)", "reboots during this update"} {
		if !strings.Contains(text, want) {
			t.Errorf("missing %q in:\n%s", want, text)
		}
	}
	t.Logf("notification text:\n%s", text)
}
