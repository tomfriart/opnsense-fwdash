package main

import (
	"os"
	"testing"
)

func TestParseCrowdSec(t *testing.T) {
	d, _ := os.ReadFile("testdata/cs_dec.json")
	a, _ := os.ReadFile("testdata/cs_alerts.json")
	bans, alerts, err := ParseCrowdSec(d, a)
	if err != nil || len(bans) == 0 || len(alerts) == 0 {
		t.Fatalf("bans=%d alerts=%d err=%v", len(bans), len(alerts), err)
	}
	if bans[0].IP == "" || bans[0].IP[:3] == "Ip:" || bans[0].Reason == "" {
		t.Fatalf("bad ban %+v", bans[0])
	}
	for i := 1; i < len(alerts); i++ {
		if alerts[i].Created > alerts[i-1].Created {
			t.Fatal("alerts not newest first")
		}
	}
}

func TestParseRuleUse(t *testing.T) {
	r, _ := os.ReadFile("testdata/rules.json")
	s, _ := os.ReadFile("testdata/rule_stats.json")
	ru, err := ParseRuleUse(r, s)
	if err != nil || len(ru) == 0 {
		t.Fatalf("n=%d err=%v", len(ru), err)
	}
	with := 0
	for _, x := range ru {
		if x.HasStats {
			with++
		}
	}
	if with != len(ru) {
		t.Fatalf("only %d of %d rules matched their pf counters", with, len(ru))
	}
}

func TestParseFirmwareBackups(t *testing.T) {
	f, _ := os.ReadFile("testdata/firmware.json")
	fw, err := ParseFirmware(f)
	if err != nil || fw.Version == "" || fw.Status == "" {
		t.Fatalf("%+v %v", fw, err)
	}
	b, _ := os.ReadFile("testdata/backups.json")
	list, err := ParseBackups(b)
	if err != nil || len(list) == 0 || list[0].TS < list[len(list)-1].TS {
		t.Fatalf("n=%d err=%v", len(list), err)
	}
	if len(list[0].Desc) > 13 && list[0].Desc[len(list[0].Desc)-13:] == " made changes" {
		t.Fatal("suffix not trimmed")
	}
}

func TestFmtBytes(t *testing.T) {
	for in, want := range map[int64]string{0: "0 B", 999: "999 B", 1500: "1.5 KB", 2_300_000_000: "2.3 GB"} {
		if got := fmtBytes(in); got != want {
			t.Errorf("fmtBytes(%d)=%q want %q", in, got, want)
		}
	}
}

func TestParseQueries(t *testing.T) {
	b, _ := os.ReadFile("testdata/ub_queries.json")
	qs, err := ParseQueries(b)
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range qs {
		if q.Client == "localhost" || q.Domain[len(q.Domain)-1] == '.' || (q.Type != "A" && q.Type != "AAAA") {
			t.Fatalf("not filtered: %+v", q)
		}
	}
}

func TestValidDiscord(t *testing.T) {
	for in, want := range map[string]bool{
		"https://discord.com/api/webhooks/123/abc":    true,
		"https://discordapp.com/api/webhooks/123/abc": true,
		"http://discord.com/api/webhooks/123/abc":     false,
		"https://evil.example/api/webhooks/123/abc":   false,
		"https://discord.com/channels/1/2":            false,
	} {
		if validDiscord(in) != want {
			t.Errorf("validDiscord(%q) != %v", in, want)
		}
	}
}
