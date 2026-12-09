package main

// A value kept as a <property>/<name> + <value> pair is hidden unless its name
// is known to be harmless: a list of secret names always misses some.

import (
	"os"
	"strings"
	"testing"
	"time"
)

func TestUnknownPairsAreHidden(t *testing.T) {
	x := `<tags>
  <tag><property>rules.source</property><value>https://u:pw@rules.example.com/?k=abc123</value></tag>
  <tag><property>vendor.code</property><value>Zq81x</value></tag>
  <tag><value>R3v3rs3d</value><name>whatever</name></tag>
  <tag><property>update.interval</property><value>3600</value></tag>
  <tag><name>feed.enabled</name><value>1</value></tag>
  <tag><property>sync.mode</property><value>pull</value></tag>
</tags>`
	out := string(redactPairs([]byte(x), "salt"))
	for _, leak := range []string{"abc123", "Zq81x", "R3v3rs3d"} {
		if strings.Contains(out, leak) {
			t.Errorf("%s shown:\n%s", leak, out)
		}
	}
	for _, keep := range []string{"<value>3600</value>", "<value>1</value>", "<value>pull</value>"} {
		if !strings.Contains(out, keep) {
			t.Errorf("harmless %s hidden:\n%s", keep, out)
		}
	}
}

func TestDiffHidesUnknownPairs(t *testing.T) {
	all := strings.Join(redactDiff([]string{
		"       <property>vendor.code</property>",
		"-      <value>0ldC0de</value>",
		"+      <value>n3wC0de</value>",
		"       <property>update.interval</property>",
		"-      <value>3600</value>",
		"+      <value>7200</value>",
		"+      <property>rules.source</property>",
		"+      <value><![CDATA[https://rules.example.com/",
		"+?k=abc123]]></value>",
		"       <tunable>net.inet.ip.random_id</tunable>",
		"+      <value>1</value>",
		"       <descr>not a pair</descr>",
	}), "\n")
	for _, leak := range []string{"C0de", "abc123"} {
		if strings.Contains(all, leak) {
			t.Errorf("%s shown:\n%s", leak, all)
		}
	}
	for _, keep := range []string{"<value>3600</value>", "<value>7200</value>", "+      <value>1</value>"} {
		if !strings.Contains(all, keep) {
			t.Errorf("harmless %s hidden:\n%s", keep, all)
		}
	}
}

func TestCopiesCleanedAgainForTheNewRule(t *testing.T) {
	a, st := newTestApp(t)
	a.dataDir = t.TempDir()
	os.MkdirAll(a.snapDir(), 0o755)
	st.SetSetting("snapsResealed", "1") // cleaned under the old rule (secret names only)
	path := a.snapPath(time.Now().Add(-time.Hour).UnixMilli())
	if err := writeSnapFile(path, []byte(`<x><property>vendor.code</property><value>Zq81x</value></x>`)); err != nil {
		t.Fatal(err)
	}
	a.resealSnaps()
	if disk, _ := readSnap(path); strings.Contains(string(disk), "Zq81x") {
		t.Fatalf("still on disk:\n%s", disk)
	}
}
