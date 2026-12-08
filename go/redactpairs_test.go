package main

// Secrets kept as a property/value pair (Intrusion Detection keeps the abuse.ch
// key as <property>abuse_ch.token</property><value>…</value>) are hidden too.

import (
	"strings"
	"testing"
)

const tagsXML = `<opnsense><OPNsense><IDS><fileTags>
  <tag uuid="1"><property>abuse_ch.token</property><value>VALUE</value></tag>
  <tag uuid="2"><property>mirror.url</property><value>https://rules.example.com</value></tag>
  <tag uuid="3"><value><![CDATA[CDVALUE]]></value><name>api_key</name></tag>
  <tag uuid="4"><property>other.token</property><value/></tag>
</fileTags></IDS></OPNsense></opnsense>`

func TestRedactPropertyValuePairs(t *testing.T) {
	x := func(token string) string {
		return string(redactConfig([]byte(strings.NewReplacer("VALUE", token, "CDVALUE", "cd-"+token).Replace(tagsXML)), "salt"))
	}
	a, b := x("s3cr3tTok3n"), x("an0therTok3n")
	for _, leak := range []string{"s3cr3tTok3n", "cd-s3cr3tTok3n"} {
		if strings.Contains(a, leak) {
			t.Fatalf("secret %q kept:\n%s", leak, a)
		}
	}
	if !strings.Contains(a, "https://rules.example.com") || !strings.Contains(a, "<value/>") {
		t.Fatalf("a value that is no secret was hidden:\n%s", a)
	}
	if a == b {
		t.Fatal("a changed key must still show as changed")
	}
	ch, err := compareConfigs([]byte(a), []byte(b))
	if err != nil || len(ch) == 0 {
		t.Fatalf("compare: %v %+v", err, ch)
	}
	for _, c := range ch {
		if l := changeLine(c); strings.Contains(l, "Tok3n") {
			t.Fatalf("the change line shows the key: %s", l)
		}
	}
}

func TestRedactDiffPropertyValue(t *testing.T) {
	lines := redactDiff([]string{
		"@@ -1,3 +1,6 @@",
		"+  <fileTags>",
		"+    <tag uuid=\"1\">",
		"+      <property>abuse_ch.token</property>",
		"+      <value>s3cr3tTok3n</value>",
		"+    </tag>",
		"       <property>mirror.url</property>",
		"-      <value>https://old.example.com</value>",
		"+      <value>https://rules.example.com</value>",
		"     </tag>",
		"     <tag uuid=\"3\">",
		"-      <value>0ldTok3n</value>",
		"       <name>api_key</name>",
		"       <property>abuse_ch.token</property>",
		"-      <value>0ld1Tok3n</value>",
		"+      <value>n3wTok3n</value>",
		"     </tag>",
	})
	all := strings.Join(lines, "\n")
	if strings.Contains(all, "Tok3n") {
		t.Fatalf("secret in the diff:\n%s", all)
	}
	if !strings.Contains(all, "https://rules.example.com") || !strings.Contains(all, "<value>"+hidden+"</value>") {
		t.Fatalf("diff:\n%s", all)
	}
}
