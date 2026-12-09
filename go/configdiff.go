package main

// The diff of one configuration change against the backup before it.

import (
	"context"
	"encoding/json"
	"net/http"
	"regexp"
	"strings"
	"time"
)

var backupID = regexp.MustCompile(`^config-[0-9]+(\.[0-9]+)?\.xml$`)

func (a *App) handleConfigDiff(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("id")
	if !backupID.MatchString(id) {
		jsonErr(w, 400, "invalid backup id")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	var raw json.RawMessage
	if err := a.opn.Get(ctx, "/api/core/backup/backups/this", &raw); err != nil {
		jsonErr(w, 502, err.Error())
		return
	}
	list, _ := ParseBackups(raw)
	prev := ""
	for i, c := range list { // newest first: the previous version is the next entry
		if c.ID == id && i+1 < len(list) {
			prev = list[i+1].ID
		}
	}
	if prev == "" || !backupID.MatchString(prev) {
		writeJSON(w, map[string]any{"lines": []string{}, "note": "No older version to compare with."})
		return
	}
	var d struct {
		Items []string `json:"items"`
	}
	// diff(host, new, old) runs "diff -u old new"
	if err := a.opn.Get(ctx, "/api/core/backup/diff/this/"+id+"/"+prev, &d); err != nil {
		jsonErr(w, 502, err.Error())
		return
	}
	lines := make([]string, 0, len(d.Items))
	for _, l := range d.Items {
		lines = append(lines, htmlUnescape(l))
	}
	writeJSON(w, map[string]any{"lines": redactDiff(lines), "id": id, "prev": prev})
}

func htmlUnescape(s string) string {
	return strings.NewReplacer("&lt;", "<", "&gt;", ">", "&quot;", `"`, "&#039;", "'", "&#39;", "'", "&amp;", "&").Replace(s)
}

// redactDiff hides secrets that config.xml keeps (keys, passwords, hashes,
// 2FA seeds, pre-shared keys, SNMP communities, ...). It errs on the side of
// hiding too much: a tag whose name contains any of the words below has its
// value replaced, also when the value runs over several lines.
var secretTag = regexp.MustCompile(`(?i)<([a-z0-9_.:-]*(?:pass|pw|secret|psk|shared|prv|priv|key|token|hash|seed|otp|tls|community|crt|cert|ca|csr|auth|salt|cookie|sig)[a-z0-9_.:-]*)(?:\s[^>]*)?>`)

const hidden = "••••••"

// A secret can also sit in a plain <value> next to a <property> or <name> that
// says what it is: Intrusion Detection keeps the abuse.ch key as
// <property>abuse_ch.token</property><value>…</value>.
var (
	// the value of a <property>/<name> + <value> pair is hidden unless its name
	// ends in one of these harmless words: a list of secret names always misses some
	safeName = regexp.MustCompile(`(?i)(?:^|[._-])(?:enabled?|disabled|interval|port|timeout|mode|type|level|limit|count|size|version|descr|description|comment|label|proto|protocol)$`)
	propTag  = regexp.MustCompile(`<(?:property|name)>([^<]*)</(?:property|name)>`)
	valueTag = regexp.MustCompile(`(<value>)(<!\[CDATA\[.*?\]\]>|[^<]*)(</value>)`)
	pairRe   = regexp.MustCompile(`(?s)<(?:property|name)>([^<]*)</(?:property|name)>\s*<value>(<!\[CDATA\[.*?\]\]>|[^<]*)</value>|<value>(<!\[CDATA\[.*?\]\]>|[^<]*)</value>\s*<(?:property|name)>([^<]*)</(?:property|name)>`)
)

// hiddenPair tells whether text holds a <property> or <name> whose value must
// be hidden: any name not known to be harmless.
func hiddenPair(s string) bool {
	for _, m := range propTag.FindAllStringSubmatch(s, -1) {
		if !safeName.MatchString(strings.TrimSpace(m[1])) {
			return true
		}
	}
	return false
}

func redactDiff(lines []string) []string {
	body := func(l string) string {
		if l != "" && (l[0] == '+' || l[0] == '-' || l[0] == ' ') {
			return l[1:]
		}
		return l
	}
	orig := append([]string(nil), lines...)
	// the nearest line above (step -1) or below (+1) that is not an old or new
	// value of the same field
	near := func(i, step int) string {
		for j := i + step; j >= 0 && j < len(orig); j += step {
			if b := body(orig[j]); !valueTag.MatchString(b) || propTag.MatchString(b) {
				return b
			}
		}
		return ""
	}
	// a value belongs to the <property>/<name> above it; when there is none
	// directly above, to one below (<value>…</value><name>…</name>)
	secretValue := func(i int, line string) bool {
		if hiddenPair(line) {
			return true
		}
		if up := near(i, -1); propTag.MatchString(up) {
			return hiddenPair(up)
		}
		return hiddenPair(near(i, 1))
	}
	open := "" // a secret tag whose value continues on the next lines
	for i, l := range lines {
		prefix, body := "", l
		if l != "" && (l[0] == '+' || l[0] == '-' || l[0] == ' ') {
			prefix, body = l[:1], l[1:]
		}
		// a <value> that runs over several lines (a key in CDATA, a PEM block),
		// after a <property>/<name> whose value is hidden
		if open == "" {
			if k := strings.Index(body, "<value>"); k >= 0 && !strings.Contains(body[k:], "</value>") && (hiddenPair(body[:k]) || hiddenPair(near(i, -1))) {
				res := body[:k+len("<value>")]
				if strings.TrimSpace(body[k+len("<value>"):]) != "" {
					res += hidden
				}
				lines[i] = prefix + res
				open = "value"
				continue
			}
		}
		var out strings.Builder
		for body != "" {
			if open != "" {
				end := strings.Index(strings.ToLower(body), "</"+open)
				if end < 0 { // the rest of this line is still the secret
					if strings.TrimSpace(body) != "" {
						out.WriteString(hidden)
					}
					break
				}
				if strings.TrimSpace(body[:end]) != "" {
					out.WriteString(hidden)
				}
				body = body[end:]
				open = ""
				continue
			}
			m := secretTag.FindStringSubmatchIndex(body)
			if m == nil {
				out.WriteString(body)
				break
			}
			out.WriteString(body[:m[1]])
			if !strings.HasSuffix(body[:m[1]], "/>") { // <key/> is empty
				open = strings.ToLower(body[m[2]:m[3]])
			}
			body = body[m[1]:]
		}
		res := out.String()
		if valueTag.MatchString(res) && secretValue(i, res) {
			res = valueTag.ReplaceAllStringFunc(res, func(v string) string {
				m := valueTag.FindStringSubmatch(v)
				if strings.TrimSpace(m[2]) == "" {
					return v
				}
				return m[1] + hidden + m[3]
			})
		}
		lines[i] = prefix + res
	}
	return lines
}
