package main

// CSV export.

import (
	"encoding/csv"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"
)

func (a *App) handleExport(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	kind := q.Get("kind")
	dur, _ := rangeOf(q.Get("range"))
	since := time.Now().Add(-dur).UnixMilli()
	var sqlq string
	var head []string
	args := []any{since}
	switch kind {
	case "fw":
		head = []string{"time", "action", "interface", "dir", "proto", "src", "sport", "dst", "dport", "rule", "country"}
		sqlq = `SELECT ts, action, iface, dir, proto, src, sport, dst, dport, rule, cc FROM fw WHERE ts>=?`
		if act := q.Get("action"); act == "block" || act == "pass" {
			sqlq += ` AND action=?`
			args = append(args, act)
		}
		if ifc := q.Get("iface"); ifc != "" {
			sqlq += ` AND iface=?`
			args = append(args, ifc)
		}
		if s := strings.TrimSpace(q.Get("q")); s != "" {
			sqlq += ` AND (src LIKE ? OR dst LIKE ? OR rule LIKE ? OR CAST(dport AS TEXT)=?)`
			l := "%" + s + "%"
			args = append(args, l, l, l, s)
		}
	case "alerts":
		head = []string{"time", "severity", "sid", "signature", "class", "proto", "src", "sport", "dst", "dport", "country", "action", "interface", "real_sender"}
		sqlq = `SELECT ts, sev, sid, sig, class, proto, src, sport, dst, dport, cc, action, iface, real_src FROM alerts WHERE ts>=?`
	case "traffic":
		head = []string{"minute", "interface", "bytes_in", "bytes_out"}
		sqlq = `SELECT ts, iface, bin, bout FROM traffic WHERE ts>=?`
	case "clients":
		head = []string{"minute", "ip", "name", "bytes_down", "bytes_up"}
		sqlq = `SELECT ts, ip, '', down, up FROM clients WHERE ts>=?`
	case "peers":
		head = []string{"minute", "client", "name", "remote", "country", "bytes"}
		sqlq = `SELECT ts, client, '', remote, cc, bytes FROM peers WHERE ts>=?`
	default:
		jsonErr(w, 400, "kind must be fw, alerts, traffic, clients or peers")
		return
	}
	rows, err := a.st.db.QueryContext(r.Context(), sqlq+` ORDER BY ts`, args...)
	if err != nil {
		jsonErr(w, 500, err.Error())
		return
	}
	defer rows.Close()
	names := a.displayNames()
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="fwdash-%s-%s-%s.csv"`, kind, rangeName(q.Get("range")), time.Now().Format("2006-01-02-1504")))
	cw := csv.NewWriter(w)
	cw.Write(head)
	vals := make([]any, len(head))
	ptrs := make([]any, len(head))
	for i := range vals {
		ptrs[i] = &vals[i]
	}
	for rows.Next() {
		if err := rows.Scan(ptrs...); err != nil {
			break
		}
		rec := make([]string, len(head))
		for i, v := range vals {
			switch x := v.(type) {
			case nil:
			case int64:
				rec[i] = strconv.FormatInt(x, 10)
			case float64:
				rec[i] = strconv.FormatFloat(x, 'f', -1, 64)
			case []byte:
				rec[i] = string(x)
			default:
				rec[i] = fmt.Sprint(x)
			}
		}
		if ts, err := strconv.ParseInt(rec[0], 10, 64); err == nil {
			rec[0] = time.UnixMilli(ts).Format("2006-01-02 15:04:05")
		}
		if head[2] == "name" {
			rec[2] = names[rec[1]]
		}
		for i, s := range rec {
			rec[i] = csvSafe(s)
		}
		cw.Write(rec)
	}
	cw.Flush()
}

// csvSafe guards against formula injection when the export is opened in a
// spreadsheet: device names come from DHCP, so a device could call itself
// "=HYPERLINK(...)". Numbers and IP addresses are left alone.
func csvSafe(s string) string {
	if s == "" || !strings.ContainsRune("=+-@\t\r", rune(s[0])) || net.ParseIP(s) != nil {
		return s
	}
	if _, err := strconv.ParseFloat(s, 64); err == nil {
		return s
	}
	return "'" + s
}

// rangeName keeps only letters, digits and dashes (for a download file name).
func rangeName(v string) string {
	b := []byte{}
	for i := 0; i < len(v) && len(b) < 16; i++ {
		c := v[i]
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' {
			b = append(b, c)
		}
	}
	return string(b)
}
