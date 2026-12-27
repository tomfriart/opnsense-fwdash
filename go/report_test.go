package main

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/csv"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestParseQueryPresetsAndCustom(t *testing.T) {
	now := time.Date(2026, 12, 12, 15, 30, 0, 0, time.Local)
	q, err := parseQuery(url.Values{"range": {"24h"}}, now)
	if err != nil || !q.To.Equal(now) || !q.From.Equal(now.Truncate(time.Hour).Add(-24*time.Hour)) || q.Range != "24h" {
		t.Fatalf("24h: %+v %v", q, err)
	}
	q, _ = parseQuery(url.Values{}, now)
	if q.Range != "15m" || q.To.Sub(q.From) != 15*time.Minute || q.Limit != 100 {
		t.Fatalf("default should be live 15 min with 100 rows, got %+v", q)
	}
	q, _ = parseQuery(url.Values{"range": {"month"}}, now)
	if !q.From.Equal(time.Date(2026, 12, 1, 0, 0, 0, 0, time.Local)) || !q.To.Equal(now) {
		t.Fatalf("month: %v .. %v", q.From, q.To)
	}
	q, _ = parseQuery(url.Values{"range": {"lastmonth"}}, now)
	if !q.From.Equal(time.Date(2026, 11, 1, 0, 0, 0, 0, time.Local)) || !q.To.Equal(time.Date(2026, 12, 1, 0, 0, 0, 0, time.Local)) {
		t.Fatalf("lastmonth: %v .. %v", q.From, q.To)
	}
	from := now.Add(-3 * time.Hour).UnixMilli()
	to := now.Add(-time.Hour).UnixMilli()
	q, err = parseQuery(url.Values{"range": {"custom"}, "from": {itoa(int(from))}, "to": {itoa(int(to))}, "limit": {"50"}, "offset": {"100"}, "sort": {"2"}, "desc": {"1"}, "table": {"log"}}, now)
	if err != nil || q.From.UnixMilli() != from || q.To.UnixMilli() != to || q.Limit != 50 || q.Offset != 100 || q.Sort != 2 || !q.Desc || q.Table != "log" {
		t.Fatalf("custom: %+v %v", q, err)
	}
	for _, bad := range []url.Values{
		{"range": {"custom"}, "from": {itoa(int(to))}, "to": {itoa(int(from))}},                              // backwards
		{"range": {"custom"}, "from": {"abc"}, "to": {itoa(int(to))}},                                        // not a number
		{"range": {"custom"}, "from": {itoa(int(now.AddDate(-2, 0, 0).UnixMilli()))}, "to": {itoa(int(to))}}, // older than kept
		{"range": {"forever"}},
	} {
		if _, err := parseQuery(bad, now); err == nil {
			t.Errorf("want an error for %v", bad)
		}
	}
	// a "to" in the future is cut to now; the limit has a ceiling
	q, _ = parseQuery(url.Values{"range": {"custom"}, "from": {itoa(int(from))}, "to": {itoa(int(now.Add(time.Hour).UnixMilli()))}, "limit": {"999999"}}, now)
	if !q.To.Equal(now) || q.Limit != maxPageRows {
		t.Fatalf("future end / limit: %v %d", q.To, q.Limit)
	}
}

func TestPickBucket(t *testing.T) {
	cases := []struct {
		span time.Duration
		long bool
		want time.Duration
	}{
		{15 * time.Minute, false, time.Minute},
		{time.Hour, false, time.Minute},
		{24 * time.Hour, false, 10 * time.Minute},
		{7 * 24 * time.Hour, false, time.Hour},
		{30 * 24 * time.Hour, true, 3 * time.Hour},
		{365 * 24 * time.Hour, true, 24 * time.Hour},
		{2 * time.Hour, true, time.Hour}, // rollups are hourly: never finer
	}
	for _, c := range cases {
		if got := pickBucket(c.span, c.long); got != c.want.Milliseconds() {
			t.Errorf("%v long=%v: got %v want %v", c.span, c.long, time.Duration(got)*time.Millisecond, c.want)
		}
	}
}

func TestBucketerAlignsToLocalDays(t *testing.T) {
	from := time.Date(2026, 12, 1, 0, 0, 0, 0, time.Local)
	to := time.Date(2026, 12, 3, 12, 0, 0, 0, time.Local)
	b := newBucketer(from, to, 24*hourMS)
	ts := b.times()
	if len(ts) != 3 || ts[0] != from.UnixMilli() {
		t.Fatalf("days: %v", ts)
	}
	if i := b.idx(time.Date(2026, 12, 2, 23, 59, 0, 0, time.Local).UnixMilli()); i != 1 {
		t.Fatalf("late on the 2nd should be day 1, got %d", i)
	}
	if b.idx(from.Add(-time.Minute).UnixMilli()) != -1 || b.idx(to.Add(48*time.Hour).UnixMilli()) != -1 {
		t.Fatal("outside the range must be -1")
	}
}

func TestFinishTableSortsAndPages(t *testing.T) {
	tb := &Table{ID: "x", Cols: []Col{{Name: "name"}, {Name: "n", Num: true}}}
	for i, n := range []int64{5, 50, 7, 1} {
		tb.Rows = append(tb.Rows, []Cell{txtC(string(rune('a' + i))), numC(n)})
	}
	q := Query{Limit: 2, Offset: 0, Sort: 1, Desc: true, Table: "x"}
	finishTable(tb, &q)
	if tb.Total != 4 || len(tb.Rows) != 2 || tb.Rows[0][1].V != int64(50) || tb.Rows[1][1].V != int64(7) {
		t.Fatalf("sorted page: %+v", tb.Rows)
	}
	tb2 := &Table{ID: "y", Cols: tb.Cols, Rows: [][]Cell{{txtC("b"), numC(1)}, {txtC("a"), numC(2)}}}
	finishTable(tb2, &q) // the sort is for table x: y keeps its order
	if tb2.Rows[0][0].V != "b" {
		t.Fatalf("other table re-sorted: %+v", tb2.Rows)
	}
	q.Limit = -1 // export: everything
	tb3 := &Table{ID: "x", Cols: tb.Cols, Rows: [][]Cell{{txtC("a"), numC(1)}, {txtC("b"), numC(2)}, {txtC("c"), numC(3)}}}
	finishTable(tb3, &q)
	if len(tb3.Rows) != 3 {
		t.Fatalf("export page cut rows: %d", len(tb3.Rows))
	}
}

func sampleReport() *Report {
	r := &Report{ID: "demo", Title: "Demo panel", From: 1765500000000, To: 1765503600000, RangeText: "last hour"}
	r.Stats = []Stat{{Label: "Blocks", Value: "1,234"}}
	r.Sections = []*Section{
		{Title: "Speed", Chart: &Chart{ID: "speed", Kind: "area", Unit: "bps", T: []int64{1765500000000, 1765500060000}, Step: 60000,
			Series: []Series{{Name: "laptop", V: []float64{1000, 2000}}, {Name: "tv", V: []float64{0, 500}}}}},
		{Title: "Log", Table: &Table{ID: "log", Cols: []Col{{Name: "Time"}, {Name: "Source", Sub: "Source name"}, {Name: "Packets", Num: true}},
			Rows: [][]Cell{{timeC(1765500000000), ipC("192.0.2.7", "laptop, \"main\""), numC(1234)}, {timeC(1765500060000), ipC("198.51.100.9", ""), numC(5)}}}},
	}
	return r
}

func TestCSVOfOneTable(t *testing.T) {
	var b bytes.Buffer
	tb := sampleReport().Sections[1].Table
	if err := writeTableCSV(context.Background(), &b, tb); err != nil {
		t.Fatal(err)
	}
	recs, err := csv.NewReader(&b).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(recs[0], "|") != "Time|Source|Source name|Packets" {
		t.Fatalf("header: %v", recs[0])
	}
	if recs[1][2] != `laptop, "main"` || recs[1][3] != "1234" || !strings.HasPrefix(recs[1][0], time.UnixMilli(1765500000000).Format("2006-01-02 ")) {
		t.Fatalf("row: %v", recs[1])
	}
}

func TestCSVZipHasEveryTableAndChart(t *testing.T) {
	var b bytes.Buffer
	if err := writeZip(context.Background(), &b, []*Report{sampleReport()}); err != nil {
		t.Fatal(err)
	}
	zr, err := zip.NewReader(bytes.NewReader(b.Bytes()), int64(b.Len()))
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, f := range zr.File {
		names = append(names, f.Name)
	}
	got := strings.Join(names, ",")
	if !strings.Contains(got, "demo-speed.csv") || !strings.Contains(got, "demo-log.csv") {
		t.Fatalf("zip files: %s", got)
	}
}

func TestTXTIsAligned(t *testing.T) {
	var b bytes.Buffer
	if err := writeTXT(context.Background(), &b, []*Report{sampleReport()}); err != nil {
		t.Fatal(err)
	}
	s := b.String()
	if !strings.Contains(s, "Demo panel") || !strings.Contains(s, "Blocks: 1,234") {
		t.Fatalf("title/stats missing:\n%s", s)
	}
	var head, row string
	for _, l := range strings.Split(s, "\n") {
		if strings.HasPrefix(l, "Time") {
			head = l
		}
		if strings.Contains(l, "198.51.100.9") {
			row = l
		}
	}
	if head == "" || row == "" {
		t.Fatalf("table not found or not aligned:\n%s", s)
	}
	// numbers are right-aligned under their header
	if len(strings.TrimRight(head, " ")) != len(strings.TrimRight(row, " ")) {
		t.Fatalf("number column not right-aligned:\n%q\n%q", head, row)
	}
}

func TestHTMLIsSelfContainedAndEscaped(t *testing.T) {
	r := sampleReport()
	r.Sections[1].Table.Rows[0][1] = ipC("192.0.2.7", "<script>alert(1)</script>")
	var b bytes.Buffer
	if err := writeHTML(context.Background(), &b, []*Report{r}, "Report"); err != nil {
		t.Fatal(err)
	}
	s := b.String()
	if strings.Contains(s, "<script>alert(1)") {
		t.Fatal("cell text not escaped")
	}
	for _, bad := range []string{"<script src", "<link ", "http://", "https://"} {
		if strings.Contains(s, bad) {
			t.Fatalf("HTML report must not load anything from outside (%q)", bad)
		}
	}
	if !strings.Contains(s, "<svg") || !strings.Contains(s, "Demo panel") || !strings.Contains(s, "@media print") {
		t.Fatal("chart, title or print style missing")
	}
}

func TestHTMLCapsLongTables(t *testing.T) {
	r := &Report{ID: "big", Title: "Big"}
	tb := &Table{ID: "rows", Cols: []Col{{Name: "n", Num: true}}}
	for i := 0; i < htmlMaxRows+10; i++ {
		tb.Rows = append(tb.Rows, []Cell{numC(int64(i))})
	}
	tb.Total = len(tb.Rows)
	r.Sections = []*Section{{Table: tb}}
	var b bytes.Buffer
	writeHTML(context.Background(), &b, []*Report{r}, "x")
	if n := strings.Count(b.String(), "<tr>"); n > htmlMaxRows+1 {
		t.Fatalf("%d rows in the HTML", n)
	}
	if !strings.Contains(b.String(), "CSV") {
		t.Fatal("no note pointing to the CSV for all rows")
	}
}

func TestStreamedTableIsWrittenInFull(t *testing.T) {
	tb := &Table{ID: "s", Cols: []Col{{Name: "n", Num: true}}}
	tb.stream = func(ctx context.Context, emit func([]Cell) error) error {
		for i := 0; i < 2500; i++ {
			if err := emit([]Cell{numC(int64(i))}); err != nil {
				return err
			}
		}
		return nil
	}
	var b bytes.Buffer
	writeTableCSV(context.Background(), &b, tb)
	if n := strings.Count(b.String(), "\n"); n != 2501 {
		t.Fatalf("csv lines %d", n)
	}
	b.Reset()
	writeTXT(context.Background(), &b, []*Report{{ID: "s", Title: "S", Sections: []*Section{{Table: tb}}}})
	if !strings.Contains(b.String(), "2,499") {
		t.Fatal("txt lost streamed rows")
	}
}
