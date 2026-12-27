package main

import (
	"math"
	"net/http"
	"testing"
	"time"
)

// The first and the last step of a graph are only partly in the period: their
// speed counts the minutes they cover, or every graph would dive at both ends.
func TestGraphsDoNotDiveAtTheEnds(t *testing.T) {
	a, st := newTestApp(t)
	h := a.Routes(http.NotFoundHandler())
	now := time.Now()
	tx, _ := st.db.Begin()
	for m := 1; m < 26*60; m++ { // 60 MB a minute is 8 Mbps; a minute is stored when it ends
		tx.Exec(`INSERT INTO traffic VALUES(?,?,?,?)`, now.Truncate(time.Minute).Add(-time.Duration(m)*time.Minute).UnixMilli(), "WAN", 60_000_000, 60_000_000)
	}
	for m := 1; m < 16; m++ {
		tx.Exec(`INSERT INTO gw VALUES(?,?,?,?,?)`, now.Truncate(time.Minute).Add(-time.Duration(m)*time.Minute).UnixMilli(), "WAN", 9.0, 1.0, 0)
	}
	tx.Commit()
	st.rollup(now)

	in := chartOf(t, panelJSON(t, h, "/api/panel?id=overview&range=24h"), "internet")
	for i, v := range in.Series[0].V {
		if math.Abs(v-8e6) > 0.6e6 {
			t.Errorf("internet speed, point %d of %d: %.1f Mbps", i, len(in.Series[0].V), v/1e6)
		}
	}
	q := panelJSON(t, h, "/api/panel?id=quality&range=15m")
	for _, id := range []string{"delay", "loss"} {
		for i, v := range chartOf(t, q, id).Series[0].V {
			if v == 0 {
				t.Errorf("%s, point %d: nothing measured", id, i)
			}
		}
	}
}

func chartOf(t *testing.T, r Report, id string) *Chart {
	t.Helper()
	for _, s := range r.Sections {
		if s.Chart != nil && s.Chart.ID == id {
			return s.Chart
		}
	}
	t.Fatalf("no graph %s", id)
	return nil
}
