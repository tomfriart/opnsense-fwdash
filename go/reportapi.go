package main

// The report endpoints: /api/panel gives one panel as JSON for its big view,
// /api/report downloads one or more panels as HTML, CSV (or a ZIP of CSVs)
// or TXT, and /api/panels lists the panels.

import (
	"bytes"
	"context"
	"fmt"
	"log"
	"net/http"
	"strings"
	"time"
)

func (a *App) handlePanels(w http.ResponseWriter, r *http.Request) {
	type p struct {
		ID     string `json:"id"`
		Title  string `json:"title"`
		Ranged bool   `json:"ranged"`
	}
	out := []p{}
	for _, x := range panelOrder {
		out = append(out, p{x.ID, x.Title, x.Ranged})
	}
	writeJSON(w, out)
}

func (a *App) handlePanel(w http.ResponseWriter, r *http.Request) {
	p, ok := panelByID(r.URL.Query().Get("id"))
	if !ok {
		jsonErr(w, 404, "no such panel")
		return
	}
	q, err := parseQuery(r.URL.Query(), time.Now())
	if err != nil {
		return400(w, err.Error())
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), time.Minute)
	defer cancel()
	rep, err := a.buildReport(ctx, p, &q, false) // the page draws from the numbers
	if err != nil {
		log.Printf("panel %s: %v", p.ID, err)
		jsonErr(w, 500, "could not read the data for this panel")
		return
	}
	rep.noNulls()
	writeJSON(w, rep)
}

// noNulls makes empty lists [] in the JSON instead of null: the page loops over them.
func (r *Report) noNulls() {
	if r.Sections == nil {
		r.Sections = []*Section{}
	}
	for _, s := range r.Sections {
		if c := s.Chart; c != nil {
			if c.T == nil {
				c.T = []int64{}
			}
			if c.Series == nil {
				c.Series = []Series{}
			}
			for i := range c.Series {
				if c.Series[i].V == nil {
					c.Series[i].V = []float64{}
				}
			}
		}
		if t := s.Table; t != nil {
			if t.Cols == nil {
				t.Cols = []Col{}
			}
			if t.Rows == nil {
				t.Rows = [][]Cell{}
			}
		}
		if m := s.Map; m != nil {
			if m.Values == nil {
				m.Values = map[string]float64{}
			}
			if m.Blocked == nil {
				m.Blocked = []string{}
			}
			if m.Dots == nil {
				m.Dots = []MapDot{}
			}
		}
	}
}

// buildOrNote builds a panel; a failing panel becomes a note, so one bad
// panel does not spoil a whole report.
func (a *App) buildOrNote(ctx context.Context, p panelDef, q *Query, svg bool) *Report {
	rep, err := a.buildReport(ctx, p, q, svg)
	if err != nil {
		log.Printf("report %s: %v", p.ID, err)
		return &Report{ID: p.ID, Title: p.Title, From: q.From.UnixMilli(), To: q.To.UnixMilli(), Ranged: p.Ranged, RangeText: rangeText(q),
			Notes: []string{"This part could not be read: " + err.Error()}, Sections: []*Section{}}
	}
	return rep
}

func (a *App) handleReport(w http.ResponseWriter, r *http.Request) {
	v := r.URL.Query()
	format := v.Get("format")
	if format != "html" && format != "csv" && format != "txt" {
		return400(w, "format must be html, csv or txt")
		return
	}
	var panels []panelDef
	ids := v.Get("panels")
	if ids == "all" {
		panels = append(panels, panelOrder...)
	} else {
		seen := map[string]bool{}
		for _, id := range strings.Split(ids, ",") {
			id = strings.TrimSpace(id)
			if id == "" || seen[id] {
				continue
			}
			p, ok := panelByID(id)
			if !ok {
				return400(w, "no such panel: "+id)
				return
			}
			seen[id] = true
			panels = append(panels, p)
		}
	}
	if len(panels) == 0 {
		return400(w, "pick at least one panel")
		return
	}
	q, err := parseQuery(v, time.Now())
	if err != nil {
		return400(w, err.Error())
		return
	}
	q.Export, q.Limit = true, -1
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Minute)
	defer cancel()
	var reps []*Report
	for _, p := range panels {
		reps = append(reps, a.buildOrNote(ctx, p, &q, format == "html"))
	}
	name := "fwdash-report"
	title := "Firewall report"
	if len(panels) == 1 {
		name, title = "fwdash-"+panels[0].ID, panels[0].Title
	}
	stamp := q.To.Format("2006-01-02-1504")
	if panels[0].Ranged || len(panels) > 1 {
		stamp = q.From.Format("2006-01-02-1504") + "_to_" + stamp
	}
	name += "-" + stamp
	// one table asked for (the CSV link of a table in the big view)
	if format == "csv" && v.Get("only") != "" {
		for _, nt := range reportTables(reps[0]) {
			if nt.t.ID == v.Get("only") || nt.name == reps[0].ID+"-"+v.Get("only") {
				sendFile(w, name+"-"+v.Get("only")+".csv", "text/csv; charset=utf-8")
				if err := writeTableCSV(ctx, w, nt.t); err != nil {
					log.Printf("report csv: %v", err)
				}
				return
			}
		}
		return400(w, "no such table")
		return
	}
	switch format {
	case "html":
		var buf bytes.Buffer // whole page first: a failure still gets a clean error
		if err := writeHTML(ctx, &buf, reps, title); err != nil {
			log.Printf("report html: %v", err)
			jsonErr(w, 500, "the report could not be made")
			return
		}
		sendFile(w, name+".html", "text/html; charset=utf-8")
		w.Write(buf.Bytes())
	case "txt":
		sendFile(w, name+".txt", "text/plain; charset=utf-8")
		if err := writeTXT(ctx, w, reps); err != nil {
			log.Printf("report txt: %v", err)
			fmt.Fprintf(w, "\n\n(The report stopped early: %v)\n", err)
		}
	case "csv":
		tables := 0
		for _, rp := range reps {
			tables += len(reportTables(rp))
		}
		if tables == 1 {
			nt := reportTables(reps[0])[0]
			sendFile(w, name+".csv", "text/csv; charset=utf-8")
			if err := writeTableCSV(ctx, w, nt.t); err != nil {
				log.Printf("report csv: %v", err)
			}
			return
		}
		sendFile(w, name+".zip", "application/zip")
		if err := writeZip(ctx, w, reps); err != nil {
			log.Printf("report zip: %v", err)
		}
	}
}

func sendFile(w http.ResponseWriter, name, ctype string) {
	w.Header().Set("Content-Type", ctype)
	w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
}
