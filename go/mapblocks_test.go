package main

import "testing"

func TestGroupBlockPoints(t *testing.T) {
	locs := map[string]Loc{
		"1.1.1.1": {Lat: 52.37, Lon: 4.89, City: "Amsterdam"},
		"1.1.1.2": {Lat: 52.37, Lon: 4.89, City: "Amsterdam"},
		"2.2.2.2": {Lat: 40.71, Lon: -74.0, City: "New York"},
	}
	locate := func(ip string) (Loc, bool) { l, ok := locs[ip]; return l, ok }
	rows := []BlockIP{{"1.1.1.1", 3}, {"1.1.1.2", 7}, {"2.2.2.2", 4}, {"9.9.9.9", 50}}
	cc := map[string]string{"1.1.1.1": "NL", "1.1.1.2": "NL", "2.2.2.2": "US", "9.9.9.9": "US"}
	pts := groupBlockPoints(rows, cc, locate)
	if len(pts) != 2 {
		t.Fatalf("want 2 points, got %+v", pts)
	}
	p := pts[0]
	if p.City != "Amsterdam" || p.N != 10 || p.IPs != 2 || p.CC != "NL" || p.Top[0].IP != "1.1.1.2" {
		t.Fatalf("bad first point %+v", p)
	}
	if pts[1].N != 4 || pts[1].Top[0].IP != "2.2.2.2" {
		t.Fatalf("bad second point %+v", pts[1])
	}
}
