package main

import (
	"strings"
	"testing"
)

func upGW(name string, loss float64) Gateway {
	return Gateway{Name: name, Status: "Online", Online: true, Delay: 4, Loss: loss}
}

// as ParseHealthChecks and linkGateways give a link that is down: without a delay
func downGW(name string) Gateway { return Gateway{Name: name, Status: "Down", Delay: -1, Loss: -1} }

func wanTexts(t *testing.T, a *App) string {
	t.Helper()
	rows, err := a.st.db.Query(`SELECT title || ': ' || body FROM notifications ORDER BY rowid`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var s string
		rows.Scan(&s)
		out = append(out, s)
	}
	return strings.Join(out, " | ")
}

func TestWANDownAlert(t *testing.T) {
	twice := func(a *App, g ...Gateway) { a.checkWAN(g); a.checkWAN(g) }
	for name, c := range map[string]struct {
		run  func(a *App)
		want []string // parts of the messages, in order; none = no message
	}{
		"goes down and comes back": {func(a *App) {
			twice(a, upGW("WAN1", 0))
			twice(a, downGW("WAN1"))
			twice(a, downGW("WAN1"))
			twice(a, upGW("WAN1", 0))
		}, []string{"WAN1 is down", "WAN1 is back"}},
		"a link not called WAN": {func(a *App) {
			twice(a, upGW("WAN1", 0), upGW("Proximus fibre", 0))
			twice(a, upGW("WAN1", 0), downGW("Proximus fibre"))
		}, []string{"Proximus fibre is down"}},
		"packet loss": {func(a *App) {
			twice(a, upGW("WAN1", 0))
			twice(a, upGW("WAN1", 20))
		}, []string{"20% packet loss"}},
		"one bad reading": {func(a *App) {
			twice(a, upGW("WAN1", 0))
			a.checkWAN([]Gateway{downGW("WAN1")})
			twice(a, upGW("WAN1", 0))
		}, nil},
		"a port without a cable": {func(a *App) { twice(a, upGW("WAN1", 0), downGW("wan2")) }, nil},
		"one of two test targets fails": {func(a *App) {
			twice(a, upGW("WAN1 · DNS", 0), upGW("WAN1 · Google", 0))
			twice(a, upGW("WAN1 · DNS", 0), downGW("WAN1 · Google"))
		}, nil},
		"all test targets fail": {func(a *App) {
			twice(a, upGW("WAN1 · DNS", 0), upGW("WAN1 · Google", 0))
			twice(a, downGW("WAN1 · DNS"), downGW("WAN1 · Google"))
		}, []string{"WAN1 is down"}},
		"down during a restart": {func(a *App) {
			twice(a, upGW("WAN1", 0))
			a.wanLinks = nil // as after a start
			twice(a, downGW("WAN1"))
		}, []string{"WAN1 is down"}},
	} {
		t.Run(name, func(t *testing.T) {
			a := testApp(t)
			c.run(a)
			got := wanTexts(t, a)
			if n := strings.Count(got, " | ") + 1; got == "" && len(c.want) > 0 || got != "" && n != len(c.want) {
				t.Fatalf("got %q, want %q", got, c.want)
			}
			rest := got
			for _, w := range c.want {
				i := strings.Index(rest, w)
				if i < 0 {
					t.Fatalf("got %q, want %q", got, c.want)
				}
				rest = rest[i:]
			}
		})
	}
}
