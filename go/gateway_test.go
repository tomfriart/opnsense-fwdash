package main

import "testing"

// A minute without measurements stays "not measured" (-1), and a link that is
// down does not count its 0 ms as a delay: only its loss counts.
func TestGatewayMinuteSkipsUnmeasuredAndOffline(t *testing.T) {
	a := &App{gwMin: map[string]*gwAcc{}}
	a.accGateways([]Gateway{
		{Name: "wan1", Online: true, Delay: 9, Loss: 0},
		{Name: "wan2", Online: true, Delay: -1, Loss: -1},
		{Name: "lte", Online: false, Delay: 0, Loss: 100},
	})
	a.accGateways([]Gateway{{Name: "wan1", Online: true, Delay: 11, Loss: 2}})
	for name, want := range map[string][2]float64{"wan1": {10, 1}, "wan2": {-1, -1}, "lte": {-1, 100}} {
		d, l := a.gwMin[name].minute()
		if d != want[0] || l != want[1] {
			t.Errorf("%s: delay %v loss %v, want %v", name, d, l, want)
		}
	}
	if a.gwMin["lte"].down != 1 {
		t.Error("down minute not counted")
	}
}
