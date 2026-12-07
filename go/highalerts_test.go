package main

import (
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestPinnedHighAlerts(t *testing.T) {
	a, st := newTestApp(t)
	now := time.Now().UnixMilli()
	st.AddAlert(Alert{TS: now - int64(25*time.Hour/time.Millisecond), Key: "old", SID: 1, Sig: "old high", Sev: "High"})
	st.AddAlert(Alert{TS: now - 1000, Key: "new", SID: 2, Sig: "new high", Sev: "High"})
	for i := 0; i < 300; i++ {
		st.AddAlert(Alert{TS: now - int64(i), Key: fmt.Sprint("low", i), SID: 3, Sig: "noise", Sev: "Low"})
	}
	get := func() []pinnedAlert {
		w := httptest.NewRecorder()
		a.handleHighAlerts(w, httptest.NewRequest("GET", "/api/alerts/high", nil))
		var out []pinnedAlert
		json.Unmarshal(w.Body.Bytes(), &out)
		return out
	}
	l := get()
	if len(l) != 1 || l[0].ID != "new" || l[0].Hidden {
		t.Fatalf("want only the fresh high alert, got %+v", l)
	}
	hide := func(on bool) {
		w := httptest.NewRecorder()
		a.handleHideAlert(w, httptest.NewRequest("POST", "/api/alerts/hide", strings.NewReader(fmt.Sprintf(`{"id":"new","hide":%v}`, on))))
		if w.Code != 200 {
			t.Fatalf("hide: %d %s", w.Code, w.Body)
		}
	}
	hide(true)
	if l = get(); len(l) != 1 || !l[0].Hidden {
		t.Fatalf("want hidden, got %+v", l)
	}
	hide(false)
	if l = get(); l[0].Hidden {
		t.Fatal("still hidden after unhide")
	}
	a.muted = map[int]string{2: "new high"}
	if l = get(); len(l) != 0 {
		t.Fatalf("muted signature still pinned: %+v", l)
	}
}
