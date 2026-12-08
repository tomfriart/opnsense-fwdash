package main

// Certificates and when they expire.

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"time"
)

type Cert struct {
	Name    string `json:"name"`
	CN      string `json:"cn"`
	Expires int64  `json:"expires"` // ms
	InUse   bool   `json:"inUse"`
	ACME    bool   `json:"acme"`
	AutoOn  bool   `json:"autoOn"`  // ACME auto-renew enabled
	RenewOK *bool  `json:"renewOk"` // last ACME renewal result, nil = unknown
	RenewAt int64  `json:"renewAt"`
}

func ParseCerts(trust, acme []byte) ([]Cert, error) {
	var t struct {
		Rows []struct {
			Ref   string `json:"refid"`
			Descr string `json:"descr"`
			CN    string `json:"commonname"`
			To    string `json:"valid_to"`
			InUse string `json:"in_use"`
		} `json:"rows"`
	}
	var ac struct {
		Rows []struct {
			Name    string `json:"name"`
			Enabled string `json:"enabled"`
			Ref     string `json:"certRefId"`
			Code    string `json:"statusCode"`
			At      string `json:"statusLastUpdate"`
		} `json:"rows"`
	}
	if err := json.Unmarshal(trust, &t); err != nil {
		return nil, err
	}
	json.Unmarshal(acme, &ac) // ACME plugin may be missing
	acmeBy := map[string]int{}
	for i, x := range ac.Rows {
		acmeBy[x.Ref] = i
	}
	out := []Cert{}
	for _, x := range t.Rows {
		to, _ := strconv.ParseInt(x.To, 10, 64)
		c := Cert{Name: x.Descr, CN: x.CN, Expires: to * 1000, InUse: x.InUse == "1"}
		if i, ok := acmeBy[x.Ref]; ok {
			r := ac.Rows[i]
			c.ACME, c.AutoOn = true, r.Enabled == "1"
			if r.Code != "" {
				ok := r.Code == "200"
				c.RenewOK = &ok
			}
			at, _ := strconv.ParseInt(r.At, 10, 64)
			c.RenewAt = at * 1000
		}
		// only certificates that matter: in use, or renewed automatically
		if c.InUse || c.AutoOn {
			out = append(out, c)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Expires < out[j].Expires })
	return out, nil
}

func (a *App) pollCerts(ctx context.Context) error {
	var trust, acme json.RawMessage
	if err := a.opn.Get(ctx, "/api/trust/cert/search", &trust); err != nil {
		return err
	}
	a.opn.Get(ctx, "/api/acmeclient/certificates/search", &acme)
	list, err := ParseCerts(trust, acme)
	if err != nil {
		return err
	}
	a.mu.Lock()
	a.more.Certs = list
	a.mu.Unlock()
	a.sendMore("certs")
	days := a.notif.Settings().CertDays
	for _, c := range list {
		left := time.Until(time.UnixMilli(c.Expires))
		// long-expired certificates that OPNsense still lists as referenced are
		// leftovers: show them on the page, but only alert around the expiry date
		if c.InUse && left < time.Duration(days)*24*time.Hour && left > -7*24*time.Hour {
			when := "expired"
			if left > 0 {
				when = fmt.Sprintf("expires in %d days (%s)", int(left.Hours()/24), time.UnixMilli(c.Expires).Format("2 Jan 2006"))
			}
			// one notification per certificate per day
			a.notif.Fire("cert_expiry", "cert:"+c.Name+":"+time.Now().Format("2006-01-02"), "Certificate "+when, c.Name+" ("+c.CN+") "+when, false)
		}
		if c.AutoOn && c.RenewOK != nil && !*c.RenewOK {
			a.notif.Fire("cert_expiry", "certrenew:"+c.Name+":"+time.Now().Format("2006-01-02"), "Certificate renewal failed",
				fmt.Sprintf("The last automatic renewal of %s failed. It expires on %s.", c.Name, time.UnixMilli(c.Expires).Format("2 Jan 2006")), false)
		}
	}
	return nil
}
