package main

// Firewall rule usage: packets, bytes and states per rule.

import (
	"context"
	"encoding/json"
	"sort"
	"strings"
)

type RuleUse struct {
	UUID     string `json:"uuid"`
	Desc     string `json:"desc"`
	Iface    string `json:"iface"`
	Action   string `json:"action"`
	Enabled  bool   `json:"enabled"`
	HasStats bool   `json:"hasStats"`
	Packets  int64  `json:"packets"`
	Bytes    int64  `json:"bytes"`
	Evals    int64  `json:"evals"`
	States   int64  `json:"states"`
	Auto     bool   `json:"auto"`
}

// ParseRuleUse joins the rule list with pf counters (keyed by uuid without dashes).
func ParseRuleUse(rulesJSON, statsJSON []byte) ([]RuleUse, error) {
	var r struct {
		Rows []struct {
			UUID    string `json:"uuid"`
			Desc    string `json:"description"`
			Iface   string `json:"%interface"`
			IfRaw   any    `json:"interface"`
			Action  string `json:"action"`
			Enabled any    `json:"enabled"`
			Auto    any    `json:"is_automatic"`
		} `json:"rows"`
	}
	var s struct {
		Stats map[string]struct {
			Evals   int64 `json:"evaluations"`
			Packets int64 `json:"packets"`
			Bytes   int64 `json:"bytes"`
			States  int64 `json:"states"`
		} `json:"stats"`
	}
	if err := json.Unmarshal(rulesJSON, &r); err != nil {
		return nil, err
	}
	if err := json.Unmarshal(statsJSON, &s); err != nil {
		return nil, err
	}
	truthy := func(v any) bool {
		switch x := v.(type) {
		case bool:
			return x
		case string:
			return x == "1" || x == "true"
		case float64:
			return x != 0
		}
		return false
	}
	out := []RuleUse{}
	for _, x := range r.Rows {
		u := RuleUse{UUID: x.UUID, Desc: x.Desc, Iface: x.Iface, Action: x.Action, Enabled: truthy(x.Enabled), Auto: truthy(x.Auto)}
		if u.Action == "" {
			u.Action = "pass" // plugin rules leave it out; OPNsense passes them
		}
		if u.Iface == "" {
			if s, ok := x.IfRaw.(string); ok {
				u.Iface = s
			}
		}
		st, ok := s.Stats[x.UUID]
		if !ok {
			st, ok = s.Stats[strings.ReplaceAll(x.UUID, "-", "")]
		}
		if ok {
			u.HasStats, u.Packets, u.Bytes, u.Evals, u.States = true, st.Packets, st.Bytes, st.Evals, st.States
		}
		out = append(out, u)
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Packets > out[j].Packets })
	return out, nil
}

func (a *App) pollRules(ctx context.Context) error {
	var rules, stats json.RawMessage
	if err := a.opn.Get(ctx, "/api/firewall/filter/search_rule", &rules); err != nil {
		return err
	}
	if err := a.opn.Get(ctx, "/api/firewall/filter_util/rule_stats", &stats); err != nil {
		return err
	}
	ru, err := ParseRuleUse(rules, stats)
	if err != nil {
		return err
	}
	a.mu.Lock()
	a.rules = ru
	var ex bool
	a.more.Exposure, ex = rulePackets(a.more.Exposure, ru)
	a.mu.Unlock()
	a.hub.Send("rules", ru)
	if ex {
		a.sendMore("exposure")
	}
	return nil
}
