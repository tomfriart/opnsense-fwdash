package main

// Structural comparison of two configuration copies: the section, item and
// field that changed, and the text of the drift notification.

import (
	"bytes"
	"encoding/xml"
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"
)

type xnode struct {
	name string
	uuid string
	text string
	kids []*xnode
}

func parseXMLTree(b []byte) (*xnode, error) {
	d := xml.NewDecoder(bytes.NewReader(b))
	d.Strict = false
	d.CharsetReader = func(_ string, r io.Reader) (io.Reader, error) { return r, nil }
	root := &xnode{}
	stack := []*xnode{root}
	for {
		t, err := d.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		top := stack[len(stack)-1]
		switch t := t.(type) {
		case xml.StartElement:
			n := &xnode{name: t.Name.Local}
			for _, at := range t.Attr {
				if at.Name.Local == "uuid" {
					n.uuid = at.Value
				}
			}
			top.kids = append(top.kids, n)
			stack = append(stack, n)
		case xml.EndElement:
			if len(stack) > 1 {
				stack = stack[:len(stack)-1]
			}
		case xml.CharData:
			top.text += string(t)
		}
	}
	if len(root.kids) == 0 {
		return nil, fmt.Errorf("empty document")
	}
	return root.kids[0], nil
}

type cfgSection struct {
	prefix, title string
	important     bool
}

// The longest matching prefix wins. Others are named after their path.
var cfgSections = []cfgSection{
	{"OPNsense/IDS/general", "Intrusion detection", true},
	{"OPNsense/IDS/policies", "IDS policies", true},
	{"OPNsense/IDS/rules", "IDS rule changes", true},
	{"OPNsense/IDS/files", "IDS rulesets", true},
	{"OPNsense/IDS/userDefinedRules", "IDS custom rules", true},
	{"OPNsense/IDS", "Intrusion detection", false},
	{"filter", "Firewall rules", true},
	{"OPNsense/Firewall/Filter", "Firewall rules", true},
	{"nat", "NAT / port forwards", true},
	{"OPNsense/Firewall/Alias", "Aliases", true},
	{"system/user", "Users", true},
	{"system/group", "Groups", true},
	{"system/webgui", "Web GUI access", true},
	{"system/ssh", "SSH access", true},
	{"system/authserver", "Login servers", true},
	{"OPNsense/wireguard", "WireGuard", true},
	{"interfaces", "Interfaces", false},
	{"OPNsense/Kea", "DHCP", false},
	{"OPNsense/HAProxy", "HAProxy", false},
	{"OPNsense/Zenarmor", "Zenarmor", false},
	{"OPNsense/monit", "Monit", false},
	{"OPNsense/AcmeClient", "ACME certificates", false},
}

// sectionOf finds the section of a path of tag names (without the root).
func sectionOf(tags []string) cfgSection {
	p := strings.Join(tags, "/")
	best := cfgSection{}
	for _, s := range cfgSections {
		if (p == s.prefix || strings.HasPrefix(p, s.prefix+"/")) && len(s.prefix) > len(best.prefix) {
			best = s
		}
	}
	if best.prefix != "" {
		return best
	}
	n := 1
	if len(tags) > 1 && tags[0] == "OPNsense" {
		n = 2
	}
	n = min(n, len(tags))
	return cfgSection{prefix: strings.Join(tags[:n], "/"), title: strings.Join(tags[:n], " › ")}
}

// Tags that are list items even when there is only one of them.
var listTags = map[string]bool{"rule": true, "user": true, "group": true, "item": true, "alias": true, "policy": true,
	"server": true, "client": true, "peer": true, "reservation": true, "subnet4": true, "vlan": true, "gateway_item": true,
	"authserver": true, "cert": true, "ca": true, "backend": true, "frontend": true, "file": true}

var labelTags = []string{"descr", "description", "name", "username", "hostname", "sid", "filename", "label"}

func childText(n *xnode, name string) string {
	for _, k := range n.kids {
		if k.name == name && len(k.kids) == 0 {
			return strings.TrimSpace(k.text)
		}
	}
	return ""
}

func itemLabel(n *xnode) string {
	for _, t := range labelTags {
		if v := childText(n, t); v != "" && !strings.HasPrefix(v, hidden) {
			if t == "sid" {
				return "SID " + v
			}
			return v
		}
	}
	return ""
}

type cfgItem struct {
	section cfgSection
	label   string
}

type flatCfg struct {
	leaves   map[string]string // key → value
	leafItem map[string]string // leaf key → key of its innermost item ("" = none)
	leafPath map[string]string // leaf key → readable field name (inside its item)
	leafSec  map[string]cfgSection
	items    map[string]cfgItem
}

func flattenConfig(root *xnode) *flatCfg {
	f := &flatCfg{leaves: map[string]string{}, leafItem: map[string]string{}, leafPath: map[string]string{}, leafSec: map[string]cfgSection{}, items: map[string]cfgItem{}}
	var walk func(n *xnode, key string, tags []string, item, field string)
	walk = func(n *xnode, key string, tags []string, item, field string) {
		count := map[string]int{}
		for _, k := range n.kids {
			count[k.name]++
		}
		seen := map[string]int{}
		for i, k := range n.kids {
			ktags := append(tags[:len(tags):len(tags)], k.name)
			if len(tags) == 0 && k.name == "revision" {
				continue // changes with every save
			}
			isItem := k.uuid != "" || len(k.kids) > 0 && (count[k.name] > 1 || listTags[k.name])
			seg, kitem, kfield := k.name, item, field
			if isItem {
				label := itemLabel(k)
				id := k.uuid
				if id == "" {
					id = label
				}
				if id == "" {
					id = "#" + strconv.Itoa(i)
				}
				id = strings.ReplaceAll(id, "/", "∕")
				seen[k.name+"\x00"+id]++
				if c := seen[k.name+"\x00"+id]; c > 1 {
					id += "#" + strconv.Itoa(c)
				}
				seg = k.name + "{" + id + "}"
				if label == "" {
					label = k.name + " " + strings.TrimPrefix(id, "#")
					if k.uuid != "" {
						label = k.name + " " + k.uuid[:min(8, len(k.uuid))]
					}
				}
				kitem, kfield = key+"/"+seg, ""
				f.items[kitem] = cfgItem{section: sectionOf(ktags), label: label}
			} else if kfield == "" {
				kfield = k.name
			} else {
				kfield += " › " + k.name
			}
			kkey := key + "/" + seg
			if len(k.kids) == 0 {
				sec := sectionOf(ktags)
				if kitem == "" { // name the field from its section, not from the root
					depth := len(strings.Split(sec.prefix, "/"))
					kfield = strings.Join(ktags[min(depth, len(ktags)-1):], " › ")
				}
				val := strings.TrimSpace(k.text)
				if prev, ok := f.leaves[kkey]; ok && count[k.name] > 1 {
					val = prev + ", " + val // a repeated tag (group members, privileges, DNS servers): one field with every value
				}
				f.leaves[kkey] = val
				f.leafItem[kkey] = kitem
				f.leafPath[kkey] = kfield
				f.leafSec[kkey] = sec
				continue
			}
			walk(k, kkey, ktags, kitem, kfield)
		}
	}
	walk(root, "", nil, "", "")
	return f
}

type CfgChange struct {
	Section   string `json:"section"`
	Item      string `json:"item,omitempty"`
	Field     string `json:"field,omitempty"`
	Kind      string `json:"kind"` // add, del, mod
	Old       string `json:"old,omitempty"`
	New       string `json:"new,omitempty"`
	Important bool   `json:"important,omitempty"`
}

func shortVal(s string) string {
	s = strings.Join(strings.Fields(s), " ")
	if r := []rune(s); len(r) > 80 {
		return string(r[:77]) + "…"
	}
	return s
}

// compareConfigs lists what changed between two configurations: items that
// were added or removed (once, not every field) and fields that changed.
func compareConfigs(oldB, newB []byte) ([]CfgChange, error) {
	ot, err := parseXMLTree(oldB)
	if err != nil {
		return nil, err
	}
	nt, err := parseXMLTree(newB)
	if err != nil {
		return nil, err
	}
	o, n := flattenConfig(ot), flattenConfig(nt)
	var out []CfgChange
	within := func(key string, set map[string]bool) bool {
		for p := key; p != ""; p = p[:max(0, strings.LastIndex(p, "/"))] {
			if set[p] {
				return true
			}
		}
		return false
	}
	added, removed := map[string]bool{}, map[string]bool{}
	keys := func(m map[string]cfgItem) []string {
		l := make([]string, 0, len(m))
		for k := range m {
			l = append(l, k)
		}
		sort.Strings(l)
		return l
	}
	for _, k := range keys(n.items) {
		if _, ok := o.items[k]; !ok && !within(k, added) {
			added[k] = true
			it := n.items[k]
			out = append(out, CfgChange{Section: it.section.title, Item: it.label, Kind: "add", Important: it.section.important})
		}
	}
	for _, k := range keys(o.items) {
		if _, ok := n.items[k]; !ok && !within(k, removed) {
			removed[k] = true
			it := o.items[k]
			out = append(out, CfgChange{Section: it.section.title, Item: it.label, Kind: "del", Important: it.section.important})
		}
	}
	all := map[string]bool{}
	for k := range o.leaves {
		all[k] = true
	}
	for k := range n.leaves {
		all[k] = true
	}
	lk := make([]string, 0, len(all))
	for k := range all {
		lk = append(lk, k)
	}
	sort.Strings(lk)
	for _, k := range lk {
		if within(k, added) || within(k, removed) {
			continue
		}
		ov, inO := o.leaves[k]
		nv, inN := n.leaves[k]
		if inO && inN && ov == nv {
			continue
		}
		fl := n
		if !inN {
			fl = o
		}
		sec := fl.leafSec[k]
		c := CfgChange{Section: sec.title, Field: fl.leafPath[k], Kind: "mod", Old: shortVal(ov), New: shortVal(nv), Important: sec.important}
		if it := fl.leafItem[k]; it != "" {
			c.Item = fl.items[it].label
		}
		if strings.HasPrefix(ov, hidden) || strings.HasPrefix(nv, hidden) {
			c.Old, c.New = "", ""
			c.Field += " (secret)"
		}
		out = append(out, c)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Important != out[j].Important {
			return out[i].Important
		}
		return out[i].Section < out[j].Section
	})
	return out, nil
}

// changeLine is the short text of one change, for notifications.
func changeLine(c CfgChange) string {
	what := c.Section + ": "
	if c.Item != "" {
		what += c.Item
	}
	switch c.Kind {
	case "add":
		return "+ " + what + " added"
	case "del":
		return "− " + what + " removed"
	}
	if c.Item != "" && c.Field != "" {
		what += " · "
	}
	what += c.Field
	if c.Old == "" && c.New == "" {
		return "~ " + what + " changed"
	}
	show := func(s string) string {
		if s == "" {
			return "(empty)"
		}
		return s
	}
	return "~ " + what + ": " + show(c.Old) + " → " + show(c.New)
}

// driftNote is the notification for important changes, or "" if there are none.
func driftNote(changes []CfgChange, by ConfigChange) (title, body string) {
	var lines []string
	n := 0
	for _, c := range changes {
		if !c.Important {
			continue
		}
		n++
		if len(lines) < 6 {
			lines = append(lines, changeLine(c))
		}
	}
	if n == 0 {
		return "", ""
	}
	if n > len(lines) {
		lines = append(lines, fmt.Sprintf("+%d more (see Compare versions in fwdash)", n-len(lines)))
	}
	head := strings.TrimSpace(strings.Split(by.User, "@")[0])
	if by.Desc != "" {
		if head != "" {
			head += ": "
		}
		head += by.Desc
	}
	if head != "" {
		lines = append([]string{head}, lines...)
	}
	return "Important firewall settings changed", strings.Join(lines, "\n")
}
