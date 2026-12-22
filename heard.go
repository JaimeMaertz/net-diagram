package netdiagram

import (
	"fmt"
	"sort"
	"strings"
	"time"
)

// NewListen reads captured frames into what was heard at one port.
func NewListen(a Adapter, taken time.Time, seconds int, frames []Frame) Listen {
	l := Listen{Taken: taken, Seconds: seconds, Adapter: a.Name, MAC: a.MAC, IPs: a.IPs}
	for _, f := range frames {
		l.AddFrame(f.Data)
	}
	return l
}

// AddSweep adds the hosts that answered pinger's sweep of subnets.
func (l *Listen) AddSweep(subnets []string, sw Sweep) {
	l.Swept = subnets
	for _, h := range sw.Hosts {
		mac, _ := NormalizeMAC(h.MAC)
		if mac == l.MAC && mac != "" || contains(l.IPs, h.IP) {
			continue
		}
		l.AddHost(HeardHost{MAC: mac, IP: h.IP, Name: h.Name, Swept: true})
	}
}

// heardSwitch is a switch being put together from what was heard about it.
type heardSwitch struct {
	Switch
	how []string
}

func (s *heardSwitch) via(how string) {
	if !contains(s.how, how) {
		s.how = append(s.how, how)
	}
}

func (s *heardSwitch) note(n string) {
	if !contains(s.Notes, n) {
		s.Notes = append(s.Notes, n)
	}
}

func (s *heardSwitch) addMAC(m string) {
	if m != "" && !contains(s.MACs, m) {
		s.MACs = append(s.MACs, m)
	}
}

// ownBlock is how far above a switch's bridge MAC its other MACs (ports, VLAN interfaces) run: a large
// Cisco's gateway address was measured at 70.
const ownBlock = 128

// BuildHeard works out a map without logging in to anything, from what was heard at each port this PC
// was plugged into (oldest first). A port is known only where the PC itself was; every other device is
// somewhere on the network, and is left without a switch or port rather than given a guess.
func BuildHeard(heard []Listen, db DeviceDB, oui OUI, self map[string][]string) Snapshot {
	snap := Snapshot{Taken: time.Now(), Heard: heard}
	if len(heard) > 0 {
		snap.Taken = heard[len(heard)-1].Taken
	}
	var switches []*heardSwitch
	byMAC := func(macs ...string) *heardSwitch {
		for _, s := range switches {
			for _, m := range macs {
				if m != "" && contains(s.MACs, m) {
					return s
				}
			}
		}
		return nil
	}
	// get finds the switch holding any of the MACs, or adds it.
	get := func(macs ...string) *heardSwitch {
		s := byMAC(macs...)
		if s == nil {
			s = &heardSwitch{}
			switches = append(switches, s)
		}
		for _, m := range macs {
			s.addMAC(m)
		}
		return s
	}

	// The switches that announced themselves or are named in spanning tree.
	names := map[string]Neighbor{} // a device that announced itself, by MAC
	type path struct {
		from, to *heardSwitch
		cost     int
	}
	var paths []path
	for i := range heard {
		l := &heard[i]
		for _, a := range l.Announces {
			chassis, _ := NormalizeMAC(a.ChassisID)
			if !announcesSwitch(a) {
				names[a.Source] = a.Neighbor
				if chassis != "" {
					names[chassis] = a.Neighbor
				}
				l.AddHost(HeardHost{MAC: a.Source, IP: a.MgmtIP})
				continue
			}
			s := get(chassis, a.Source)
			if a.LLDP {
				s.via("LLDP")
			}
			if a.CDP {
				s.via("CDP")
			}
			set := func(d *string, v string) {
				if v != "" {
					*d = v
				}
			}
			set(&s.Name, a.SystemName)
			set(&s.Host, a.MgmtIP)
			set(&s.Model, a.SystemDesc)
			set(&s.Model, a.Platform)
		}
		for _, b := range l.Bridges {
			s := get(b.Bridge, b.Source)
			s.via("spanning tree")
			if b.Root == b.Bridge {
				s.note("spanning tree root")
				continue
			}
			r := get(b.Root)
			r.via("spanning tree")
			r.note("spanning tree root")
			known := false
			for j := range paths {
				if paths[j].from == s && paths[j].to == r {
					paths[j].cost, known = b.Cost, true
				}
			}
			if !known {
				paths = append(paths, path{s, r, b.Cost})
			}
		}
	}

	// Every address found: one of those switches, a switch by other evidence, or a device.
	querier := map[string]Querier{}
	mine := map[string]bool{}
	for m := range self {
		mine[m] = true
	}
	for _, l := range heard {
		mine[l.MAC] = true
		for _, q := range l.Queriers {
			querier[q.MAC] = q
		}
		for _, g := range l.Gateways {
			if !contains(snap.Gateways, g) {
				snap.Gateways = append(snap.Gateways, g)
			}
		}
	}
	type host struct {
		mac, name string
		ips       []string
		swept     bool
	}
	hosts := map[string]*host{} // by MAC, or by address when it has none
	var order []string
	for _, l := range heard {
		for _, h := range l.Hosts {
			if h.MAC != "" && mine[h.MAC] {
				continue
			}
			key := h.MAC
			if key == "" {
				key = h.IP
			}
			o := hosts[key]
			if o == nil {
				o = &host{mac: h.MAC}
				hosts[key] = o
				order = append(order, key)
			}
			if h.IP != "" && !contains(o.ips, h.IP) {
				o.ips = append(o.ips, h.IP)
			}
			if h.Name != "" {
				o.name = h.Name
			}
			o.swept = o.swept || h.Swept
		}
	}
	sort.Strings(order)
	ip := map[string]string{}
	used := map[string]bool{}
	join := func(s *heardSwitch, h *host) {
		s.addMAC(h.mac)
		for _, a := range h.ips {
			if s.Host == "" {
				s.Host = a
			}
			if !contains(arpIPs(s.ARP), a) {
				s.ARP = append(s.ARP, ARP{MAC: h.mac, IP: a})
			}
		}
		if q, ok := querier[h.mac]; ok {
			s.note(querierNote(q))
		}
	}
	for _, key := range order {
		h := hosts[key]
		if h.mac == "" {
			continue
		}
		s := byMAC(h.mac)
		for _, x := range switches {
			if s == nil && x.Host != "" && contains(h.ips, x.Host) {
				s = x
			}
		}
		maker := switchVendor(oui.Lookup(h.mac))
		_, queries := querier[h.mac]
		switch {
		case s != nil:
		case strings.EqualFold(strings.TrimSpace(db[h.mac].Type), "switch"):
			s = get(h.mac)
			s.via("the device database")
		case queries && maker != "":
			s = get(h.mac)
			s.via("IGMP queries, and its maker")
		}
		if s != nil {
			join(s, h)
			used[key] = true
		}
	}
	// A switch's other interfaces sit just above its bridge MAC, in the block its maker gave it.
	for _, key := range order {
		h := hosts[key]
		if used[key] || h.mac == "" || switchVendor(oui.Lookup(h.mac)) == "" || db[h.mac].Name != "" {
			continue
		}
		for _, s := range switches {
			if len(s.MACs) > 0 && contains(s.how, "spanning tree") && h.mac[:8] == s.MACs[0][:8] &&
				h.mac > s.MACs[0] && macGap(h.mac, s.MACs[0]) < ownBlock {
				if len(h.ips) > 0 {
					s.note(h.ips[0] + " is likely its own (a MAC in its block)")
				}
				join(s, h)
				used[key] = true
				break
			}
		}
	}

	// Names, and one address or MAC each to know the switch by.
	for _, s := range switches {
		for _, m := range s.MACs {
			if e, ok := db[m]; ok && e.Name != "" && s.DBName == "" {
				s.DBName = e.Name
				if s.Model == "" {
					s.Model = e.Model
				}
			}
			if s.Vendor == "" {
				s.Vendor = switchVendor(oui.Lookup(m))
			}
			if s.Vendor == "" {
				s.Vendor = oui.Lookup(m)
			}
		}
		if s.Host == "" && len(s.MACs) > 0 {
			s.Host = s.MACs[0]
		}
		for _, a := range s.ARP {
			if contains(snap.Gateways, a.IP) {
				s.note("this PC's default gateway")
			}
		}
		s.Known = strings.Join(s.how, ", ")
	}

	// This PC, at each port it was plugged into.
	placed := map[string]int{} // "host port" → its index in snap.Devices
	for i, l := range heard {
		d := Device{Name: "Your Computer", Self: true, Grouping: "self", Manufacturer: oui.Lookup(l.MAC),
			Model: l.Adapter, Interfaces: []Interface{{MAC: l.MAC}}}
		if len(l.IPs) > 0 {
			d.Interfaces[0].IP = l.IPs[0]
		}
		at := "listened here " + l.Taken.Format("Jan 2 15:04")
		if i < len(heard)-1 {
			d.Name = "Your Computer, earlier"
		}
		s, port, why := l.attached(byMAC)
		d.Note = strings.TrimSuffix(at+" · "+why, " · ")
		if s != nil {
			d.Switch, d.Port = s.Host, port.Name
			if j, ok := placed[s.Host+" "+port.Name]; ok {
				snap.Devices[j] = d
				continue
			}
			s.Ports = append(s.Ports, port)
			placed[s.Host+" "+port.Name] = len(snap.Devices)
		}
		snap.Devices = append(snap.Devices, d)
	}

	// Everything else. Only the database joins MACs into one device here: MACs that are close together
	// mean one box on one port, but across a network they are as likely two units bought together.
	type groupKey struct{ name, site string }
	groups := map[groupKey][]string{}
	var singles [][]string
	for _, key := range order {
		h := hosts[key]
		if used[key] {
			continue
		}
		if h.mac == "" {
			d := Device{Name: h.name, Grouping: "single", Manufacturer: "Behind a router", Interfaces: []Interface{{IP: key}}}
			if d.Name == "" {
				d.Name = key
			}
			snap.Devices = append(snap.Devices, d)
			continue
		}
		if len(h.ips) > 0 {
			ip[h.mac] = h.ips[0]
		}
		if e := db[h.mac]; e.Name != "" {
			k := groupKey{e.Name, e.Jobsite}
			groups[k] = append(groups[k], h.mac)
		} else {
			singles = append(singles, []string{h.mac})
		}
	}
	anySweep := false
	for _, l := range heard {
		anySweep = anySweep || len(l.Swept) > 0
	}
	add := func(macs []string) {
		how := "single"
		if len(macs) > 1 {
			how = "database"
		}
		d := describe(macs, how, db, oui, names, ip, nil)
		var notes []string
		swept := false
		for _, m := range macs {
			swept = swept || hosts[m].swept
			if n := len(hosts[m].ips); n > 1 {
				notes = append(notes, "also "+strings.Join(hosts[m].ips[1:min(n, 4)], ", "))
			}
			if q, ok := querier[m]; ok {
				notes = append(notes, querierNote(q))
			}
			if _, ok := names[m]; ok {
				notes = append(notes, "announced itself on this PC's own cable")
			}
		}
		if !swept && anySweep {
			notes = append(notes, "heard, not pinged")
		}
		d.Note = strings.Join(notes, " · ")
		snap.Devices = append(snap.Devices, d)
	}
	for _, m := range groups {
		add(m)
	}
	for _, m := range singles {
		add(m)
	}
	sort.SliceStable(snap.Devices, func(i, j int) bool {
		a, b := snap.Devices[i], snap.Devices[j]
		if a.Self != b.Self {
			return a.Self
		}
		if a.Self {
			return false
		}
		if x, y := heardGroup(a), heardGroup(b); x != y {
			// Unknown makers and routed addresses last.
			if xl, yl := lastGroup(x), lastGroup(y); xl != yl {
				return xl < yl
			}
			return strings.ToLower(x) < strings.ToLower(y)
		}
		if a.Name != b.Name {
			return a.Name < b.Name
		}
		return a.Interfaces[0].MAC < b.Interfaces[0].MAC
	})
	MarkGateways(&snap, db, nil)

	for _, p := range paths {
		if p.from != p.to {
			snap.Links = append(snap.Links, Link{FromSwitch: p.from.Host, ToSwitch: p.to.Host, Path: true, Cost: p.cost})
		}
	}
	for _, s := range switches {
		sort.SliceStable(s.Ports, func(i, j int) bool { return portLess(s.Ports[i].Name, s.Ports[j].Name) })
		snap.Switches = append(snap.Switches, s.Switch)
	}
	return snap
}

// attached works out which switch port this PC was on: the one switch that announced itself on the
// cable, else the one switch whose own spanning tree frames arrive. With none or several it returns no
// switch and says why.
func (l Listen) attached(find func(...string) *heardSwitch) (*heardSwitch, Port, string) {
	var direct []Announce
	for _, a := range l.Announces {
		if announcesSwitch(a) {
			direct = append(direct, a)
		}
	}
	if len(direct) > 1 {
		return nil, Port{}, fmt.Sprintf("%d switches announce themselves on this cable, so something unmanaged sits between", len(direct))
	}
	if len(direct) == 1 {
		a := direct[0]
		p := Port{Name: a.PortID, Up: true, Description: a.PortDesc, VLAN: a.VLAN}
		if _, isMAC := NormalizeMAC(p.Name); isMAC && a.PortDesc != "" {
			p.Name, p.Description = a.PortDesc, ""
		}
		why := ""
		if a.VLAN != "" {
			why = "VLAN " + a.VLAN
		}
		return find(a.Source), p, why
	}
	var near []STPBridge
	for _, pvst := range []bool{false, true} { // the ordinary frames don't travel past the next switch
		for _, b := range l.Bridges {
			if b.PVST == pvst {
				near = append(near, b)
			}
		}
		if len(near) > 0 {
			break
		}
	}
	senders := map[string]bool{}
	for _, b := range near {
		senders[b.Bridge] = true
	}
	switch len(senders) {
	case 0:
		return nil, Port{}, "no switch announced itself (unmanaged, or its announcements are off)"
	case 1:
		return find(near[0].Bridge), Port{Name: fmt.Sprintf("STP %d", near[0].Port), Up: true,
			Description: "spanning tree's number for the port"}, "likely: from spanning tree alone"
	}
	return nil, Port{}, fmt.Sprintf("%d switches' spanning tree frames arrive here, so which one is next can't be told", len(senders))
}

// announcesSwitch reports whether a neighbor is a switch, not an AV endpoint with one inside or an
// access point.
func announcesSwitch(a Announce) bool {
	return isBridge(a.Neighbor) && !strings.Contains(a.CapsEnabled, "access point") &&
		!strings.Contains(a.CapsEnabled, "telephone") && !isEndpointBridge(a.Neighbor, Port{})
}

// switchVendor is the switch maker a manufacturer name belongs to, or "".
func switchVendor(maker string) string {
	for _, m := range switchMakers {
		if m.re.MatchString(maker) {
			return m.vendor
		}
	}
	return ""
}

func querierNote(q Querier) string { return fmt.Sprintf("multicast querier (IGMPv%d)", q.Version) }

func arpIPs(a []ARP) []string {
	var out []string
	for _, e := range a {
		out = append(out, e.IP)
	}
	return out
}

// heardGroup is the heading a device without a port is drawn under: its maker.
func heardGroup(d Device) string {
	if d.Manufacturer == "" {
		return "Maker unknown"
	}
	return d.Manufacturer
}

func lastGroup(g string) int {
	switch g {
	case "Maker unknown":
		return 1
	case "Behind a router":
		return 2
	}
	return 0
}
