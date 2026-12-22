package netdiagram

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"time"
)

// What one PC port hears without logging in to anything: the announcements a switch makes on every
// port (LLDP, CDP, spanning tree), IGMP queries, and the addresses in ARP and broadcast traffic.

// ListenFilter keeps the capture to those frames, so a port carrying multicast video isn't recorded.
const ListenFilter = "ether proto 0x88cc or ether dst 01:00:0c:cc:cc:cc or ether dst 01:00:0c:cc:cc:cd or " +
	"ether dst 01:80:c2:00:00:00 or arp or igmp or ether broadcast or (ip and dst net 224.0.0.0/24)"

// Announce is a neighbor that named itself over LLDP or CDP, which switches don't pass on: it is at
// the other end of this PC's cable (or an unmanaged switch in between let it through).
type Announce struct {
	Neighbor
	Source   string `json:"source"`             // the MAC it sent from
	Platform string `json:"platform,omitempty"` // CDP's model
	VLAN     string `json:"vlan,omitempty"`     // the port's own VLAN, as announced
	LLDP     bool   `json:"lldp,omitempty"`
	CDP      bool   `json:"cdp,omitempty"`
}

// STPBridge is a switch heard in spanning tree.
type STPBridge struct {
	Source string `json:"source"` // the MAC it sent from
	Bridge string `json:"bridge"` // its bridge MAC
	Port   int    `json:"port"`   // its number for the port that sent this; not always the panel's
	Root   string `json:"root"`   // the network's root switch
	Cost   int    `json:"cost"`   // its path cost to the root; 0 on the root itself
	// PVST marks Cisco's per-VLAN frames, which other makers' switches pass on: the sender may be further away.
	PVST bool `json:"pvst,omitempty"`
}

// Querier is a device sending IGMP queries.
type Querier struct {
	MAC     string `json:"mac"`
	IP      string `json:"ip"`
	Version int    `json:"version"`
}

// HeardHost is an address found by listening or by the sweep. MAC is empty for one behind a router.
type HeardHost struct {
	MAC   string `json:"mac,omitempty"`
	IP    string `json:"ip,omitempty"`
	Name  string `json:"name,omitempty"`
	Swept bool   `json:"swept,omitempty"` // answered the sweep; otherwise only heard
}

// Listen is everything learned from one port this PC was plugged into.
type Listen struct {
	Taken     time.Time   `json:"taken"`
	Seconds   int         `json:"seconds"`
	Adapter   string      `json:"adapter"`
	MAC       string      `json:"mac"`
	IPs       []string    `json:"ips,omitempty"`
	Frames    int         `json:"frames"`
	Swept     []string    `json:"swept,omitempty"` // the subnets swept; none when it only listened
	Announces []Announce  `json:"announces,omitempty"`
	Bridges   []STPBridge `json:"bridges,omitempty"`
	Queriers  []Querier   `json:"queriers,omitempty"`
	Hosts     []HeardHost `json:"hosts,omitempty"`
	Gateways  []string    `json:"gateways,omitempty"`
}

// AddHost records an address. A MAC keeps every address seen for it.
func (l *Listen) AddHost(h HeardHost) {
	for i := range l.Hosts {
		o := &l.Hosts[i]
		if o.MAC != h.MAC || (o.IP != h.IP && o.IP != "" && h.IP != "") {
			continue
		}
		if o.IP == "" {
			o.IP = h.IP
		}
		if o.Name == "" {
			o.Name = h.Name
		}
		o.Swept = o.Swept || h.Swept
		return
	}
	l.Hosts = append(l.Hosts, h)
}

// AddFrame reads one Ethernet frame. Frames this PC sent are skipped (a capture includes them).
func (l *Listen) AddFrame(f []byte) {
	if len(f) < 14 {
		return
	}
	dst, src := macString(f[0:6]), macString(f[6:12])
	if src == l.MAC {
		return
	}
	l.Frames++
	et, p := binary.BigEndian.Uint16(f[12:14]), f[14:]
	for et == 0x8100 && len(p) >= 4 { // a VLAN tag the adapter left on
		et, p = binary.BigEndian.Uint16(p[2:4]), p[4:]
	}
	switch {
	case et == 0x88CC:
		if a, ok := parseLLDP(p); ok {
			a.Source = src
			l.addAnnounce(a)
		}
	case et == 0x0806:
		l.addARP(p)
	case et == 0x0800:
		l.addIPv4(src, dst, p)
	case et <= 1500: // a length: LLC, as CDP and spanning tree use
		if int(et) < len(p) {
			p = p[:et]
		}
		switch {
		case bytes.HasPrefix(p, []byte{0xAA, 0xAA, 3, 0, 0, 0x0C, 0x20, 0}):
			if a, ok := parseCDP(p[8:]); ok {
				a.Source = src
				l.addAnnounce(a)
			}
		case bytes.HasPrefix(p, []byte{0xAA, 0xAA, 3, 0, 0, 0x0C, 1, 0x0B}):
			l.addBPDU(src, p[8:], true)
		case bytes.HasPrefix(p, []byte{0x42, 0x42, 3}):
			l.addBPDU(src, p[3:], false)
		}
	}
}

// addAnnounce joins what one sender said over LLDP and CDP.
func (l *Listen) addAnnounce(a Announce) {
	for i := range l.Announces {
		o := &l.Announces[i]
		if o.Source != a.Source {
			continue
		}
		if a.LLDP {
			// LLDP's own fields win; CDP fills what LLDP left out.
			a, *o = *o, a
		}
		fill := func(d *string, s string) {
			if *d == "" {
				*d = s
			}
		}
		// A port LLDP names only by its MAC is better named by CDP.
		if _, isMAC := NormalizeMAC(o.PortID); isMAC && a.PortID != "" {
			o.PortID = a.PortID
		}
		fill(&o.ChassisID, a.ChassisID)
		fill(&o.PortID, a.PortID)
		fill(&o.PortDesc, a.PortDesc)
		fill(&o.SystemName, a.SystemName)
		fill(&o.SystemDesc, a.SystemDesc)
		fill(&o.MgmtIP, a.MgmtIP)
		fill(&o.CapsEnabled, a.CapsEnabled)
		fill(&o.Platform, a.Platform)
		fill(&o.VLAN, a.VLAN)
		o.LLDP, o.CDP = o.LLDP || a.LLDP, o.CDP || a.CDP
		return
	}
	l.Announces = append(l.Announces, a)
}

func (l *Listen) addBPDU(src string, p []byte, pvst bool) {
	// Protocol 0; a topology-change notice (type 0x80) carries no bridge.
	if len(p) < 35 || p[0] != 0 || p[1] != 0 || (p[3] != 0 && p[3] != 2) {
		return
	}
	b := STPBridge{
		Source: src, PVST: pvst,
		Root:   macString(p[7:13]),
		Cost:   int(binary.BigEndian.Uint32(p[13:17])),
		Bridge: macString(p[19:25]),
		Port:   int(binary.BigEndian.Uint16(p[25:27]) & 0x0FFF),
	}
	// Multiple spanning tree puts the region's root where the bridge was, and the bridge at the end.
	if p[2] >= 3 && len(p) >= 102 {
		b.Cost += int(binary.BigEndian.Uint32(p[89:93]))
		b.Bridge = macString(p[95:101])
	}
	for i := range l.Bridges {
		o := &l.Bridges[i]
		if o.Source == b.Source && o.Bridge == b.Bridge && o.Root == b.Root {
			b.PVST = b.PVST && o.PVST // one ordinary frame proves it's on this cable
			*o = b
			return
		}
	}
	l.Bridges = append(l.Bridges, b)
}

func (l *Listen) addARP(p []byte) {
	if len(p) < 28 || binary.BigEndian.Uint16(p[2:4]) != 0x0800 || p[4] != 6 || p[5] != 4 {
		return
	}
	mac, ip := macString(p[8:14]), net.IP(p[14:18])
	if mac == l.MAC || !usableMAC(p[8:14]) {
		return
	}
	h := HeardHost{MAC: mac}
	if !ip.IsUnspecified() { // a probe for a free address
		h.IP = ip.String()
	}
	l.AddHost(h)
}

func (l *Listen) addIPv4(src, dst string, p []byte) {
	if len(p) < 20 || p[0]>>4 != 4 {
		return
	}
	hl := int(p[0]&15) * 4
	from, to := net.IP(p[12:16]), net.IP(p[16:20])
	// Broadcast and 224.0.0.x are never routed, so the sender's MAC and address belong together.
	if dst != "FF:FF:FF:FF:FF:FF" && !(to[0] == 224 && to[1] == 0 && to[2] == 0) {
		return
	}
	h := HeardHost{MAC: src}
	if !from.IsUnspecified() {
		h.IP = from.String()
	}
	l.AddHost(h)
	if hl < 20 || p[9] != 2 || len(p) < hl+8 || p[hl] != 0x11 {
		return
	}
	igmp := p[hl:]
	if n := int(binary.BigEndian.Uint16(p[2:4])); n >= hl && n <= len(p) {
		igmp = p[hl:n] // without the padding of a short frame
	}
	q := Querier{MAC: src, IP: h.IP, Version: 2}
	switch {
	case len(igmp) >= 12:
		q.Version = 3
	case len(igmp) > 1 && igmp[1] == 0:
		q.Version = 1
	}
	for _, o := range l.Queriers {
		if o == q {
			return
		}
	}
	l.Queriers = append(l.Queriers, q)
}

// lldpCapBits are LLDP's capability bits, worded as the switches print them.
var lldpCapBits = []string{"other", "repeater", "bridge", "wlan access point", "router", "telephone", "docsis", "station only"}

func parseLLDP(p []byte) (Announce, bool) {
	a := Announce{LLDP: true}
	for len(p) >= 2 {
		t, n := int(p[0]>>1), int(p[0]&1)<<8|int(p[1])
		if t == 0 {
			break
		}
		if len(p) < 2+n {
			break
		}
		v := p[2 : 2+n]
		p = p[2+n:]
		switch {
		case t == 1 && n >= 2:
			a.ChassisID = lldpID(v, 4, 5)
		case t == 2 && n >= 2:
			a.PortID = lldpID(v, 3, 4)
		case t == 4:
			a.PortDesc = clean(v)
		case t == 5:
			a.SystemName = clean(v)
		case t == 6:
			a.SystemDesc = clean(v)
		case t == 7 && n >= 4:
			var c []string
			for i, name := range lldpCapBits {
				if v[3]&(1<<i) != 0 {
					c = append(c, name)
				}
			}
			a.CapsEnabled = strings.Join(c, ", ")
		case t == 8 && n >= 6 && v[0] == 5 && v[1] == 1 && a.MgmtIP == "":
			a.MgmtIP = net.IP(v[2:6]).String()
		case t == 127 && n >= 6 && bytes.HasPrefix(v, []byte{0, 0x80, 0xC2, 1}):
			if id := binary.BigEndian.Uint16(v[4:6]); id != 0 {
				a.VLAN = strconv.Itoa(int(id))
			}
		}
	}
	return a, a.ChassisID != "" && a.PortID != ""
}

// lldpID reads a chassis or port ID, whose first byte says what it is.
func lldpID(v []byte, macType, addrType byte) string {
	switch {
	case v[0] == macType && len(v) == 7:
		return macString(v[1:])
	case v[0] == addrType && len(v) == 6 && v[1] == 1:
		return net.IP(v[2:6]).String()
	}
	return clean(v[1:])
}

func parseCDP(p []byte) (Announce, bool) {
	a := Announce{CDP: true}
	if len(p) < 4 {
		return a, false
	}
	p = p[4:] // version, holdtime, checksum
	for len(p) >= 4 {
		t, n := binary.BigEndian.Uint16(p), int(binary.BigEndian.Uint16(p[2:]))
		if n < 4 || n > len(p) {
			break
		}
		v := p[4:n]
		p = p[n:]
		switch t {
		case 1:
			// The switch's name, or on the small Cisco lines its MAC.
			id := clean(v)
			if m, ok := NormalizeMAC(id); ok {
				a.ChassisID = m
			} else {
				a.SystemName = id
			}
		case 2, 0x16:
			if a.MgmtIP == "" && len(v) >= 13 && v[4] == 1 && v[5] == 1 && v[6] == 0xCC && v[7] == 0 && v[8] == 4 {
				a.MgmtIP = net.IP(v[9:13]).String()
			}
		case 3:
			a.PortID = clean(v)
		case 4:
			if len(v) >= 4 {
				c := binary.BigEndian.Uint32(v)
				var s []string
				if c&1 != 0 {
					s = append(s, "router")
				}
				if c&0xA != 0 {
					s = append(s, "bridge")
				}
				if c&0x80 != 0 {
					s = append(s, "telephone")
				}
				a.CapsEnabled = strings.Join(s, ", ")
			}
		case 5:
			a.SystemDesc = clean(v)
		case 6:
			a.Platform = clean(v)
		case 0xA:
			if len(v) >= 2 {
				a.VLAN = strconv.Itoa(int(binary.BigEndian.Uint16(v)))
			}
		}
	}
	return a, (a.ChassisID != "" || a.SystemName != "") && a.PortID != ""
}

// clean makes a string from the wire safe to show: one line, printable, no trailing zeros.
func clean(b []byte) string {
	s := strings.ToValidUTF8(string(bytes.TrimRight(b, "\x00")), "")
	s = strings.Map(func(r rune) rune {
		if r < ' ' || r == 0x7F {
			return ' '
		}
		return r
	}, s)
	return strings.Join(strings.Fields(s), " ")
}

func macString(b []byte) string {
	m, _ := NormalizeMAC(hex.EncodeToString(b))
	return m
}

// usableMAC leaves out all zeros and group addresses.
func usableMAC(b []byte) bool {
	return b[0]&1 == 0 && !bytes.Equal(b[:6], make([]byte, 6))
}

// WritePcap saves frames as a capture file Wireshark opens (Ethernet, microsecond times).
func WritePcap(w io.Writer, frames []Frame) error {
	h := make([]byte, 24)
	binary.LittleEndian.PutUint32(h, 0xA1B2C3D4)
	binary.LittleEndian.PutUint16(h[4:], 2)
	binary.LittleEndian.PutUint16(h[6:], 4)
	binary.LittleEndian.PutUint32(h[16:], snapLen)
	binary.LittleEndian.PutUint32(h[20:], 1)
	if _, err := w.Write(h); err != nil {
		return err
	}
	for _, f := range frames {
		r := make([]byte, 16, 16+len(f.Data))
		binary.LittleEndian.PutUint32(r, uint32(f.Time.Unix()))
		binary.LittleEndian.PutUint32(r[4:], uint32(f.Time.Nanosecond()/1000))
		binary.LittleEndian.PutUint32(r[8:], uint32(len(f.Data)))
		binary.LittleEndian.PutUint32(r[12:], uint32(len(f.Data)))
		if _, err := w.Write(append(r, f.Data...)); err != nil {
			return err
		}
	}
	return nil
}

// Frame is one captured Ethernet frame.
type Frame struct {
	Time time.Time
	Data []byte
}

const snapLen = 2048

// ReadPcap reads a capture file WritePcap wrote (or any little-endian Ethernet .pcap; not .pcapng).
func ReadPcap(r io.Reader) ([]Frame, error) {
	h := make([]byte, 24)
	if _, err := io.ReadFull(r, h); err != nil || binary.LittleEndian.Uint32(h) != 0xA1B2C3D4 {
		return nil, fmt.Errorf("not a .pcap capture (a .pcapng has to be saved as .pcap first)")
	}
	if lt := binary.LittleEndian.Uint32(h[20:]); lt != 1 {
		return nil, fmt.Errorf("not an Ethernet capture (link type %d)", lt)
	}
	var out []Frame
	for {
		rec := make([]byte, 16)
		if _, err := io.ReadFull(r, rec); err == io.EOF {
			return out, nil
		} else if err != nil {
			return out, fmt.Errorf("the capture is cut short: %w", err)
		}
		n := binary.LittleEndian.Uint32(rec[8:])
		if n > 1<<18 {
			return out, fmt.Errorf("the capture is damaged: a frame of %d bytes", n)
		}
		d := make([]byte, n)
		if _, err := io.ReadFull(r, d); err != nil {
			return out, fmt.Errorf("the capture is cut short: %w", err)
		}
		t := time.Unix(int64(binary.LittleEndian.Uint32(rec)), int64(binary.LittleEndian.Uint32(rec[4:]))*1000)
		out = append(out, Frame{t, d})
	}
}
