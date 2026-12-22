package netdiagram

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"net"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
)

const (
	pcMAC   = "02:00:00:00:00:99"
	swBase  = "00:1B:54:10:00:00" // the switch this PC is on (a Cisco block)
	swPort  = "00:1B:54:10:00:14"
	rootMAC = "00:1B:54:20:00:00"
)

func macBytes(m string) []byte {
	b, _ := hex.DecodeString(strings.ReplaceAll(m, ":", ""))
	return b
}

func eth(dst, src string, et uint16, p []byte) []byte {
	f := append(macBytes(dst), macBytes(src)...)
	f = binary.BigEndian.AppendUint16(f, et)
	f = append(f, p...)
	for len(f) < 60 {
		f = append(f, 0)
	}
	return f
}

func llc(dst, src string, p []byte) []byte { return eth(dst, src, uint16(len(p)), p) }

func tlv(t int, v ...byte) []byte {
	return append([]byte{byte(t<<1 | len(v)>>8), byte(len(v))}, v...)
}

func lldpFrame(src, chassis, port, name, desc string, caps byte, ip string) []byte {
	var p []byte
	p = append(p, tlv(1, append([]byte{4}, macBytes(chassis)...)...)...)
	p = append(p, tlv(2, append([]byte{5}, port...)...)...)
	p = append(p, tlv(3, 0, 120)...)
	p = append(p, tlv(5, []byte(name)...)...)
	p = append(p, tlv(6, []byte(desc)...)...)
	p = append(p, tlv(7, 0, caps, 0, caps)...)
	if ip != "" {
		p = append(p, tlv(8, append(append([]byte{5, 1}, net.ParseIP(ip).To4()...), 2, 0, 0, 0, 1, 0)...)...)
	}
	p = append(p, tlv(127, 0, 0x80, 0xC2, 1, 0, 30)...)
	return eth("01:80:C2:00:00:0E", src, 0x88CC, append(p, 0, 0))
}

func cdpFrame(src, id, port, platform string) []byte {
	p := []byte{0xAA, 0xAA, 3, 0, 0, 0x0C, 0x20, 0, 2, 180, 0, 0}
	add := func(t uint16, v []byte) {
		p = binary.BigEndian.AppendUint16(p, t)
		p = binary.BigEndian.AppendUint16(p, uint16(len(v)+4))
		p = append(p, v...)
	}
	add(1, []byte(id))
	add(3, []byte(port))
	add(4, []byte{0, 0, 0, 0x28})
	add(6, []byte(platform))
	return llc("01:00:0C:CC:CC:CC", src, p)
}

func bpdu(version byte, root string, cost uint32, bridge string, port uint16) []byte {
	p := []byte{0, 0, version, 2, 0x3C, 0x80, 0}
	p = append(p, macBytes(root)...)
	p = binary.BigEndian.AppendUint32(p, cost)
	p = append(p, 0x80, 0)
	p = append(p, macBytes(bridge)...)
	p = binary.BigEndian.AppendUint16(p, port)
	return append(p, 0, 0, 20, 0, 2, 0, 15, 0, 0)
}

func stpFrame(src string, b []byte) []byte {
	return llc("01:80:C2:00:00:00", src, append([]byte{0x42, 0x42, 3}, b...))
}

func pvstFrame(src string, b []byte) []byte {
	return llc("01:00:0C:CC:CC:CD", src, append([]byte{0xAA, 0xAA, 3, 0, 0, 0x0C, 1, 0x0B}, b...))
}

func arpFrame(mac, ip string) []byte {
	p := []byte{0, 1, 8, 0, 6, 4, 0, 1}
	p = append(append(p, macBytes(mac)...), net.ParseIP(ip).To4()...)
	return eth("FF:FF:FF:FF:FF:FF", mac, 0x0806, append(p, make([]byte, 10)...))
}

func igmpQuery(mac, ip string, igmp []byte) []byte {
	p := make([]byte, 24) // a 24-byte header, with the router alert option IGMP carries
	p[0], p[9] = 0x46, 2
	binary.BigEndian.PutUint16(p[2:], uint16(24+len(igmp)))
	copy(p[12:], net.ParseIP(ip).To4())
	copy(p[16:], []byte{224, 0, 0, 1})
	return eth("01:00:5E:00:00:01", mac, 0x0800, append(p, igmp...))
}

func hear(frames ...[]byte) Listen {
	var fs []Frame
	for _, f := range frames {
		fs = append(fs, Frame{time.Unix(1700000000, 0), f})
	}
	return NewListen(Adapter{Name: "Ethernet", MAC: pcMAC, IPs: []string{"10.1.0.50"}}, time.Unix(1700000000, 0), 65, fs)
}

var testOUI = OUI{"001B54": "Cisco Systems, Inc", "00107F": "Crestron Electronics, Inc.", "000EDD": "Shure Incorporated", "289401": "NETGEAR"}

// officeFrames is one port of an ordinary network: its switch, the root beyond it, and four devices.
func officeFrames() [][]byte {
	return [][]byte{
		lldpFrame(swPort, swBase, "gi1/0/20", "EDGE-1", "48-port switch", 0x04, "10.1.0.2"),
		cdpFrame(swPort, "001b54100000", "gi1/0/20", "Cisco CBS350-48P"),
		stpFrame(swPort, bpdu(2, rootMAC, 1000, swBase, 0x8014)),
		pvstFrame("00:1B:54:20:00:39", bpdu(2, rootMAC, 0, rootMAC, 0x8BED)),
		arpFrame("00:0E:DD:00:00:01", "10.1.0.60"),
		arpFrame("00:0E:DD:00:00:02", "10.1.0.61"), // the next MAC up, and another box
		arpFrame("00:1B:54:20:00:46", "10.1.0.1"),  // the root's own VLAN interface
		igmpQuery("28:94:01:00:00:09", "10.1.0.4", []byte{0x11, 100, 0, 0, 0, 0, 0, 0}),
	}
}

func TestBuildHeard(t *testing.T) {
	l := hear(officeFrames()...)
	l.Gateways = []string{"10.1.0.1"}
	l.AddSweep([]string{"10.1.0.0/24"}, Sweep{Hosts: []Host{
		{IP: "10.1.0.50"}, // this PC
		{IP: "10.1.0.60", MAC: "00:0E:DD:00:00:01"}, {IP: "10.1.0.2", MAC: "00:1B:54:10:00:01"},
		{IP: "10.1.0.70", MAC: "00:10:7F:00:00:07"}, {IP: "10.9.0.5"},
	}})
	db := DeviceDB{"00:10:7F:00:00:07": {Name: "Room RMC4"}}
	s := BuildHeard([]Listen{l}, db, testOUI, nil)

	byName := map[string]Switch{}
	for _, sw := range s.Switches {
		byName[sw.Host] = sw
	}
	if len(s.Switches) != 3 {
		t.Fatalf("%d switches, want the edge switch, the root and the querier: %+v", len(s.Switches), s.Switches)
	}
	edge, root, q := byName["10.1.0.2"], byName["10.1.0.1"], byName["10.1.0.4"]
	if edge.Name != "EDGE-1" || edge.Model != "Cisco CBS350-48P" || edge.Known != "LLDP, CDP, spanning tree" {
		t.Errorf("edge switch: %+v", edge)
	}
	if len(edge.Ports) != 1 || edge.Ports[0].Name != "gi1/0/20" || edge.Ports[0].VLAN != "30" {
		t.Errorf("edge ports: %+v", edge.Ports)
	}
	if !contains(root.Notes, "spanning tree root") || !contains(root.Notes, "this PC's default gateway") || len(root.Ports) != 0 {
		t.Errorf("root: %+v", root)
	}
	if !contains(q.Notes, "multicast querier (IGMPv2)") {
		t.Errorf("querier: %+v", q)
	}
	if len(s.Links) != 1 || s.Links[0] != (Link{FromSwitch: "10.1.0.2", ToSwitch: "10.1.0.1", Path: true, Cost: 1000}) {
		t.Errorf("links: %+v", s.Links)
	}
	if d := s.Devices[0]; !d.Self || d.Switch != "10.1.0.2" || d.Port != "gi1/0/20" {
		t.Errorf("this PC: %+v", d)
	}
	var got []string
	for _, d := range s.Devices[1:] {
		if d.Switch != "" || d.Port != "" {
			t.Errorf("%s was given a port it can't be known to have: %q %q", d.Name, d.Switch, d.Port)
		}
		got = append(got, d.Name)
	}
	if want := "Room RMC4|Shure 00:00:01|Shure 00:00:02|10.9.0.5"; strings.Join(got, "|") != want {
		t.Errorf("devices %q, want %q", strings.Join(got, "|"), want)
	}
}

// What a map says about where the PC is, when the port can't simply be read.
func TestAttached(t *testing.T) {
	lldp := func(src, name string, caps byte) []byte { return lldpFrame(src, src, "1", name, "", caps, "") }
	for _, c := range []struct {
		name         string
		frames       [][]byte
		port, reason string
	}{
		{"nothing announced", [][]byte{arpFrame("00:0E:DD:00:00:01", "10.1.0.60")}, "", "no switch announced itself"},
		{"two switches", [][]byte{lldp(swBase, "A", 4), lldp(rootMAC, "B", 4)}, "", "something unmanaged"},
		{"spanning tree only", [][]byte{stpFrame(swPort, bpdu(2, rootMAC, 4, swBase, 0x8007))}, "STP 7", "likely"},
		{"a far switch's per-VLAN frames beside the near one's", [][]byte{
			stpFrame(swPort, bpdu(2, rootMAC, 4, swBase, 0x8007)),
			pvstFrame(rootMAC, bpdu(2, rootMAC, 0, rootMAC, 0x8001))}, "STP 7", "likely"},
		{"two spanning tree senders", [][]byte{stpFrame(swPort, bpdu(2, rootMAC, 4, swBase, 0x8007)),
			stpFrame(rootMAC, bpdu(2, rootMAC, 0, rootMAC, 0x8001))}, "", "2 switches' spanning tree"},
		{"an NVX that says bridge", [][]byte{lldp("00:10:7F:00:00:07", "DM-NVX-360", 4)}, "", "no switch announced itself"},
	} {
		d := BuildHeard([]Listen{hear(c.frames...)}, nil, testOUI, nil).Devices[0]
		if !d.Self || d.Port != c.port || !strings.Contains(d.Note, c.reason) {
			t.Errorf("%s: port %q note %q, want %q and %q", c.name, d.Port, d.Note, c.port, c.reason)
		}
	}
}

// Plugging into a second jack joins the same map: one root, two switches, this PC on both.
func TestAddSecondPort(t *testing.T) {
	second := hear(lldpFrame("00:1B:54:30:00:02", "00:1B:54:30:00:00", "gi2", "EDGE-2", "", 4, "10.1.0.3"),
		stpFrame("00:1B:54:30:00:02", bpdu(2, rootMAC, 20000, "00:1B:54:30:00:00", 0x8002)),
		arpFrame("00:0E:DD:00:00:01", "10.1.0.60"))
	s := BuildHeard([]Listen{hear(officeFrames()...), second}, nil, testOUI, nil)
	ports := map[string]string{}
	shure := 0
	for _, d := range s.Devices {
		if d.Self {
			ports[d.Port] = d.Name
		}
		if d.Interfaces[0].MAC == "00:0E:DD:00:00:01" {
			shure++
		}
	}
	if ports["gi1/0/20"] != "Your Computer, earlier" || ports["gi2"] != "Your Computer" {
		t.Errorf("this PC's ports: %v", ports)
	}
	if shure != 1 || len(s.Links) != 2 || s.Links[0].ToSwitch != s.Links[1].ToSwitch {
		t.Errorf("a device heard twice is listed %d times; links %+v", shure, s.Links)
	}
	// The same jack again replaces the first visit.
	s = BuildHeard([]Listen{hear(officeFrames()...), hear(officeFrames()...)}, nil, testOUI, nil)
	if !s.Devices[0].Self || s.Devices[1].Self || s.Devices[0].Name != "Your Computer" || len(s.Switches[0].Ports) != 1 {
		t.Errorf("one jack twice: %+v", s.Devices[:2])
	}
}

func TestMSTPBridge(t *testing.T) {
	// Multiple spanning tree: the regional root sits where the bridge was; the bridge is near the end.
	p := append(bpdu(3, rootMAC, 0, rootMAC, 0x8003), 0, 0)
	for len(p) < 89 {
		p = append(p, 0)
	}
	p = binary.BigEndian.AppendUint32(p, 20000)
	p = append(append(p, 0x80, 0), macBytes(swBase)...)
	p = append(p, 20)
	l := hear(stpFrame(swPort, p))
	if len(l.Bridges) != 1 || l.Bridges[0].Bridge != swBase || l.Bridges[0].Root != rootMAC || l.Bridges[0].Cost != 20000 || l.Bridges[0].Port != 3 {
		t.Errorf("%+v", l.Bridges)
	}
}

func TestQuerierVersion(t *testing.T) {
	v3 := igmpQuery("28:94:01:00:00:09", "10.1.0.4", []byte{0x11, 100, 0, 0, 0, 0, 0, 0, 2, 125, 0, 0})
	v1 := igmpQuery("28:94:01:00:00:08", "10.1.0.5", []byte{0x11, 0, 0, 0, 0, 0, 0, 0})
	l := hear(v3, v1, v3)
	if len(l.Queriers) != 2 || l.Queriers[0].Version != 3 || l.Queriers[1].Version != 1 {
		t.Errorf("%+v", l.Queriers)
	}
}

// This PC's own frames are in a capture too, and must not become a neighbor or a device.
func TestOwnFramesSkipped(t *testing.T) {
	l := hear(lldpFrame(pcMAC, pcMAC, "x", "MY-PC", "", 0x84, ""), arpFrame(pcMAC, "10.1.0.50"))
	if l.Frames != 0 || len(l.Announces) != 0 || len(l.Hosts) != 0 {
		t.Errorf("%+v", l)
	}
}

// Anything can arrive on a wire: every cut-short frame must be survived.
func TestCutFrames(t *testing.T) {
	for _, f := range append(officeFrames(), stpFrame(swPort, bpdu(3, rootMAC, 0, swBase, 1))) {
		for n := range f {
			hear(f[:n])
		}
		for i := range f {
			g := bytes.Clone(f)
			g[i] = 0xFF
			BuildHeard([]Listen{hear(g)}, nil, testOUI, nil)
		}
	}
}

func TestPcapRoundTrip(t *testing.T) {
	in := []Frame{{time.Unix(1700000000, 123456000), officeFrames()[0]}, {time.Unix(1700000001, 0), officeFrames()[4]}}
	var b bytes.Buffer
	if err := WritePcap(&b, in); err != nil {
		t.Fatal(err)
	}
	whole := bytes.Clone(b.Bytes())
	out, err := ReadPcap(&b)
	if err != nil || len(out) != 2 || !out[0].Time.Equal(in[0].Time) || !bytes.Equal(out[1].Data, in[1].Data) {
		t.Fatalf("%v %+v", err, out)
	}
	if _, err := ReadPcap(bytes.NewReader(whole[:len(whole)-3])); err == nil {
		t.Error("a cut-short capture read without an error")
	}
}

// The drawing: nothing overlaps, and no line joins a device whose port isn't known.
func TestHeardSVG(t *testing.T) {
	var frames [][]byte
	frames = append(frames, officeFrames()...)
	for i := range 40 {
		m := macString([]byte{0, 0x0E, 0xDD, 1, 0, byte(i * 3)})
		frames = append(frames, arpFrame(m, "10.1.0."+strconv.Itoa(100+i)))
	}
	second := hear(lldpFrame("00:1B:54:30:00:02", "00:1B:54:30:00:00", "gi2", "EDGE-2", "", 4, "10.1.0.3"),
		stpFrame("00:1B:54:30:00:02", bpdu(2, rootMAC, 20000, "00:1B:54:30:00:00", 0x8002)))
	svg := SVG(BuildHeard([]Listen{hear(frames...), second}, nil, testOUI, nil))
	type r struct{ x, y, w, h float64 }
	var boxes []r
	for _, m := range regexp.MustCompile(`<rect x="([\d.]+)" y="([\d.]+)" width="([\d.]+)" height="([\d.]+)" rx`).FindAllStringSubmatch(svg, -1) {
		var v [4]float64
		for i := range v {
			v[i], _ = strconv.ParseFloat(m[i+1], 64)
		}
		boxes = append(boxes, r{v[0], v[1], v[2], v[3]})
	}
	if len(boxes) != 4+2+42 { // switches, this PC twice, devices
		t.Errorf("%d boxes", len(boxes))
	}
	for i, a := range boxes {
		for _, b := range boxes[i+1:] {
			if a.x < b.x+b.w && b.x < a.x+a.w && a.y < b.y+b.h && b.y < a.y+a.h {
				t.Errorf("boxes overlap: %+v %+v", a, b)
			}
		}
	}
	if n := strings.Count(svg, `class="wire"`); n != 2 {
		t.Errorf("%d wires, want one per port this PC was on", n)
	}
	if n := strings.Count(svg, `class="path"`); n != 2 {
		t.Errorf("%d paths to the root, want 2", n)
	}
}
