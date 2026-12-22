package netdiagram

import (
	"fmt"
	"strings"
)

const (
	heardCols  = 6   // columns of devices, at least
	heardSpare = 90  // the right end of a switch box, kept clear of ports for the paths that reach it
	heardMinW  = 340 // a switch box
	heardChunk = 8   // devices in one block of a maker's column
)

// heardSVG draws a map made without logins: the switches that were heard, this PC on the ports it was
// plugged into, spanning tree paths as dashed lines, and every other device in a list by maker, joined to
// nothing.
func heardSVG(s Snapshot) string {
	var body strings.Builder
	text := func(x, y float64, class, t string) {
		fmt.Fprintf(&body, `<text x="%.0f" y="%.0f" class="%s">%s</text>`+"\n", x, y, class, esc(t))
	}
	x0, y := float64(marginX), float64(marginTop)
	text(x0, y, "section", "Made without logging in to a switch: a port is known only where this PC was plugged in")
	for _, l := range s.Heard {
		y += lineH
		t := fmt.Sprintf("%s · %s · listened %d s", l.Taken.Format("Jan 2 15:04"), l.Adapter, l.Seconds)
		if len(l.Swept) > 0 {
			t += " · swept " + strings.Join(l.Swept, ", ")
		} else {
			t += " · no sweep, so quiet devices are missing"
		}
		text(x0, y, "small", t)
	}
	y += 30
	width := x0 + heardCols*colW

	// The roots of the paths go on a row above the other switches.
	isRoot := map[string]bool{}
	for _, l := range s.Links {
		if l.Path {
			isRoot[l.ToSwitch] = true
		}
	}
	var rows [2][]Switch
	for _, sw := range s.Switches {
		r := 1
		if isRoot[sw.Host] {
			r = 0
		}
		rows[r] = append(rows[r], sw)
	}
	type box struct{ x, top, right, bottom float64 }
	at := map[string]box{}
	for r, row := range rows {
		if len(row) == 0 {
			continue
		}
		if r == 1 && len(rows[0]) > 0 {
			y += 34 + float64(len(s.Links))*wireGap // room for the paths' runs and labels
		}
		x, bottom := x0, y
		for _, sw := range row {
			w := max(heardMinW, float64(len(sw.Ports)*colW+heardSpare))
			chars := int((w - 20) / 5.6)
			lines := []string{strings.TrimSpace(sw.Vendor + " " + strings.TrimSpace(strings.TrimPrefix(sw.Model, sw.Vendor)))}
			if _, isMAC := NormalizeMAC(sw.Host); isMAC || len(sw.MACs) == 0 {
				lines = append(lines, sw.Host)
			} else {
				lines = append(lines, sw.Host+" · "+sw.MACs[0])
			}
			lines = append(lines, "known from "+sw.Known)
			lines = append(lines, sw.Notes...)
			h := float64(28 + len(lines)*lineH)
			cls := "switch"
			if len(sw.Ports) == 0 {
				cls = "heardsw" // heard of, but this PC was never on it
			}
			fmt.Fprintf(&body, `<rect x="%.0f" y="%.0f" width="%.0f" height="%.0f" rx="6" class="%s"/>`+"\n", x, y, w, h, cls)
			text(x+10, y+18, "swname", clip(sw.Title(), int((w-20)/8)))
			for i, t := range lines {
				text(x+10, y+32+float64(i*lineH), "swsub", clip(t, chars))
			}
			at[sw.Host] = box{x, y, x + w, y + h}
			end := y + h
			for i, p := range sw.Ports {
				cx := x + float64(i*colW)
				mid := cx + devW/2
				fmt.Fprintf(&body, `<polyline points="%.0f,%.0f %.0f,%.0f" class="wire"/>`+"\n", mid, y+h, mid, y+h+30)
				label := "port " + p.Name
				if p.Description != "" {
					label += " · " + p.Description
				}
				text(mid+6, y+h+18, "small", clip(label, 18))
				for _, d := range s.Devices {
					if d.Self && d.Switch == sw.Host && d.Port == p.Name {
						end = max(end, y+h+30+deviceBox(&body, d, cx, y+h+30, devW))
					}
				}
			}
			bottom = max(bottom, end)
			x += w + 40
		}
		width = max(width, x-40+marginX)
		y = bottom
		if r == 0 {
			y += 10
		} else {
			y += 40
		}
	}
	if len(rows[1]) == 0 {
		y += 30
	}

	// Spanning tree paths: from the top of the lower switch, across the gap, up the clear end of the
	// root's box.
	n := map[string]int{}
	for i, l := range s.Links {
		from, a := at[l.FromSwitch]
		to, b := at[l.ToSwitch]
		if !l.Path || !a || !b {
			continue
		}
		rx := to.right - 16 - float64(n[l.ToSwitch]*wireGap)
		n[l.ToSwitch]++
		fx := from.x + 24
		run := from.top - 32 - float64(i)*wireGap
		if from.top <= to.top { // both are roots of something: side by side, joined over the top
			run = to.top - 8
			fmt.Fprintf(&body, `<polyline points="%.0f,%.0f %.0f,%.0f %.0f,%.0f %.0f,%.0f" class="path"/>`+"\n", fx, from.top, fx, run, rx, run, rx, to.top)
			continue
		}
		fmt.Fprintf(&body, `<polyline points="%.0f,%.0f %.0f,%.0f %.0f,%.0f %.0f,%.0f" class="path"/>`+"\n", fx, from.top, fx, run, rx, run, rx, to.bottom)
		text(fx+8, from.top-17, "small", fmt.Sprintf("path to the root, cost %d", l.Cost))
		text(fx+8, from.top-5, "small", "other switches may sit between")
	}

	// This PC where its port couldn't be told, then everything else by maker, each block of a maker's
	// devices in the shortest column so far.
	var lost, rest []Device
	for _, d := range s.Devices {
		switch {
		case d.Self && d.Switch == "":
			lost = append(lost, d)
		case !d.Self:
			rest = append(rest, d)
		}
	}
	if len(lost) > 0 {
		text(x0, y, "section", "This PC, port not known")
		y += 10
		h := 0.0
		for i, d := range lost {
			h = max(h, deviceBox(&body, d, x0+float64(i*colW), y, devW))
		}
		width = max(width, x0+float64(len(lost)*colW)+marginX)
		y += h + 40
	}
	text(x0, y, "section", fmt.Sprintf("Somewhere on this network, port not known: %d device%s", len(rest), plural(len(rest))))
	y += 12
	cols := max(heardCols, int((width-x0)/colW))
	tops := make([]float64, cols)
	for i := range tops {
		tops[i] = y
	}
	for i := 0; i < len(rest); {
		g, j := heardGroup(rest[i]), i
		for j < len(rest) && heardGroup(rest[j]) == g {
			j++
		}
		for k := i; k < j; k += heardChunk {
			c := 0
			for q := range tops {
				if tops[q] < tops[c] {
					c = q
				}
			}
			x := x0 + float64(c*colW)
			head := fmt.Sprintf("%s (%d)", clip(g, 24), j-i)
			if k > i {
				head = clip(g, 20) + ", more"
			}
			text(x, tops[c]+14, "small", head)
			tops[c] += 20
			for _, d := range rest[k:min(k+heardChunk, j)] {
				tops[c] += deviceBox(&body, d, x, tops[c], devW) + 8
			}
			tops[c] += 8
		}
		i = j
	}
	for _, t := range tops {
		y = max(y, t)
	}
	y += marginTop

	var b strings.Builder
	fmt.Fprintf(&b, `<svg xmlns="http://www.w3.org/2000/svg" width="%.0f" height="%.0f" viewBox="0 0 %.0f %.0f" font-family="Segoe UI, Arial, sans-serif">`+"\n", width, y, width, y)
	b.WriteString(svgStyle)
	b.WriteString(body.String())
	b.WriteString("</svg>\n")
	return b.String()
}

func plural(n int) string {
	if n == 1 {
		return ""
	}
	return "s"
}
