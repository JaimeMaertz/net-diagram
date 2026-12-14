package netdiagram

import "testing"

// Each vendor's parser keeps the PoE class column of its PoE table (for poe-control's device list).
func TestPoEClassFromSavedReads(t *testing.T) {
	for _, c := range []struct{ vendor, dir string }{
		{"Netgear", "testdata/m4250"}, {"TP-Link", "testdata/tl-sg3428xmp"}, {"Cisco", "testdata/c1300-guide"},
	} {
		out, err := LoadOutputs(c.dir)
		if err != nil {
			t.Fatal(err)
		}
		sw, err := Parse(c.vendor, "192.0.2.1", out)
		if err != nil {
			t.Fatalf("%s: %v", c.vendor, err)
		}
		n := 0
		for _, p := range sw.Ports {
			if p.PoEClass != "" {
				n++
			}
		}
		if n == 0 {
			t.Errorf("%s (%s): no port has a PoE class", c.vendor, c.dir)
		}
	}
}
