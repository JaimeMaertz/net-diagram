package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/JaimeMaertz/net-diagram"
)

// listenSeconds catches LLDP (every 30 s) twice and CDP (every 60 s) once.
const listenSeconds = 65

// listenOnce listens on one adapter and, when sweep is set, runs pinger over the adapter's own subnets
// meanwhile. The warning says what of the sweep couldn't be done; the listening still counts.
func listenOnce(a netdiagram.Adapter, seconds int, sweep bool, pinger string) (l netdiagram.Listen, frames []netdiagram.Frame, warning string, err error) {
	taken := time.Now()
	type swept struct {
		sw  netdiagram.Sweep
		err error
	}
	done := make(chan swept, 1)
	sweeping := sweep && len(a.Subnets) > 0 && fileExists(pinger)
	switch {
	case !sweep:
	case len(a.Subnets) == 0:
		warning = "no sweep: " + a.Name + " has no address of its own, so there is no subnet to ping"
	case !sweeping:
		warning = "no sweep: pinger not found (looked for " + pinger + ")"
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(seconds)*time.Second)
	defer cancel()
	if sweeping {
		go func() {
			sw, err := netdiagram.RunSweep(pinger, a.Subnets)
			done <- swept{sw, err}
		}()
	}
	frames, err = netdiagram.Capture(ctx, a)
	if err != nil {
		return l, frames, warning, err
	}
	l = netdiagram.NewListen(a, taken, seconds, frames)
	if sweeping {
		if r := <-done; r.err != nil {
			warning = "the sweep failed: " + r.err.Error()
		} else {
			l.AddSweep(a.Subnets, r.sw)
		}
	}
	l.Gateways = netdiagram.LocalGateways()
	return l, frames, warning, nil
}

// pickAdapter finds an adapter by its ID or name, or takes the likeliest one for "".
func pickAdapter(want string) (netdiagram.Adapter, error) {
	list, err := netdiagram.ListenAdapters()
	if err != nil {
		return netdiagram.Adapter{}, err
	}
	var names []string
	for _, a := range list {
		if want == "" || a.ID == want || strings.EqualFold(a.Name, want) {
			return a, nil
		}
		names = append(names, a.Name)
	}
	if len(list) == 0 {
		return netdiagram.Adapter{}, fmt.Errorf("no network adapter is connected")
	}
	return netdiagram.Adapter{}, fmt.Errorf("no connected adapter %q (there is %s)", want, strings.Join(names, ", "))
}

// earlierListens reads what a saved map made without logins had heard, for adding another port to it.
func earlierListens(file string) ([]netdiagram.Listen, error) {
	b, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	var snap netdiagram.Snapshot
	if err := json.Unmarshal(b, &snap); err != nil {
		return nil, fmt.Errorf("%s: %w", file, err)
	}
	if len(snap.Heard) == 0 {
		return nil, fmt.Errorf("%s was made by reading switches, so there is nothing to add a port to", filepath.Base(file))
	}
	return snap.Heard, nil
}

func savePcap(file string, frames []netdiagram.Frame) error {
	if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
		return err
	}
	f, err := os.Create(file)
	if err != nil {
		return err
	}
	if err := netdiagram.WritePcap(f, frames); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// listenCmd is the command line's map without logins.
func listenCmd(args []string) {
	fs := flag.NewFlagSet("listen", flag.ExitOnError)
	adapter := fs.String("adapter", "", `adapter to listen on, by name ("Ethernet"); the likeliest wired one when left out`)
	seconds := fs.Int("seconds", listenSeconds, "how long to listen")
	sweep := fs.Bool("sweep", true, "also ping the adapter's subnets (-sweep=false only listens and sends nothing)")
	add := fs.String("add", "", "an earlier listen's snapshot to add this port to")
	from := fs.String("from", "", "read a saved .pcap instead of listening")
	raw := fs.String("raw", "", "also save the captured frames to this .pcap")
	out := fs.String("out", "", "snapshot file to write")
	dbPath := fs.String("db", findPingerFile("devices.json"), "device database")
	ouiPath := fs.String("oui", findPingerFile("oui.txt"), "manufacturer list")
	fs.Parse(args)
	if *out == "" || *seconds < 1 {
		usage()
	}
	db, err := netdiagram.LoadDeviceDB(*dbPath)
	check(err)
	warnMissingOUI(*ouiPath)
	oui, err := netdiagram.LoadOUI(*ouiPath)
	check(err)
	var heard []netdiagram.Listen
	if *add != "" {
		heard, err = earlierListens(*add)
		check(err)
	}
	var self map[string][]string
	if *from != "" {
		f, err := os.Open(*from)
		check(err)
		frames, err := netdiagram.ReadPcap(f)
		f.Close()
		check(err)
		taken, secs := time.Now(), 0
		if n := len(frames); n > 0 {
			taken, secs = frames[0].Time, int(frames[n-1].Time.Sub(frames[0].Time).Seconds())
		}
		heard = append(heard, netdiagram.NewListen(netdiagram.Adapter{Name: filepath.Base(*from)}, taken, secs, frames))
	} else {
		check(netdiagram.CaptureReady())
		a, err := pickAdapter(*adapter)
		check(err)
		fmt.Printf("listening on %s (%s) for %d s\n", a.Name, a.Description, *seconds)
		l, frames, warning, err := listenOnce(a, *seconds, *sweep, findPinger())
		check(err)
		if warning != "" {
			fmt.Fprintln(os.Stderr, "warning:", warning)
		}
		if *raw != "" {
			check(savePcap(*raw, frames))
		}
		heard, self = append(heard, l), netdiagram.LocalMACs()
	}
	snap := netdiagram.BuildHeard(heard, db, oui, self)
	b, _ := json.MarshalIndent(snap, "", "  ")
	check(os.WriteFile(*out, b, 0o644))
	for _, sw := range snap.Switches {
		fmt.Printf("  switch  %-28s %-17s %s\n", sw.Title(), sw.Host, sw.Known)
		for _, p := range sw.Ports {
			fmt.Printf("          this PC on port %s\n", p.Name)
		}
	}
	for _, d := range snap.Devices {
		if d.Self && d.Switch == "" {
			fmt.Printf("  this PC: %s\n", d.Note)
		}
	}
	fmt.Printf("%d frames heard, %d switches, %d devices → %s\n", heard[len(heard)-1].Frames, len(snap.Switches), len(snap.Devices), *out)
}

// listen is the page's "Map without logins".
func (g *guiServer) listen(req map[string]any) (any, error) {
	if err := netdiagram.CaptureReady(); err != nil {
		return nil, err
	}
	if !g.listening.TryLock() {
		return nil, fmt.Errorf("already listening; wait for it to finish")
	}
	defer g.listening.Unlock()
	a, err := pickAdapter(str(req["adapter"]))
	if err != nil {
		return nil, err
	}
	db, err := netdiagram.LoadDeviceDB(g.dbPath)
	if err != nil {
		return nil, err
	}
	oui, err := netdiagram.LoadOUI(g.ouiPath)
	if err != nil {
		return nil, err
	}
	var heard []netdiagram.Listen
	if f := str(req["add"]); f != "" {
		if heard, err = earlierListens(f); err != nil {
			return nil, err
		}
	}
	dir := str(req["dir"])
	if dir == "" {
		dir = g.dir
	}
	sweep, _ := req["sweep"].(bool)
	l, frames, warning, err := listenOnce(a, listenSeconds, sweep, g.pinger)
	if err != nil {
		return nil, err
	}
	snap := netdiagram.BuildHeard(append(heard, l), db, oui, netdiagram.LocalMACs())
	stamp := l.Taken.Format("2006-01-02_150405")
	if err := savePcap(filepath.Join(dir, "raw", "listen_"+stamp+".pcap"), frames); err != nil {
		return nil, err
	}
	file := filepath.Join(dir, snapshotName(l.Taken, "_no-logins", str(req["name"])))
	b, _ := json.MarshalIndent(snap, "", "  ")
	if err := os.WriteFile(file, b, 0o644); err != nil {
		return nil, err
	}
	return map[string]any{"snapshot": snap, "svg": netdiagram.SVG(snap), "file": file, "warning": warning}, nil
}
