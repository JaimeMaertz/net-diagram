# net-diagram

Finds the managed switches on a network, logs into the ones you choose, reads their LLDP
neighbors, MAC tables, ports and PoE, and draws how the switches and devices connect, with the
Wi-Fi access points and the gateway picked out. It is
**read-only on every switch**: it can only send `show` commands from a fixed allowlist (and, for
TP-Link, help queries under `show`), plus `enable` (Netgear, TP-Link) or `terminal datadump` (Cisco) to
set up its own session, which change no configuration. To recognise access points it also reads the
SSH banner and web server header of the devices that share a switch port, which changes nothing on
them either.

With no login to any switch it can still make a [map without logins](#map-without-logins): which switch and
port your PC is on, and what else is on the network.

Supported switches:

- **Netgear M4250 / M4350** (Telnet). Built and tested against a real M4250.
- **TP-Link JetStream TL-SG3428X / TL-SG3428XMP** (SSH, else Telnet). Built and tested against
  three real switches on two firmware lines (1.0.7 and 3.0.3), LLDP on and off.
- **Cisco Catalyst 1300 / CBS350** (SSH). Built from the examples in Cisco's CLI guide and
  tested against a real C1300-48FP-4G (firmware 4.1.9.94, running standalone with ports named
  `gi1`…`gi52`). A CBS350, or a C1300 in a stack (`gi1/0/1`), hasn't been run yet; reports
  from one are welcome.

Written in Go. The browser interface and logins need Windows, because logins are kept in
Windows Credential Manager. Parsing and drawing from saved output run anywhere.

![Example diagram: two linked M4250 switches with their devices](docs/example.svg)

## Requirements

- **[pinger](https://github.com/JaimeMaertz/pinger)**, from its release zip, on PATH or in the
  same folder as `net-diagram.exe`. net-diagram runs `pinger -json` to sweep the subnet, and reads
  `oui.txt` (manufacturer names) and `devices.json` (your device names, optional) from beside
  pinger. Without `oui.txt` the map still draws, with blank manufacturers, and net-diagram prints
  a warning.
- For a map without logins: [Npcap](https://npcap.com), which also comes with Wireshark.
- To build from source: Go 1.26 or later.
- Telnet (Netgear), SSH (Cisco), or SSH or Telnet (TP-Link) enabled on the switch, and a login
  with privileged access. Some TP-Link switches offer SSH with only a 512-bit DSA host key, which
  no current SSH client accepts; net-diagram then reads them over Telnet, which has to be on.

## Use it

Double-click `net-diagram.exe`, or run it with no arguments. It starts a local server on
`127.0.0.1:8765` and opens your browser:

1. **Scan.** The subnets default to each of your PC's adapters' subnets, at the adapter's
   own prefix (a /23 adapter gives its /23; one larger than a /16 gives the /16 around the address, pinger's
   limit; a VPN's /32 gives none). The scan lists
   every Netgear, Cisco, TP-Link or Aruba host with its SSH, Telnet, web and HTTPS ports. A
   switch is ticked when it's readable (Netgear, Cisco or TP-Link with Telnet or SSH open).
   TP-Link also makes access points, routers and plugs, so a TP-Link host counts as a switch only
   with Telnet open or an `IPSSH` SSH server (its JetStream switches); its access points run
   dropbear and are listed as not a switch. The web and HTTPS badges need a real HTTP answer, not
   just an open port: a phone hotspot (or any network with a transparent proxy) accepts
   connections on 80 and 443 for every address. **Set…** in a switch's Login column saves or
   replaces its login without reading it.
2. **Read.** For a ticked switch with no saved login, net-diagram asks for one and saves it
   to Credential Manager as `net-diagram:<switch MAC>` (a login saved by v1.0.0, as
   `netdiagram:<switch MAC>`, is still read), then reads every ticked switch. The
   scan's MAC-to-IP pairs give IPs to devices the switch's own ARP table doesn't know, and
   the PC you're running from is drawn as "Your Computer".
3. **Map.** You get the diagram and a device table. Each read is saved as a snapshot in
   `Documents\net-diagram\<date_time>.json`, with whatever you type in **Name** added to the end of the file
   name (v1.0.0's `Documents\netdiagram\` is used while only it
   exists), and saved snapshots reopen from the list without
   logging in. **Save diagram** downloads the SVG. Each switch's raw output is also kept, in
   `raw\<ip>_<date_time>\` beside the snapshots. If a parser can't read it (for example, a
   firmware that lays a table out differently), the read stops and names that folder.

### Map without logins

**Map without logins** listens for 65 seconds on the adapter you choose to what the switch announces on your
port (LLDP, CDP, spanning tree, IGMP queries), and has pinger sweep the adapter's own subnets meanwhile. Turn
**Ping sweep too** off and net-diagram only listens: it sends nothing, and quiet devices are missed.

The map shows:

- **your PC on its switch port**, with the switch's name, model and address as it announces them;
- **the spanning tree root**, joined by a dashed line, since other switches may sit between, and any
  switch seen sending IGMP queries;
- **every other device**, listed by maker under "port not known". Which port a device is on is only in the
  switch's own MAC table, so the map doesn't guess.

To map more of a building, plug into another jack and listen again with **Add to the open map** ticked: that
switch and port join the map. When nothing announces itself, or an unmanaged switch sits in between, the map says it
can't tell the port. Wi-Fi doesn't work for this, because access points don't pass the announcements on.

The snapshot is saved as `<date_time>_no-logins.json`, and the frames it was made from as
`raw\listen_<date_time>.pcap`, which Wireshark opens. This has been run on a Cisco SG350X port; reports from
other makes are welcome.

The server only answers calls that carry the token it creates at each start (it's in the
URL the browser opens), so no other web page can use it to save logins or read switches.
Close the console window to stop it.

### Command line

```
net-diagram discover -host 172.22.0.4 -cred net-diagram:<MAC> -out site.json   (repeat -host/-cred per switch)
net-diagram discover -host 172.22.0.4 -from saved-output\ -out site.json      (saved output, any OS)
net-diagram listen -out site.json                                             (a map without logins)
net-diagram draw site.json -o site.svg
net-diagram version
```

| `discover` option | Meaning                                                                      |
| ----------------- | ---------------------------------------------------------------------------- |
| `-host`           | switch address (repeat for each switch)                                      |
| `-cred`           | Credential Manager target holding that switch's login (Windows)              |
| `-from`           | folder of saved command output, instead of logging in                        |
| `-vendor`         | `Netgear`, `Cisco` or `TP-Link` when logging in (with `-from` it's detected) |
| `-out`            | snapshot file to write                                                       |
| `-raw`            | also save each switch's raw output under this folder                         |
| `-db`, `-oui`     | device database and manufacturer list, if not pinger's                       |

| `listen` option | Meaning                                                              |
| --------------- | -------------------------------------------------------------------- |
| `-adapter`      | adapter to listen on, by name; the likeliest wired one when left out |
| `-seconds`      | how long to listen (65)                                              |
| `-sweep=false`  | only listen, and send nothing                                        |
| `-add`          | an earlier listen's snapshot to add this port to                     |
| `-from`         | a saved `.pcap` to read instead of listening (any OS)                |
| `-raw`          | also save the captured frames to this `.pcap`                        |
| `-out`          | snapshot file to write                                               |
| `-db`, `-oui`   | device database and manufacturer list, if not pinger's               |

To save a login without the browser: `cmdkey /generic:net-diagram:<MAC> /user:<name> /pass`.
The password is never printed or written to a file.

## How the map is worked out

- **Switch-to-switch links.** A port is a link when its LLDP neighbor is another switch that
  was read (matched by MAC or management IP, or by system name when no other read switch has
  that name), when the neighbor is a bridge or router that wasn't read, or when another read
  switch's own MAC is learned on that port. A switch's MAC is learned on every port toward it,
  so a port also sees the switches beyond its neighbor; only the nearest one is linked (a switch
  that learns both ends on different ports of its own sits between them).
- **Placement.** Each device MAC goes on its one non-uplink port. A MAC seen only on uplinks
  is placed on the uplink and marked as beyond a switch that wasn't read.
- **Grouping.** AV devices often have several MACs (a control port and a Dante port, for
  example). The MACs on one port count as one device when the database gives them the same
  name and job site, or when they're in the same manufacturer block and at most 8 apart. The
  second case is drawn as a "likely" group, since it's unconfirmed. Virtual machine MACs
  (VirtualBox, VMware, Hyper-V, QEMU) are separate devices. When two or more devices share
  one port, the port gets a note: there's an unmanaged switch there, or a device that isn't
  yet known to be one.
- **Names.** From your device database first (a group takes the common start of its names,
  so `Rack-Tesira` and `Rack-Tesira-Dante` become `Rack-Tesira`), then the LLDP system name
  or chassis ID, then the manufacturer and the MAC's last three bytes. A switch listed in
  the database is titled by its database name.
- **IPs.** From the switch's ARP table, then LLDP management addresses, then the sweep.
- **Access points.** A Wi-Fi access point's clients are learned on the switch port the access
  point is wired to, so they look like more devices on that port. A device is taken for an access
  point when an LLDP neighbor with its MAC says "WLAN Access Point", when your device database
  gives it the type `ap`, `wap` or `access point`, or, on a live read, when its SSH or web server
  matches a known one (a UniFi: Ubiquiti with SSH `dropbear`; a TP-Link access point: TP-Link with
  the web server `TP-LINK HTTPD`). A match from the server is shown as "likely". On a port with
  one access point, the other devices there are drawn beneath it: its wireless clients, or devices
  wired to it. With two or more on one port, both are marked and nothing is nested.
- **Gateway.** The device holding the default gateway of the PC you read from (its route table,
  read at each live read and kept in the snapshot), or one your device database types `gateway`,
  `router` or `firewall`.

In the drawing, each switch is a box with its ports (green up, grey down), and each used
port has a column of devices under it, labelled with the port and its PoE draw. Wires are
routed so they don't cross where that can be avoided. Dashed boxes are "likely" groups,
dotted boxes are VMs, the blue box is your computer, green boxes are access points (with the
devices through them hanging beneath on green lines), and the purple box is the gateway. A link between two read switches is
an orange line between the two ports.

## Build and test

```
go test ./...                                    # parsers, the map and the drawing, on testdata/
cmd /c "go test ."                               # on Windows: adds the Credential Manager round trip
GOOS=windows go build -o net-diagram.exe ./cmd/net-diagram
GOOS=windows go build -o probe.exe ./cmd/probe
```

`probe` logs into one switch (`-vendor Netgear|Cisco|TP-Link`), runs every allowlisted command and
saves each output raw to a folder. That's how test fixtures are made, and it's the most
useful thing to send if a switch's output doesn't parse.

## Source layout

| Path                                  | What it holds                                                                                                                     |
| ------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------- |
| `cmd/net-diagram/`                    | the program: the local server and its API, `discover`, `listen` and `draw`, and the web page (`web/index.html`, embedded)         |
| `cmd/probe/`                          | saves one switch's raw output, for fixtures                                                                                       |
| `scan.go`                             | runs pinger's sweep, finds switch makers, probes their ports, checks for logins                                                   |
| `model.go`                            | the snapshot: switches, ports, neighbors, devices, links                                                                          |
| `netgear.go`, `cisco.go`, `tplink.go` | each vendor's command list and parser                                                                                             |
| `tables.go`                           | shared readers for CLI tables and `Key.... value` lines                                                                           |
| `correlate.go`                        | links, placement, grouping and naming                                                                                             |
| `accesspoint.go`                      | finding access points (LLDP, database, SSH and web fingerprints) and the devices through them                                     |
| `gateway.go`                          | the PC's default gateways and marking the gateway device                                                                          |
| `frames.go`                           | reading captured frames (LLDP, CDP, spanning tree, IGMP, ARP), and `.pcap` files                                                  |
| `capture_windows.go`                  | the adapters, and listening through Npcap; it never looks up a function that sends                                                |
| `heard.go`, `heardsvg.go`             | the map without logins, and its drawing                                                                                           |
| `svg.go`                              | the drawing                                                                                                                       |
| `internal/switchcli/`                 | the read-only CLI session for Netgear (Telnet, else SSH) and Cisco (SSH): a login banner that looks like a prompt can't derail it |
| `telnet.go`                           | the CLI session for TP-Link, over Telnet or SSH: login, pager, help queries                                                       |
| `ssh.go`                              | the interactive SSH shell for CLIs used like a terminal (TP-Link)                                                                 |
| `allowlist.go`                        | every command net-diagram may send, each a `show` or a help query under `show`                                                    |
| `cred_windows.go`                     | Credential Manager                                                                                                                |
| `devicedb.go`                         | reading pinger's `devices.json` and `oui.txt`                                                                                     |
| `testdata/`                           | real M4250, TP-Link and C1300 output (MACs, names and serials altered), Cisco's guide examples, a two-switch snapshot             |

## Related tools

- [pinger](https://github.com/JaimeMaertz/pinger): the subnet sweep net-diagram runs
- [ip-table-database-editor](https://github.com/JaimeMaertz/ip-table-database-editor): fills the device database the map is named from
- [ip-switcher](https://github.com/JaimeMaertz/ip-switcher): a tray app for switching your adapter between DHCP and static presets
- [net-watch](https://github.com/JaimeMaertz/net-watch): shows which devices go on and off the network, scan after scan

## License

Source-available: an MIT-based license with no-resale and no-bundling conditions (see
[LICENSE](LICENSE)), not an OSI open-source license. You're free to use it and modify it,
including at work and on paid jobs (installing it on a client's computers included), to share
it free of charge on its own, and to charge for installing, training on or supporting it. Keep
the copyright notice and the license with any copy.

What needs permission is selling it, selling a product or hosted service built on it, or
bundling it with a commercial product: shipping it in or alongside software, hardware or a
service that is sold, licensed or rented, even if this tool is included free. For that,
contact JaimeMaertz@gmail.com.

Contributions are welcome: see [CONTRIBUTING.md](CONTRIBUTING.md).
