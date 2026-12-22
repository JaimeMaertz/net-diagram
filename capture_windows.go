//go:build windows

package netdiagram

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Npcap's wpcap.dll, called directly so the build needs no C compiler and no Npcap SDK. Nothing here
// can send: pcap_sendpacket and its kin are never looked up.
type pcapLib struct {
	openLive, compile, setFilter, freeCode, nextEx, getErr, dataLink, closeP *windows.Proc
}

var loadPcap = sync.OnceValues(func() (*pcapLib, error) {
	sys, err := windows.GetSystemDirectory()
	if err != nil {
		return nil, err
	}
	var h windows.Handle
	err = os.ErrNotExist
	// Npcap's own folder, then the place its WinPcap-compatible install uses. The altered search
	// path lets wpcap.dll find Packet.dll beside itself.
	for _, p := range []string{filepath.Join(sys, "Npcap", "wpcap.dll"), filepath.Join(sys, "wpcap.dll")} {
		if _, serr := os.Stat(p); serr != nil {
			continue
		}
		if h, err = windows.LoadLibraryEx(p, 0, windows.LOAD_WITH_ALTERED_SEARCH_PATH); err == nil {
			break
		}
	}
	if err != nil {
		return nil, errors.New("Npcap isn't installed. It comes with Wireshark, or on its own from npcap.com")
	}
	dll := &windows.DLL{Name: "wpcap.dll", Handle: h}
	l := &pcapLib{}
	for name, p := range map[string]**windows.Proc{
		"pcap_open_live": &l.openLive, "pcap_compile": &l.compile, "pcap_setfilter": &l.setFilter,
		"pcap_freecode": &l.freeCode, "pcap_next_ex": &l.nextEx, "pcap_geterr": &l.getErr,
		"pcap_datalink": &l.dataLink, "pcap_close": &l.closeP,
	} {
		if *p, err = dll.FindProc(name); err != nil {
			return nil, fmt.Errorf("Npcap: %w", err)
		}
	}
	return l, nil
})

// CaptureReady says why listening isn't possible, or nil.
func CaptureReady() error {
	_, err := loadPcap()
	return err
}

var virtualAdapter = regexp.MustCompile(`(?i)virtual|vmware|hyper-v|\btap\b`)

// ListenAdapters lists the Ethernet and Wi-Fi adapters that are up, the likeliest first: wired with an
// address, wired without one, Wi-Fi, then virtual ones.
func ListenAdapters() ([]Adapter, error) {
	size := uint32(32 << 10)
	var buf []byte
	for {
		buf = make([]byte, size)
		err := windows.GetAdaptersAddresses(windows.AF_INET, windows.GAA_FLAG_SKIP_DNS_SERVER, 0,
			(*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0])), &size)
		if err == nil {
			break
		}
		if err != windows.ERROR_BUFFER_OVERFLOW {
			return nil, fmt.Errorf("listing the adapters: %w", err)
		}
	}
	var out []Adapter
	for a := (*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0])); a != nil; a = a.Next {
		wifi := a.IfType == windows.IF_TYPE_IEEE80211
		if a.OperStatus != windows.IfOperStatusUp || (a.IfType != windows.IF_TYPE_ETHERNET_CSMACD && !wifi) || a.PhysicalAddressLength != 6 {
			continue
		}
		ad := Adapter{
			ID: windows.BytePtrToString(a.AdapterName), Name: windows.UTF16PtrToString(a.FriendlyName),
			Description: windows.UTF16PtrToString(a.Description),
			MAC:         macString(a.PhysicalAddress[:6]), WiFi: wifi,
		}
		ad.Virtual = virtualAdapter.MatchString(ad.Description)
		for u := a.FirstUnicastAddress; u != nil; u = u.Next {
			ip := u.Address.IP().To4()
			if ip == nil || ip.IsLinkLocalUnicast() {
				continue
			}
			ad.IPs = append(ad.IPs, ip.String())
			if r := LocalRange(&net.IPNet{IP: ip, Mask: net.CIDRMask(int(u.OnLinkPrefixLength), 32)}); r != "" && !contains(ad.Subnets, r) {
				ad.Subnets = append(ad.Subnets, r)
			}
		}
		out = append(out, ad)
	}
	rank := func(a Adapter) int {
		switch {
		case a.Virtual:
			return 3
		case a.WiFi:
			return 2
		case len(a.IPs) == 0:
			return 1
		}
		return 0
	}
	sort.SliceStable(out, func(i, j int) bool { return rank(out[i]) < rank(out[j]) })
	return out, nil
}

type bpfProgram struct {
	n     uint32
	insns uintptr
}

// pcapHeader is struct pcap_pkthdr with Windows' 32-bit timeval.
type pcapHeader struct{ sec, usec, capLen, length uint32 }

// maxFrames ends a capture early on a network in a broadcast storm.
const maxFrames = 200000

// Capture records the frames ListenFilter lets through until ctx ends. It only receives.
func Capture(ctx context.Context, a Adapter) ([]Frame, error) {
	l, err := loadPcap()
	if err != nil {
		return nil, err
	}
	dev, err := windows.BytePtrFromString(`\Device\NPF_` + a.ID)
	if err != nil {
		return nil, err
	}
	errBuf := make([]byte, 256)
	// Promiscuous, or the adapter drops the switches' group addresses; a read returns every 200 ms.
	p, _, _ := l.openLive.Call(uintptr(unsafe.Pointer(dev)), snapLen, 1, 200, uintptr(unsafe.Pointer(&errBuf[0])))
	if p == 0 {
		return nil, fmt.Errorf("listening on %s: %s (if Npcap was installed for administrators only, run net-diagram as administrator)", a.Name, clean(errBuf[:clen(errBuf)]))
	}
	defer l.closeP.Call(p)
	if t, _, _ := l.dataLink.Call(p); int32(t) != 1 {
		return nil, fmt.Errorf("%s isn't an Ethernet adapter to Npcap (link type %d)", a.Name, int32(t))
	}
	filter, _ := windows.BytePtrFromString(ListenFilter)
	var prog bpfProgram
	if r, _, _ := l.compile.Call(p, uintptr(unsafe.Pointer(&prog)), uintptr(unsafe.Pointer(filter)), 1, 0xFFFFFFFF); int32(r) != 0 {
		return nil, errors.New("Npcap refused the capture filter")
	}
	r, _, _ := l.setFilter.Call(p, uintptr(unsafe.Pointer(&prog)))
	l.freeCode.Call(uintptr(unsafe.Pointer(&prog)))
	if int32(r) != 0 {
		return nil, errors.New("Npcap couldn't set the capture filter")
	}
	var out []Frame
	for ctx.Err() == nil && len(out) < maxFrames {
		var h *pcapHeader
		var data *byte
		r, _, _ := l.nextEx.Call(p, uintptr(unsafe.Pointer(&h)), uintptr(unsafe.Pointer(&data)))
		switch int32(r) {
		case 1:
			b := append([]byte(nil), unsafe.Slice(data, h.capLen)...)
			out = append(out, Frame{time.Unix(int64(h.sec), int64(h.usec)*1000), b})
		case 0: // nothing in this 200 ms
		default:
			return out, fmt.Errorf("%s stopped while listening (cable pulled, or the adapter was turned off)", a.Name)
		}
	}
	return out, nil
}

func clen(b []byte) int {
	for i, c := range b {
		if c == 0 {
			return i
		}
	}
	return len(b)
}
