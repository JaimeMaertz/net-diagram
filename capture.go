package netdiagram

// Adapter is a network adapter this PC can listen on.
type Adapter struct {
	ID          string   `json:"id"`   // Windows' GUID for it
	Name        string   `json:"name"` // "Ethernet"
	Description string   `json:"description,omitempty"`
	MAC         string   `json:"mac"`
	IPs         []string `json:"ips,omitempty"`
	Subnets     []string `json:"subnets,omitempty"` // its own subnets (LocalRange), what the sweep covers
	WiFi        bool     `json:"wifi,omitempty"`    // an access point doesn't pass on the switch's announcements
	Virtual     bool     `json:"virtual,omitempty"` // a virtual machine host's adapter, with no switch behind it
}
