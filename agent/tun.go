package agent

import (
	"net"
	"strings"
)

// FakeIPHost reports whether host is in the common TUN fake-IP range
// (198.18.0.0/15). Such an address is a local TUN artifact, not a real remote.
func FakeIPHost(host string) bool {
	ip := net.ParseIP(strings.TrimSpace(host))
	if ip == nil {
		return false
	}
	_, ipnet, _ := net.ParseCIDR("198.18.0.0/15")
	return ipnet.Contains(ip)
}

// TUNInterfaces returns likely local TUN/TAP/proxy adapter names. Used to make
// http_request/dns/port_scan diagnostics honest when a local Clash/Mihomo TUN
// is intercepting traffic: the platform may be "direct" yet still egress via
// the TUN, and fake-IP answers (198.18.0.0/15) are not real reachability.
func TUNInterfaces() []string {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	var out []string
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 {
			continue
		}
		lower := strings.ToLower(iface.Name)
		for _, kw := range []string{"tun", "tap", "tunnel", "clash", "mihomo", "sing", "vpn", "wg", "utun", "utun", "meta"} {
			if strings.Contains(lower, kw) {
				out = append(out, iface.Name)
				break
			}
		}
	}
	return out
}
