package client

import (
	"net"
	"strings"
)

var proxyIfaceKeywords = []string{"tun", "tap", "tunnel", "clash", "mihomo", "sing", "vpn", "wg", "utun", "sstap", "zerotier", "meta"}

func isProxyIfaceName(name string) bool {
	lower := strings.ToLower(name)
	for _, kw := range proxyIfaceKeywords {
		if strings.Contains(lower, kw) {
			return true
		}
	}
	return false
}

func isFakeIP(ip net.IP) bool {
	if ip == nil {
		return false
	}
	_, ipnet, _ := net.ParseCIDR("198.18.0.0/15")
	return ipnet.Contains(ip)
}

func isPrivateV4(ip net.IP) bool {
	v4 := ip.To4()
	if v4 == nil {
		return false
	}
	return v4[0] == 10 || (v4[0] == 172 && v4[1] >= 16 && v4[1] <= 31) || (v4[0] == 192 && v4[1] == 168)
}

// AutoInterfaceName picks a likely physical NIC: up, non-loopback, not a
// known TUN/proxy adapter, with an IPv4 address. Prefers a private IPv4 when
// multiple candidates exist.
func AutoInterfaceName() string {
	ifaces, err := net.Interfaces()
	if err != nil {
		return ""
	}
	type candidate struct {
		name    string
		private bool
	}
	var candidates []candidate
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		if isProxyIfaceName(iface.Name) {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		hasV4, fake, private := false, false, false
		for _, a := range addrs {
			ip, _, perr := net.ParseCIDR(a.String())
			if perr != nil || ip.To4() == nil {
				continue
			}
			hasV4 = true
			if isFakeIP(ip) {
				fake = true
			}
			if isPrivateV4(ip) {
				private = true
			}
		}
		if hasV4 && !fake {
			candidates = append(candidates, candidate{name: iface.Name, private: private})
		}
	}
	for _, c := range candidates {
		if c.private {
			return c.name
		}
	}
	if len(candidates) > 0 {
		return candidates[0].name
	}
	return ""
}
