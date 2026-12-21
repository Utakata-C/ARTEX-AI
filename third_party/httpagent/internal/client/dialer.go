package client

import (
	"net"
	"net/url"

	"httpagent/pkg/model"
)

// newDialer builds the base TCP dialer. When the request is direct (no proxy) and
// the caller asked to bypass a local TUN, it pins sockets to a physical
// interface so Clash/Mihomo TUN does not terminate the handshake locally.
func newDialer(opts model.Options, proxyURL *url.URL) *net.Dialer {
	d := &net.Dialer{Timeout: dialTimeout(opts)}
	if proxyURL != nil {
		return d // proxy connection itself must follow the normal route
	}
	if opts.Interface == "" && !opts.BypassTUN {
		return d
	}
	name := opts.Interface
	if name == "" || name == "auto" || name == "0" {
		name = AutoInterfaceName()
	}
	if name == "" {
		return d
	}
	if ctrl := interfaceControl(name); ctrl != nil {
		d.Control = ctrl
	}
	return d
}
