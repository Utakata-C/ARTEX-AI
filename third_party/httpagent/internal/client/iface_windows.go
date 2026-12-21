//go:build windows

package client

import (
	"net"
	"syscall"

	"golang.org/x/sys/windows"
)

// interfaceControl pins the socket to a physical interface via IP_UNICAST_IF.
func interfaceControl(name string) func(network, address string, c syscall.RawConn) error {
	iface, err := net.InterfaceByName(name)
	if err != nil || iface == nil {
		return nil
	}
	idx := uint32(iface.Index) << 24 // IP_UNICAST_IF expects network byte order
	const ipUnicastIF = 31           // IP_UNICAST_IF (winsock)
	return func(_, _ string, c syscall.RawConn) error {
		var serr error
		if err := c.Control(func(fd uintptr) {
			serr = windows.SetsockoptInt(windows.Handle(fd), windows.IPPROTO_IP, ipUnicastIF, int(idx))
		}); err != nil {
			return err
		}
		return serr
	}
}
