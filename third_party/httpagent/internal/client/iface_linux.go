//go:build linux

package client

import (
	"net"
	"syscall"

	"golang.org/x/sys/unix"
)

// interfaceControl pins the socket to a physical interface via SO_BINDTODEVICE.
func interfaceControl(name string) func(network, address string, c syscall.RawConn) error {
	if _, err := net.InterfaceByName(name); err != nil {
		return nil
	}
	return func(_, _ string, c syscall.RawConn) error {
		var serr error
		if err := c.Control(func(fd uintptr) {
			serr = unix.SetsockoptString(int(fd), unix.SOL_SOCKET, unix.SO_BINDTODEVICE, name)
		}); err != nil {
			return err
		}
		return serr
	}
}
