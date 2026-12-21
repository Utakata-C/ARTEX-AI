//go:build !windows && !linux

package client

import "syscall"

// interfaceControl is unsupported on this platform; return nil so the dialer
// keeps its normal route instead of failing the whole request.
func interfaceControl(string) func(network, address string, c syscall.RawConn) error {
	return nil
}
