// Package scan is the library form of the standalone PortScan tool.
//
// 与 CLI 版的区别：不解析 flag、不打印、不 os.Exit，改为 Options + context +
// 回调；扫描语义（并发 dial、-full 的网卡绑定与数据验证、CIDR 展开）保持原样。
//
// 为什么要 -full：本地有 clash/TUN 之类的透明代理时，TCP 握手会终结在虚拟网卡，
// 于是**每个端口都显示 open**。原工具的做法是把 socket 绑到真实物理网卡
// （Windows 的 IP_UNICAST_IF）再做真正的三次握手；在不支持绑定的平台退化为
// 「连上后发一小段数据、只有对端真的回数据才算 open」的验证探测。
package scan

import (
	"context"
	"fmt"
	"net"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	fakeIPRange = "198.18.0.0/15"
	confirmWait = 500 * time.Millisecond
	ipUnicastIF = 31
)

var probePayload = []byte("\r\n\r\n")

// DialFunc lets callers route probes through a proxy/tunnel (task-aware dialer).
type DialFunc func(ctx context.Context, network, address string) (net.Conn, error)

// Options controls one scan.
type Options struct {
	// Targets are the already-expanded endpoints (IPs or hostnames).
	Targets []string
	// Ports are the ports to probe.
	Ports []int
	// Threads is the worker count; <=0 uses 100.
	Threads int
	// Timeout is the per-connection timeout; <=0 uses 1s.
	Timeout time.Duration
	// Full enables the accurate mode (bypass local TUN by pinning the socket to a
	// physical NIC, or verify with a data probe where pinning is unavailable).
	Full bool
	// Iface pins outgoing sockets to this interface index in Full mode.
	// 0 = auto-detect a physical NIC.
	Iface int
	// Identify enables lightweight service/version fingerprinting on every open
	// port (see fingerprint.go). Adds one extra connection per open port.
	Identify bool
	// DialContext, when set, replaces direct dialing for probes AND fingerprinting.
	// Tunnel/proxy callers use it so every TCP connection to a route target exits
	// through the tunnel.
	DialContext DialFunc
}

// Open is one open endpoint discovered by the scan. When Options.Identify is set,
// Protocol/Product/Version/Banner/TLS describe the service behind it.
type Open struct {
	Host     string   `json:"host"`
	Port     int      `json:"port"`
	Protocol string   `json:"protocol,omitempty"`
	Product  string   `json:"product,omitempty"`
	Version  string   `json:"version,omitempty"`
	Banner   string   `json:"banner,omitempty"`
	TLS      *TLSInfo `json:"tls,omitempty"`
}

// Scan probes every Target×Port pair and streams open endpoints to onOpen.
//
// ctx cancellation stops new probes and unblocks workers promptly; in-flight
// dials are bounded by Options.Timeout. Returns the number of probes attempted.
// The callback may be called concurrently from multiple workers.
func Scan(ctx context.Context, opt Options, onOpen func(Open)) (attempted int, err error) {
	if len(opt.Targets) == 0 {
		return 0, fmt.Errorf("no targets")
	}
	if len(opt.Ports) == 0 {
		return 0, fmt.Errorf("no ports")
	}
	threads := opt.Threads
	if threads <= 0 {
		threads = 100
	}
	timeout := opt.Timeout
	if timeout <= 0 {
		timeout = time.Second
	}

	bypassIface := 0
	full := opt.Full
	// 走代理/隧道时不能再绑物理网卡（会绕过代理），也不做「对端回数据」的
	// TUN 验证——连接本身已经由代理终结。
	if opt.DialContext != nil {
		full = false
	} else if opt.Full || opt.Iface > 0 {
		if canPinIface() {
			bypassIface = opt.Iface
			if bypassIface == 0 {
				bypassIface = findBypassIface()
			}
		}
	}

	type job struct {
		host string
		port int
	}
	jobs := make(chan job, threads*4)
	var wg sync.WaitGroup
	for i := 0; i < threads; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range jobs {
				if ctx.Err() != nil {
					return
				}
				// 每个 job 本质上是一次 connect+close；把 ctx 取消映射成一次
				// 短超时，避免取消后还要等满 timeout。
				if conn, derr := dialTarget(ctx, j.host, j.port, bypassIface, timeout, opt.DialContext); derr == nil {
					open := false
					if bypassIface > 0 {
						_ = conn.Close()
						open = true
					} else if full {
						// 经过 TUN 时握手结果不可信：只有对端真的回数据才算 open。
						open = probeRemote(conn) == "data"
						_ = conn.Close()
					} else {
						_ = conn.Close()
						open = true
					}
					if !open {
						continue
					}
					if opt.Identify {
						onOpen(Identify(ctx, j.host, j.port, timeout, opt.DialContext))
					} else {
						onOpen(Open{Host: j.host, Port: j.port})
					}
				}
			}
		}()
	}

produce:
	for _, p := range opt.Ports {
		for _, h := range opt.Targets {
			if ctx.Err() != nil {
				break produce
			}
			select {
			case jobs <- job{host: h, port: p}:
				attempted++
			case <-ctx.Done():
				break produce
			}
		}
	}
	close(jobs)
	wg.Wait()
	return attempted, ctx.Err()
}

// ExpandTargets turns target specs (single IP / host / CIDR, comma separated)
// into concrete hosts. CIDR host addresses exclude the network and broadcast
// addresses, matching the original tool.
func ExpandTargets(spec string) ([]string, error) {
	var out []string
	for _, raw := range strings.Split(spec, ",") {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		if !strings.Contains(raw, "/") {
			out = append(out, raw)
			continue
		}
		ip, ipnet, err := net.ParseCIDR(raw)
		if err != nil {
			return nil, fmt.Errorf("invalid target %q: %w", raw, err)
		}
		var hosts []string
		for cur := ip.Mask(ipnet.Mask); ipnet.Contains(cur); inc(cur) {
			hosts = append(hosts, cur.String())
		}
		if len(hosts) > 2 {
			hosts = hosts[1 : len(hosts)-1]
		}
		out = append(out, hosts...)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no targets after parsing")
	}
	return out, nil
}

// ParsePorts parses "80,443,1000-2000" into a port list (inclusive ranges).
func ParsePorts(spec string) ([]int, error) {
	var ports []int
	for _, part := range strings.Split(spec, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if strings.Contains(part, "-") {
			ab := strings.SplitN(part, "-", 2)
			lo, e1 := strconv.Atoi(strings.TrimSpace(ab[0]))
			hi, e2 := strconv.Atoi(strings.TrimSpace(ab[1]))
			if e1 != nil || e2 != nil || lo < 1 || hi > 65535 || lo > hi {
				return nil, fmt.Errorf("invalid port range %q", part)
			}
			for p := lo; p <= hi; p++ {
				ports = append(ports, p)
			}
			continue
		}
		p, err := strconv.Atoi(part)
		if err != nil || p < 1 || p > 65535 {
			return nil, fmt.Errorf("invalid port %q", part)
		}
		ports = append(ports, p)
	}
	if len(ports) == 0 {
		return nil, fmt.Errorf("no ports after parsing")
	}
	return ports, nil
}

// ---------- 以下为原工具的核心实现（保持语义不变） ----------

func inc(ip net.IP) {
	for j := len(ip) - 1; j >= 0; j-- {
		ip[j]++
		if ip[j] > 0 {
			break
		}
	}
}

func dialTarget(ctx context.Context, host string, port int, ifIdx int, timeout time.Duration, dial DialFunc) (net.Conn, error) {
	target := net.JoinHostPort(host, strconv.Itoa(port))
	if dial != nil {
		return dial(ctx, "tcp", target)
	}
	network := "tcp"
	if ip := net.ParseIP(host); ip != nil && ip.To4() != nil {
		network = "tcp4"
	}
	if ifIdx > 0 && network == "tcp" {
		if ip, rerr := net.ResolveIPAddr("ip4", host); rerr == nil {
			network = "tcp4"
			target = net.JoinHostPort(ip.IP.String(), strconv.Itoa(port))
		} else {
			ifIdx = 0
		}
	}
	if ifIdx > 0 {
		d := &net.Dialer{
			Timeout: timeout,
			Control: func(_ string, _ string, c syscall.RawConn) error {
				var serr error
				if cerr := c.Control(func(fd uintptr) { serr = pinToIface(fd, ifIdx) }); cerr != nil {
					return cerr
				}
				return serr
			},
		}
		return d.Dial(network, target)
	}
	return net.DialTimeout(network, target, timeout)
}

func probeRemote(conn net.Conn) string {
	_ = conn.SetDeadline(time.Now().Add(confirmWait))
	_, _ = conn.Write(probePayload)
	buf := make([]byte, 1)
	for {
		n, err := conn.Read(buf)
		if n > 0 {
			return "data"
		}
		if err == nil {
			continue
		}
		if ne, ok := err.(net.Error); ok && ne.Timeout() {
			return "none"
		}
		return "reset"
	}
}

func isFakeIP(ip net.IP) bool {
	if ip == nil {
		return false
	}
	_, ipnet, _ := net.ParseCIDR(fakeIPRange)
	return ipnet.Contains(ip)
}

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

func isPrivateV4(ip net.IP) bool {
	v4 := ip.To4()
	if v4 == nil {
		return false
	}
	return v4[0] == 10 || (v4[0] == 172 && v4[1] >= 16 && v4[1] <= 31) || (v4[0] == 192 && v4[1] == 168)
}

func findBypassIface() int {
	ifaces, err := net.Interfaces()
	if err != nil {
		return 0
	}
	var candidates []int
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
		hasV4, fake := false, false
		for _, a := range addrs {
			ip, _, perr := net.ParseCIDR(a.String())
			if perr != nil || ip.To4() == nil {
				continue
			}
			hasV4 = true
			if isFakeIP(ip) {
				fake = true
			}
		}
		if hasV4 && !fake {
			candidates = append(candidates, iface.Index)
		}
	}
	if len(candidates) == 0 {
		return 0
	}
	if len(candidates) == 1 {
		return candidates[0]
	}
	for _, idx := range candidates {
		if iface, err := net.InterfaceByIndex(idx); err == nil {
			if addrs, err := iface.Addrs(); err == nil {
				for _, a := range addrs {
					ip, _, perr := net.ParseCIDR(a.String())
					if perr == nil && isPrivateV4(ip) {
						return idx
					}
				}
			}
		}
	}
	return candidates[0]
}

// pinState caches the reflect-resolved syscall machinery (Windows-only option,
// resolved at run time so this file compiles on every platform).
var pinState struct {
	probed     bool
	ok         bool
	setsockopt reflect.Value
	handleType reflect.Type
	err        string
}

func initPinning() {
	if pinState.probed {
		return
	}
	pinState.probed = true
	fn := reflect.ValueOf(syscall.SetsockoptInt)
	if fn.Kind() != reflect.Func || fn.Type().NumIn() != 4 || fn.Type().NumOut() != 1 {
		pinState.err = "unexpected syscall.SetsockoptInt signature"
		return
	}
	ht := fn.Type().In(0)
	switch ht.Kind() {
	case reflect.Uintptr, reflect.Int, reflect.Int32, reflect.Int64, reflect.Uint32, reflect.Uint64:
	default:
		pinState.err = "unsupported socket handle type " + ht.String()
		return
	}
	pinState.setsockopt = fn
	pinState.handleType = ht
	pinState.ok = true
}

func canPinIface() bool {
	initPinning()
	return pinState.ok
}

func makeHandle(fd uintptr) reflect.Value {
	h := reflect.New(pinState.handleType).Elem()
	switch h.Kind() {
	case reflect.Uintptr, reflect.Uint:
		h.SetUint(uint64(fd))
	default:
		h.SetInt(int64(fd))
	}
	return h
}

func pinToIface(fd uintptr, ifIdx int) error {
	initPinning()
	if !pinState.ok {
		return fmt.Errorf("interface pinning unavailable: %s", pinState.err)
	}
	res := pinState.setsockopt.Call([]reflect.Value{
		makeHandle(fd),
		reflect.ValueOf(int(syscall.IPPROTO_IP)),
		reflect.ValueOf(int(ipUnicastIF)),
		reflect.ValueOf(int(ifIdx << 24)),
	})
	if e, _ := res[0].Interface().(error); e != nil {
		return e
	}
	return nil
}
