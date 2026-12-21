package scan

// 轻量服务识别(指纹) —— 纯标准库,不依赖 nmap。
//
// 为什么自己做而不是 shell 出去跑 nmap:本项目的工具是内嵌库,引入外部二进制会
// 带来分发/缺失依赖的问题(之前 chisel 就踩过)。这里覆盖渗透里最常见的服务,足够
// 让模型不用为了「这个端口跑的是什么」再写一遍脚本:
//
//   - TLS:证书 Subject/Issuer/SAN、TLS 版本与套件、ALPN
//   - HTTP/HTTPS:Server 头、状态码、页面标题
//   - 服务端先发 banner:SSH / FTP / SMTP / POP3 / IMAP / MySQL
//   - 需要主动探针:Redis(INFO)、Memcached(version)
//
// 不做的是漏洞级版本比对(那是 CVE 库的事),只给「协议 + 产品 + 版本」这三个模型
// 能直接用来决策的字段。

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// TLSInfo 是一次 TLS 握手中对渗透有用的信息。
type TLSInfo struct {
	Version string   `json:"version,omitempty"`
	Cipher  string   `json:"cipher,omitempty"`
	Subject string   `json:"subject,omitempty"`
	Issuer  string   `json:"issuer,omitempty"`
	DNS     []string `json:"dns,omitempty"`
	Expiry  string   `json:"expiry,omitempty"`
	ALPN    string   `json:"alpn,omitempty"`
}

// commonTLSPorts 是几乎总说 TLS 的端口。命中它们时先做 TLS,避免先发明文探针
// 把握手搞乱、平白多等一轮超时。
var commonTLSPorts = map[int]bool{
	443: true, 465: true, 636: true, 993: true, 995: true, 5986: true, 8443: true, 9443: true,
}

// Identify 对一个已确认开放的端口做服务识别。失败时返回只带 Host/Port 的结果
// (端口是开的,只是没认出服务)——调用方据此仍能报告开放端口。
func Identify(ctx context.Context, host string, port int, timeout time.Duration, dial DialFunc) Open {
	o := Open{Host: host, Port: port}
	if timeout <= 0 {
		timeout = time.Second
	}
	if ctx.Err() != nil {
		return o
	}
	if commonTLSPorts[port] {
		if ti, server, isHTTP := tlsProbe(ctx, host, port, timeout, dial); ti != nil {
			o.TLS = ti
			o.Protocol = "tls"
			if isHTTP {
				o.Protocol = "https"
				o.Product, o.Version = serverProduct(server)
			}
			return o
		}
	}
	identifyPlain(ctx, host, port, timeout, &o, dial)
	if o.Protocol == "" {
		// 明文无响应:可能是 TLS。证书/ALPN 是这类端口唯一能拿到的证据。
		if ti, server, isHTTP := tlsProbe(ctx, host, port, timeout, dial); ti != nil {
			o.TLS = ti
			o.Protocol = "tls"
			if isHTTP {
				o.Protocol = "https"
				o.Product, o.Version = serverProduct(server)
			}
		}
	}
	return o
}

// serverProduct 把 Server 头值拆成产品/版本;拆不出来就整串当产品。
func serverProduct(server string) (product, version string) {
	if strings.TrimSpace(server) == "" {
		return "", ""
	}
	if p, v := splitProductVersion(server); p != "" {
		return p, v
	}
	return server, ""
}

func dialFor(ctx context.Context, host string, port int, timeout time.Duration, dial DialFunc) (net.Conn, error) {
	if dial != nil {
		return dial(ctx, "tcp", net.JoinHostPort(host, strconv.Itoa(port)))
	}
	return net.DialTimeout("tcp", net.JoinHostPort(host, strconv.Itoa(port)), timeout)
}

// identifyPlain 先被动读 banner(服务端先说话),没有就走主动探针。
func identifyPlain(ctx context.Context, host string, port int, timeout time.Duration, o *Open, dial DialFunc) {
	conn, err := dialFor(ctx, host, port, timeout, dial)
	if err != nil {
		return
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))
	passive := make([]byte, 1024)
	n, _ := conn.Read(passive)
	if n > 0 {
		if proto, product, version := classifyBanner(passive[:n]); proto != "" {
			o.Protocol, o.Product, o.Version = proto, product, version
			o.Banner = firstLine(passive[:n])
			return
		}
		// 有数据但认不出:仍把 banner 留给模型判断。
		o.Banner = firstLine(passive[:n])
	}
	// 主动探针,顺序按命中率:HTTP > Redis > Memcached。
	if server, title, ok := probeHTTP(conn, host); ok {
		o.Protocol = "http"
		o.Product, o.Version = serverProduct(server)
		if title != "" && o.Banner == "" {
			o.Banner = "title: " + title
		}
		return
	}
	if ver, ok := probeRedis(conn); ok {
		o.Protocol, o.Product, o.Version = "redis", "redis", ver
		return
	}
	if ver, ok := probeMemcached(conn); ok {
		o.Protocol, o.Product, o.Version = "memcached", "memcached", ver
		return
	}
	if o.Protocol == "" && o.Banner != "" {
		o.Protocol = "unknown"
	}
}

var (
	reSSH   = regexp.MustCompile(`^SSH-([0-9.]+)-(\S+)`)
	reHTTP  = regexp.MustCompile(`(?i)^HTTP/\d(?:\.\d)?\s+(\d{3})`)
	reTitle = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)
	reRedis = regexp.MustCompile(`(?m)^redis_version:([^\r\n]+)`)
)

// classifyBanner 识别服务端主动发送的 banner。
func classifyBanner(b []byte) (protocol, product, version string) {
	s := string(b)
	switch {
	case strings.HasPrefix(s, "SSH-"):
		if m := reSSH.FindStringSubmatch(firstLine(b)); m != nil {
			prod, ver := splitProductVersion(m[2])
			return "ssh", prod, firstNonEmpty(ver, m[1])
		}
		return "ssh", "", ""
	case strings.HasPrefix(s, "220"):
		line := firstLine(b)
		low := strings.ToLower(line)
		switch {
		case strings.Contains(low, "ftp"):
			prod, ver := splitProductVersion(line)
			return "ftp", prod, ver
		case strings.Contains(low, "smtp") || strings.Contains(low, "esmtp"):
			prod, ver := splitProductVersion(line)
			return "smtp", prod, ver
		}
		return "ftp/smtp", "", ""
	case strings.HasPrefix(s, "+OK"):
		return "pop3", "", ""
	case strings.HasPrefix(s, "* OK"):
		return "imap", "", ""
	}
	// MySQL: 4 字节长度 + 1 字节序号,之后是协议版本(0x0a)+ 服务端版本串。
	if len(b) > 6 && b[0] != 0 && b[4] == 0x0a {
		end := 5
		for end < len(b) && b[end] != 0 {
			end++
		}
		if end > 5 {
			v := string(b[5:end])
			prod, ver := splitProductVersion(v)
			return "mysql", firstNonEmpty(prod, "mysql"), ver
		}
	}
	return "", "", ""
}

// probeHTTP 发一个 HEAD 请求,取状态行与 Server 头。
func probeHTTP(conn net.Conn, host string) (server, title string, ok bool) {
	_ = conn.SetDeadline(time.Now().Add(800 * time.Millisecond))
	req := "HEAD / HTTP/1.0\r\nHost: " + host + "\r\nUser-Agent: Mozilla/5.0\r\nConnection: close\r\n\r\n"
	if _, err := conn.Write([]byte(req)); err != nil {
		return "", "", false
	}
	data, _ := io.ReadAll(io.LimitReader(conn, 8<<10))
	if !reHTTP.Match(data) {
		return "", "", false
	}
	// TLS 服务收到明文请求时会回一条 400("Client sent an HTTP request to an
	// HTTPS server" / "plain HTTP request was sent to HTTPS port")。这是**不是**
	// HTTP 服务的证据,必须让调用方继续尝试 TLS 握手,否则 https 会被误标成 http。
	low := strings.ToLower(string(data))
	if strings.Contains(low, "to an https server") || strings.Contains(low, "plain http request was sent to https") {
		return "", "", false
	}
	// 从响应头里取 Server。
	for _, line := range strings.Split(string(data), "\n") {
		if i := strings.IndexByte(line, ':'); i > 0 && strings.EqualFold(strings.TrimSpace(line[:i]), "Server") {
			server = strings.TrimSpace(line[i+1:])
			break
		}
	}
	if m := reTitle.FindSubmatch(data); m != nil {
		title = strings.TrimSpace(string(m[1]))
	}
	return server, title, true
}

func probeRedis(conn net.Conn) (version string, ok bool) {
	_ = conn.SetDeadline(time.Now().Add(800 * time.Millisecond))
	if _, err := conn.Write([]byte("PING\r\n")); err != nil {
		return "", false
	}
	buf := make([]byte, 64)
	n, _ := conn.Read(buf)
	if n <= 0 || !strings.HasPrefix(string(buf[:n]), "+PONG") {
		return "", false
	}
	_ = conn.SetDeadline(time.Now().Add(1500 * time.Millisecond))
	if _, err := conn.Write([]byte("INFO server\r\n")); err != nil {
		return "", true
	}
	info, _ := io.ReadAll(io.LimitReader(conn, 32<<10))
	if m := reRedis.FindSubmatch(info); m != nil {
		return strings.TrimSpace(string(m[1])), true
	}
	return "", true
}

func probeMemcached(conn net.Conn) (version string, ok bool) {
	_ = conn.SetDeadline(time.Now().Add(1500 * time.Millisecond))
	if _, err := conn.Write([]byte("version\r\n")); err != nil {
		return "", false
	}
	buf := make([]byte, 128)
	n, _ := conn.Read(buf)
	line := strings.TrimSpace(string(buf[:maxInt(n, 0)]))
	if strings.HasPrefix(line, "VERSION ") {
		return strings.TrimSpace(strings.TrimPrefix(line, "VERSION ")), true
	}
	return "", false
}

// tlsProbe 做一次握手并取证书信息。isHTTP 表示 ALPN 协商到 h2/h1 或取到了
// Server 头——据此把协议标成 https 而不是泛化的 tls。
func tlsProbe(ctx context.Context, host string, port int, timeout time.Duration, dial DialFunc) (*TLSInfo, string, bool) {
	raw, err := dialFor(ctx, host, port, timeout, dial)
	if err != nil {
		return nil, "", false
	}
	defer raw.Close()
	cfg := &tls.Config{
		InsecureSkipVerify: true, // 渗透目标常见自签名/过期证书,指纹识别不需要校验
		NextProtos:         []string{"h2", "http/1.1"},
	}
	if net.ParseIP(host) == nil {
		cfg.ServerName = host
	}
	tc := tls.Client(raw, cfg)
	_ = tc.SetDeadline(time.Now().Add(timeout * 2))
	if err := tc.HandshakeContext(ctx); err != nil {
		return nil, "", false
	}
	st := tc.ConnectionState()
	ti := &TLSInfo{
		Version: tls.VersionName(st.Version),
		Cipher:  tls.CipherSuiteName(st.CipherSuite),
		ALPN:    st.NegotiatedProtocol,
	}
	if len(st.PeerCertificates) > 0 {
		c := st.PeerCertificates[0]
		ti.Subject = c.Subject.String()
		ti.Issuer = c.Issuer.String()
		ti.DNS = c.DNSNames
		ti.Expiry = c.NotAfter.Format("2006-01-02")
	}
	isHTTP := st.NegotiatedProtocol == "h2" || st.NegotiatedProtocol == "http/1.1"
	server := ""
	if st.NegotiatedProtocol == "http/1.1" || st.NegotiatedProtocol == "" {
		if s, _, ok := probeHTTP(tc, host); ok {
			server = s
			isHTTP = true
		}
	}
	return ti, server, isHTTP
}

// splitProductVersion 从 banner 文本里粗略切出「产品 + 版本」。
//
// 例:SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13 → (OpenSSH, 9.6p1);
// 220 ProFTPD 1.3.5e Server → (ProFTPD, 1.3.5e); nginx/1.24.0 → (nginx, 1.24.0).
func splitProductVersion(s string) (product, version string) {
	s = strings.TrimSpace(s)
	// nginx/1.24.0 形态
	if i := strings.IndexByte(s, '/'); i > 0 && i+1 < len(s) {
		p := s[:i]
		v := s[i+1:]
		if j := strings.IndexAny(v, " \t("); j > 0 {
			v = v[:j]
		}
		if isLikelyVersion(v) {
			return strings.TrimSpace(p), strings.TrimSpace(v)
		}
	}
	fields := strings.Fields(s)
	for i, f := range fields {
		f = strings.Trim(f, "(),;")
		if strings.Contains(f, "_") {
			parts := strings.SplitN(f, "_", 2)
			if plausibleVersion(parts[1]) {
				return parts[0], parts[1]
			}
		}
		if plausibleVersion(f) {
			prod := f
			if i > 0 {
				prod = fields[i-1]
			}
			return strings.Trim(prod, "(),;"), f
		}
	}
	return "", ""
}

// plausibleVersion 要求版本串至少含一个点、横线或字母。纯数字(220、8080)更容易是
// 协议状态码或端口号,当版本会让整个 banner 解析错位——例如 FTP 的
// "220 ProFTPD 1.3.5e Server" 曾被解析成 product/version = 220/220。
func plausibleVersion(s string) bool {
	if !isLikelyVersion(s) {
		return false
	}
	return strings.ContainsAny(s, ".-_") ||
		strings.ContainsFunc(s, func(r rune) bool { return (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') })
}

func isLikelyVersion(s string) bool {
	if s == "" {
		return false
	}
	digits := 0
	for _, r := range s {
		switch {
		case r >= '0' && r <= '9':
			digits++
		case r == '.' || r == '-' || r == '_' || r == 'p' || r == 'v' || (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z'):
		default:
			return false
		}
	}
	return digits > 0
}

func firstLine(b []byte) string {
	s := string(b)
	if i := strings.IndexAny(s, "\r\n"); i >= 0 {
		s = s[:i]
	}
	if len(s) > 200 {
		s = s[:200]
	}
	return strings.TrimSpace(s)
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}
