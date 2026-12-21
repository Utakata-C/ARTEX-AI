package client

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"httpagent/pkg/model"

	utls "github.com/refraction-networking/utls"
	"golang.org/x/net/http2"
	"golang.org/x/net/proxy"
)

// NewTransport builds an http.RoundTripper from the given options.
// When browser mode is active (default), it uses uTLS to mimic the browser's
// TLS fingerprint. Unless --http1.1 is set, an HTTP/2-negotiated connection is
// upgraded to HTTP/2; when ALPN selects http/1.1 the same connection is handed
// to the standard HTTP/1.1 handler, so HTTP/1.1-only servers keep working.
// When --no-browser or --no-utls is set, standard Go TLS is used instead.
func NewTransport(opts model.Options) (http.RoundTripper, error) {
	// Build TLS config (shared between uTLS and standard TLS)
	tlsConfig, err := buildTLSConfig(opts)
	if err != nil {
		return nil, fmt.Errorf("TLS configuration error: %w", err)
	}

	// Parse --resolve overrides (host:port:address)
	resolveMap, err := buildResolveMap(opts.Resolve)
	if err != nil {
		return nil, err
	}

	// Determine the proxy to use (explicit flag, then environment)
	proxyURL, err := resolveProxy(opts)
	if err != nil {
		return nil, err
	}

	// Determine if uTLS should be used (skipped if user forces HTTP/1.1,
	// because the uTLS presets advertise exact browser ALPN extensions that
	// cannot be safely rewritten to http/1.1-only)
	useUTLS := !opts.NoUTLS && !opts.NoBrowser && !opts.ForceHTTP1

	if useUTLS {
		return newUTLSTransport(tlsConfig, opts, resolveMap, proxyURL)
	}

	return newStandardTransport(tlsConfig, opts, resolveMap, proxyURL)
}

// buildResolveMap parses --resolve entries of the form "host:port:address"
// into a map keyed by lowercase "host:port".
func buildResolveMap(entries []string) (map[string]string, error) {
	if len(entries) == 0 {
		return nil, nil
	}
	m := make(map[string]string, len(entries))
	for _, e := range entries {
		parts := strings.SplitN(e, ":", 3)
		if len(parts) != 3 {
			return nil, fmt.Errorf("invalid --resolve %q: expected host:port:address", e)
		}
		host, port, addr := parts[0], parts[1], parts[2]
		if host == "" || port == "" || addr == "" {
			return nil, fmt.Errorf("invalid --resolve %q: host, port and address are required", e)
		}
		m[strings.ToLower(net.JoinHostPort(host, port))] = addr
	}
	return m, nil
}

// resolveAddr applies the --resolve override. If host:port matches an entry,
// it returns (ip:port to dial, original host for SNI/Host). Otherwise it
// returns the address unchanged.
func resolveAddr(resolveMap map[string]string, addr string) (dialAddr, sniHost string) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return addr, addr
	}
	if ip, ok := resolveMap[strings.ToLower(net.JoinHostPort(host, port))]; ok {
		return net.JoinHostPort(ip, port), host
	}
	return addr, host
}

// getUTLSHelloID maps a browser name to its uTLS ClientHelloID.
//
// The *_Auto presets resolve to whatever version uTLS considers the oldest
// still-supported release (Chrome 120 at the time of writing), which does not
// match the User-Agent and Sec-CH-UA headers sent by the browser profiles in
// internal/browser — those describe Chrome 131. A TLS fingerprint that
// disagrees with the advertised version is itself a detectable signal, so the
// explicit 131 preset is used for the default profile.
func getUTLSHelloID(browserName string) utls.ClientHelloID {
	switch strings.ToLower(browserName) {
	case "firefox":
		return utls.HelloFirefox_Auto
	case "safari":
		return utls.HelloSafari_Auto
	case "edge":
		return utls.HelloEdge_Auto
	case "360":
		return utls.Hello360_Auto
	case "qq":
		return utls.HelloQQ_Auto
	default:
		return utls.HelloChrome_131
	}
}

// errALPNNotH2 reports that a server negotiated HTTP/1.1 although HTTP/2 was
// requested. It drives the ALPN-based fallback in alpnRouter.
type errALPNNotH2 struct {
	alpn string
	host string
}

func (e *errALPNNotH2) Error() string {
	return fmt.Sprintf("server %s negotiated ALPN %q; HTTP/1.1 fallback required", e.host, e.alpn)
}

// alpnRouter sends each request to an HTTP/2 or HTTP/1.1 transport according to
// the protocol the server actually negotiated.
//
// net/http cannot do this for uTLS connections: its connection upgrade checks
// require a *tls.Conn, while uTLS returns a *utls.UConn, so a connection that
// negotiated "h2" would be driven as HTTP/1.1 and the server would drop it.
// Instead, the h2 transport rejects connections that did not negotiate h2, the
// router remembers the server's choice per host and replays the request over
// HTTP/1.1. The extra rejection costs nothing because no request bytes are sent
// on the discarded connection.
type alpnRouter struct {
	h2 *http2.Transport
	h1 *http.Transport

	mu   sync.RWMutex
	pref map[string]bool // host → true when the server speaks HTTP/2
}

func (r *alpnRouter) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL.Scheme != "https" {
		return r.h1.RoundTrip(req)
	}

	host := req.URL.Host
	r.mu.RLock()
	prefersH2, known := r.pref[host]
	r.mu.RUnlock()
	if known && !prefersH2 {
		return r.h1.RoundTrip(req)
	}

	resp, err := r.h2.RoundTrip(req)
	if err == nil {
		r.remember(host, true)
		return resp, nil
	}
	var alpnErr *errALPNNotH2
	if errors.As(err, &alpnErr) {
		r.remember(host, false)
		return r.h1.RoundTrip(req)
	}
	return nil, err
}

func (r *alpnRouter) remember(host string, h2 bool) {
	r.mu.Lock()
	r.pref[host] = h2
	r.mu.Unlock()
}

// CloseIdleConnections implements the optional interface net/http honours.
func (r *alpnRouter) CloseIdleConnections() {
	r.h2.CloseIdleConnections()
	r.h1.CloseIdleConnections()
}

// newUTLSTransport builds a transport that mimics a browser's TLS fingerprint
// while still speaking both HTTP/2 and HTTP/1.1, depending on what the server
// negotiates. The uTLS ClientHello always advertises "h2, http/1.1" exactly
// like the emulated browser, so the fingerprint does not change when a server
// turns out to be HTTP/1.1-only.
func newUTLSTransport(tlsConfig *tls.Config, opts model.Options, resolveMap map[string]string, proxyURL *url.URL) (http.RoundTripper, error) {
	helloID := getUTLSHelloID(opts.Browser)
	connectTimeout := dialTimeout(opts)

	dialer := newDialer(opts, proxyURL)

	// Dial the transport layer: proxy (HTTP CONNECT / SOCKS5) or direct.
	dialRaw := func(ctx context.Context, network, addr string) (net.Conn, error) {
		dialAddr, _ := resolveAddr(resolveMap, addr)
		return dialThroughProxy(ctx, dialer, proxyURL, dialAddr, addr)
	}

	// uTLS handshake over an established connection, returning the negotiated
	// ALPN protocol alongside the connection. httptrace hooks are fired here
	// because net/http only emits them for its own TLS dialer, and both
	// transports below hand TLS to uTLS instead.
	utlsHandshake := func(ctx context.Context, rawConn net.Conn, sniHost string) (net.Conn, string, error) {
		deadline := connectTimeout
		if deadline <= 0 {
			deadline = 30 * time.Second
		}
		rawConn.SetDeadline(time.Now().Add(deadline))

		utlsConfig := &utls.Config{
			InsecureSkipVerify: tlsConfig.InsecureSkipVerify,
			ServerName:         tlsConfig.ServerName,
			RootCAs:            tlsConfig.RootCAs,
			Certificates:       buildUTLSCertificates(tlsConfig),
			MinVersion:         tlsConfig.MinVersion,
			MaxVersion:         tlsConfig.MaxVersion,
		}
		if utlsConfig.ServerName == "" {
			utlsConfig.ServerName = sniHost
		}

		trace := httptrace.ContextClientTrace(ctx)
		if trace != nil && trace.TLSHandshakeStart != nil {
			trace.TLSHandshakeStart()
		}

		uc := utls.UClient(rawConn, utlsConfig, helloID)
		if err := uc.HandshakeContext(ctx); err != nil {
			if trace != nil && trace.TLSHandshakeDone != nil {
				trace.TLSHandshakeDone(tls.ConnectionState{}, err)
			}
			uc.Close()
			return nil, "", fmt.Errorf("uTLS handshake failed: %w", err)
		}
		uc.SetDeadline(time.Time{}) // Clear deadline after handshake

		if trace != nil && trace.TLSHandshakeDone != nil {
			trace.TLSHandshakeDone(tls.ConnectionState{
				Version:            uc.ConnectionState().Version,
				CipherSuite:        uc.ConnectionState().CipherSuite,
				ServerName:         uc.ConnectionState().ServerName,
				NegotiatedProtocol: uc.ConnectionState().NegotiatedProtocol,
			}, nil)
		}
		return uc, uc.ConnectionState().NegotiatedProtocol, nil
	}

	// h2 transport: HTTP/2 only. Connections that negotiated HTTP/1.1 are
	// rejected with errALPNNotH2 so alpnRouter can fall back.
	h2Transport := &http2.Transport{
		ReadIdleTimeout: 30 * time.Second,
		PingTimeout:     15 * time.Second,
		DialTLSContext: func(ctx context.Context, network, addr string, cfg *tls.Config) (net.Conn, error) {
			_, sniHost := resolveAddr(resolveMap, addr)
			rawConn, err := dialRaw(ctx, network, addr)
			if err != nil {
				return nil, err
			}
			conn, alpn, err := utlsHandshake(ctx, rawConn, sniHost)
			if err != nil {
				rawConn.Close()
				return nil, err
			}
			if alpn != "h2" {
				conn.Close()
				return nil, &errALPNNotH2{alpn: alpn, host: addr}
			}
			return conn, nil
		},
	}

	// h1 transport: HTTP/1.1 over a browser-fingerprinted uTLS connection,
	// plus cleartext http:// traffic.
	h1Transport := &http.Transport{
		DialContext:           dialRaw,
		DisableCompression:    false,
		MaxIdleConns:          10,
		IdleConnTimeout:       90 * time.Second,
		ResponseHeaderTimeout: 30 * time.Second,
	}
	h1Transport.DialTLSContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		_, sniHost := resolveAddr(resolveMap, addr)
		rawConn, err := dialRaw(ctx, network, addr)
		if err != nil {
			return nil, err
		}
		conn, _, err := utlsHandshake(ctx, rawConn, sniHost)
		if err != nil {
			rawConn.Close()
			return nil, err
		}
		return conn, nil
	}

	// --http2=false: speak HTTP/1.1 only, but keep the browser TLS fingerprint.
	if !opts.ForceHTTP2 {
		return h1Transport, nil
	}

	return &alpnRouter{h2: h2Transport, h1: h1Transport, pref: make(map[string]bool)}, nil
}

// buildUTLSCertificates converts tls.Certificate values into uTLS certificates.
// Both the parsed Leaf and the raw signing key are carried over, which mTLS
// handshakes need to sign the CertificateVerify message.
func buildUTLSCertificates(cfg *tls.Config) []utls.Certificate {
	if len(cfg.Certificates) == 0 {
		return nil
	}
	out := make([]utls.Certificate, len(cfg.Certificates))
	for i, cert := range cfg.Certificates {
		out[i] = utls.Certificate{
			Certificate: cert.Certificate,
			PrivateKey:  cert.PrivateKey,
			Leaf:        cert.Leaf,
		}
	}
	return out
}

// dialTimeout returns the effective TCP connect timeout.
func dialTimeout(opts model.Options) time.Duration {
	if opts.ConnectTimeout > 0 {
		return opts.ConnectTimeout
	}
	return 30 * time.Second
}

// resolveProxy determines which proxy to use: the explicit --proxy flag, then
// the usual *_PROXY environment variables. socks5:// and socks5h:// select a
// SOCKS5 proxy; http:// and https:// select an HTTP CONNECT/forward proxy.
func resolveProxy(opts model.Options) (*url.URL, error) {
	// "direct" 是显式的「不走任何代理」——嵌入方（如 ARTEX 的 http_request 工具）
	// 需要它：进程环境里可能残留 HTTP_PROXY，而请求必须直连才能保住 uTLS 指纹。
	if opts.Proxy == "direct" {
		return nil, nil
	}
	if opts.Proxy != "" {
		u, err := url.Parse(opts.Proxy)
		if err != nil {
			return nil, fmt.Errorf("invalid proxy URL: %w", err)
		}
		return u, nil
	}

	req, _ := http.NewRequest("GET", "https://example.com", nil)
	envProxy, err := http.ProxyFromEnvironment(req)
	if err != nil || envProxy == nil {
		return nil, nil
	}
	switch envProxy.Scheme {
	case "http", "https", "socks5", "socks5h":
		return envProxy, nil
	}
	return nil, nil
}

// isSOCKSProxy reports whether the proxy URL selects a SOCKS5 dialer.
func isSOCKSProxy(u *url.URL) bool {
	return u != nil && (u.Scheme == "socks5" || u.Scheme == "socks5h")
}

// dialThroughProxy establishes a TCP connection to addr, tunnelling through the
// configured proxy when one is set. targetAddr is passed to the proxy for
// routing (after any --resolve substitution), while originalAddr keeps the
// hostname used for the tunnel destination.
func dialThroughProxy(ctx context.Context, dialer *net.Dialer, proxyURL *url.URL,
	targetAddr, originalAddr string) (net.Conn, error) {

	if proxyURL == nil {
		return dialer.DialContext(ctx, "tcp", targetAddr)
	}

	if isSOCKSProxy(proxyURL) {
		return dialSOCKS5(ctx, dialer, proxyURL, targetAddr)
	}

	return dialProxyTunnel(ctx, dialer, proxyURL, targetAddr)
}

// dialSOCKS5 establishes a connection through a SOCKS5 proxy using x/net/proxy.
func dialSOCKS5(ctx context.Context, dialer *net.Dialer, proxyURL *url.URL, targetAddr string) (net.Conn, error) {
	var auth *proxy.Auth
	if proxyURL.User != nil {
		auth = &proxy.Auth{User: proxyURL.User.Username()}
		auth.Password, _ = proxyURL.User.Password()
	}

	forward, err := proxy.SOCKS5("tcp", proxyURL.Host, auth, dialer)
	if err != nil {
		return nil, fmt.Errorf("SOCKS5 proxy configuration failed: %w", err)
	}

	// Prefer the context-aware path so the request deadline is honoured.
	if cd, ok := forward.(proxy.ContextDialer); ok {
		conn, err := cd.DialContext(ctx, "tcp", targetAddr)
		if err != nil {
			return nil, fmt.Errorf("SOCKS5 dial failed: %w", err)
		}
		return conn, nil
	}

	type result struct {
		conn net.Conn
		err  error
	}
	ch := make(chan result, 1)
	go func() {
		conn, err := forward.Dial("tcp", targetAddr)
		ch <- result{conn, err}
	}()
	select {
	case <-ctx.Done():
		return nil, fmt.Errorf("SOCKS5 dial failed: %w", ctx.Err())
	case r := <-ch:
		if r.err != nil {
			return nil, fmt.Errorf("SOCKS5 dial failed: %w", r.err)
		}
		return r.conn, nil
	}
}

// dialProxyTunnel establishes an HTTP CONNECT tunnel through a proxy to the target.
// Proxy credentials are sent only in the CONNECT request, never inside the
// tunnel, and the CONNECT response is read with a bounded parser so that any
// bytes already buffered after the headers are not lost.
func dialProxyTunnel(ctx context.Context, dialer *net.Dialer, proxyURL *url.URL, targetAddr string) (net.Conn, error) {
	proxyAddr := proxyURL.Host
	if proxyURL.Port() == "" {
		proxyAddr = net.JoinHostPort(proxyAddr, "80")
	}

	conn, err := dialer.DialContext(ctx, "tcp", proxyAddr)
	if err != nil {
		return nil, fmt.Errorf("proxy dial failed: %w", err)
	}

	// Extract host without port for the Host header
	host, _, err := net.SplitHostPort(targetAddr)
	if err != nil {
		host = targetAddr
	}

	// Build CONNECT request with optional Proxy-Authorization
	connectReq := fmt.Sprintf("CONNECT %s HTTP/1.1\r\nHost: %s\r\n", targetAddr, host)
	if proxyURL.User != nil {
		password, _ := proxyURL.User.Password()
		auth := base64Encode(proxyURL.User.Username() + ":" + password)
		connectReq += fmt.Sprintf("Proxy-Authorization: Basic %s\r\n", auth)
	}
	connectReq += "Proxy-Connection: Keep-Alive\r\n\r\n"

	if _, err := conn.Write([]byte(connectReq)); err != nil {
		conn.Close()
		return nil, fmt.Errorf("proxy CONNECT write failed: %w", err)
	}

	// Read the CONNECT response head, then keep any buffered bytes for the tunnel.
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: "CONNECT"})
	if err != nil {
		conn.Close()
		return nil, fmt.Errorf("proxy CONNECT read failed: %w", err)
	}
	if resp.StatusCode != 200 {
		conn.Close()
		return nil, fmt.Errorf("proxy CONNECT failed: %s", resp.Status)
	}

	if br.Buffered() > 0 {
		buffered, _ := br.Peek(br.Buffered())
		return &bufferedConn{Conn: conn, buf: append([]byte(nil), buffered...)}, nil
	}
	return conn, nil
}

// bufferedConn replays bytes that were read ahead of the tunnel payload.
type bufferedConn struct {
	net.Conn
	buf []byte
}

func (c *bufferedConn) Read(p []byte) (int, error) {
	if len(c.buf) > 0 {
		n := copy(p, c.buf)
		c.buf = c.buf[n:]
		return n, nil
	}
	return c.Conn.Read(p)
}

// base64Encode encodes a string as base64.
func base64Encode(s string) string {
	return base64.StdEncoding.EncodeToString([]byte(s))
}

// newStandardTransport creates a standard Go TLS transport with optional HTTP/2.
func newStandardTransport(tlsConfig *tls.Config, opts model.Options, resolveMap map[string]string, proxyURL *url.URL) (http.RoundTripper, error) {
	transport := &http.Transport{
		DisableCompression:    false,
		MaxIdleConns:          10,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 30 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
		TLSClientConfig:       tlsConfig,
	}

	// Configure dial timeout + --resolve override. SOCKS5 proxies are dialled
	// through the transport's DialContext (not http.Proxy) because http.Transport
	// cannot speak SOCKS5 itself.
	dialer := newDialer(opts, proxyURL)
	socksURL := proxyURL
	if !isSOCKSProxy(socksURL) {
		socksURL = nil
	}
	var httpProxyURL *url.URL
	if socksURL == nil {
		httpProxyURL = proxyURL
	}

	transport.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		dialAddr, _ := resolveAddr(resolveMap, addr)
		if socksURL != nil {
			return dialSOCKS5(ctx, dialer, socksURL, dialAddr)
		}
		return dialer.DialContext(ctx, network, dialAddr)
	}

	// Configure HTTP proxy
	if httpProxyURL != nil {
		transport.Proxy = http.ProxyURL(httpProxyURL)
	} else if opts.Proxy == "" {
		transport.Proxy = http.ProxyFromEnvironment
	}

	// Configure HTTP/2
	if opts.ForceHTTP1 || !opts.ForceHTTP2 {
		// Disable HTTP/2 entirely (--http1.1, or --http2=false)
		transport.TLSNextProto = make(map[string]func(authority string, c *tls.Conn) http.RoundTripper)
		transport.ForceAttemptHTTP2 = false
	} else {
		transport.ForceAttemptHTTP2 = true
		http2Transport, err := http2.ConfigureTransports(transport)
		if err != nil {
			return nil, fmt.Errorf("HTTP/2 transport configuration failed: %w", err)
		}
		http2Transport.AllowHTTP = true
		http2Transport.ReadIdleTimeout = 30 * time.Second
		http2Transport.PingTimeout = 15 * time.Second
	}

	return transport, nil
}

// buildTLSConfig creates a tls.Config from the options.
func buildTLSConfig(opts model.Options) (*tls.Config, error) {
	tlsConfig := &tls.Config{
		MinVersion: tls.VersionTLS12,
	}

	if opts.Insecure {
		tlsConfig.InsecureSkipVerify = true
	}

	if opts.CACert != "" {
		caCert, err := os.ReadFile(opts.CACert)
		if err != nil {
			return nil, fmt.Errorf("failed to read CA certificate: %w", err)
		}
		caCertPool := x509.NewCertPool()
		if !caCertPool.AppendCertsFromPEM(caCert) {
			return nil, fmt.Errorf("failed to parse CA certificate")
		}
		tlsConfig.RootCAs = caCertPool
	}

	if opts.Cert != "" {
		if opts.Key == "" {
			return nil, fmt.Errorf("--cert requires --key")
		}
		cert, err := tls.LoadX509KeyPair(opts.Cert, opts.Key)
		if err != nil {
			return nil, fmt.Errorf("failed to load client certificate: %w", err)
		}
		tlsConfig.Certificates = []tls.Certificate{cert}
	} else if opts.Key != "" {
		return nil, fmt.Errorf("--key requires --cert")
	}

	return tlsConfig, nil
}
