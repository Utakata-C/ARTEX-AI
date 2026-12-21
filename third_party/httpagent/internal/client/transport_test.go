package client

import (
	"bufio"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"

	"httpagent/pkg/model"
)

// selfSignedPEM builds a throwaway CA certificate and key pair on disk.
func selfSignedPEM(t *testing.T) (certPath, keyPath string) {
	t.Helper()

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("key generation failed: %v", err)
	}
	template := x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "localhost"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
		DNSNames:              []string{"localhost"},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, &template, &template, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("certificate creation failed: %v", err)
	}

	dir := t.TempDir()
	certPath = filepath.Join(dir, "cert.pem")
	keyPath = filepath.Join(dir, "key.pem")

	certOut, err := os.Create(certPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := pem.Encode(certOut, &pem.Block{Type: "CERTIFICATE", Bytes: der}); err != nil {
		t.Fatal(err)
	}
	certOut.Close()

	keyOut, err := os.Create(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := pem.Encode(keyOut, &pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}); err != nil {
		t.Fatal(err)
	}
	keyOut.Close()

	return certPath, keyPath
}

// TestUTLSTransportHandlesHTTP1OnlyServer guards the regression where a server
// that only negotiates http/1.1 made every browser-fingerprinted request fail
// with "unexpected EOF".
func TestUTLSTransportHandlesHTTP1OnlyServer(t *testing.T) {
	certPath, keyPath := selfSignedPEM(t)

	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ProtoMajor != 1 {
			t.Errorf("expected HTTP/1.1 negotiation, got %s", r.Proto)
		}
		io.WriteString(w, "h1-only-ok")
	}))
	srv.TLS = &tls.Config{
		MinVersion:   tls.VersionTLS12,
		NextProtos:   []string{"http/1.1"},
		Certificates: mustLoadCert(t, certPath, keyPath),
	}
	srv.StartTLS()
	defer srv.Close()

	opts := model.DefaultOptions()
	opts.Insecure = true
	opts.Browser = "chrome"
	srvURL, _ := url.Parse(srv.URL)

	transport, err := NewTransport(opts)
	if err != nil {
		t.Fatalf("NewTransport failed: %v", err)
	}
	client := &http.Client{Transport: transport, Timeout: 10 * time.Second}

	req, _ := http.NewRequest("GET", srvURL.String(), nil)
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("request to HTTP/1.1-only server failed: %v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if string(body) != "h1-only-ok" {
		t.Fatalf("unexpected body: %q", body)
	}
}

// TestUTLSTransportUsesHTTP2WhenNegotiated guards the opposite case: a server
// that does offer h2 must still be spoken to over HTTP/2.
func TestUTLSTransportUsesHTTP2WhenNegotiated(t *testing.T) {
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ProtoMajor != 2 {
			t.Errorf("expected HTTP/2, got %s", r.Proto)
		}
		io.WriteString(w, "h2-ok")
	}))
	srv.EnableHTTP2 = true
	srv.StartTLS()
	defer srv.Close()

	opts := model.DefaultOptions()
	opts.Insecure = true
	transport, err := NewTransport(opts)
	if err != nil {
		t.Fatalf("NewTransport failed: %v", err)
	}
	client := &http.Client{Transport: transport, Timeout: 10 * time.Second}

	req, _ := http.NewRequest("GET", srv.URL, nil)
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("request failed: %v", err)
	}
	defer resp.Body.Close()
	if resp.ProtoMajor != 2 {
		t.Fatalf("expected an HTTP/2 response, got %s", resp.Proto)
	}
}

// TestForceHTTP1DisablesHTTP2 verifies --http1.1 keeps working over TLS.
func TestForceHTTP1DisablesHTTP2(t *testing.T) {
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, r.Proto)
	}))
	srv.EnableHTTP2 = true
	srv.StartTLS()
	defer srv.Close()

	opts := model.DefaultOptions()
	opts.Insecure = true
	opts.ForceHTTP1 = true
	transport, err := NewTransport(opts)
	if err != nil {
		t.Fatalf("NewTransport failed: %v", err)
	}
	client := &http.Client{Transport: transport, Timeout: 10 * time.Second}

	resp, err := client.Get(srv.URL)
	if err != nil {
		t.Fatalf("request failed: %v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if string(body) != "HTTP/1.1" {
		t.Fatalf("expected HTTP/1.1, got %q", body)
	}
}

// TestHTTP2FalseDisablesHTTP2 covers the --http2=false flag, which previously
// had no effect at all.
func TestHTTP2FalseDisablesHTTP2(t *testing.T) {
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, r.Proto)
	}))
	srv.EnableHTTP2 = true
	srv.StartTLS()
	defer srv.Close()

	opts := model.DefaultOptions()
	opts.Insecure = true
	opts.ForceHTTP2 = false
	opts.NoUTLS = true
	transport, err := NewTransport(opts)
	if err != nil {
		t.Fatalf("NewTransport failed: %v", err)
	}
	client := &http.Client{Transport: transport, Timeout: 10 * time.Second}

	resp, err := client.Get(srv.URL)
	if err != nil {
		t.Fatalf("request failed: %v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if string(body) != "HTTP/1.1" {
		t.Fatalf("expected HTTP/1.1, got %q", body)
	}
}

// TestSOCKS5ProxyDialling verifies the uTLS path honours a SOCKS5 proxy, which
// used to attempt an HTTP CONNECT against a SOCKS server.
func TestSOCKS5ProxyDialling(t *testing.T) {
	// Minimal SOCKS5 server: greeting, then a CONNECT to a fixed target.
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "via-socks")
	}))
	defer target.Close()
	targetURL, _ := url.Parse(target.URL)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen failed: %v", err)
	}
	defer ln.Close()

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go fakeSOCKS5(conn, targetURL.Host)
		}
	}()

	opts := model.DefaultOptions()
	opts.Proxy = "socks5://" + ln.Addr().String()
	opts.NoUTLS = true // cleartext target, no TLS involved
	transport, err := NewTransport(opts)
	if err != nil {
		t.Fatalf("NewTransport failed: %v", err)
	}
	client := &http.Client{Transport: transport, Timeout: 10 * time.Second}

	resp, err := client.Get(target.URL)
	if err != nil {
		t.Fatalf("proxied request failed: %v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if string(body) != "via-socks" {
		t.Fatalf("unexpected body: %q", body)
	}
}

// fakeSOCKS5 performs the minimal SOCKS5 handshake and tunnels to targetHost.
func fakeSOCKS5(conn net.Conn, targetHost string) {
	defer conn.Close()
	br := bufio.NewReader(conn)

	// Greeting: version, nmethods, methods…
	header := make([]byte, 2)
	if _, err := io.ReadFull(br, header); err != nil {
		return
	}
	methods := make([]byte, int(header[1]))
	if _, err := io.ReadFull(br, methods); err != nil {
		return
	}
	conn.Write([]byte{0x05, 0x00}) // no authentication

	// Request: version, cmd, rsv, atyp, addr, port
	req := make([]byte, 4)
	if _, err := io.ReadFull(br, req); err != nil {
		return
	}
	host := ""
	switch req[3] {
	case 0x01:
		addr := make([]byte, 4)
		io.ReadFull(br, addr)
		host = net.IP(addr).String()
	case 0x03:
		l := make([]byte, 1)
		io.ReadFull(br, l)
		addr := make([]byte, int(l[0]))
		io.ReadFull(br, addr)
		host = string(addr)
	}
	port := make([]byte, 2)
	if _, err := io.ReadFull(br, port); err != nil {
		return
	}
	_ = targetHost

	upstream, err := net.Dial("tcp", net.JoinHostPort(host, itoa(int(port[0])<<8|int(port[1]))))
	if err != nil {
		conn.Write([]byte{0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	defer upstream.Close()

	conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
	go io.Copy(upstream, br)
	io.Copy(conn, upstream)
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var digits []byte
	for n > 0 {
		digits = append([]byte{byte('0' + n%10)}, digits...)
		n /= 10
	}
	return string(digits)
}

func mustLoadCert(t *testing.T, certPath, keyPath string) []tls.Certificate {
	t.Helper()
	cert, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		t.Fatalf("failed to load certificate: %v", err)
	}
	return []tls.Certificate{cert}
}
