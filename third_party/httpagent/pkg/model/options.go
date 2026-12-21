package model

import (
	"fmt"
	"net/url"
	"strings"
	"time"
)

// Options aggregates all CLI flags and configuration for a single HTTP request.
type Options struct {
	// Request
	Method  string
	URL     string
	Headers []string

	// Body
	Data     string
	DataFile string
	JSONData string
	JSONFile string
	FormData []string
	FormFile []string

	// Output
	Output     string // raw, json, table, auto
	OutputFile string // File path to write response body (like curl -o)
	Color      string // auto, always, never
	Verbose    bool
	Silent     bool
	ShowStats  bool
	Include    bool
	NoBody     bool

	// Timing
	Timeout        time.Duration
	ConnectTimeout time.Duration

	// Redirect
	Redirect     string // follow, none, limit
	MaxRedirects int

	// Proxy
	Proxy string

	// TLS
	Insecure bool
	CACert   string
	Cert     string
	Key      string

	// Auth
	AuthBasic  string
	AuthBearer string
	AuthAPIKey []string
	AuthDigest string

	// User Agent
	UserAgent string
	Browser   string

	// Session
	Session    string
	SessionDir string

	// Protocol
	ForceHTTP1 bool
	ForceHTTP2 bool

	// Limits
	MaxBodySize int64

	// Raw request mode
	RawRequest string // Raw HTTP request text (for --raw flag, "-" means stdin)
	RawFile    string // Path to raw HTTP request file (for --raw-file flag)
	RawScheme  string // Scheme override for raw requests (default: https)
	RawBody    []byte // Exact body bytes parsed from a raw request (preserves binary data)

	// Auto cookie retry
	NoAutoCookie bool // Disable auto Set-Cookie retry

	// Browser mode
	NoBrowser bool // Disable browser fingerprint headers (use minimal tool headers)
	NoUTLS    bool // Disable uTLS browser TLS fingerprint (use standard Go TLS)

	// Egress / TUN bypass. Interface pins outbound sockets to a physical NIC
	// (name or index; empty/"auto" = auto-detect a non-TUN interface).
	// BypassTUN is a convenience flag: auto-detect and pin when no explicit
	// Interface is given. Only applies to direct connections (not proxies).
	Interface string
	BypassTUN bool

	// DNS override (like curl --resolve)
	Resolve []string // "host:port:address", repeatable
}

// Validate checks the options for consistency and correctness.
func (o *Options) Validate() error {
	// In raw mode, URL is built from the parsed request later
	if o.RawFile != "" || o.RawRequest != "" {
		// Only validate raw scheme if set
		if o.RawScheme != "" && o.RawScheme != "http" && o.RawScheme != "https" {
			return fmt.Errorf("invalid raw scheme %q: must be http or https", o.RawScheme)
		}
		return nil
	}

	if o.URL == "" {
		return fmt.Errorf("URL is required")
	}

	// Parse and validate URL
	parsedURL, err := url.Parse(o.URL)
	if err != nil {
		return fmt.Errorf("invalid URL %q: %w", o.URL, err)
	}
	if parsedURL.Scheme == "" {
		return fmt.Errorf("URL must include scheme (http:// or https://): %s", o.URL)
	}
	if parsedURL.Scheme != "http" && parsedURL.Scheme != "https" {
		return fmt.Errorf("unsupported URL scheme %q: must be http or https", parsedURL.Scheme)
	}

	// Validate method
	method := strings.ToUpper(o.Method)
	validMethods := map[string]bool{
		"GET": true, "POST": true, "PUT": true, "DELETE": true,
		"PATCH": true, "HEAD": true, "OPTIONS": true, "TRACE": true,
	}
	if !validMethods[method] {
		return fmt.Errorf("invalid HTTP method: %s", o.Method)
	}
	o.Method = method

	// Validate redirect option
	switch o.Redirect {
	case "follow", "none", "limit":
		// valid
	default:
		return fmt.Errorf("invalid redirect policy %q: must be follow, none, or limit", o.Redirect)
	}

	// Validate output format
	switch o.Output {
	case "auto", "raw", "json", "table":
		// valid
	default:
		return fmt.Errorf("invalid output format %q: must be auto, raw, json, or table", o.Output)
	}

	// Validate color mode
	switch o.Color {
	case "auto", "always", "never":
		// valid
	default:
		return fmt.Errorf("invalid color mode %q: must be auto, always, or never", o.Color)
	}

	// Validate browser profile
	if o.Browser != "" {
		validBrowsers := map[string]bool{
			"chrome": true, "firefox": true, "safari": true, "edge": true,
		}
		if !validBrowsers[strings.ToLower(o.Browser)] {
			return fmt.Errorf("invalid browser profile %q: must be chrome, firefox, safari, or edge", o.Browser)
		}
	}

	// Validate proxy URL if set. "direct" 是字面量哨兵(显式直连、屏蔽环境代理),
	// 它没有 scheme,必须先于 url.Parse 判定,否则会被当成非法代理。
	if o.Proxy != "" && o.Proxy != "direct" {
		proxyURL, err := url.Parse(o.Proxy)
		if err != nil {
			return fmt.Errorf("invalid proxy URL %q: %w", o.Proxy, err)
		}
		switch proxyURL.Scheme {
		case "http", "https", "socks5":
			// valid
		default:
			return fmt.Errorf("unsupported proxy scheme %q: must be http, https, or socks5", proxyURL.Scheme)
		}
	}

	return nil
}

// DefaultOptions returns Options with sensible defaults.
func DefaultOptions() Options {
	return Options{
		Method:         "GET",
		Output:         "auto",
		Color:          "auto",
		Timeout:        30 * time.Second,
		ConnectTimeout: 10 * time.Second,
		Redirect:       "follow",
		MaxRedirects:   10,
		ShowStats:      true,
		ForceHTTP2:     true, // matches the --http2 flag default
		UserAgent:      "httpagent/1.0.0",
	}
}
