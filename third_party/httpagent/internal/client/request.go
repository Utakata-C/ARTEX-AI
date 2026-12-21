package client

import (
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"

	"httpagent/internal/auth"
	"httpagent/internal/body"
	"httpagent/internal/browser"
	"httpagent/pkg/model"
)

// NewRequest builds an *http.Request from the given options.
func NewRequest(opts model.Options, bodyProvider body.BodyProvider, authProvider auth.AuthProvider) (*http.Request, error) {
	// Build URL
	reqURL, err := url.Parse(opts.URL)
	if err != nil {
		return nil, fmt.Errorf("invalid URL %q: %w", opts.URL, err)
	}

	// Apply API key query params if needed
	if authProvider != nil {
		if keyAuth, ok := authProvider.(*auth.APIKeyProvider); ok {
			reqURL = keyAuth.ApplyToURL(reqURL)
		}
	}

	// Build body
	var reqBody io.Reader
	var contentLength int64 = -1
	if bodyProvider != nil {
		var err error
		reqBody, err = bodyProvider.Body()
		if err != nil {
			return nil, fmt.Errorf("failed to build request body: %w", err)
		}
		contentLength = bodyProvider.ContentLength()
	}

	// Create request
	method := strings.ToUpper(opts.Method)
	req, err := http.NewRequest(method, reqURL.String(), reqBody)
	if err != nil {
		return nil, fmt.Errorf("failed to create request: %w", err)
	}

	// Set the exact body length when the provider knows it, and supply GetBody so
	// the transport can replay the body on 307/308 redirects and connection reuse.
	// Without GetBody a file or pipe body can only be sent once.
	if bodyProvider != nil {
		if rc, ok := reqBody.(io.ReadCloser); ok {
			req.Body = rc
		}
		if contentLength >= 0 {
			req.ContentLength = contentLength
			req.GetBody = func() (io.ReadCloser, error) {
				reader, err := bodyProvider.Body()
				if err != nil {
					return nil, err
				}
				if rc, ok := reader.(io.ReadCloser); ok {
					return rc, nil
				}
				return io.NopCloser(reader), nil
			}
		}
	}

	// Set headers — default to Chrome browser fingerprint for anti-bot evasion.
	// Use --no-browser to switch to pure tool mode.
	if opts.NoBrowser {
		// Pure tool mode: minimal headers like curl
		req.Header.Set("Accept", "*/*")
		if opts.UserAgent != "" {
			req.Header.Set("User-Agent", opts.UserAgent)
		} else {
			req.Header.Set("User-Agent", "httpagent/1.0.0")
		}
	} else {
		// Browser mode: use specified or default Chrome profile
		browserName := opts.Browser
		if browserName == "" {
			browserName = "chrome" // default
		}
		profile := browser.GetProfile(browserName)
		if profile != nil {
			req.Header.Set("User-Agent", profile.UserAgent)
			for k, v := range profile.Headers {
				req.Header.Set(k, v)
			}
		}

		// Override User-Agent if explicitly set by user
		if opts.UserAgent != "" {
			req.Header.Set("User-Agent", opts.UserAgent)
			// Client hints must stay consistent with the advertised User-Agent:
			// a request claiming Chrome 140 on Linux while Sec-CH-UA says
			// "Chrome";v="131" on Windows is a stronger bot signal than simply
			// omitting client hints.
			alignClientHints(req.Header, opts.UserAgent)
		}
	}

	// Set body content type. For raw request bodies the provider reports an empty
	// type because the parsed request already contributed its own header.
	if bodyProvider != nil {
		contentType := bodyProvider.ContentType()
		if contentType != "" && req.Header.Get("Content-Type") == "" {
			req.Header.Set("Content-Type", contentType)
		}
	}

	// Apply custom headers (these override any defaults).
	// Note: the Host header is special — Go's HTTP client reads it from the
	// req.Host field, NOT from req.Header["Host"]. So a -H "Host: example.com"
	// must be routed to req.Host to take effect (used for IP + virtual-host access).
	//
	// The first occurrence of a header replaces the browser default; repeated
	// occurrences are appended, so "-H Cookie: a=1 -H Cookie: b=2" sends both
	// values like curl does.
	seenHeaders := make(map[string]bool, len(opts.Headers))
	for _, h := range opts.Headers {
		parts := strings.SplitN(h, ":", 2)
		if len(parts) != 2 {
			continue
		}
		name := strings.TrimSpace(parts[0])
		value := strings.TrimSpace(parts[1])
		if name == "" {
			continue
		}
		// Skip Accept-Encoding: Go's transport handles compression automatically
		if strings.EqualFold(name, "Accept-Encoding") {
			continue
		}
		if strings.EqualFold(name, "Host") {
			req.Host = value
			continue
		}
		canonical := http.CanonicalHeaderKey(name)
		if seenHeaders[canonical] {
			req.Header.Add(canonical, value)
		} else {
			req.Header.Set(canonical, value)
			seenHeaders[canonical] = true
		}
	}

	// Apply authentication
	if authProvider != nil {
		if err := authProvider.Apply(req); err != nil {
			return nil, fmt.Errorf("failed to apply auth: %w", err)
		}
	}

	// Set Host header if needed
	if req.Host == "" {
		req.Host = reqURL.Host
	}

	return req, nil
}

// chromiumVersion extracts the "Chrome/<major>" version from a User-Agent.
// It returns an empty string for non-Chromium agents, which are expected to
// send no client hints at all.
func chromiumVersion(ua string) string {
	const marker = "Chrome/"
	idx := strings.Index(ua, marker)
	if idx < 0 {
		return ""
	}
	rest := ua[idx+len(marker):]
	end := 0
	for end < len(rest) && rest[end] >= '0' && rest[end] <= '9' {
		end++
	}
	if end == 0 {
		return ""
	}
	return rest[:end]
}

// chromiumPlatform derives the Sec-CH-UA-Platform value from a User-Agent.
func chromiumPlatform(ua string) string {
	switch {
	case strings.Contains(ua, "Windows"):
		return `"Windows"`
	case strings.Contains(ua, "Android"):
		return `"Android"`
	case strings.Contains(ua, "iPhone"), strings.Contains(ua, "iPad"):
		return `"iOS"`
	case strings.Contains(ua, "Mac OS X"), strings.Contains(ua, "Macintosh"):
		return `"macOS"`
	case strings.Contains(ua, "CrOS"):
		return `"Chrome OS"`
	case strings.Contains(ua, "Linux"), strings.Contains(ua, "X11"):
		return `"Linux"`
	default:
		return ""
	}
}

// alignClientHints rewrites the Sec-CH-UA* headers so they describe the same
// browser as the User-Agent. Chromium-derived browsers (Chrome, Edge, Opera)
// always send matching hints; Firefox and Safari send none. When the
// User-Agent cannot be interpreted the hints are removed rather than left
// contradicting it.
func alignClientHints(header http.Header, ua string) {
	hasClientHints := false
	for name := range header {
		if strings.HasPrefix(http.CanonicalHeaderKey(name), "Sec-Ch-Ua") {
			hasClientHints = true
			break
		}
	}
	if !hasClientHints {
		return
	}

	version := chromiumVersion(ua)
	platform := chromiumPlatform(ua)

	// Firefox and Safari do not implement User-Agent Client Hints.
	isFirefox := strings.Contains(ua, "Firefox/")
	isSafari := strings.Contains(ua, "Safari/") && !strings.Contains(ua, "Chrome/") &&
		!strings.Contains(ua, "Chromium/") && !strings.Contains(ua, "Edg/")
	if version == "" || platform == "" || isFirefox || isSafari {
		for name := range header {
			if strings.HasPrefix(http.CanonicalHeaderKey(name), "Sec-Ch-Ua") {
				header.Del(name)
			}
		}
		return
	}

	brand := `"Google Chrome"` + `;v="` + version + `"`
	if strings.Contains(ua, "Edg/") {
		brand = `"Microsoft Edge"` + `;v="` + version + `"`
	}
	header.Set("Sec-Ch-Ua", brand+`, "Chromium";v="`+version+`", "Not_A Brand";v="24"`)
	header.Set("Sec-Ch-Ua-Full-Version-List", brand+`.0.0.0", "Chromium";v="`+version+`.0.0.0", "Not_A Brand";v="24.0.0.0"`)
	header.Set("Sec-Ch-Ua-Platform", platform)

	switch platform {
	case `"Linux"`, `"Chrome OS"`:
		header.Set("Sec-Ch-Ua-Arch", `"x86"`)
		header.Set("Sec-Ch-Ua-Bitness", `"64"`)
	case `"Android"`, `"iOS"`:
		header.Set("Sec-Ch-Ua-Mobile", "?1")
		header.Del("Sec-Ch-Ua-Arch")
		header.Del("Sec-Ch-Ua-Bitness")
		header.Del("Sec-Ch-Ua-Platform-Version")
	}
}
