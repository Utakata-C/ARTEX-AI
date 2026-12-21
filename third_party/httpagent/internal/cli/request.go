package cli

import (
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strings"
	"time"

	"httpagent/internal/auth"
	"httpagent/internal/body"
	"httpagent/internal/client"
	"httpagent/internal/config"
	"httpagent/internal/history"
	"httpagent/internal/output"
	"httpagent/internal/session"
	"httpagent/internal/timing"
	"httpagent/pkg/model"
)

// ExecuteRequest executes the full HTTP request pipeline.
func ExecuteRequest(opts model.Options, ctx *AppContext) error {
	// Initialize color
	output.SetMode(output.DetectColorMode(opts.Color))

	// Build body provider
	bodyProvider, err := body.NewBodyProvider(opts)
	if err != nil {
		return err
	}

	// Build auth provider
	authProvider, err := auth.NewAuthProvider(opts)
	if err != nil {
		return err
	}

	// Setup session if requested
	var sessionMgr *session.Manager
	if opts.Session != "" {
		sessionDir := opts.SessionDir
		if sessionDir == "" {
			sessionDir, _ = config.DataDir()
			if sessionDir != "" {
				sessionDir = sessionDir + "/sessions"
			}
		}
		if sessionDir != "" {
			sessionMgr, err = session.NewManager(sessionDir)
			if err != nil && opts.Verbose {
				output.Stderr(output.Colorize("Warning: %v", output.Dim), err)
			}
			if sessionMgr != nil {
				jar, loadErr := sessionMgr.Load(opts.Session)
				if loadErr != nil && opts.Verbose {
					output.Stderr(output.Colorize("Warning: %v", output.Dim), loadErr)
				}
				_ = jar // will be passed to the client
			}
		}
	}

	// Build request
	req, err := client.NewRequest(opts, bodyProvider, authProvider)
	if err != nil {
		return fmt.Errorf("failed to build request: %w", err)
	}

	// Build HTTP client with timing
	var timingStats model.TimingStats
	httpClient, err := client.NewClientWithTrace(opts, &timingStats)
	if err != nil {
		return fmt.Errorf("failed to build HTTP client: %w", err)
	}

	// Apply session cookie jar
	if sessionMgr != nil {
		jar := sessionMgr.GetJar()
		if jar != nil {
			httpClient.Jar = jar
		}
	}

	// Verbose: show request details
	if opts.Verbose && !opts.Silent {
		printVerboseRequest(req, opts)
	}

	// Execute request
	resp, err := httpClient.Do(req)
	if err != nil {
		// Auto-fallback chain:
		//  1. https→http downgrade (server speaks plain HTTP)
		//  2. http2→http/1.1 downgrade (server h2 implementation incompatible)
		retriedHTTP := false
		if newResp, retried := retryAsHTTP(opts, req, err, httpClient, &timingStats, bodyProvider); retried {
			retriedHTTP = true
			if newResp != nil {
				resp = newResp
				err = nil
			}
		}

		// If the https→http retry didn't resolve it and the error is an HTTP/2
		// protocol incompatibility, rebuild the client forced to HTTP/1.1.
		if err != nil && isHTTP2Error(err) {
			if newClient, cErr := client.NewClientWithTrace(forceHTTP1(opts), &timingStats); cErr == nil {
				if newReq, rErr := client.NewRequest(opts, bodyProvider, authProvider); rErr == nil {
					if opts.Verbose && !opts.Silent {
						output.Stderr("%s target HTTP/2 implementation incompatible — retrying over HTTP/1.1", output.Colorize("Hint:", output.Yellow))
					}
					req = newReq
					httpClient = newClient
					resp, err = newClient.Do(newReq)
				}
			}
		}

		if err != nil {
			if !retriedHTTP {
				return classifyError(err)
			}
			return err
		}
	}

	// Digest auth: the first request is intentionally sent without credentials and
	// the server answers 401. A 401 is a successful HTTP exchange, so it never
	// reaches the error branch above; the challenge is processed here and the
	// request is retried with the computed Authorization header.
	if digestAuth, ok := authProvider.(*auth.DigestAuth); ok && !digestAuth.IsInitialized() &&
		resp.StatusCode == 401 {
		wwwAuth := resp.Header.Get("WWW-Authenticate")
		if strings.HasPrefix(wwwAuth, "Digest ") {
			resp.Body.Close()
			return handleDigestAuth(httpClient, req, opts, digestAuth, wwwAuth, &timingStats, bodyProvider)
		}
	}

	// Auto Set-Cookie retry: if request has no cookies but response sets cookies, retry with them
	// Only retry on success responses (not redirects or errors) to avoid interfering with redirect chains
	if !opts.NoAutoCookie && !requestHasCookies(req) && len(resp.Cookies()) > 0 &&
		resp.StatusCode >= 200 && resp.StatusCode < 300 {
		// Close the first response body
		resp.Body.Close()

		// Add Set-Cookie cookies to the request
		for _, c := range resp.Cookies() {
			req.AddCookie(c)
		}

		// Rebuild request body reader if needed (body may have been consumed)
		if bodyProvider != nil {
			newBody, err := bodyProvider.Body()
			if err != nil {
				return fmt.Errorf("failed to rebuild request body for cookie retry: %w", err)
			}
			if rc, ok := newBody.(io.ReadCloser); ok {
				req.Body = rc
			} else if newBody != nil {
				req.Body = io.NopCloser(newBody)
			}
			req.ContentLength = bodyProvider.ContentLength()
		}

		// Retry with cookies
		timingStats = model.TimingStats{} // Reset timing
		resp, err = httpClient.Do(req)
		if err != nil {
			if resp != nil {
				resp.Body.Close()
			}
			return classifyError(err)
		}
	}
	defer resp.Body.Close()

	// Read response body (with size limit)
	var bodyBytes []byte
	if !opts.NoBody {
		if opts.MaxBodySize > 0 {
			bodyBytes, err = io.ReadAll(io.LimitReader(resp.Body, opts.MaxBodySize))
		} else {
			bodyBytes, err = io.ReadAll(resp.Body)
		}
		if err != nil {
			return fmt.Errorf("failed to read response body: %w", err)
		}
	}

	// Build response summary
	summary := &model.ResponseSummary{
		StatusCode:    resp.StatusCode,
		Status:        resp.Status,
		Proto:         resp.Proto,
		Headers:       resp.Header,
		Body:          bodyBytes,
		Timing:        timingStats,
		RequestMethod: opts.Method,
		RequestURL:    opts.URL,
	}

	// Add TLS info
	if resp.TLS != nil {
		summary.TLSInfo = &model.TLSInfo{
			Version:     tlsVersionToString(resp.TLS.Version),
			CipherSuite: tlsCipherToString(resp.TLS.CipherSuite),
			ServerName:  resp.TLS.ServerName,
		}
	}

	// Save session cookies
	if sessionMgr != nil {
		sessionMgr.Save()
	}

	// Record the request in history so "httpagent history list/replay" works.
	recordHistory(ctx, opts, bodyProvider, summary)

	// Format and output
	// If output file is specified, write body directly to disk (bypasses stdout encoding issues)
	if opts.OutputFile != "" {
		if err := os.WriteFile(opts.OutputFile, bodyBytes, 0644); err != nil {
			return fmt.Errorf("failed to write output file %q: %w", opts.OutputFile, err)
		}
		if !opts.Silent {
			n := int64(len(bodyBytes))
			s := formatByteSize(n)
			fmt.Fprintf(os.Stderr, "%s %s → %s (%s)\n",
				output.Colorize("Saved:", output.Green),
				output.Colorize(opts.URL, output.Cyan),
				output.Colorize(opts.OutputFile, output.Bold),
				output.Colorize(s, output.Yellow),
			)
		}
	} else if opts.Include {
		// --include always emits the status line and headers, in both silent and
		// normal mode; only the timing block is suppressed by --silent.
		printResponseHead(summary)
		if !opts.NoBody {
			os.Stdout.Write(bodyBytes)
			if len(bodyBytes) > 0 && bodyBytes[len(bodyBytes)-1] != '\n' {
				fmt.Println()
			}
		}
		if !opts.Silent && opts.ShowStats {
			fmt.Print(timing.FormatStats(&timingStats))
		}
		if !opts.Silent && opts.Verbose && summary.TLSInfo != nil {
			printTLSInfo(summary)
		}
	} else if opts.Silent {
		// Silent mode: only output body to stdout, formatted by the chosen output
		// mode so "--silent -o table" still produces a table.
		if opts.NoBody {
			// When --no-body is used with --silent, print status line to stderr
			// so the caller knows the request succeeded
			fmt.Fprintf(os.Stderr, "%s\n", output.FormatStatusLine(summary))
		} else if opts.Output == "auto" || opts.Output == "raw" {
			// Raw passthrough: never decorate or reformat the body.
			os.Stdout.Write(bodyBytes)
		} else {
			formatter := output.NewFormatter(opts.Output)
			formatted, err := formatter.Format(summary)
			if err != nil {
				return fmt.Errorf("failed to format output: %w", err)
			}
			fmt.Print(formatted)
			if len(formatted) > 0 && formatted[len(formatted)-1] != '\n' {
				fmt.Println()
			}
		}
	} else {
		// Format and output body
		formatter := output.NewFormatter(opts.Output)
		formatted, err := formatter.Format(summary)
		if err != nil {
			return fmt.Errorf("failed to format output: %w", err)
		}
		fmt.Print(formatted)

		// Ensure newline at end if body doesn't end with one
		if len(formatted) > 0 && formatted[len(formatted)-1] != '\n' {
			fmt.Println()
		}

		// Show timing stats
		if opts.ShowStats {
			timingStr := timing.FormatStats(&timingStats)
			fmt.Print(timingStr)
		}

		// Show TLS info if verbose
		if opts.Verbose && summary.TLSInfo != nil {
			printTLSInfo(summary)
		}
	}

	// Determine exit code based on status
	exitCode := StatusToExitCode(resp.StatusCode)
	if exitCode != 0 {
		os.Exit(exitCode)
	}

	return nil
}

// recordHistory appends the completed request to the history file. Failures are
// silent: history is a convenience, and a read-only data directory must not turn
// a successful request into an error.
func recordHistory(ctx *AppContext, opts model.Options, bodyProvider body.BodyProvider, summary *model.ResponseSummary) {
	mgr, err := ensureHistoryManager(ctx)
	if err != nil {
		return
	}

	id := fmt.Sprintf("%d-%d", time.Now().UnixNano(), os.Getpid())
	record := history.NewRequestRecord(id, opts, *summary)

	// Capture the request body actually sent, within the record's size budget.
	if bodyProvider != nil && record.Body == "" {
		if reader, err := bodyProvider.Body(); err == nil {
			const maxRecorded = 500
			buf := make([]byte, maxRecorded+1)
			n, _ := io.ReadFull(reader, buf)
			if n > maxRecorded {
				n = maxRecorded
				record.BodyTruncated = true
			}
			record.Body = string(buf[:n])
			if rc, ok := reader.(io.ReadCloser); ok {
				rc.Close()
			}
		}
	}

	// A replay needs a complete body; truncating it would silently send a
	// different request, so truncated bodies are stored but flagged.
	_ = mgr.Add(record)
}

// printResponseHead writes the response status line and headers to stdout in the
// raw HTTP response shape, in a stable key order.
func printResponseHead(summary *model.ResponseSummary) {
	fmt.Println(output.FormatStatusLine(summary))
	keys := make([]string, 0, len(summary.Headers))
	for key := range summary.Headers {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		for _, value := range summary.Headers[key] {
			fmt.Printf("%s: %s\n", key, value)
		}
	}
	fmt.Println()
}

// printTLSInfo writes the negotiated TLS parameters to stderr.
func printTLSInfo(summary *model.ResponseSummary) {
	fmt.Fprintf(os.Stderr, "\n%s TLS %s, %s%s\n",
		output.Colorize("TLS:", output.Blue),
		summary.TLSInfo.Version,
		summary.TLSInfo.CipherSuite,
		output.Reset,
	)
}

// formatByteSize renders a byte count compactly for status messages.
func formatByteSize(n int64) string {
	switch {
	case n >= 1024*1024:
		return fmt.Sprintf("%.1fMB", float64(n)/(1024*1024))
	case n >= 1024:
		return fmt.Sprintf("%.1fkb", float64(n)/1024)
	default:
		return fmt.Sprintf("%db", n)
	}
}

// handleDigestAuth processes a Digest challenge and retries the request with the
// Authorization header computed from it.
func handleDigestAuth(httpClient *http.Client, req *http.Request, opts model.Options,
	digestAuth *auth.DigestAuth, wwwAuth string, timingStats *model.TimingStats,
	bodyProvider body.BodyProvider) error {

	if err := digestAuth.ProcessChallenge(wwwAuth); err != nil {
		return fmt.Errorf("failed to process digest challenge: %w", err)
	}

	// Retry with digest auth. The request may carry a body, so the reader is
	// rebuilt from the provider before reuse.
	digestAuth.Apply(req)
	if bodyProvider != nil {
		newBody, _ := bodyProvider.Body()
		if rc, ok := newBody.(io.ReadCloser); ok {
			req.Body = rc
		} else if newBody != nil {
			req.Body = io.NopCloser(newBody)
		}
		req.ContentLength = bodyProvider.ContentLength()
	}

	resp, err := httpClient.Do(req)
	if err != nil {
		return classifyError(err)
	}
	defer resp.Body.Close()

	var bodyBytes []byte
	if !opts.NoBody {
		bodyBytes, err = io.ReadAll(resp.Body)
		if err != nil {
			return fmt.Errorf("failed to read digest auth response body: %w", err)
		}
	}

	summary := &model.ResponseSummary{
		StatusCode:    resp.StatusCode,
		Status:        resp.Status,
		Proto:         resp.Proto,
		Headers:       resp.Header,
		Body:          bodyBytes,
		Timing:        *timingStats,
		RequestMethod: opts.Method,
		RequestURL:    opts.URL,
	}

	if opts.Silent {
		os.Stdout.Write(bodyBytes)
	} else {
		if opts.Include {
			printResponseHead(summary)
		}
		formatter := output.NewFormatter(opts.Output)
		formatted, _ := formatter.Format(summary)
		fmt.Print(formatted)
		if len(formatted) > 0 && formatted[len(formatted)-1] != '\n' {
			fmt.Println()
		}
		if opts.ShowStats {
			fmt.Print(timing.FormatStats(timingStats))
		}
	}

	if code := StatusToExitCode(resp.StatusCode); code != 0 {
		os.Exit(code)
	}
	return nil
}

// printVerboseRequest prints request details for --verbose mode.
// Sensitive headers (Authorization, Cookie, etc.) are redacted.
func printVerboseRequest(req *http.Request, opts model.Options) {
	sensitiveHeaders := map[string]bool{
		"Authorization": true, "Proxy-Authorization": true,
		"Cookie": true, "Set-Cookie": true,
	}

	fmt.Fprintf(os.Stderr, "%s %s %s%s\n",
		output.Colorize(">", output.Bold+output.Green),
		output.Colorize(req.Method, output.Bold+output.White),
		output.Colorize(req.URL.String(), output.Cyan),
		output.Reset,
	)

	for key, values := range req.Header {
		for _, v := range values {
			display := v
			if sensitiveHeaders[key] {
				display = "***REDACTED***"
			}
			fmt.Fprintf(os.Stderr, "> %s: %s\n", key, display)
		}
	}
	fmt.Fprintln(os.Stderr)
}

// isHTTP2Error reports whether the error indicates an HTTP/2 protocol incompatibility
// that can usually be resolved by retrying the request over HTTP/1.1.
func isHTTP2Error(err error) bool {
	if err == nil {
		return false
	}
	s := err.Error()
	return strings.Contains(s, "http2:") ||
		strings.Contains(s, "frame too large") ||
		strings.Contains(s, "stream error") ||
		strings.Contains(s, "server preface") ||
		strings.Contains(s, "protocol error")
}

// forceHTTP1 returns a copy of opts with HTTP/1.1 forced (disables uTLS + HTTP/2).
func forceHTTP1(opts model.Options) model.Options {
	opts.ForceHTTP1 = true
	opts.ForceHTTP2 = false
	return opts
}

// retryAsHTTP detects the "server speaks plain HTTP but we sent HTTPS" error and
// retries the request once over http://. Returns (response, true) on a successful
// fallback retry, or (nil, false) if the error doesn't match / retry failed.
func retryAsHTTP(opts model.Options, req *http.Request, err error,
	httpClient *http.Client, timingStats *model.TimingStats,
	bodyProvider body.BodyProvider) (*http.Response, bool) {

	errStr := err.Error()
	if !strings.Contains(errStr, "server gave HTTP response to HTTPS client") &&
		!strings.Contains(errStr, "first record does not look like a TLS handshake") {
		return nil, false
	}

	// Only downgrade https:// URLs
	u, parseErr := url.Parse(opts.URL)
	if parseErr != nil || u.Scheme != "https" {
		return nil, false
	}

	if opts.Verbose && !opts.Silent {
		output.Stderr("%s target speaks plain HTTP — retrying over http://", output.Colorize("Hint:", output.Yellow))
	}

	u.Scheme = "http"
	opts.URL = u.String()
	req.URL = u

	// Rebuild body reader if needed (body may have been consumed)
	if bodyProvider != nil {
		newBody, bErr := bodyProvider.Body()
		if bErr == nil {
			if rc, ok := newBody.(io.ReadCloser); ok {
				req.Body = rc
			} else if newBody != nil {
				req.Body = io.NopCloser(newBody)
			}
			req.ContentLength = bodyProvider.ContentLength()
		}
	}

	*timingStats = model.TimingStats{} // Reset timing
	resp, doErr := httpClient.Do(req)
	if doErr != nil {
		return nil, false
	}
	return resp, true
}

// classifyError maps Go HTTP client errors to meaningful messages and exit codes.
// This function does not return — it prints the error and calls os.Exit().
func classifyError(err error) error {
	if err == nil {
		return nil
	}

	errStr := strings.ToLower(err.Error())
	msg := fmt.Sprintf("Error: %v", err)

	// Order matters: a TLS failure can also mention a timeout, and a proxy
	// refusal wraps a connection error, so match the most specific cause first.
	switch {
	case strings.Contains(errStr, "certificate") || strings.Contains(errStr, "x509:") ||
		strings.Contains(errStr, "tls handshake") || strings.Contains(errStr, "tls:"):
		fmt.Fprintln(os.Stderr, output.Colorize(msg, output.ErrorColor()))
		fmt.Fprintln(os.Stderr, output.Colorize("Hint: for self-signed / mismatched certificates, retry with -k (skip TLS verification), or use --cacert <file> for a custom CA.", output.Dim))
		os.Exit(3)
	case strings.Contains(errStr, "no such host") || strings.Contains(errStr, "connection refused") ||
		strings.Contains(errStr, "connectex:") || strings.Contains(errStr, "actively refused") ||
		strings.Contains(errStr, "connection reset") || strings.Contains(errStr, "network is unreachable") ||
		strings.Contains(errStr, "i/o timeout") || strings.Contains(errStr, "context deadline exceeded") ||
		strings.Contains(errStr, "timeout") || strings.Contains(errStr, "proxyconnect") ||
		strings.Contains(errStr, "proxy connect") || strings.Contains(errStr, "proxy dial") ||
		strings.Contains(errStr, "socks5"):
		fmt.Fprintln(os.Stderr, output.Colorize(msg, output.ErrorColor()))
		os.Exit(2)
	default:
		fmt.Fprintln(os.Stderr, output.Colorize(msg, output.ErrorColor()))
		os.Exit(1)
	}
	return nil // unreachable; satisfies compiler
}

// TLS version helpers
func tlsVersionToString(version uint16) string {
	switch version {
	case 0x0303: // TLS 1.2
		return "1.2"
	case 0x0304: // TLS 1.3
		return "1.3"
	default:
		return fmt.Sprintf("0x%04x", version)
	}
}

func tlsCipherToString(cipher uint16) string {
	names := map[uint16]string{
		0x1301: "TLS_AES_128_GCM_SHA256",
		0x1302: "TLS_AES_256_GCM_SHA384",
		0x1303: "TLS_CHACHA20_POLY1305_SHA256",
		0xc02f: "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
		0xc02b: "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
		0xc030: "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
		0xc02c: "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
		0xcca8: "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
		0xcca9: "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
	}
	if name, ok := names[cipher]; ok {
		return name
	}
	return fmt.Sprintf("0x%04x", cipher)
}

// requestHasCookies checks if the original request has any Cookie header set.
func requestHasCookies(req *http.Request) bool {
	for _, cookies := range req.Header["Cookie"] {
		if cookies != "" {
			return true
		}
	}
	// Also check for cookies in the cookie jar (bound to the client)
	if len(req.Cookies()) > 0 {
		return true
	}
	return false
}
