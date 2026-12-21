package rawparser

import (
	"bufio"
	"fmt"
	"io"
	"net/url"
	"strconv"
	"strings"
)

// ParsedRequest holds the result of parsing a raw HTTP request.
//
// Header names are matched case-insensitively and each name may carry several
// values, so pasted requests with repeated headers (Cookie, Set-Cookie, …) keep
// every value. The body is preserved byte-for-byte rather than line-normalised,
// because it may be binary or a JSON payload whose trailing newline matters.
type ParsedRequest struct {
	Method  string
	Path    string
	Version string
	Headers map[string][]string
	Body    []byte

	// lastHeader tracks the header most recently added, for obs-fold continuation.
	lastHeader string
}

// Parse reads a raw HTTP request from an io.Reader and parses it.
// Expected format:
//
//	METHOD /path HTTP/1.1
//	Host: example.com
//	Header-Name: value
//
//	body content
//
// When a Content-Length header is present, exactly that many body bytes are
// used, which matches how the server would have interpreted the original
// request; otherwise everything after the blank line is the body.
func Parse(r io.Reader) (*ParsedRequest, error) {
	br := bufio.NewReader(r)

	parsed := &ParsedRequest{
		Headers: make(map[string][]string),
	}

	// Parse request line: METHOD /path HTTP/1.1
	requestLine, err := readLine(br)
	if err != nil && requestLine == "" {
		if err == io.EOF {
			return nil, fmt.Errorf("empty input: expected request line")
		}
		return nil, fmt.Errorf("error reading request line: %w", err)
	}
	requestLine = strings.TrimSpace(requestLine)
	if requestLine == "" {
		return nil, fmt.Errorf("empty input: expected request line")
	}

	parts := strings.Fields(requestLine)
	if len(parts) < 2 {
		return nil, fmt.Errorf("invalid request line: %q (expected: METHOD /path HTTP/1.x)", requestLine)
	}

	parsed.Method = strings.ToUpper(parts[0])
	parsed.Path = parts[1]
	if len(parts) >= 3 {
		parsed.Version = parts[2]
	} else {
		parsed.Version = "HTTP/1.1"
	}

	// Parse headers until the blank line.
	for {
		line, err := readLine(br)
		if err != nil && line == "" {
			// Header block ended at EOF without a blank line.
			break
		}

		if line == "" {
			// Empty line - end of headers
			break
		}

		// Folded header (obs-fold, "  continued"): append to the previous value.
		if line[0] == ' ' || line[0] == '\t' {
			parsed.appendToLastHeader(strings.TrimSpace(line))
			if err != nil {
				break
			}
			continue
		}

		colonIdx := strings.Index(line, ":")
		if colonIdx <= 0 {
			// Skip malformed header lines rather than aborting the whole parse.
			if err != nil {
				break
			}
			continue
		}

		key := strings.TrimSpace(line[:colonIdx])
		value := strings.TrimSpace(line[colonIdx+1:])
		parsed.Headers[key] = append(parsed.Headers[key], value)
		parsed.lastHeader = key

		if err != nil {
			break
		}
	}

	// Everything after the header block is the body.
	rest, err := io.ReadAll(br)
	if err != nil {
		return nil, fmt.Errorf("error reading request body: %w", err)
	}
	parsed.Body = normaliseBody(rest, parsed.ContentLength())

	return parsed, nil
}

// readLine reads one CRLF or LF terminated line without the terminator.
func readLine(br *bufio.Reader) (string, error) {
	line, err := br.ReadString('\n')
	line = strings.TrimRight(line, "\r\n")
	return line, err
}

// normaliseBody trims the CRLF immediately before the body (left behind when the
// header block and body are separated by "\r\n\r\n" and the body itself starts
// after the blank line) and, when Content-Length is known, keeps exactly that
// many bytes so a trailing newline added by a paste does not change the request.
func normaliseBody(body []byte, contentLength int64) []byte {
	if len(body) == 0 {
		return body
	}
	if contentLength >= 0 && int64(len(body)) >= contentLength {
		return body[:contentLength]
	}
	// No Content-Length: drop a single trailing line break that the empty line
	// after the headers would otherwise leave in the body.
	if contentLength < 0 {
		if len(body) >= 2 && body[len(body)-2] == '\r' && body[len(body)-1] == '\n' {
			return body[:len(body)-2]
		}
		if body[len(body)-1] == '\n' {
			return body[:len(body)-1]
		}
	}
	return body
}

// appendToLastHeader appends a folded continuation line to the previously seen
// header. Header order is not tracked, so the most recently added header from
// the same parse is used; folded headers are rare in requests.
func (p *ParsedRequest) appendToLastHeader(value string) {
	if p.lastHeader == "" {
		return
	}
	values := p.Headers[p.lastHeader]
	if len(values) == 0 {
		return
	}
	values[len(values)-1] += " " + value
	p.Headers[p.lastHeader] = values
}

// ParseString parses a raw HTTP request from a string.
func ParseString(raw string) (*ParsedRequest, error) {
	return Parse(strings.NewReader(raw))
}

// ContentLength returns the declared body length, or -1 when the request has no
// Content-Length header.
func (p *ParsedRequest) ContentLength() int64 {
	values := p.HeaderValues("Content-Length")
	if len(values) == 0 {
		return -1
	}
	n, err := strconv.ParseInt(strings.TrimSpace(values[0]), 10, 64)
	if err != nil || n < 0 {
		return -1
	}
	return n
}

// HeaderValues returns every value for the named header (case-insensitive).
func (p *ParsedRequest) HeaderValues(name string) []string {
	for k, v := range p.Headers {
		if strings.EqualFold(k, name) {
			return v
		}
	}
	return nil
}

// Header returns the first value for the named header (case-insensitive).
func (p *ParsedRequest) Header(name string) (string, bool) {
	values := p.HeaderValues(name)
	if len(values) == 0 {
		return "", false
	}
	return values[0], true
}

// HasHeader reports whether the named header is present (case-insensitive).
func (p *ParsedRequest) HasHeader(name string) bool {
	return len(p.HeaderValues(name)) > 0
}

// BuildURL constructs a full URL from the parsed Host header, path, and scheme.
// The request target may be either origin-form ("/path?q=1") or absolute-form
// ("http://host/path"); absolute-form URLs are used as-is apart from a scheme
// override.
func (p *ParsedRequest) BuildURL(scheme string) (string, error) {
	if scheme == "" {
		scheme = "https"
	}

	target := p.Path
	if target == "" {
		target = "/"
	}

	if strings.HasPrefix(target, "http://") || strings.HasPrefix(target, "https://") {
		if _, err := url.Parse(target); err != nil {
			return "", fmt.Errorf("invalid absolute request target %q: %w", target, err)
		}
		return target, nil
	}

	host, ok := p.Header("Host")
	if !ok || host == "" {
		return "", fmt.Errorf("no Host header found in raw request — cannot build URL")
	}

	fullURL := fmt.Sprintf("%s://%s%s", scheme, host, target)

	// Validate
	if _, err := url.Parse(fullURL); err != nil {
		return "", fmt.Errorf("failed to build valid URL from Host=%q and Path=%q: %w", host, target, err)
	}

	return fullURL, nil
}

// HeaderLines returns the headers as "Key: Value" strings for use with -H flags.
// The Host header is omitted because it is already used to build the URL.
func (p *ParsedRequest) HeaderLines() []string {
	var lines []string
	for k, values := range p.Headers {
		// Skip Host header as it's already used to build the URL
		if strings.EqualFold(k, "Host") {
			continue
		}
		for _, v := range values {
			lines = append(lines, k+": "+v)
		}
	}
	return lines
}

// HasCookies returns true if the parsed request contains a Cookie header.
func (p *ParsedRequest) HasCookies() bool {
	return p.HasHeader("Cookie")
}
