package output

import (
	"fmt"
	"sort"
	"strings"

	"httpagent/pkg/model"
)

// OutputFormatter formats an HTTP response for display.
type OutputFormatter interface {
	// Format renders the response summary as a string.
	Format(resp *model.ResponseSummary) (string, error)

	// Name returns the formatter name.
	Name() string
}

// NewFormatter creates the appropriate OutputFormatter from options.
func NewFormatter(format string) OutputFormatter {
	switch format {
	case "raw":
		return &RawFormatter{}
	case "json":
		return &JSONFormatter{}
	case "table":
		return &TableFormatter{}
	case "auto":
		return &AutoFormatter{}
	default:
		return &AutoFormatter{}
	}
}

// AutoFormatter automatically selects the best output format.
type AutoFormatter struct{}

func (a *AutoFormatter) Name() string { return "auto" }

func (a *AutoFormatter) Format(resp *model.ResponseSummary) (string, error) {
	// Check Content-Type to decide format
	contentType := resp.Headers.Get("Content-Type")

	// If it looks like JSON, pretty-print with color
	if isJSONContent(contentType) {
		jsonFmt := &JSONFormatter{}
		return jsonFmt.Format(resp)
	}

	// Otherwise, use raw format
	rawFmt := &RawFormatter{}
	return rawFmt.Format(resp)
}

// isJSONContent checks whether a Content-Type header describes JSON.
func isJSONContent(contentType string) bool {
	mediaType := normalizeMediaType(contentType)
	if mediaType == "" {
		return false
	}
	if mediaType == "application/json" || mediaType == "text/json" {
		return true
	}
	// Structured suffixes: application/ld+json, application/geo+json, …
	if strings.HasSuffix(mediaType, "+json") {
		return true
	}
	// Vendor types without a suffix that are still JSON: application/vnd.api
	if strings.HasPrefix(mediaType, "application/vnd.") {
		return true
	}
	return false
}

// normalizeMediaType lowercases the media type and drops parameters such as
// charset, so "application/JSON; charset=utf-8" is recognised.
func normalizeMediaType(contentType string) string {
	if idx := strings.IndexByte(contentType, ';'); idx >= 0 {
		contentType = contentType[:idx]
	}
	return strings.ToLower(strings.TrimSpace(contentType))
}

// formatHeaders formats response headers for display.
func formatHeaders(resp *model.ResponseSummary) string {
	if resp == nil {
		return ""
	}

	out := ""

	// Status line with color
	statusLine := StatusText(resp.StatusCode, resp.Status)
	proto := resp.Proto
	if strings.HasPrefix(proto, "HTTP/") {
		proto = proto[5:]
	}
	out += fmt.Sprintf("%s %s\n", Colorize("HTTP/"+proto, Blue), statusLine)

	// Headers, written in a stable key order so repeated runs produce identical
	// output (http.Header is a map).
	keys := make([]string, 0, len(resp.Headers))
	for key := range resp.Headers {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		for _, value := range resp.Headers[key] {
			out += fmt.Sprintf("%s%s: %s%s\n", Dim, key, value, Reset)
		}
	}

	return out
}

