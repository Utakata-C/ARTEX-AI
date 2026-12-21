package output

import (
	"fmt"
	"strings"

	"httpagent/pkg/model"
)

// HeadersFormatter formats response headers and metadata.
// This is used when --include is specified.
type HeadersFormatter struct{}

func (h *HeadersFormatter) Name() string { return "headers" }

func (h *HeadersFormatter) Format(resp *model.ResponseSummary) (string, error) {
	if resp == nil {
		return "", nil
	}

	var out strings.Builder

	// Request line
	out.WriteString(Colorize(
		fmt.Sprintf("%s %s", resp.RequestMethod, resp.RequestURL),
		Bold, Blue,
	))
	out.WriteString("\n")

	// Response status line
	out.WriteString(formatHeaders(resp))
	out.WriteString("\n")

	// Body
	if len(resp.Body) > 0 {
		out.Write(resp.Body)
	}

	return out.String(), nil
}

// FormatStatusLine returns a colored status line.
func FormatStatusLine(resp *model.ResponseSummary) string {
	proto := resp.Proto
	if proto == "" {
		proto = "1.1"
	}
	if strings.HasPrefix(proto, "HTTP/") {
		proto = proto[5:]
	}
	return fmt.Sprintf("%s %s",
		Colorize("HTTP/"+proto, Blue),
		StatusText(resp.StatusCode, resp.Status),
	)
}
